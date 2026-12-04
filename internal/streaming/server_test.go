package streaming_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xbin5190/aegis-sandbox/internal/pool"
	"github.com/xbin5190/aegis-sandbox/internal/provider"
	"github.com/xbin5190/aegis-sandbox/internal/reconciler"
	"github.com/xbin5190/aegis-sandbox/internal/scheduler"
	"github.com/xbin5190/aegis-sandbox/internal/streaming"
)

type sseFrame struct {
	Event string
	Data  string
	At    time.Time
}

func readSSEStream(r io.Reader) ([]sseFrame, error) {
	var frames []sseFrame
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)

	var curEvent string
	var curData []string
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			if curEvent != "" || len(curData) > 0 {
				frames = append(frames, sseFrame{
					Event: curEvent,
					Data:  strings.Join(curData, "\n"),
					At:    time.Now(),
				})
				curEvent = ""
				curData = nil
			}
			continue
		}
		if strings.HasPrefix(line, "event:") {
			curEvent = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
		} else if strings.HasPrefix(line, "data:") {
			curData = append(curData, strings.TrimSpace(strings.TrimPrefix(line, "data:")))
		}
	}
	return frames, sc.Err()
}

func startTestControlPlane(t *testing.T, maxConc, maxQueue int) (*httptest.Server, *pool.Pool, *scheduler.Scheduler) {
	t.Helper()
	bp := provider.NewBwrapProvider()
	if !bp.Capabilities().Namespaces {
		t.Skip("bwrap unavailable")
	}

	baseDir, err := os.MkdirTemp("/tmp", "aegis-sse-test-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}

	pcfg := pool.DefaultConfig()
	pcfg.RuntimeBaseDir = filepath.Join(baseDir, "pool")
	pcfg.MinIdle = 2
	pcfg.TargetIdle = 2
	pcfg.MaxTotal = 4

	p, err := pool.New(bp, pcfg)
	if err != nil {
		t.Fatalf("pool.New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	p.Start(ctx)

	scfg := scheduler.DefaultConfig()
	scfg.MaxConcurrentExecs = maxConc
	scfg.MaxQueueDepth = maxQueue
	sched, err := scheduler.New(p, scfg)
	if err != nil {
		t.Fatalf("scheduler.New: %v", err)
	}
	sched.Start(ctx)

	rec, err := reconciler.New(reconciler.Config{
		RuntimeBaseDir: pcfg.RuntimeBaseDir,
		ActiveIDs:      p.ActiveSandboxIDs,
	})
	if err != nil {
		t.Fatalf("reconciler.New: %v", err)
	}

	readyCtx, readyCancel := context.WithTimeout(ctx, 10*time.Second)
	if err := p.WaitReady(readyCtx, 2); err != nil {
		readyCancel()
		t.Fatalf("WaitReady: %v", err)
	}
	readyCancel()

	srv := streaming.NewServer(streaming.Dependencies{
		Provider:           bp,
		Pool:               p,
		Scheduler:          sched,
		Reconciler:         rec,
		WebDir:             "../../web",
		SecurityReportPath: "../../eval/security_suite/report.json",
		BenchReportPath:    "../../eval/bench_report.json",
	})
	ts := httptest.NewServer(srv)

	t.Cleanup(func() {
		ts.Close()
		cancel()
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutCancel()
		_ = sched.Close(shutCtx)
		_ = p.Close(shutCtx)
		_ = os.RemoveAll(baseDir)
	})
	return ts, p, sched
}

func TestHTTPAndSSERealTimeStreamingAndArtifactDownload(t *testing.T) {
	ts, _, _ := startTestControlPlane(t, 4, 16)

	// 1. Health & Stats
	resp, err := http.Get(ts.URL + "/healthz")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /healthz failed: resp=%v err=%v", resp, err)
	}
	resp.Body.Close()

	// 2. Create session via REST
	createResp, err := http.Post(ts.URL+"/api/v1/sessions", "application/json", strings.NewReader(`{"session_id":"sse-sess-1","ttl_sec":60}`))
	if err != nil || createResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/v1/sessions failed: resp=%v err=%v", createResp, err)
	}
	var sessInfo scheduler.SessionInfo
	if err := json.NewDecoder(createResp.Body).Decode(&sessInfo); err != nil {
		t.Fatalf("decode session info: %v", err)
	}
	createResp.Body.Close()
	if sessInfo.SessionID != "sse-sess-1" || !sessInfo.WarmHit {
		t.Fatalf("unexpected session info: %+v", sessInfo)
	}

	// 3. Stream execution emitting incremental stdout, stderr, artifact, metrics, and done
	streamReqBody := map[string]any{
		"session_id":  "sse-sess-1",
		"timeout_sec": 8,
		"code": `
import sys, time
print("step-1")
time.sleep(0.06)
print("step-2")
print("warn-msg", file=sys.stderr)
with open("out.csv", "w") as f:
    f.write("k,v\nok,42\n")
time.sleep(0.06)
print("step-3")
`,
	}
	rawBody, _ := json.Marshal(streamReqBody)
	sseResp, err := http.Post(ts.URL+"/api/v1/exec/stream", "application/json", bytes.NewReader(rawBody))
	if err != nil || sseResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/v1/exec/stream failed: resp=%v err=%v", sseResp, err)
	}
	if !strings.HasPrefix(sseResp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("unexpected Content-Type: %s", sseResp.Header.Get("Content-Type"))
	}
	frames, err := readSSEStream(sseResp.Body)
	sseResp.Body.Close()
	if err != nil {
		t.Fatalf("readSSEStream: %v", err)
	}

	var stdoutFrames []sseFrame
	var sawStderr, sawMetrics, sawDone bool
	var artifactURL string
	for _, f := range frames {
		switch f.Event {
		case "stdout":
			stdoutFrames = append(stdoutFrames, f)
		case "stderr":
			if strings.Contains(f.Data, "warn-msg") {
				sawStderr = true
			}
		case "artifact":
			var art provider.Artifact
			if err := json.Unmarshal([]byte(f.Data), &art); err == nil && art.Name == "out.csv" {
				artifactURL = art.PathOrURL
			}
		case "metrics":
			sawMetrics = true
		case "done":
			sawDone = true
		}
	}

	if len(stdoutFrames) < 3 {
		t.Fatalf("expected >=3 incremental stdout SSE frames, got %d (%+v)", len(stdoutFrames), stdoutFrames)
	}
	// Prove frames streamed incrementally in real time rather than buffered until end
	streamSpread := stdoutFrames[len(stdoutFrames)-1].At.Sub(stdoutFrames[0].At)
	t.Logf("SSE frames=%d stdout_chunks=%d spread=%v artifact_url=%s", len(frames), len(stdoutFrames), streamSpread, artifactURL)
	if streamSpread < 60*time.Millisecond {
		t.Fatalf("stdout frames did not arrive incrementally (spread=%v)", streamSpread)
	}
	if !sawStderr || !sawMetrics || !sawDone || artifactURL == "" {
		t.Fatalf("missing expected SSE events: stderr=%v metrics=%v done=%v artifactURL=%q", sawStderr, sawMetrics, sawDone, artifactURL)
	}

	// 4. Download generated artifact via HTTP
	artResp, err := http.Get(ts.URL + artifactURL)
	if err != nil || artResp.StatusCode != http.StatusOK {
		t.Fatalf("GET artifact failed: resp=%v err=%v", artResp, err)
	}
	artBytes, _ := io.ReadAll(artResp.Body)
	artResp.Body.Close()
	if !strings.Contains(string(artBytes), "ok,42") {
		t.Fatalf("unexpected artifact bytes: %q", string(artBytes))
	}

	// 5. Heartbeat + Release session
	hbResp, err := http.Post(ts.URL+"/api/v1/sessions/sse-sess-1/heartbeat", "application/json", strings.NewReader(`{"ttl_sec":120}`))
	if err != nil || hbResp.StatusCode != http.StatusOK {
		t.Fatalf("heartbeat failed: resp=%v err=%v", hbResp, err)
	}
	hbResp.Body.Close()

	delReq, _ := http.NewRequest(http.MethodDelete, ts.URL+"/api/v1/sessions/sse-sess-1", nil)
	delResp, err := http.DefaultClient.Do(delReq)
	if err != nil || delResp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE session failed: resp=%v err=%v", delResp, err)
	}
	delResp.Body.Close()
}

func TestSSESecurityEventOnTimeoutAndSelfHeal(t *testing.T) {
	ts, _, _ := startTestControlPlane(t, 4, 16)

	// 1. Trigger timeout over SSE -> expect security_event + done
	body := `{"session_id":"sse-timeout-1","timeout_sec":0.3,"code":"import time\nwhile True:\n    time.sleep(0.05)\n"}`
	resp, err := http.Post(ts.URL+"/api/v1/exec/stream", "application/json", strings.NewReader(body))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("SSE timeout request failed: resp=%v err=%v", resp, err)
	}
	frames, err := readSSEStream(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatalf("readSSEStream: %v", err)
	}

	var sawSecEvent, sawDone bool
	for _, f := range frames {
		if f.Event == "security_event" && strings.Contains(f.Data, "execution_timeout_killed") {
			sawSecEvent = true
		}
		if f.Event == "done" && strings.Contains(f.Data, `"security_blocked":true`) {
			sawDone = true
		}
	}
	if !sawSecEvent || !sawDone {
		t.Fatalf("expected security_event + done on timeout, got frames=%+v", frames)
	}

	// 2. Subsequent sync exec succeeds immediately on self-healed Warm Pool
	goodResp, err := http.Post(ts.URL+"/api/v1/exec", "application/json", strings.NewReader(`{"session_id":"sse-good-2","code":"print('after_timeout_ok')"}`))
	if err != nil || goodResp.StatusCode != http.StatusOK {
		t.Fatalf("sync exec after timeout failed: resp=%v err=%v", goodResp, err)
	}
	var res provider.ExecResult
	if err := json.NewDecoder(goodResp.Body).Decode(&res); err != nil {
		t.Fatalf("decode sync exec: %v", err)
	}
	goodResp.Body.Close()
	if !res.OK || strings.TrimSpace(res.Stdout) != "after_timeout_ok" {
		t.Fatalf("unexpected sync exec result: %+v", res)
	}

	// 3. Stats endpoint reflects security block
	statsResp, err := http.Get(ts.URL + "/api/v1/stats")
	if err != nil || statsResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/stats failed: resp=%v err=%v", statsResp, err)
	}
	rawStats, _ := io.ReadAll(statsResp.Body)
	statsResp.Body.Close()
	if !strings.Contains(string(rawStats), `"total_security_blocks":1`) {
		t.Fatalf("expected total_security_blocks=1 in stats: %s", string(rawStats))
	}
}

func TestConsoleWebAndReportsEndpoints(t *testing.T) {
	ts, _, _ := startTestControlPlane(t, 2, 8)

	// 1. Console index.html
	idxResp, err := http.Get(ts.URL + "/")
	if err != nil || idxResp.StatusCode != http.StatusOK {
		t.Fatalf("GET / failed: resp=%v err=%v", idxResp, err)
	}
	idxBody, _ := io.ReadAll(idxResp.Body)
	idxResp.Body.Close()
	if !strings.Contains(string(idxBody), "Aegis Sandbox Control Plane") {
		t.Fatalf("unexpected index.html content")
	}

	// 2. M3 Security Report JSON
	secResp, err := http.Get(ts.URL + "/api/v1/reports/security")
	if err != nil || secResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/reports/security failed: resp=%v err=%v", secResp, err)
	}
	secBody, _ := io.ReadAll(secResp.Body)
	secResp.Body.Close()
	if !strings.Contains(string(secBody), `"passed_cases": 20`) {
		t.Fatalf("unexpected security report: %s", string(secBody))
	}

	// 3. M2 Benchmark Report JSON
	benchResp, err := http.Get(ts.URL + "/api/v1/reports/bench")
	if err != nil || benchResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/reports/bench failed: resp=%v err=%v", benchResp, err)
	}
	benchBody, _ := io.ReadAll(benchResp.Body)
	benchResp.Body.Close()
	if !strings.Contains(string(benchBody), `"zero_orphans_verified": true`) {
		t.Fatalf("unexpected bench report: %s", string(benchBody))
	}

	// 4. Prometheus /metrics endpoint
	metResp, err := http.Get(ts.URL + "/metrics")
	if err != nil || metResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /metrics failed: resp=%v err=%v", metResp, err)
	}
	if ct := metResp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/plain; version=0.0.4") {
		t.Fatalf("unexpected /metrics Content-Type: %q", ct)
	}
	metBody, _ := io.ReadAll(metResp.Body)
	metResp.Body.Close()
	metText := string(metBody)
	for _, want := range []string{
		`aegis_pool_sandboxes{state="idle"}`,
		`aegis_pool_watermarks{kind="high"}`,
		`aegis_scheduler_security_blocks_total`,
		`aegis_reconciler_runs_total`,
	} {
		if !strings.Contains(metText, want) {
			t.Fatalf("missing metric %q in /metrics output:\n%s", want, metText)
		}
	}
}
