package mcp_test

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

	"github.com/xbin5190/aegis-sandbox/internal/mcp"
	"github.com/xbin5190/aegis-sandbox/internal/pool"
	"github.com/xbin5190/aegis-sandbox/internal/provider"
	"github.com/xbin5190/aegis-sandbox/internal/scheduler"
	"github.com/xbin5190/aegis-sandbox/internal/streaming"
)

func setupMCPTestEnv(t *testing.T) (*httptest.Server, *mcp.Server) {
	t.Helper()
	bp := provider.NewBwrapProvider()
	if !bp.Capabilities().Namespaces {
		t.Skip("bwrap unavailable")
	}
	baseDir, err := os.MkdirTemp("/tmp", "aegis-mcp-test-*")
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

	sched, err := scheduler.New(p, scheduler.DefaultConfig())
	if err != nil {
		t.Fatalf("scheduler.New: %v", err)
	}
	sched.Start(ctx)

	readyCtx, readyCancel := context.WithTimeout(ctx, 10*time.Second)
	if err := p.WaitReady(readyCtx, 2); err != nil {
		readyCancel()
		t.Fatalf("WaitReady: %v", err)
	}
	readyCancel()

	httpSrv := streaming.NewServer(streaming.Dependencies{
		Provider:  bp,
		Pool:      p,
		Scheduler: sched,
	})
	mcpSrv := mcp.NewServer(sched, httpSrv.Artifacts())
	httpSrv.Mux().Handle("/mcp", mcpSrv)

	ts := httptest.NewServer(httpSrv)

	t.Cleanup(func() {
		ts.Close()
		cancel()
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutCancel()
		_ = sched.Close(shutCtx)
		_ = p.Close(shutCtx)
		_ = os.RemoveAll(baseDir)
	})
	return ts, mcpSrv
}

func postMCP(t *testing.T, url string, body any) (*http.Response, map[string]any) {
	t.Helper()
	raw, _ := json.Marshal(body)
	resp, err := http.Post(url+"/mcp", "application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("POST /mcp failed: %v", err)
	}
	if resp.StatusCode == http.StatusAccepted {
		resp.Body.Close()
		return resp, nil
	}
	var parsed map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		resp.Body.Close()
		t.Fatalf("decode MCP response: %v", err)
	}
	resp.Body.Close()
	return resp, parsed
}

func TestMCPStreamableHTTPEndToEndThreeTools(t *testing.T) {
	ts, _ := setupMCPTestEnv(t)

	// 1. initialize
	_, initResp := postMCP(t, ts.URL, map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params": map[string]any{
			"protocolVersion": "2025-03-26",
			"clientInfo":      map[string]any{"name": "opspilot-test-client", "version": "1.0"},
		},
	})
	result := initResp["result"].(map[string]any)
	serverInfo := result["serverInfo"].(map[string]any)
	if serverInfo["name"] != "aegis-sandbox" {
		t.Fatalf("unexpected serverInfo: %+v", serverInfo)
	}

	// 2. notifications/initialized -> 202 Accepted
	notifResp, _ := postMCP(t, ts.URL, map[string]any{
		"jsonrpc": "2.0",
		"method":  "notifications/initialized",
	})
	if notifResp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted for notification, got %d", notifResp.StatusCode)
	}

	// 3. tools/list -> must advertise the exact 3 contract tools
	_, listResp := postMCP(t, ts.URL, map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/list",
	})
	tools := listResp["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 3 {
		t.Fatalf("expected 3 MCP tools, got %d", len(tools))
	}

	// 4. tools/call sandbox_create_or_get_session
	_, createResp := postMCP(t, ts.URL, map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "sandbox_create_or_get_session",
			"arguments": map[string]any{"session_id": "mcp-e2e-1", "ttl_sec": 120},
		},
	})
	createRes := createResp["result"].(map[string]any)
	if createRes["isError"].(bool) {
		t.Fatalf("sandbox_create_or_get_session failed: %+v", createRes)
	}
	createStruct := createRes["structuredContent"].(map[string]any)
	if createStruct["session_id"] != "mcp-e2e-1" || createStruct["provider"] != "bwrap" {
		t.Fatalf("unexpected create result: %+v", createStruct)
	}

	// 5. tools/call sandbox_exec_python (Turn 1: mount CSV & store state)
	_, t1Resp := postMCP(t, ts.URL, map[string]any{
		"jsonrpc": "2.0",
		"id":      4,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "sandbox_exec_python",
			"arguments": map[string]any{
				"session_id": "mcp-e2e-1",
				"files": map[string]string{
					"orders.csv": "order_id,due,paid\nORD-004,259.00,279.00\nORD-005,580.00,1160.00\n",
				},
				"code": `
import csv
rows = list(csv.DictReader(open("orders.csv")))
overpaid_sum = round(sum(float(r["paid"]) - float(r["due"]) for r in rows), 2)
print(f"overpaid_sum={overpaid_sum:.2f}")
`,
			},
		},
	})
	t1Struct := t1Resp["result"].(map[string]any)["structuredContent"].(map[string]any)
	if !t1Struct["ok"].(bool) || !strings.Contains(t1Struct["stdout"].(string), "overpaid_sum=600.00") {
		t.Fatalf("Turn 1 MCP exec failed: %+v", t1Struct)
	}

	// 6. tools/call sandbox_exec_python (Turn 2: reuse memory state & emit artifact downloadable over HTTP)
	_, t2Resp := postMCP(t, ts.URL, map[string]any{
		"jsonrpc": "2.0",
		"id":      5,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "sandbox_exec_python",
			"arguments": map[string]any{
				"session_id": "mcp-e2e-1",
				"code": `
assert overpaid_sum == 600.00
with open("reconcile_diff.csv", "w") as f:
    f.write(f"total_overpaid,{overpaid_sum:.2f}\n")
print("mcp_turn2_ok")
`,
			},
		},
	})
	t2Struct := t2Resp["result"].(map[string]any)["structuredContent"].(map[string]any)
	arts := t2Struct["artifacts"].([]any)
	if len(arts) != 1 {
		t.Fatalf("expected 1 artifact, got %+v", arts)
	}
	artURL := arts[0].(map[string]any)["path_or_url"].(string)
	artHTTP, err := http.Get(ts.URL + artURL)
	if err != nil || artHTTP.StatusCode != http.StatusOK {
		t.Fatalf("download MCP artifact failed: resp=%v err=%v", artHTTP, err)
	}
	artBody, _ := io.ReadAll(artHTTP.Body)
	artHTTP.Body.Close()
	if !strings.Contains(string(artBody), "total_overpaid,600.00") {
		t.Fatalf("unexpected artifact content: %q", string(artBody))
	}

	// 7. tools/call sandbox_release_session
	_, relResp := postMCP(t, ts.URL, map[string]any{
		"jsonrpc": "2.0",
		"id":      6,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "sandbox_release_session",
			"arguments": map[string]any{"session_id": "mcp-e2e-1"},
		},
	})
	relRes := relResp["result"].(map[string]any)
	if relRes["isError"].(bool) {
		t.Fatalf("sandbox_release_session failed: %+v", relRes)
	}
	t.Logf("MCP Streamable HTTP E2E PASS: artifact_url=%s", artURL)
}

func TestMCPStdioTransportEndToEnd(t *testing.T) {
	_, mcpSrv := setupMCPTestEnv(t)

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- mcpSrv.ServeStdio(ctx, inR, outW)
		_ = outW.Close()
	}()

	reader := bufio.NewReader(outR)
	sendAndRecv := func(msg string) map[string]any {
		if _, err := io.WriteString(inW, msg+"\n"); err != nil {
			t.Fatalf("write stdio: %v", err)
		}
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("read stdio: %v", err)
		}
		var out map[string]any
		if err := json.Unmarshal([]byte(line), &out); err != nil {
			t.Fatalf("unmarshal stdio resp: %v (line=%q)", err, line)
		}
		return out
	}

	resp1 := sendAndRecv(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`)
	if resp1["error"] != nil {
		t.Fatalf("stdio initialize error: %+v", resp1)
	}

	resp2 := sendAndRecv(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sandbox_exec_python","arguments":{"session_id":"stdio-1","code":"print(21*2)"}}}`)
	res2 := resp2["result"].(map[string]any)["structuredContent"].(map[string]any)
	if !res2["ok"].(bool) || strings.TrimSpace(res2["stdout"].(string)) != "42" {
		t.Fatalf("stdio exec mismatch: %+v", res2)
	}

	resp3 := sendAndRecv(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"sandbox_release_session","arguments":{"session_id":"stdio-1"}}}`)
	if resp3["result"].(map[string]any)["isError"].(bool) {
		t.Fatalf("stdio release error: %+v", resp3)
	}

	_ = inW.Close()
	if err := <-done; err != nil {
		t.Fatalf("ServeStdio returned error: %v", err)
	}
}
