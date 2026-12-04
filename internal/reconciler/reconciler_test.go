package reconciler_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/xbin5190/aegis-sandbox/internal/provider"
	"github.com/xbin5190/aegis-sandbox/internal/reconciler"
)

func TestReconcilerCrashRecoverySweepsOrphanKeepsLiveSandbox(t *testing.T) {
	bp := provider.NewBwrapProvider()
	if !bp.Capabilities().Namespaces {
		t.Skip("bwrap unavailable")
	}

	baseDir, err := os.MkdirTemp("/tmp", "aegis-reconcile-e2e-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	defer os.RemoveAll(baseDir)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// 1. Spawn a LIVE sandbox that is actively tracked by the Pool
	liveID := "sbx-live-1"
	liveCfg := provider.DefaultSandboxConfig(liveID, filepath.Join(baseDir, liveID))
	liveInst, err := bp.Create(ctx, liveCfg)
	if err != nil {
		t.Fatalf("Create live sandbox: %v", err)
	}
	defer liveInst.Close(context.Background())

	// 2. Spawn an ORPHAN sandbox, rewrite owner_pid to simulate a crashed previous aegisd,
	//    and intentionally do NOT register it in ActiveIDs!
	orphanID := "sbx-orphan-crashed"
	orphanDir := filepath.Join(baseDir, orphanID)
	orphanCfg := provider.DefaultSandboxConfig(orphanID, orphanDir)
	orphanInst, err := bp.Create(ctx, orphanCfg)
	if err != nil {
		t.Fatalf("Create orphan sandbox: %v", err)
	}
	orphanPID := orphanInst.PID()

	// Simulate crashed previous owner PID in meta.json
	metaPath := filepath.Join(orphanDir, "meta.json")
	rawMeta, err := os.ReadFile(metaPath)
	if err != nil {
		t.Fatalf("read orphan meta.json: %v", err)
	}
	var meta reconciler.SandboxMeta
	if err := json.Unmarshal(rawMeta, &meta); err != nil {
		t.Fatalf("unmarshal meta.json: %v", err)
	}
	meta.OwnerPID = 999999
	updatedMeta, _ := json.Marshal(meta)
	if err := os.WriteFile(metaPath, updatedMeta, 0o640); err != nil {
		t.Fatalf("write updated meta.json: %v", err)
	}

	// Also plant a stale orphan directory with a dead socket file (no process)
	staleDir := filepath.Join(baseDir, "sbx-stale-dir")
	if err := os.MkdirAll(filepath.Join(staleDir, "ipc"), 0o750); err != nil {
		t.Fatalf("mkdir stale dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(staleDir, "ipc", "worker.sock"), []byte{}, 0o660); err != nil {
		t.Fatalf("write stale sock: %v", err)
	}

	// 3. Run Reconciler startup recovery (only liveID is active)
	rec, err := reconciler.New(reconciler.Config{
		RuntimeBaseDir: baseDir,
		Interval:       5 * time.Second,
		MinOrphanAge:   2 * time.Second,
		ActiveIDs: func() map[string]struct{} {
			return map[string]struct{}{liveID: {}}
		},
	})
	if err != nil {
		t.Fatalf("reconciler.New: %v", err)
	}

	report := rec.ReconcileOnce(ctx, true)
	t.Logf("Reconciler crash-recovery report: %+v", report)

	if report.DirsRemoved < 2 {
		t.Fatalf("expected >=2 orphan dirs removed, got %+v", report)
	}
	if report.SocketsRemoved < 1 {
		t.Fatalf("expected >=1 stale socket removed, got %+v", report)
	}
	if report.ProcessesKilled < 1 {
		t.Fatalf("expected >=1 orphan process killed, got %+v", report)
	}

	// Verify orphan sandbox is dead (Ping must fail) before reaping its test handle
	pingCtx, pingCancel := context.WithTimeout(ctx, 500*time.Millisecond)
	if perr := orphanInst.Ping(pingCtx); perr == nil {
		pingCancel()
		t.Fatalf("expected orphan sandbox Ping to fail after reconciler kill")
	}
	pingCancel()
	// Reap the Go wait goroutine inside orphanInst and confirm PID is completely gone
	_ = orphanInst.Close(ctx)
	time.Sleep(100 * time.Millisecond)
	if err := syscall.Kill(orphanPID, 0); err == nil {
		t.Fatalf("orphan PID %d still alive after reconcile", orphanPID)
	}

	if _, err := os.Stat(orphanDir); !os.IsNotExist(err) {
		t.Fatalf("orphanDir still exists after reconcile: %v", err)
	}
	if _, err := os.Stat(staleDir); !os.IsNotExist(err) {
		t.Fatalf("staleDir still exists after reconcile: %v", err)
	}

	// 4. Verify the LIVE sandbox was NOT disturbed and still executes Python!
	if err := liveInst.Ping(ctx); err != nil {
		t.Fatalf("live sandbox Ping failed after reconcile: %v", err)
	}
	res, err := liveInst.Exec(ctx, provider.ExecRequest{
		Code:    `print("live_sandbox_untouched")`,
		Timeout: 5 * time.Second,
	})
	if err != nil || !res.OK || strings.TrimSpace(res.Stdout) != "live_sandbox_untouched" {
		t.Fatalf("live sandbox Exec failed after reconcile: res=%+v err=%v", res, err)
	}
}
