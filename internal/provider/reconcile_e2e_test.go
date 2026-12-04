package provider_test

import (
	"bytes"
	"context"
	"fmt"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xbin5190/aegis-sandbox/internal/provider"
)

func TestBwrapProviderMultiTurnPandasReconcileAndMatplotlibPNG(t *testing.T) {
	p := provider.NewBwrapProvider()
	if !p.Capabilities().Namespaces {
		t.Skip("bwrap unavailable")
	}

	homeDir, err := os.UserHomeDir()
	if err != nil {
		t.Fatalf("UserHomeDir: %v", err)
	}
	venvDir := filepath.Join(homeDir, ".venvs", "aegis-worker")
	if _, err := os.Stat(filepath.Join(venvDir, "bin", "python")); err != nil {
		t.Skipf("aegis-worker venv not present at %s: %v", venvDir, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cfg := newTestConfig(t, fmt.Sprintf("e2e-pd-%d", time.Now().UnixNano())).WithReadOnlyVenv(venvDir)
	cfg.Limits.MemoryMB = 512
	cfg.Limits.WorkTmpfsMB = 32
	cfg.Limits.TmpTmpfsMB = 32

	tCreate := time.Now()
	inst, err := p.Create(ctx, cfg)
	if err != nil {
		t.Fatalf("Create with read-only venv failed: %v", err)
	}
	defer inst.Close(context.Background())
	createMS := time.Since(tCreate).Milliseconds()

	// Align with opspilot-agent real boundary orders (ORD-20261130-004 pdd +20, ORD-20261127-005 taobao +580)
	csvData := strings.Join([]string{
		"order_id,platform,payable_yuan,paid_yuan,channel_fee_rate",
		"ORD-20261130-004,pdd,259.00,279.00,0.006",
		"ORD-20261127-005,taobao,580.00,1160.00,0.006",
		"ORD-20261201-009,douyin,199.00,199.00,0.006",
		"ORD-20261202-010,taobao,320.00,320.00,0.006",
	}, "\n") + "\n"

	// Turn 1: Load CSV into DataFrame in persistent memory + verify isolation stays intact
	turn1Code := `
import os, pandas as pd

assert not os.path.exists("/mnt/c"), "/mnt/c must remain hidden"
assert not os.path.exists("/home"), "/home must remain hidden"
seccomp_mode = [l.split(":")[1].strip() for l in open("/proc/self/status") if l.startswith("Seccomp:")][0]
assert seccomp_mode == "2", f"expected seccomp mode 2, got {seccomp_mode}"

df = pd.read_csv("orders_ledger.csv")
df["diff_yuan"] = (df["paid_yuan"] - df["payable_yuan"]).round(2)
df["channel_fee_yuan"] = (df["paid_yuan"] * df["channel_fee_rate"]).round(2)
platform_summary = df.groupby("platform", as_index=False).agg(
    orders=("order_id", "count"),
    total_diff_yuan=("diff_yuan", "sum"),
    total_fee_yuan=("channel_fee_yuan", "sum"),
)
total_overpaid = round(float(df["diff_yuan"].sum()), 2)
print(f"pandas={pd.__version__} rows={len(df)} total_overpaid={total_overpaid:.2f}")
`
	r1, err := inst.Exec(ctx, provider.ExecRequest{
		Files:   map[string][]byte{"orders_ledger.csv": []byte(csvData)},
		Code:    turn1Code,
		Timeout: 15 * time.Second,
	})
	if err != nil || !r1.OK {
		t.Fatalf("Turn 1 failed: res=%+v err=%v", r1, err)
	}
	if !strings.Contains(r1.Stdout, "rows=4 total_overpaid=600.00") {
		t.Fatalf("unexpected Turn 1 stdout: %q stderr: %q", r1.Stdout, r1.Stderr)
	}

	// Turn 2: Reuse in-memory DataFrame (no re-reading CSV) -> export CSV & render Matplotlib PNG
	turn2Code := `
import matplotlib
import matplotlib.pyplot as plt

# Reuse Turn 1 variables directly from stateful worker memory
assert total_overpaid == 600.00
platform_summary.to_csv("reconcile_summary.csv", index=False)

fig, ax = plt.subplots(figsize=(6, 4))
ax.bar(platform_summary["platform"], platform_summary["total_diff_yuan"], color=["#4c78a8", "#f58518", "#e45756"])
ax.set_title("Reconciliation Overpaid Diff by Platform (CNY)")
ax.set_xlabel("Platform")
ax.set_ylabel("Overpaid Diff (CNY)")
ax.grid(axis="y", linestyle="--", alpha=0.4)
fig.tight_layout()
fig.savefig("reconcile_diff.png", dpi=120)
plt.close(fig)

print(f"matplotlib={matplotlib.__version__} exported=reconcile_summary.csv,reconcile_diff.png")
`
	r2, err := inst.Exec(ctx, provider.ExecRequest{
		Code:    turn2Code,
		Timeout: 15 * time.Second,
	})
	if err != nil || !r2.OK {
		t.Fatalf("Turn 2 failed: res=%+v err=%v", r2, err)
	}

	artByName := map[string]provider.Artifact{}
	for _, a := range r2.Artifacts {
		artByName[a.Name] = a
	}

	csvArt, ok := artByName["reconcile_summary.csv"]
	if !ok {
		t.Fatalf("missing reconcile_summary.csv artifact, got %+v", r2.Artifacts)
	}
	csvText := string(csvArt.Data)
	if !strings.Contains(csvText, "taobao,2,580.0") || !strings.Contains(csvText, "pdd,1,20.0") || !strings.Contains(csvText, "douyin,1,0.0") {
		t.Fatalf("unexpected reconcile_summary.csv:\n%s", csvText)
	}

	pngArt, ok := artByName["reconcile_diff.png"]
	if !ok {
		t.Fatalf("missing reconcile_diff.png artifact, got %+v", r2.Artifacts)
	}
	if pngArt.Mime != "image/png" {
		t.Fatalf("expected image/png mime, got %q", pngArt.Mime)
	}
	if len(pngArt.Data) < 5000 {
		t.Fatalf("PNG artifact suspiciously small: %d bytes", len(pngArt.Data))
	}
	imgCfg, err := png.DecodeConfig(bytes.NewReader(pngArt.Data))
	if err != nil {
		t.Fatalf("reconcile_diff.png is not a valid PNG: %v", err)
	}
	if imgCfg.Width != 720 || imgCfg.Height != 480 {
		t.Fatalf("expected 720x480 PNG (6x4 @ 120dpi), got %dx%d", imgCfg.Width, imgCfg.Height)
	}

	t.Logf("E2E PASS: create_ms=%d turn1_ms=%d turn2_ms=%d png_bytes=%d png_dim=%dx%d peak_mb=%.2f",
		createMS, r1.Metrics.ExecMS, r2.Metrics.ExecMS, len(pngArt.Data), imgCfg.Width, imgCfg.Height, r2.Metrics.MemoryPeakMB)
	t.Logf("Turn 1 stdout: %s", strings.TrimSpace(r1.Stdout))
	t.Logf("Turn 2 stdout: %s", strings.TrimSpace(r2.Stdout))
	t.Logf("reconcile_summary.csv:\n%s", strings.TrimSpace(csvText))
}
