package worker

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPythonStatefulWorkerEndToEndOverUDS(t *testing.T) {
	if _, err := exec.LookPath("/usr/bin/python3"); err != nil {
		t.Skip("/usr/bin/python3 not available")
	}

	// Native Linux /tmp directory (never /mnt/c)
	runtimeDir, err := os.MkdirTemp("/tmp", "aegis-pyworker-e2e-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	defer os.RemoveAll(runtimeDir)

	workDir := filepath.Join(runtimeDir, "work")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatalf("mkdir work: %v", err)
	}

	scriptPath := filepath.Join(runtimeDir, "worker.py")
	if err := WriteWorkerScript(scriptPath); err != nil {
		t.Fatalf("WriteWorkerScript: %v", err)
	}

	sockPath := filepath.Join(runtimeDir, "worker.sock")
	ln, err := Listen(sockPath)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	cmd := exec.Command("/usr/bin/python3", "-u", scriptPath, "--sock", sockPath, "--workdir", workDir)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start python worker: %v", err)
	}
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client, err := ln.Accept(ctx)
	if err != nil {
		t.Fatalf("Accept python worker: %v", err)
	}
	defer client.Close()

	// 1. Ping
	pingResp, err := client.Ping(ctx)
	if err != nil || !pingResp.OK || pingResp.WorkerPID <= 0 {
		t.Fatalf("Ping failed: resp=%+v err=%v", pingResp, err)
	}

	// 2. Turn 1: Upload CSV inline + compute state in globals + verify streaming chunks
	csvPayload, err := NewFilePayload("orders.csv", []byte("order_id,due,paid\nORD-1,259.00,279.00\nORD-2,580.00,1160.00\n"))
	if err != nil {
		t.Fatalf("NewFilePayload: %v", err)
	}
	var streamed []string
	turn1Code := `
import csv, sys
with open("orders.csv") as f:
    rows = list(csv.DictReader(f))
diffs = [round(float(r["paid"]) - float(r["due"]), 2) for r in rows]
total_overpaid = round(sum(diffs), 2)
print(f"loaded={len(rows)} total_overpaid={total_overpaid:.2f}")
print("diagnostic-notice", file=sys.stderr)
`
	r1, err := client.Exec(ctx, turn1Code, []FilePayload{csvPayload}, 3*time.Second, func(stream, data string) {
		streamed = append(streamed, stream+":"+data)
	})
	if err != nil || !r1.OK || r1.ExitCode != 0 {
		t.Fatalf("Turn 1 failed: resp=%+v err=%v", r1, err)
	}
	if !strings.Contains(r1.Stdout, "loaded=2 total_overpaid=600.00") {
		t.Fatalf("unexpected Turn 1 stdout: %q", r1.Stdout)
	}
	if !strings.Contains(r1.Stderr, "diagnostic-notice") {
		t.Fatalf("unexpected Turn 1 stderr: %q", r1.Stderr)
	}
	if len(streamed) < 2 {
		t.Fatalf("expected >=2 streamed chunks, got %#v", streamed)
	}
	// Uploaded input file orders.csv must NOT be falsely returned as a newly generated artifact
	if len(r1.Artifacts) != 0 {
		t.Fatalf("expected 0 artifacts on Turn 1, got %+v", r1.Artifacts)
	}

	// 3. Turn 2: Reuse Turn 1 Python variables and generate a CSV + PNG artifact
	turn2Code := `
assert total_overpaid == 600.00
with open("diff_report.csv", "w") as f:
    f.write("metric,value\n")
    f.write(f"total_overpaid,{total_overpaid:.2f}\n")
with open("chart.png", "wb") as f:
    f.write(b"\x89PNG\r\n\x1a\nFAKEPNG")
print("reused_ok")
`
	r2, err := client.Exec(ctx, turn2Code, nil, 3*time.Second, nil)
	if err != nil || !r2.OK || r2.ExitCode != 0 {
		t.Fatalf("Turn 2 failed: resp=%+v err=%v", r2, err)
	}
	if strings.TrimSpace(r2.Stdout) != "reused_ok" {
		t.Fatalf("unexpected Turn 2 stdout: %q", r2.Stdout)
	}
	if len(r2.Artifacts) != 2 {
		t.Fatalf("expected 2 artifacts, got %d (%+v)", len(r2.Artifacts), r2.Artifacts)
	}
	artMap := map[string]ArtifactPayload{}
	for _, a := range r2.Artifacts {
		artMap[a.Name] = a
	}
	if artMap["chart.png"].Mime != "image/png" || artMap["diff_report.csv"].Mime != "text/csv" {
		t.Fatalf("unexpected artifact mimes: %+v", artMap)
	}
	rawCSV, err := artMap["diff_report.csv"].Decode()
	if err != nil || !strings.Contains(string(rawCSV), "total_overpaid,600.00") {
		t.Fatalf("unexpected diff_report.csv content: %q err=%v", string(rawCSV), err)
	}

	// 4. Turn 3 & 4: User exception and sys.exit(2) must NOT crash the worker
	r3, err := client.Exec(ctx, "1 / 0", nil, 3*time.Second, nil)
	if err != nil || r3.OK || r3.ExitCode != 1 || !strings.Contains(r3.Stderr, "ZeroDivisionError") {
		t.Fatalf("Turn 3 exception isolation failed: resp=%+v err=%v", r3, err)
	}
	r4, err := client.Exec(ctx, "import sys; sys.exit(2)", nil, 3*time.Second, nil)
	if err != nil || r4.OK || r4.ExitCode != 2 {
		t.Fatalf("Turn 4 SystemExit isolation failed: resp=%+v err=%v", r4, err)
	}

	// 5. Turn 5: State survives after user exceptions
	r5, err := client.Exec(ctx, "print(total_overpaid)", nil, 3*time.Second, nil)
	if err != nil || !r5.OK || strings.TrimSpace(r5.Stdout) != "600.0" {
		t.Fatalf("Turn 5 state persistence failed: resp=%+v err=%v", r5, err)
	}

	// 6. Reset clears globals and /work files
	resetResp, err := client.Reset(ctx)
	if err != nil || !resetResp.OK {
		t.Fatalf("Reset failed: resp=%+v err=%v", resetResp, err)
	}
	r6, err := client.Exec(ctx, "import os; print(os.listdir('.')); print(total_overpaid)", nil, 3*time.Second, nil)
	if err != nil || r6.OK || !strings.Contains(r6.Stdout, "[]") || !strings.Contains(r6.Stderr, "NameError") {
		t.Fatalf("post-reset state check failed: resp=%+v err=%v", r6, err)
	}

	// 7. Graceful Shutdown exits Python process with code 0
	if err := client.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown failed: %v", err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("python worker did not exit cleanly: %v", err)
	}
	cmd.Process = nil
}
