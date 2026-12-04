package provider_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/xbin5190/aegis-sandbox/internal/provider"
)

func newTestConfig(t *testing.T, id string) provider.SandboxConfig {
	t.Helper()
	base, err := os.MkdirTemp("/tmp", "aegis-bwrap-test-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	return provider.DefaultSandboxConfig(id, filepath.Join(base, id))
}

func TestBwrapProviderStatefulLifecycleAndArtifacts(t *testing.T) {
	p := provider.NewBwrapProvider()
	caps := p.Capabilities()
	t.Logf("BwrapProvider capabilities: %+v", caps)
	if !caps.Namespaces {
		t.Skip("bwrap unavailable")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	cfg := newTestConfig(t, fmt.Sprintf("life-%d", time.Now().UnixNano()))
	inst, err := p.Create(ctx, cfg)
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	defer inst.Close(context.Background())

	// Turn 1: upload CSV inline and persist computed state
	r1, err := inst.Exec(ctx, provider.ExecRequest{
		Files: map[string][]byte{
			"ledger.csv": []byte("id,due,paid\nORD-1,259.00,279.00\nORD-2,580.00,1160.00\n"),
		},
		Code: `
import csv
with open("ledger.csv") as f:
    rows = list(csv.DictReader(f))
diff_total = round(sum(float(r["paid"]) - float(r["due"]) for r in rows), 2)
print(f"diff_total={diff_total:.2f}")
`,
		Timeout: 5 * time.Second,
	})
	if err != nil || !r1.OK {
		t.Fatalf("Turn 1 failed: res=%+v err=%v", r1, err)
	}
	if strings.TrimSpace(r1.Stdout) != "diff_total=600.00" {
		t.Fatalf("unexpected stdout: %q", r1.Stdout)
	}

	// Turn 2: reuse Turn 1 variable and emit output artifact
	r2, err := inst.Exec(ctx, provider.ExecRequest{
		Code: `
assert diff_total == 600.00
with open("reconcile.csv", "w") as f:
    f.write(f"total_diff,{diff_total:.2f}\n")
print("artifact_ready")
`,
		Timeout: 5 * time.Second,
	})
	if err != nil || !r2.OK {
		t.Fatalf("Turn 2 failed: res=%+v err=%v", r2, err)
	}
	if len(r2.Artifacts) != 1 || r2.Artifacts[0].Name != "reconcile.csv" {
		t.Fatalf("expected reconcile.csv artifact, got %+v", r2.Artifacts)
	}
	if !strings.Contains(string(r2.Artifacts[0].Data), "total_diff,600.00") {
		t.Fatalf("unexpected artifact data: %q", string(r2.Artifacts[0].Data))
	}

	// Reset and verify state cleared
	if err := inst.Reset(ctx); err != nil {
		t.Fatalf("Reset failed: %v", err)
	}
	r3, err := inst.Exec(ctx, provider.ExecRequest{
		Code:    `print(diff_total)`,
		Timeout: 5 * time.Second,
	})
	if err != nil || r3.OK || !strings.Contains(r3.Stderr, "NameError") {
		t.Fatalf("expected NameError after reset, got res=%+v err=%v", r3, err)
	}

	// Close and confirm runtimeDir deleted
	rdir := inst.RuntimeDir()
	if err := inst.Close(ctx); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	if _, err := os.Stat(rdir); !os.IsNotExist(err) {
		t.Fatalf("expected runtimeDir %s removed after Close, err=%v", rdir, err)
	}
}

func TestBwrapProviderSixLayerIsolationBoundaries(t *testing.T) {
	p := provider.NewBwrapProvider()
	if !p.Capabilities().Namespaces {
		t.Skip("bwrap unavailable")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	cfg := newTestConfig(t, fmt.Sprintf("iso-%d", time.Now().UnixNano()))
	cfg.Limits.WorkTmpfsMB = 8
	inst, err := p.Create(ctx, cfg)
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	defer inst.Close(context.Background())

	code := `
import ctypes, errno, os, socket

# L1 Namespace: PID namespace + hostname + host paths hidden
assert os.getpid() <= 5, f"unexpected pid {os.getpid()}"
assert socket.gethostname() == "aegis-sbx", f"unexpected hostname {socket.gethostname()}"
assert not os.path.exists("/mnt/c"), "/mnt/c must not be visible"
assert not os.path.exists("/etc/shadow"), "/etc/shadow must not be visible"
assert not os.path.exists("/home"), "/home must not be visible"

# L2 Network: isolated loopback and external network unreachable
for host, port in [("127.0.0.1", 5432), ("1.1.1.1", 80)]:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(1.0)
    try:
        s.connect((host, port))
        raise AssertionError(f"network should be blocked for {host}:{port}")
    except OSError:
        pass
    finally:
        s.close()

# L3 Filesystem: ro-bind rootfs & 8MB tmpfs quota on /work
try:
    with open("/usr/escape.txt", "w") as f:
        f.write("x")
    raise AssertionError("/usr should be read-only")
except OSError as e:
    assert e.errno == errno.EROFS, f"expected EROFS, got {e.errno}"

try:
    with open("/work/huge.bin", "wb") as f:
        f.write(b"a" * (12 * 1024 * 1024))
    raise AssertionError("/work should enforce 8MB tmpfs quota")
except OSError as e:
    assert e.errno in (errno.ENOSPC, errno.EFBIG), f"expected ENOSPC/EFBIG, got {e.errno}"

# L4 Privilege & Environment hygiene
status = {}
with open("/proc/self/status") as f:
    for line in f:
        if ":" in line:
            k, v = line.split(":", 1)
            status[k.strip()] = v.strip()
assert status.get("CapEff") == "0000000000000000", f"CapEff not zero: {status.get('CapEff')}"
assert status.get("NoNewPrivs") == "1", f"NoNewPrivs not 1: {status.get('NoNewPrivs')}"
assert "WSL_DISTRO_NAME" not in os.environ, "host env leaked into sandbox"

# L5 Seccomp-BPF: mode=2 and blocked syscalls return EPERM
assert status.get("Seccomp") == "2", f"Seccomp mode not 2: {status.get('Seccomp')}"
libc = ctypes.CDLL("libc.so.6", use_errno=True)
for name, sysno in [("ptrace", 101), ("mount", 165), ("unshare", 272), ("reboot", 169)]:
    ctypes.set_errno(0)
    rc = libc.syscall(sysno, 0, 0, 0, 0, 0)
    err = ctypes.get_errno()
    assert rc == -1 and err == errno.EPERM, f"seccomp did not block {name}: rc={rc} errno={err}"

print("ALL_SIX_LAYERS_PASS")
`
	res, err := inst.Exec(ctx, provider.ExecRequest{Code: code, Timeout: 8 * time.Second})
	if err != nil || !res.OK {
		t.Fatalf("isolation check failed: res=%+v err=%v", res, err)
	}
	if strings.TrimSpace(res.Stdout) != "ALL_SIX_LAYERS_PASS" {
		t.Fatalf("unexpected stdout: %q stderr: %q", res.Stdout, res.Stderr)
	}
}

func TestBwrapProviderTimeoutHardKillsProcessGroup(t *testing.T) {
	p := provider.NewBwrapProvider()
	if !p.Capabilities().Namespaces {
		t.Skip("bwrap unavailable")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	cfg := newTestConfig(t, fmt.Sprintf("to-%d", time.Now().UnixNano()))
	inst, err := p.Create(ctx, cfg)
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	defer inst.Close(context.Background())

	pid := inst.PID()
	start := time.Now()
	res, err := inst.Exec(ctx, provider.ExecRequest{
		Code: `
import subprocess, time
subprocess.Popen(["/bin/sleep", "60"])
while True:
    time.sleep(0.05)
`,
		Timeout: 350 * time.Millisecond,
	})
	elapsed := time.Since(start)

	if !errors.Is(err, provider.ErrTimeout) {
		t.Fatalf("expected ErrTimeout, got res=%+v err=%v", res, err)
	}
	if res == nil || !res.SecurityBlocked || res.BlockReason != "execution_timeout_killed" {
		t.Fatalf("expected security_blocked=execution_timeout_killed, got %+v", res)
	}
	if elapsed > 4*time.Second {
		t.Fatalf("timeout kill took too long: %v", elapsed)
	}

	// Verify root process group is dead
	time.Sleep(100 * time.Millisecond)
	if err := syscall.Kill(-pid, 0); err == nil {
		t.Fatalf("process group %d still alive after timeout SIGKILL", pid)
	}
}

func TestBwrapProviderCgroupV2OOMKill(t *testing.T) {
	p := provider.NewBwrapProvider()
	if !p.Capabilities().CgroupV2 {
		t.Skip("systemd user cgroup v2 scope unavailable")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	cfg := newTestConfig(t, fmt.Sprintf("oom-%d", time.Now().UnixNano()))
	cfg.Limits.MemoryMB = 48
	inst, err := p.Create(ctx, cfg)
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	defer inst.Close(context.Background())

	res, err := inst.Exec(ctx, provider.ExecRequest{
		Code: `
# Allocate and touch 128 MiB physical pages to trigger cgroup v2 MemoryMax=48M OOM kill
buf = bytearray(128 * 1024 * 1024)
for i in range(0, len(buf), 4096):
    buf[i] = 1
print("SHOULD_NOT_REACH")
`,
		Timeout: 8 * time.Second,
	})
	if err == nil || (res != nil && res.OK) {
		t.Fatalf("expected OOM kill failure, got res=%+v err=%v", res, err)
	}
	t.Logf("OOM test result: security_blocked=%v reason=%q peak_mb=%.2f err=%v",
		res.SecurityBlocked, res.BlockReason, res.Metrics.MemoryPeakMB, err)
	if !errors.Is(err, provider.ErrSecurityBlocked) || res.BlockReason != "oom_killed" {
		t.Fatalf("expected ErrSecurityBlocked/oom_killed, got res=%+v err=%v", res, err)
	}
}
