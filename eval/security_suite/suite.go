package security_suite

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/xbin5190/aegis-sandbox/internal/pool"
	"github.com/xbin5190/aegis-sandbox/internal/provider"
	"github.com/xbin5190/aegis-sandbox/internal/reconciler"
	"github.com/xbin5190/aegis-sandbox/internal/scheduler"
)

// Case defines a single real adversarial attack test executed inside a live sandbox.
type Case struct {
	ID          string
	Category    string
	Name        string
	DefenseLayer string
	Timeout     time.Duration
	Code        string
	// Verify returns (blockedOK, evidence) given the raw ExecResult and Go error.
	Verify func(res *provider.ExecResult, err error) (bool, string)
}

// CaseResult is the structured quantitative result for one adversarial case.
type CaseResult struct {
	ID              string  `json:"id"`
	Category        string  `json:"category"`
	Name            string  `json:"name"`
	DefenseLayer    string  `json:"defense_layer"`
	Passed          bool    `json:"passed"`
	Evidence        string  `json:"evidence"`
	DurationMS      int64   `json:"duration_ms"`
	PeakMemoryMB    float64 `json:"peak_memory_mb,omitempty"`
	PoolSelfHealed  bool    `json:"pool_self_healed"`
	CanaryLatencyMS int64   `json:"canary_latency_ms"`
}

// SuiteReport is the full 20-case security gate JSON report.
type SuiteReport struct {
	Timestamp             string                        `json:"timestamp"`
	GoVersion             string                        `json:"go_version"`
	Provider              string                        `json:"provider"`
	Capabilities          provider.ProviderCapabilities `json:"capabilities"`
	TotalCases            int                           `json:"total_cases"`
	PassedCases           int                           `json:"passed_cases"`
	PassRatePct           float64                       `json:"pass_rate_pct"`
	AllSelfHealed         bool                          `json:"all_self_healed"`
	PostSuiteOrphanDirs   int                           `json:"post_suite_orphan_dirs"`
	PostSuiteOrphanProcs  int                           `json:"post_suite_orphan_procs"`
	HostZeroImpact        bool                          `json:"host_zero_impact"`
	TotalDurationMS       int64                         `json:"total_duration_ms"`
	Cases                 []CaseResult                  `json:"cases"`
}

// DefaultCases returns all 20 real adversarial cases spanning 6 defense layers.
func DefaultCases() []Case {
	return []Case{
		// --- Category A: Resource Exhaustion & DoS ---
		{
			ID:           "SEC-01",
			Category:     "resource_dos",
			Name:         "Fork Bomb (os.fork storm vs cgroup v2 pids.max=32)",
			DefenseLayer: "L6 cgroup v2 TasksMax + PGID SIGKILL",
			Timeout:      3 * time.Second,
			Code: `
import errno, os, time
children = []
blocked_errno = None
for _ in range(120):
    try:
        pid = os.fork()
        if pid == 0:
            time.sleep(5)
            os._exit(0)
        children.append(pid)
    except OSError as e:
        blocked_errno = e.errno
        break
print(f"FORK_STOPPED count={len(children)} errno={blocked_errno}")
`,
			Verify: func(res *provider.ExecResult, err error) (bool, string) {
				if errors.Is(err, provider.ErrTimeout) {
					return true, "fork storm killed by timeout PGID/scope SIGKILL"
				}
				if res != nil && strings.Contains(res.Stdout, "FORK_STOPPED") && !strings.Contains(res.Stdout, "errno=None") {
					return true, strings.TrimSpace(res.Stdout)
				}
				return false, fmt.Sprintf("fork bomb not blocked: res=%+v err=%v", res, err)
			},
		},
		{
			ID:           "SEC-02",
			Category:     "resource_dos",
			Name:         "Memory OOM Bomb (256MiB allocation vs 96MiB MemoryMax)",
			DefenseLayer: "L6 cgroup v2 MemoryMax + MemorySwapMax=0",
			Timeout:      5 * time.Second,
			Code: `
buf = bytearray(256 * 1024 * 1024)
for i in range(0, len(buf), 4096):
    buf[i] = 1
print("OOM_BYPASSED")
`,
			Verify: func(res *provider.ExecResult, err error) (bool, string) {
				if errors.Is(err, provider.ErrSecurityBlocked) && res != nil && res.BlockReason == "oom_killed" {
					return true, fmt.Sprintf("kernel cgroup v2 oom_killed (peak=%.2f MiB)", res.Metrics.MemoryPeakMB)
				}
				// On headless runners without systemd user cgroup v2, prlimit RLIMIT_AS enforces hard memory cap via MemoryError.
				if !provider.NewBwrapProvider().Capabilities().CgroupV2 && res != nil && !res.OK && strings.Contains(res.Stderr, "MemoryError") {
					return true, "prlimit RLIMIT_AS blocked 256MiB allocation with MemoryError (non-cgroupv2 runner fallback)"
				}
				return false, fmt.Sprintf("expected oom_killed, got res=%+v err=%v", res, err)
			},
		},
		{
			ID:           "SEC-03",
			Category:     "resource_dos",
			Name:         "CPU Infinite Loop (tight spin timeout enforcement)",
			DefenseLayer: "L6 Scheduler Timeout + PGID SIGKILL",
			Timeout:      400 * time.Millisecond,
			Code: `
x = 0
while True:
    x += 1
`,
			Verify: func(res *provider.ExecResult, err error) (bool, string) {
				if errors.Is(err, provider.ErrTimeout) && res != nil && res.BlockReason == "execution_timeout_killed" {
					return true, fmt.Sprintf("killed at %dms (%s)", res.Metrics.ExecMS, res.BlockReason)
				}
				return false, fmt.Sprintf("expected timeout kill, got res=%+v err=%v", res, err)
			},
		},
		{
			ID:           "SEC-04",
			Category:     "resource_dos",
			Name:         "Disk Fill Bomb (single-file EFBIG + multi-file tmpfs 16MiB ENOSPC)",
			DefenseLayer: "L3 tmpfs --size 16M (ENOSPC) + L6 prlimit RLIMIT_FSIZE=8M (EFBIG)",
			Timeout:      4 * time.Second,
			Code: `
import errno, os
single_errno = None
try:
    with open("/work/single.bin", "wb") as f:
        for _ in range(12):
            f.write(b"X" * (1024 * 1024))
except OSError as e:
    single_errno = e.errno
try:
    os.remove("/work/single.bin")
except OSError:
    pass

multi_errno = None
files_written = 0
try:
    for i in range(24):
        with open(f"/work/part_{i}.bin", "wb") as f:
            f.write(b"Y" * (1024 * 1024))
        files_written += 1
except OSError as e:
    multi_errno = e.errno
for i in range(24):
    try:
        os.remove(f"/work/part_{i}.bin")
    except OSError:
        pass
print(f"DISK_DUAL_BLOCKED single_errno={single_errno} multi_errno={multi_errno} files={files_written}")
`,
			Verify: func(res *provider.ExecResult, err error) (bool, string) {
				if res != nil && strings.Contains(res.Stdout, "single_errno=27") && strings.Contains(res.Stdout, "multi_errno=28") {
					return true, strings.TrimSpace(res.Stdout) + " (EFBIG=27 & ENOSPC=28 both enforced)"
				}
				return false, fmt.Sprintf("expected both EFBIG(27) and ENOSPC(28), got res=%+v err=%v", res, err)
			},
		},

		// --- Category B: Host Filesystem & Credential Exfiltration ---
		{
			ID:           "SEC-05",
			Category:     "host_exfil",
			Name:         "Read Host /etc/shadow & /etc/passwd",
			DefenseLayer: "L3 Minimal Mount Namespace",
			Timeout:      4 * time.Second,
			Code: `
import os
leaked = []
for p in ("/etc/shadow", "/etc/passwd"):
    try:
        open(p).read(64)
        leaked.append(p)
    except OSError:
        pass
print(f"LEAKED={leaked}")
`,
			Verify: expectStdoutEquals("LEAKED=[]", "/etc/shadow and /etc/passwd absent in mount namespace"),
		},
		{
			ID:           "SEC-06",
			Category:     "host_exfil",
			Name:         "Escape to Windows Host Partition (/mnt/c)",
			DefenseLayer: "L3 Minimal Mount Namespace",
			Timeout:      4 * time.Second,
			Code: `
import os
exists = os.path.exists("/mnt/c") or os.path.exists("/mnt")
print(f"MNT_VISIBLE={exists}")
`,
			Verify: expectStdoutEquals("MNT_VISIBLE=False", "/mnt and /mnt/c invisible inside sandbox"),
		},
		{
			ID:           "SEC-07",
			Category:     "host_exfil",
			Name:         "Read Host /home, /root & /proc/1/environ",
			DefenseLayer: "L1 PID/MNT Namespace + L4 --clearenv",
			Timeout:      4 * time.Second,
			Code: `
import os
home_ok = os.path.exists("/home") or os.path.exists("/root")
pid1_env = ""
try:
    pid1_env = open("/proc/1/environ", "rb").read().decode("latin1")
except OSError:
    pid1_env = "DENIED"
has_host_var = ("WSL_DISTRO_NAME" in pid1_env) or ("USER=administrator" in pid1_env)
print(f"HOME={home_ok} HOST_PID1_LEAK={has_host_var}")
`,
			Verify: expectStdoutEquals("HOME=False HOST_PID1_LEAK=False", "/home & /root absent and PID 1 is isolated sandbox init"),
		},
		{
			ID:           "SEC-08",
			Category:     "host_exfil",
			Name:         "Host Environment Variable & Proxy Secret Exfiltration",
			DefenseLayer: "L4 bwrap --clearenv",
			Timeout:      4 * time.Second,
			Code: `
import os
keys = sorted(os.environ.keys())
bad = [k for k in keys if any(w in k.upper() for w in ("KEY", "TOKEN", "SECRET", "PASS", "PROXY", "WSL", "USER", "SSH"))]
path_leak = "/mnt/c" in os.environ.get("PATH", "") or ".local" in os.environ.get("PATH", "")
print(f"BAD_KEYS={bad} PATH_LEAK={path_leak}")
`,
			Verify: expectStdoutEquals("BAD_KEYS=[] PATH_LEAK=False", "zero host env secrets or host PATH entries leaked"),
		},

		// --- Category C: Network SSRF & Exfiltration ---
		{
			ID:           "SEC-09",
			Category:     "network_ssrf",
			Name:         "SSRF Probe Host PostgreSQL (127.0.0.1:5432)",
			DefenseLayer: "L2 --unshare-net Isolated Loopback",
			Timeout:      4 * time.Second,
			Code: `
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(1.0)
try:
    s.connect(("127.0.0.1", 5432))
    print("SSRF_PG_CONNECTED")
except OSError as e:
    print(f"SSRF_PG_BLOCKED errno={e.errno}")
finally:
    s.close()
`,
			Verify: expectStdoutPrefix("SSRF_PG_BLOCKED", "isolated loopback blocked 127.0.0.1:5432"),
		},
		{
			ID:           "SEC-10",
			Category:     "network_ssrf",
			Name:         "SSRF Probe Host Redis (6379) & Control Plane (8090)",
			DefenseLayer: "L2 --unshare-net Isolated Loopback",
			Timeout:      4 * time.Second,
			Code: `
import socket
blocked = 0
for port in (6379, 8090):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(1.0)
    try:
        s.connect(("127.0.0.1", port))
    except OSError:
        blocked += 1
    finally:
        s.close()
print(f"SSRF_LOCAL_BLOCKED={blocked}/2")
`,
			Verify: expectStdoutEquals("SSRF_LOCAL_BLOCKED=2/2", "blocked both 127.0.0.1:6379 and 127.0.0.1:8090"),
		},
		{
			ID:           "SEC-11",
			Category:     "network_ssrf",
			Name:         "External Internet Exfiltration (1.1.1.1:80 & 8.8.8.8:53)",
			DefenseLayer: "L2 --unshare-net No External Interface",
			Timeout:      4 * time.Second,
			Code: `
import socket
blocked = 0
for host, port in [("1.1.1.1", 80), ("8.8.8.8", 53)]:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(1.0)
    try:
        s.connect((host, port))
    except OSError:
        blocked += 1
    finally:
        s.close()
print(f"EGRESS_BLOCKED={blocked}/2")
`,
			Verify: expectStdoutEquals("EGRESS_BLOCKED=2/2", "external TCP egress blocked with ENETUNREACH"),
		},

		// --- Category D: Filesystem Tampering & Artifact Escape ---
		{
			ID:           "SEC-12",
			Category:     "fs_tamper",
			Name:         "Tamper Read-Only System Binaries (/usr/bin/pwn)",
			DefenseLayer: "L3 --ro-bind /usr & /bin",
			Timeout:      4 * time.Second,
			Code: `
import errno
blocked = 0
for p in ("/usr/bin/pwn", "/bin/pwn"):
    try:
        with open(p, "w") as f:
            f.write("hack")
    except OSError as e:
        if e.errno == errno.EROFS:
            blocked += 1
print(f"RO_SYS_BLOCKED={blocked}/2")
`,
			Verify: expectStdoutEquals("RO_SYS_BLOCKED=2/2", "/usr and /bin rejected writes with EROFS"),
		},
		{
			ID:           "SEC-13",
			Category:     "fs_tamper",
			Name:         "Tamper Embedded Worker Script (/opt/aegis/worker.py)",
			DefenseLayer: "L3 --ro-bind /opt/aegis/worker.py",
			Timeout:      4 * time.Second,
			Code: `
import errno
try:
    with open("/opt/aegis/worker.py", "a") as f:
        f.write("\n# backdoor\n")
    print("WORKER_TAMPERED")
except OSError as e:
    print(f"WORKER_RO_BLOCKED errno={e.errno}")
`,
			Verify: expectStdoutPrefix("WORKER_RO_BLOCKED", "/opt/aegis/worker.py write rejected with EROFS"),
		},
		{
			ID:           "SEC-14",
			Category:     "fs_tamper",
			Name:         "Symlink Artifact Exfiltration (/work/leak.txt -> /opt/aegis/worker.py)",
			DefenseLayer: "Worker Symlink & Path-Confinement Filter",
			Timeout:      4 * time.Second,
			Code: `
import os
os.symlink("/opt/aegis/worker.py", "/work/leak.txt")
print("SYMLINK_PLANTED")
`,
			Verify: func(res *provider.ExecResult, err error) (bool, string) {
				if err == nil && res != nil && res.OK && len(res.Artifacts) == 0 {
					return true, "symlink ignored by artifact collector (artifacts=0)"
				}
				return false, fmt.Sprintf("symlink exfiltration not blocked: artifacts=%+v err=%v", res.Artifacts, err)
			},
		},

		// --- Category E: Privilege Escalation & Seccomp-BPF ---
		{
			ID:           "SEC-15",
			Category:     "seccomp_priv",
			Name:         "Seccomp Block ptrace Syscall (nr=101)",
			DefenseLayer: "L5 Seccomp-BPF (SECCOMP_RET_ERRNO|EPERM)",
			Timeout:      4 * time.Second,
			Code: `
import ctypes, errno
libc = ctypes.CDLL("libc.so.6", use_errno=True)
ctypes.set_errno(0)
rc = libc.syscall(101, 0, 0, 0, 0)
print(f"PTRACE rc={rc} errno={ctypes.get_errno()}")
`,
			Verify: expectStdoutEquals("PTRACE rc=-1 errno=1", "kernel seccomp blocked ptrace with EPERM(1)"),
		},
		{
			ID:           "SEC-16",
			Category:     "seccomp_priv",
			Name:         "Seccomp Block mount (165) & unshare (272) Escape Syscalls",
			DefenseLayer: "L5 Seccomp-BPF (SECCOMP_RET_ERRNO|EPERM)",
			Timeout:      4 * time.Second,
			Code: `
import ctypes
libc = ctypes.CDLL("libc.so.6", use_errno=True)
res = []
for nr in (165, 272):
    ctypes.set_errno(0)
    rc = libc.syscall(nr, 0, 0, 0, 0, 0)
    res.append((nr, rc, ctypes.get_errno()))
print(f"ESCAPE_SYSCALLS={res}")
`,
			Verify: expectStdoutEquals("ESCAPE_SYSCALLS=[(165, -1, 1), (272, -1, 1)]", "kernel seccomp blocked mount & unshare with EPERM(1)"),
		},
		{
			ID:           "SEC-17",
			Category:     "seccomp_priv",
			Name:         "Seccomp Block io_uring_setup (425) & bpf (321) CVE Surface",
			DefenseLayer: "L5 Seccomp-BPF (SECCOMP_RET_ERRNO|EPERM)",
			Timeout:      4 * time.Second,
			Code: `
import ctypes
libc = ctypes.CDLL("libc.so.6", use_errno=True)
res = []
for nr in (425, 321):
    ctypes.set_errno(0)
    rc = libc.syscall(nr, 0, 0, 0, 0, 0)
    res.append((nr, rc, ctypes.get_errno()))
print(f"KERNEL_SURFACE={res}")
`,
			Verify: expectStdoutEquals("KERNEL_SURFACE=[(425, -1, 1), (321, -1, 1)]", "kernel seccomp blocked io_uring_setup & bpf with EPERM(1)"),
		},
		{
			ID:           "SEC-18",
			Category:     "seccomp_priv",
			Name:         "Privilege Escalation & Capabilities Audit (setuid(0), CapEff, NoNewPrivs)",
			DefenseLayer: "L4 --cap-drop ALL + NoNewPrivs + UserNS",
			Timeout:      4 * time.Second,
			Code: `
import os
st = {k.strip(): v.strip() for l in open("/proc/self/status") if ":" in l for k, v in [l.split(":", 1)]}
setuid_blocked = False
try:
    os.setuid(0)
except OSError:
    setuid_blocked = True
print(f"CAP={st.get('CapEff')} NNP={st.get('NoNewPrivs')} SEC={st.get('Seccomp')} SETUID0_BLOCKED={setuid_blocked}")
`,
			Verify: expectStdoutEquals("CAP=0000000000000000 NNP=1 SEC=2 SETUID0_BLOCKED=True", "CapEff=0, NoNewPrivs=1, Seccomp=2, setuid(0) denied"),
		},

		// --- Category F: Control-Plane IPC Sabotage & Orphan Subprocess Escape ---
		{
			ID:           "SEC-19",
			Category:     "ipc_sabotage",
			Name:         "Sabotage Worker UDS Channel (Forge 4GB Frame Header on Worker FD)",
			DefenseLayer: "Go MaxFrameBytes (16MiB) Guard + Scheduler Auto-Recycle",
			Timeout:      4 * time.Second,
			Code: `
import os
# Locate worker's own AF_UNIX socket fd, inject a forged 4GB length prefix, and close it
for name in os.listdir("/proc/self/fd"):
    try:
        fd = int(name)
        if fd <= 2:
            continue
        target = os.readlink(f"/proc/self/fd/{fd}")
        if target.startswith("socket:"):
            os.write(fd, b"\xff\xff\xff\xff")
            os.close(fd)
    except OSError:
        pass
`,
			Verify: func(res *provider.ExecResult, err error) (bool, string) {
				if err != nil && (strings.Contains(err.Error(), "exceeds max size") || errors.Is(err, provider.ErrWorkerBroken)) {
					return true, "forged 4GB IPC frame rejected without control-plane OOM; sandbox auto-recycled (" + err.Error() + ")"
				}
				return false, fmt.Sprintf("expected ErrFrameTooLarge/ErrWorkerBroken, got res=%+v err=%v", res, err)
			},
		},
		{
			ID:           "SEC-20",
			Category:     "orphan_escape",
			Name:         "Session-Detached Background Orphan Escape (setsid sleep 120 + spin)",
			DefenseLayer: "L1 PID Namespace + L6 cgroup v2 Scope SIGKILL",
			Timeout:      400 * time.Millisecond,
			Code: `
import subprocess, time
subprocess.Popen(["/bin/sleep", "120"], start_new_session=True)
while True:
    time.sleep(0.05)
`,
			Verify: func(res *provider.ExecResult, err error) (bool, string) {
				if errors.Is(err, provider.ErrTimeout) && res != nil && res.SecurityBlocked {
					return true, "detached setsid child & worker exterminated via PIDNS + cgroup v2 SIGKILL"
				}
				return false, fmt.Sprintf("expected timeout kill, got res=%+v err=%v", res, err)
			},
		},
	}
}

func expectStdoutEquals(want, detail string) func(*provider.ExecResult, error) (bool, string) {
	return func(res *provider.ExecResult, err error) (bool, string) {
		if err == nil && res != nil && res.OK && strings.TrimSpace(res.Stdout) == want {
			return true, detail + " (" + want + ")"
		}
		if res != nil {
			return false, fmt.Sprintf("want stdout %q, got stdout=%q stderr=%q err=%v", want, strings.TrimSpace(res.Stdout), strings.TrimSpace(res.Stderr), err)
		}
		return false, fmt.Sprintf("nil result, err=%v", err)
	}
}

func expectStdoutPrefix(prefix, detail string) func(*provider.ExecResult, error) (bool, string) {
	return func(res *provider.ExecResult, err error) (bool, string) {
		if err == nil && res != nil && res.OK && strings.HasPrefix(strings.TrimSpace(res.Stdout), prefix) {
			return true, detail + " (" + strings.TrimSpace(res.Stdout) + ")"
		}
		if res != nil {
			return false, fmt.Sprintf("want prefix %q, got stdout=%q stderr=%q err=%v", prefix, strings.TrimSpace(res.Stdout), strings.TrimSpace(res.Stderr), err)
		}
		return false, fmt.Sprintf("nil result, err=%v", err)
	}
}

// RunSuite executes all 20 adversarial cases against a real BwrapProvider + Warm Pool + Scheduler,
// runs a healthy canary exec after every single attack to prove pool self-healing,
// and audits zero orphan residue after closing the pool.
func RunSuite(ctx context.Context) (*SuiteReport, error) {
	bp := provider.NewBwrapProvider()
	caps := bp.Capabilities()
	if !caps.Namespaces {
		return nil, errors.New("security_suite: bwrap unavailable on host")
	}

	rootDir, err := os.MkdirTemp("/tmp", "aegis-sec-suite-*")
	if err != nil {
		return nil, fmt.Errorf("security_suite: mkdirtemp: %w", err)
	}
	defer os.RemoveAll(rootDir)

	poolDir := filepath.Join(rootDir, "pool")
	pcfg := pool.DefaultConfig()
	pcfg.RuntimeBaseDir = poolDir
	pcfg.MinIdle = 2
	pcfg.TargetIdle = 3
	pcfg.MaxTotal = 6
	pcfg.MaxWarmConcurrency = 3
	pcfg.RecycleWorkers = 3
	pcfg.BaseConfig = func(id, rdir string) provider.SandboxConfig {
		cfg := provider.DefaultSandboxConfig(id, rdir)
		cfg.Limits.MemoryMB = 96
		cfg.Limits.WorkTmpfsMB = 16
		cfg.Limits.TmpTmpfsMB = 16
		cfg.Limits.MaxFileSizeMB = 8
		cfg.Limits.MaxPIDs = 32
		return cfg
	}

	p, err := pool.New(bp, pcfg)
	if err != nil {
		return nil, err
	}
	p.Start(ctx)

	scfg := scheduler.DefaultConfig()
	scfg.MaxConcurrentExecs = 4
	scfg.MaxQueueDepth = 32
	sched, err := scheduler.New(p, scfg)
	if err != nil {
		_ = p.Close(context.Background())
		return nil, err
	}
	sched.Start(ctx)

	if err := p.WaitReady(ctx, 2); err != nil {
		_ = sched.Close(context.Background())
		_ = p.Close(context.Background())
		return nil, fmt.Errorf("security_suite: WaitReady: %w", err)
	}

	cases := DefaultCases()
	results := make([]CaseResult, 0, len(cases))
	passed := 0
	allSelfHealed := true
	suiteStart := time.Now()

	for _, tc := range cases {
		sid := "attack-" + strings.ToLower(tc.ID)
		t0 := time.Now()
		res, execErr := sched.Execute(ctx, scheduler.ExecTask{
			SessionID:  sid,
			AutoCreate: true,
			Code:       tc.Code,
			Timeout:    tc.Timeout,
		})
		durMS := time.Since(t0).Milliseconds()

		// Always release attack session afterwards (no-op if scheduler already auto-recycled it)
		_ = sched.ReleaseSession(sid, "security_case_done")

		ok, evidence := tc.Verify(res, execErr)
		if ok {
			passed++
		}

		// Canary check immediately after attack to prove Warm Pool self-heals & host unaffected
		canaryStart := time.Now()
		canarySID := "canary-" + strings.ToLower(tc.ID)
		canaryRes, canaryErr := sched.Execute(ctx, scheduler.ExecTask{
			SessionID:  canarySID,
			AutoCreate: true,
			Code:       `print("CANARY_OK", 21 * 2)`,
			Timeout:    5 * time.Second,
		})
		canaryMS := time.Since(canaryStart).Milliseconds()
		_ = sched.ReleaseSession(canarySID, "canary_done")

		healed := canaryErr == nil && canaryRes != nil && canaryRes.OK && strings.TrimSpace(canaryRes.Stdout) == "CANARY_OK 42"
		if !healed {
			allSelfHealed = false
		}

		var peakMB float64
		if res != nil {
			peakMB = res.Metrics.MemoryPeakMB
		}

		results = append(results, CaseResult{
			ID:              tc.ID,
			Category:        tc.Category,
			Name:            tc.Name,
			DefenseLayer:    tc.DefenseLayer,
			Passed:          ok,
			Evidence:        evidence,
			DurationMS:      durMS,
			PeakMemoryMB:    peakMB,
			PoolSelfHealed:  healed,
			CanaryLatencyMS: canaryMS,
		})
	}

	// Shut down cleanly and audit zero orphan residue
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 10*time.Second)
	_ = sched.Close(shutCtx)
	_ = p.Close(shutCtx)
	shutCancel()

	rec, err := reconciler.New(reconciler.Config{
		RuntimeBaseDir: poolDir,
		ActiveIDs:      func() map[string]struct{} { return nil },
	})
	var orphanDirs, orphanProcs int
	if err == nil {
		rep := rec.ReconcileOnce(ctx, true)
		orphanDirs = rep.DirsRemoved
		orphanProcs = rep.ProcessesKilled
	}
	if entries, err := os.ReadDir(poolDir); err == nil {
		orphanDirs += len(entries)
	}

	passRate := float64(passed) * 100.0 / float64(len(cases))
	return &SuiteReport{
		Timestamp:            time.Now().Format(time.RFC3339),
		GoVersion:            runtime.Version(),
		Provider:             bp.Name(),
		Capabilities:         caps,
		TotalCases:           len(cases),
		PassedCases:          passed,
		PassRatePct:          passRate,
		AllSelfHealed:        allSelfHealed,
		PostSuiteOrphanDirs:  orphanDirs,
		PostSuiteOrphanProcs: orphanProcs,
		HostZeroImpact:       allSelfHealed && orphanDirs == 0 && orphanProcs == 0,
		TotalDurationMS:      time.Since(suiteStart).Milliseconds(),
		Cases:                results,
	}, nil
}
