#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.local/go/bin:$HOME/go/bin:$PATH"

echo "============================================================"
echo "aegis-sandbox M0 Step 0.2 — WSL2 Kernel & Sandbox Capability Probe"
echo "Timestamp: $(date -Iseconds)"
echo "============================================================"

echo ""
echo "[1/6] OS, Kernel, User & Hardware"
echo "USER=$(whoami) UID=$(id -u) GID=$(id -g) GROUPS=$(id -Gn)"
uname -a
grep -E '^(PRETTY_NAME|VERSION_ID)=' /etc/os-release || true
echo "CPU_CORES=$(nproc)"
free -h | sed -n '1,2p'

echo ""
echo "[2/6] Toolchain & Python Runtime"
echo "go: $(command -v go || echo MISSING)"
if command -v go >/dev/null 2>&1; then
  go version
  go env GOVERSION GOROOT GOPATH GOPROXY CGO_ENABLED
fi
echo "bwrap: $(command -v bwrap || echo MISSING) ($(bwrap --version 2>&1 || true))"
echo "unshare: $(command -v unshare || echo MISSING)"
echo "prlimit: $(command -v prlimit || echo MISSING)"
echo "systemd-run: $(command -v systemd-run || echo MISSING)"
echo "git: $(command -v git || echo MISSING) ($(git --version 2>&1 || true))"
echo "python3: $(command -v python3 || echo MISSING) ($(python3 --version 2>&1 || true))"

VENV_PY="/home/administrator/.venvs/opspilot-agent/bin/python"
if [ -x "$VENV_PY" ]; then
  echo "opspilot venv python: $VENV_PY ($($VENV_PY --version 2>&1))"
  "$VENV_PY" -c "
for pkg in ('pandas', 'matplotlib', 'numpy', 'PIL'):
    try:
        m = __import__(pkg)
        print(f'  venv pkg {pkg}: {getattr(m, \"__version__\", \"installed\")}')
    except Exception as e:
        print(f'  venv pkg {pkg}: MISSING ({e})')
"
else
  echo "opspilot venv python: NOT FOUND at $VENV_PY"
fi

echo ""
echo "[3/6] Bubblewrap (bwrap) Isolation Primitives"
PROBE_ROOT="/tmp/aegis-sandbox/probe"
rm -rf "$PROBE_ROOT"
mkdir -p "$PROBE_ROOT"

echo "--- 3a. unshare-all + ro-bind + cap-drop + new-session + tmpfs size limit ---"
bwrap \
  --unshare-all \
  --ro-bind /usr /usr \
  --ro-bind /bin /bin \
  --ro-bind /lib /lib \
  --ro-bind-try /lib64 /lib64 \
  --ro-bind /etc/alternatives /etc/alternatives \
  --ro-bind-try /etc/ld.so.cache /etc/ld.so.cache \
  --ro-bind-try /etc/ld.so.conf /etc/ld.so.conf \
  --ro-bind-try /etc/ld.so.conf.d /etc/ld.so.conf.d \
  --proc /proc \
  --dev /dev \
  --size 16777216 --tmpfs /work \
  --size 8388608 --tmpfs /tmp \
  --chdir /work \
  --hostname aegis-sbx \
  --cap-drop ALL \
  --new-session \
  --die-with-parent \
  -- /usr/bin/python3 -c '
import os, socket, sys
print("PASS_BWRAP_BASIC=true")
print("pid:", os.getpid(), "uid:", os.getuid(), "gid:", os.getgid(), "hostname:", socket.gethostname())
with open("/proc/self/status") as f:
    for line in f:
        if line.startswith(("CapEff:", "CapPrm:", "NoNewPrivs:", "Seccomp:")):
            print(" ", line.strip())
print("mnt_c_visible:", os.path.exists("/mnt/c"))
print("etc_shadow_visible:", os.path.exists("/etc/shadow"))
try:
    with open("/usr/test_write", "w") as f:
        f.write("bad")
    print("ro_rootfs_check: FAIL (writable)")
except OSError as e:
    print("ro_rootfs_check: PASS", type(e).__name__, e.errno)

# Test tmpfs 16MB quota on /work
try:
    with open("/work/big.bin", "wb") as f:
        f.write(b"x" * (20 * 1024 * 1024))
    print("tmpfs_quota_check: FAIL (wrote 20MB into 16MB tmpfs)")
except OSError as e:
    print("tmpfs_quota_check: PASS", type(e).__name__, e.errno)

# Test --unshare-net isolation (attempt TCP connect to 127.0.0.1:5432 and 1.1.1.1:80)
for host, port in [("127.0.0.1", 5432), ("1.1.1.1", 80)]:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(1.0)
    try:
        s.connect((host, port))
        print(f"net_isolation_{host}_{port}: FAIL (connected)")
    except OSError as e:
        print(f"net_isolation_{host}_{port}: PASS ({e.errno} {e.strerror})")
    finally:
        s.close()
'

echo ""
echo "[4/6] Seccomp-BPF Enforcement via bwrap --seccomp <fd>"
python3 - <<'PY'
import os, struct, subprocess, sys

BPF_LD   = 0x00
BPF_W    = 0x00
BPF_ABS  = 0x20
BPF_JMP  = 0x05
BPF_JEQ  = 0x10
BPF_K    = 0x00
BPF_RET  = 0x06

SECCOMP_RET_ALLOW = 0x7fff0000
SECCOMP_RET_ERRNO = 0x00050000
EPERM = 1

AUDIT_ARCH_X86_64 = 0xc000003e
SYS_UNAME = 63
SYS_PTRACE = 101

insns = [
    # Validate arch == x86_64 (offset 4 in seccomp_data)
    struct.pack("HBBI", BPF_LD | BPF_W | BPF_ABS, 0, 0, 4),
    struct.pack("HBBI", BPF_JMP | BPF_JEQ | BPF_K, 1, 0, AUDIT_ARCH_X86_64),
    struct.pack("HBBI", BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO | EPERM),
    # Load syscall nr (offset 0)
    struct.pack("HBBI", BPF_LD | BPF_W | BPF_ABS, 0, 0, 0),
    # Block SYS_uname (63) and SYS_ptrace (101) with EPERM
    struct.pack("HBBI", BPF_JMP | BPF_JEQ | BPF_K, 2, 0, SYS_UNAME),
    struct.pack("HBBI", BPF_JMP | BPF_JEQ | BPF_K, 1, 0, SYS_PTRACE),
    struct.pack("HBBI", BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW),
    struct.pack("HBBI", BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO | EPERM),
]
bpf_bytes = b"".join(insns)

r_fd, w_fd = os.pipe()
os.set_inheritable(r_fd, True)
os.write(w_fd, bpf_bytes)
os.close(w_fd)

cmd = [
    "bwrap",
    "--unshare-all",
    "--ro-bind", "/usr", "/usr",
    "--ro-bind", "/bin", "/bin",
    "--ro-bind", "/lib", "/lib",
    "--ro-bind-try", "/lib64", "/lib64",
    "--proc", "/proc",
    "--dev", "/dev",
    "--tmpfs", "/tmp",
    "--cap-drop", "ALL",
    "--new-session",
    "--die-with-parent",
    "--seccomp", str(r_fd),
    "--",
    "/usr/bin/python3", "-c",
    (
        "import os\n"
        "status={k:v.strip() for line in open('/proc/self/status') if ':' in line for k,v in [line.split(':',1)]}\n"
        "print('Seccomp_mode:', status.get('Seccomp'), 'NoNewPrivs:', status.get('NoNewPrivs'))\n"
        "try:\n"
        "  os.uname()\n"
        "  print('SECCOMP_UNAME_BLOCK: FAIL (allowed)')\n"
        "except PermissionError as e:\n"
        "  print('SECCOMP_UNAME_BLOCK: PASS (blocked with EPERM:', e.errno, ')')\n"
    ),
]
proc = subprocess.run(cmd, pass_fds=(r_fd,), capture_output=True, text=True)
os.close(r_fd)
print("exit_code:", proc.returncode)
if proc.stdout:
    print(proc.stdout.strip())
if proc.stderr:
    print("stderr:", proc.stderr.strip())
PY

echo ""
echo "[5/6] cgroup v2 & rlimit / prlimit / PGID SIGKILL"
echo "PID1=$(ps -p 1 -o comm= 2>/dev/null || echo unknown)"
mount | grep cgroup || true
ls -ld /sys/fs/cgroup
echo "root_controllers=$(cat /sys/fs/cgroup/cgroup.controllers 2>&1 || true)"
echo "self_cgroup=$(cat /proc/self/cgroup 2>&1 || true)"

SELF_CG_REL=$(awk -F: '$1=="0"{print $3}' /proc/self/cgroup)
echo "self_cgroup_path=/sys/fs/cgroup${SELF_CG_REL}"
ls -ld "/sys/fs/cgroup${SELF_CG_REL}" 2>&1 || true
echo "self_subtree_control=$(cat "/sys/fs/cgroup${SELF_CG_REL}/cgroup.subtree_control" 2>&1 || true)"

if mkdir /sys/fs/cgroup/aegis-probe-root 2>/dev/null; then
  echo "direct_cgroup_root_mkdir: PASS"
  rmdir /sys/fs/cgroup/aegis-probe-root
else
  echo "direct_cgroup_root_mkdir: DENIED (expected for non-root)"
fi

if mkdir "/sys/fs/cgroup${SELF_CG_REL}/aegis-probe-sub" 2>/dev/null; then
  echo "direct_cgroup_self_mkdir: PASS"
  rmdir "/sys/fs/cgroup${SELF_CG_REL}/aegis-probe-sub"
else
  echo "direct_cgroup_self_mkdir: DENIED"
fi

echo "--- systemd-run --user --scope cgroup v2 test ---"
if systemd-run --user --scope -p MemoryMax=64M -p CPUQuota=50% -p TasksMax=32 -- /usr/bin/python3 -c '
import os
rel = open("/proc/self/cgroup").read().strip().split(":", 2)[2]
base = "/sys/fs/cgroup" + rel
print("SYSTEMD_USER_SCOPE_CGROUP=PASS")
print("scope_cgroup=" + base)
for name in ("cgroup.controllers", "memory.max", "cpu.max", "pids.max"):
    p = os.path.join(base, name)
    if os.path.exists(p):
        print(f"  {name}={open(p).read().strip()}")
    else:
        print(f"  {name}=MISSING")
' 2>&1; then
  true
else
  echo "SYSTEMD_USER_SCOPE_CGROUP=FAILED"
fi

echo "--- systemd-run --user --scope + bwrap combo test ---"
if systemd-run --user --scope -p MemoryMax=64M -p CPUQuota=50% -p TasksMax=32 -- \
  bwrap --unshare-all --ro-bind /usr /usr --ro-bind /bin /bin --ro-bind /lib /lib --ro-bind-try /lib64 /lib64 --proc /proc --dev /dev --tmpfs /tmp --cap-drop ALL --new-session --die-with-parent -- \
  /usr/bin/python3 -c 'print("SYSTEMD_SCOPE_PLUS_BWRAP=PASS")' 2>&1; then
  true
else
  echo "SYSTEMD_SCOPE_PLUS_BWRAP=FAILED"
fi

echo "--- prlimit & Python resource.setrlimit + PGID SIGKILL test ---"
prlimit --as=268435456 --cpu=2 --fsize=1048576 -- /usr/bin/python3 -c '
import resource
print("PRLIMIT_INHERIT=PASS",
      "AS=", resource.getrlimit(resource.RLIMIT_AS),
      "CPU=", resource.getrlimit(resource.RLIMIT_CPU),
      "FSIZE=", resource.getrlimit(resource.RLIMIT_FSIZE))
'

python3 - <<'PY'
import os, signal, subprocess, time
p = subprocess.Popen(
    ["/bin/sh", "-c", "sleep 30 & echo CHILD=$!; wait"],
    start_new_session=True,
    stdout=subprocess.PIPE,
    text=True,
)
line = p.stdout.readline().strip()
child_pid = int(line.split("=")[1])
pgid = os.getpgid(p.pid)
os.killpg(pgid, signal.SIGKILL)
p.wait(timeout=3)
time.sleep(0.1)
try:
    os.kill(child_pid, 0)
    alive = True
except ProcessLookupError:
    alive = False
print(f"PGID_SIGKILL_TEST: {'PASS' if not alive else 'FAIL'} (parent={p.pid} child={child_pid} child_alive={alive})")
PY

echo ""
echo "[6/6] /tmp/aegis-sandbox Unix Domain Socket IPC Across bwrap (--unshare-net)"
SOCK_DIR="$PROBE_ROOT/ipc"
mkdir -p "$SOCK_DIR"
SOCK_PATH="$SOCK_DIR/worker.sock"

python3 - "$SOCK_PATH" "$SOCK_DIR" <<'PY'
import json, os, socket, struct, subprocess, sys, threading, time

sock_path, sock_dir = sys.argv[1], sys.argv[2]
if os.path.exists(sock_path):
    os.unlink(sock_path)

srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(sock_path)
os.chmod(sock_path, 0o660)
srv.listen(1)

server_res = {}
def serve():
    conn, _ = srv.accept()
    hdr = conn.recv(4)
    (n,) = struct.unpack(">I", hdr)
    payload = conn.recv(n)
    msg = json.loads(payload.decode())
    server_res["received"] = msg
    reply = json.dumps({"ok": True, "echo": msg["op"]}).encode()
    conn.sendall(struct.pack(">I", len(reply)) + reply)
    conn.close()
    srv.close()

t = threading.Thread(target=serve, daemon=True)
t.start()

t0 = time.perf_counter()
proc = subprocess.run([
    "bwrap",
    "--unshare-all",
    "--ro-bind", "/usr", "/usr",
    "--ro-bind", "/bin", "/bin",
    "--ro-bind", "/lib", "/lib",
    "--ro-bind-try", "/lib64", "/lib64",
    "--bind", sock_dir, "/run/aegis",
    "--proc", "/proc",
    "--dev", "/dev",
    "--tmpfs", "/tmp",
    "--cap-drop", "ALL",
    "--new-session",
    "--die-with-parent",
    "--",
    "/usr/bin/python3", "-c",
    (
        "import json, socket, struct, time; "
        "t0=time.perf_counter(); "
        "c=socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); "
        "c.connect('/run/aegis/worker.sock'); "
        "req=json.dumps({'op':'ping','ts':1}).encode(); "
        "c.sendall(struct.pack('>I', len(req))+req); "
        "hdr=c.recv(4); (n,)=struct.unpack('>I', hdr); "
        "resp=json.loads(c.recv(n).decode()); "
        "dt=(time.perf_counter()-t0)*1000; "
        "print(f'UDS_CLIENT_REPLY={resp} ipc_rtt_ms={dt:.2f}')"
    ),
], capture_output=True, text=True)
total_ms = (time.perf_counter() - t0) * 1000
t.join(timeout=3)
print(f"exit_code={proc.returncode} bwrap_cold_plus_ipc_ms={total_ms:.2f}")
if proc.stdout:
    print(proc.stdout.strip())
if proc.stderr:
    print("stderr:", proc.stderr.strip())
print("UDS_SERVER_RECEIVED:", server_res)
PY

rm -rf "$PROBE_ROOT"
echo ""
echo "============================================================"
echo "Probe complete. Cleaned up $PROBE_ROOT"
echo "============================================================"
