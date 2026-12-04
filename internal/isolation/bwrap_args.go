package isolation

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

// MountSpec describes an extra host-to-sandbox bind mount.
type MountSpec struct {
	Source   string
	Target   string
	ReadOnly bool
}

// BwrapSpec holds the isolation parameters needed to build a sandbox launch command.
type BwrapSpec struct {
	PythonBin       string
	ExtraMounts     []MountSpec
	MemoryMB        int
	CPUQuotaPct     int
	MaxPIDs         int
	WorkTmpfsMB     int
	TmpTmpfsMB      int
	MaxFileSizeMB   int
	NetworkDisabled bool
	SeccompEnabled  bool
}

var (
	systemdCheckOnce sync.Once
	systemdAvailable bool
)

// HasBwrap returns true if /usr/bin/bwrap (or bwrap in PATH) exists.
func HasBwrap() bool {
	_, err := exec.LookPath("bwrap")
	return err == nil
}

// HasPrlimit returns true if prlimit exists in PATH.
func HasPrlimit() bool {
	_, err := exec.LookPath("prlimit")
	return err == nil
}

// HasSystemdUserScope probes once whether `systemd-run --user --scope` works
// with cgroup v2 delegation on this host.
func HasSystemdUserScope() bool {
	systemdCheckOnce.Do(func() {
		if _, err := exec.LookPath("systemd-run"); err != nil {
			systemdAvailable = false
			return
		}
		cmd := exec.Command("systemd-run", "--user", "--scope", "--quiet",
			"-p", "MemoryMax=64M", "-p", "TasksMax=16", "--", "/bin/true")
		systemdAvailable = cmd.Run() == nil
	})
	return systemdAvailable
}

// BuildBwrapArgs constructs the 6-layer bubblewrap CLI argument list (excluding the binary name).
// If seccompFD > 0, `--seccomp <seccompFD>` is added.
func BuildBwrapArgs(spec BwrapSpec, ipcDir, workerScriptHostPath string, seccompFD int) []string {
	workBytes := int64(spec.WorkTmpfsMB) * 1024 * 1024
	tmpBytes := int64(spec.TmpTmpfsMB) * 1024 * 1024

	args := []string{
		"--unshare-all",
	}
	if !spec.NetworkDisabled {
		args = append(args, "--share-net")
	}

	// Minimal read-only host runtime mounts (/mnt, /home, /root, /etc/shadow are never mounted)
	args = append(args,
		"--ro-bind", "/usr", "/usr",
		"--ro-bind", "/bin", "/bin",
		"--ro-bind", "/lib", "/lib",
		"--ro-bind-try", "/lib64", "/lib64",
		"--ro-bind-try", "/etc/alternatives", "/etc/alternatives",
		"--ro-bind-try", "/etc/ld.so.cache", "/etc/ld.so.cache",
		"--ro-bind-try", "/etc/ld.so.conf", "/etc/ld.so.conf",
		"--ro-bind-try", "/etc/ld.so.conf.d", "/etc/ld.so.conf.d",
		"--ro-bind-try", "/etc/ssl", "/etc/ssl",
		"--ro-bind-try", "/etc/localtime", "/etc/localtime",
	)

	// Extra user-configured mounts (e.g. read-only Python venv with pandas/matplotlib)
	for _, m := range spec.ExtraMounts {
		if m.ReadOnly {
			args = append(args, "--ro-bind", m.Source, m.Target)
		} else {
			args = append(args, "--bind", m.Source, m.Target)
		}
	}

	// Read-only embedded Python worker & IPC socket directory
	args = append(args,
		"--ro-bind", workerScriptHostPath, "/opt/aegis/worker.py",
		"--bind", ipcDir, "/run/aegis",
		"--proc", "/proc",
		"--dev", "/dev",
		"--size", strconv.FormatInt(workBytes, 10), "--tmpfs", "/work",
		"--size", strconv.FormatInt(tmpBytes, 10), "--tmpfs", "/tmp",
		"--chdir", "/work",
		"--hostname", "aegis-sbx",
		"--cap-drop", "ALL",
		"--new-session",
		"--die-with-parent",
		"--clearenv",
		"--setenv", "PATH", "/usr/bin:/bin",
		"--setenv", "HOME", "/tmp",
		"--setenv", "TMPDIR", "/tmp",
		"--setenv", "PYTHONDONTWRITEBYTECODE", "1",
		"--setenv", "MPLBACKEND", "Agg",
		"--setenv", "MPLCONFIGDIR", "/tmp/.mplconfig",
		"--setenv", "OPENBLAS_NUM_THREADS", "1",
		"--setenv", "OMP_NUM_THREADS", "1",
		"--setenv", "MKL_NUM_THREADS", "1",
		"--setenv", "NUMEXPR_NUM_THREADS", "1",
	)

	if seccompFD > 0 {
		args = append(args, "--seccomp", strconv.Itoa(seccompFD))
	}

	args = append(args,
		"--",
		spec.PythonBin, "-u", "/opt/aegis/worker.py",
		"--sock", "/run/aegis/worker.sock",
		"--workdir", "/work",
	)
	return args
}

// LaunchResult encapsulates the prepared exec.Cmd and optional cgroup v2 scope unit name.
type LaunchResult struct {
	Cmd        *exec.Cmd
	ScopeUnit  string
	UsingCgrp2 bool
}

// BuildLaunchCommand constructs the full host command wrapping bwrap with:
//   - cgroup v2 via `systemd-run --user --scope` (MemoryMax, MemorySwapMax=0, CPUQuota, TasksMax)
//   - rlimit via `prlimit` (RLIMIT_FSIZE, RLIMIT_NOFILE; plus RLIMIT_AS fallback when no cgroup v2)
//   - seccomp-bpf loaded on fd 9 via POSIX `exec` wrapper (zero extra process, immune to systemd-run fd closing)
//   - Setpgid: true for guaranteed process-group SIGKILL
func BuildLaunchCommand(
	spec BwrapSpec,
	ipcDir string,
	workerScriptPath string,
	seccompPath string,
	unitName string,
) (*LaunchResult, error) {
	useCgrp2 := HasSystemdUserScope()
	usePrlimit := HasPrlimit()

	seccompFD := 0
	if spec.SeccompEnabled && seccompPath != "" {
		seccompFD = 9
	}
	bwrapArgs := BuildBwrapArgs(spec, ipcDir, workerScriptPath, seccompFD)

	// Inner chain: [prlimit ...] bwrap <bwrapArgs...>
	inner := make([]string, 0, len(bwrapArgs)+8)
	if usePrlimit {
		inner = append(inner, "prlimit")
		if spec.MaxFileSizeMB > 0 {
			fsize := int64(spec.MaxFileSizeMB) * 1024 * 1024
			inner = append(inner, fmt.Sprintf("--fsize=%d", fsize))
		}
		inner = append(inner, "--nofile=128")
		if !useCgrp2 && spec.MemoryMB > 0 {
			// Fallback virtual address space limit only when cgroup v2 is unavailable
			asBytes := int64(spec.MemoryMB) * 2 * 1024 * 1024
			inner = append(inner, fmt.Sprintf("--as=%d", asBytes))
		}
		inner = append(inner, "--")
	}
	inner = append(inner, "bwrap")
	inner = append(inner, bwrapArgs...)

	// Wrap with `env -i PATH=/usr/bin:/bin` BEFORE exec'ing prlimit/bwrap so even
	// bwrap's own PID 1 (/proc/1/environ inside sandbox) never inherits host secrets.
	// When seccomp is enabled, open seccomp.bpf on fd 9 via POSIX exec wrapper.
	var execName string
	var execArgs []string
	if seccompFD > 0 {
		execName = "/bin/sh"
		execArgs = make([]string, 0, len(inner)+6)
		execArgs = append(execArgs, "-c", `bpf="$1"; shift; exec env -i PATH=/usr/bin:/bin "$@" 9<"$bpf"`, "_", seccompPath)
		execArgs = append(execArgs, inner...)
	} else {
		execName = "/usr/bin/env"
		execArgs = make([]string, 0, len(inner)+2)
		execArgs = append(execArgs, "-i", "PATH=/usr/bin:/bin")
		execArgs = append(execArgs, inner...)
	}

	var cmd *exec.Cmd
	scopeUnit := ""
	if useCgrp2 {
		scopeUnit = unitName
		sdArgs := []string{
			"--user", "--scope", "--quiet",
			"--unit=" + scopeUnit,
			fmt.Sprintf("-pMemoryMax=%dM", spec.MemoryMB),
			"-pMemorySwapMax=0",
			fmt.Sprintf("-pCPUQuota=%d%%", spec.CPUQuotaPct),
			fmt.Sprintf("-pTasksMax=%d", spec.MaxPIDs),
			"--",
			execName,
		}
		sdArgs = append(sdArgs, execArgs...)
		cmd = exec.Command("systemd-run", sdArgs...)
	} else {
		cmd = exec.Command(execName, execArgs...)
	}

	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid: true,
	}

	return &LaunchResult{
		Cmd:        cmd,
		ScopeUnit:  scopeUnit,
		UsingCgrp2: useCgrp2,
	}, nil
}

// ScopeCgroupDir returns the systemd user scope cgroup v2 directory path for unitName.
func ScopeCgroupDir(unitName string) string {
	if unitName == "" {
		return ""
	}
	uid := os.Getuid()
	unitFile := unitName
	if !strings.HasSuffix(unitFile, ".scope") {
		unitFile += ".scope"
	}
	return filepath.Join(
		"/sys/fs/cgroup/user.slice",
		fmt.Sprintf("user-%d.slice", uid),
		fmt.Sprintf("user@%d.service", uid),
		"app.slice",
		unitFile,
	)
}

// ReadCgroupOOMKills returns the cgroup v2 oom_kill counter for the given scope unit.
func ReadCgroupOOMKills(unitName string) int64 {
	dir := ScopeCgroupDir(unitName)
	if dir == "" {
		return 0
	}
	raw, err := os.ReadFile(filepath.Join(dir, "memory.events"))
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && (fields[0] == "oom_kill" || fields[0] == "oom") {
			if n, err := strconv.ParseInt(fields[1], 10, 64); err == nil && n > 0 {
				return n
			}
		}
	}
	return 0
}

// ReadCgroupMemoryPeakMB returns memory.peak in MiB if readable from cgroup v2.
func ReadCgroupMemoryPeakMB(unitName string) float64 {
	dir := ScopeCgroupDir(unitName)
	if dir == "" {
		return 0
	}
	raw, err := os.ReadFile(filepath.Join(dir, "memory.peak"))
	if err != nil {
		return 0
	}
	bytesVal, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil || bytesVal <= 0 {
		return 0
	}
	return float64(bytesVal) / (1024.0 * 1024.0)
}

// KillScope best-effort terminates any remaining processes inside a systemd user scope.
func KillScope(ctx context.Context, unitName string) {
	if unitName == "" {
		return
	}
	unitFile := unitName
	if !strings.HasSuffix(unitFile, ".scope") {
		unitFile += ".scope"
	}
	_ = exec.CommandContext(ctx, "systemctl", "--user", "kill", "-s", "SIGKILL", unitFile).Run()
}
