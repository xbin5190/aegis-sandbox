package provider

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

var (
	ErrInvalidConfig   = errors.New("provider: invalid sandbox config")
	ErrTimeout         = errors.New("provider: execution timed out")
	ErrSecurityBlocked = errors.New("provider: blocked by sandbox security policy")
	ErrClosed          = errors.New("provider: sandbox instance closed")
	ErrWorkerBroken    = errors.New("provider: worker ipc broken")
)

// MountSpec describes an extra host-to-sandbox mount (e.g. a read-only Python venv).
type MountSpec struct {
	Source   string `json:"source"`
	Target   string `json:"target"`
	ReadOnly bool   `json:"read_only"`
}

// ResourceLimits defines hard kernel resource quotas enforced by cgroup v2 / rlimit / tmpfs.
type ResourceLimits struct {
	MemoryMB        int  `json:"memory_mb"`
	CPUQuotaPct     int  `json:"cpu_quota_pct"`
	CPUTimeSec      int  `json:"cpu_time_sec"`
	MaxPIDs         int  `json:"max_pids"`
	WorkTmpfsMB     int  `json:"work_tmpfs_mb"`
	TmpTmpfsMB      int  `json:"tmp_tmpfs_mb"`
	MaxFileSizeMB   int  `json:"max_file_size_mb"`
	NetworkDisabled bool `json:"network_disabled"`
	SeccompEnabled  bool `json:"seccomp_enabled"`
}

// DefaultResourceLimits returns conservative, production-safe sandbox defaults.
func DefaultResourceLimits() ResourceLimits {
	return ResourceLimits{
		MemoryMB:        256,
		CPUQuotaPct:     100,
		CPUTimeSec:      15,
		MaxPIDs:         32,
		WorkTmpfsMB:     32,
		TmpTmpfsMB:      16,
		MaxFileSizeMB:   16,
		NetworkDisabled: true,
		SeccompEnabled:  true,
	}
}

// SandboxConfig configures a single isolated sandbox instance.
type SandboxConfig struct {
	SandboxID      string         `json:"sandbox_id"`
	RuntimeDir     string         `json:"runtime_dir"` // Must live on native Linux FS (e.g. /tmp/aegis-sandbox/...)
	PythonBin      string         `json:"python_bin"`
	WorkerScript   string         `json:"worker_script,omitempty"`
	ExtraMounts    []MountSpec    `json:"extra_mounts,omitempty"`
	Limits         ResourceLimits `json:"limits"`
	StartupTimeout time.Duration  `json:"startup_timeout"`
}

// DefaultSandboxConfig builds a valid baseline config for the given sandbox ID and runtime directory.
func DefaultSandboxConfig(id, runtimeDir string) SandboxConfig {
	return SandboxConfig{
		SandboxID:      id,
		RuntimeDir:     runtimeDir,
		PythonBin:      "/usr/bin/python3",
		Limits:         DefaultResourceLimits(),
		StartupTimeout: 5 * time.Second,
	}
}

// WithReadOnlyVenv mounts a host Python virtual environment read-only at /opt/venv
// without exposing the host user's home directory, and switches PythonBin to it.
func (c SandboxConfig) WithReadOnlyVenv(hostVenvDir string) SandboxConfig {
	c.ExtraMounts = append(append([]MountSpec(nil), c.ExtraMounts...), MountSpec{
		Source:   hostVenvDir,
		Target:   "/opt/venv",
		ReadOnly: true,
	})
	c.PythonBin = "/opt/venv/bin/python"
	return c
}

// Validate checks invariants before spawning a sandbox instance.
func (c SandboxConfig) Validate() error {
	if strings.TrimSpace(c.SandboxID) == "" {
		return fmt.Errorf("%w: sandbox_id is required", ErrInvalidConfig)
	}
	if strings.ContainsAny(c.SandboxID, "/\\ \t\n") || strings.Contains(c.SandboxID, "..") {
		return fmt.Errorf("%w: invalid sandbox_id %q", ErrInvalidConfig, c.SandboxID)
	}
	if strings.TrimSpace(c.RuntimeDir) == "" || !filepath.IsAbs(c.RuntimeDir) {
		return fmt.Errorf("%w: runtime_dir must be an absolute Linux path", ErrInvalidConfig)
	}
	if strings.HasPrefix(c.RuntimeDir, "/mnt/") {
		return fmt.Errorf("%w: runtime_dir must not reside on /mnt/* 9p mount (got %q)", ErrInvalidConfig, c.RuntimeDir)
	}
	if strings.TrimSpace(c.PythonBin) == "" {
		return fmt.Errorf("%w: python_bin is required", ErrInvalidConfig)
	}
	if c.Limits.MemoryMB < 32 {
		return fmt.Errorf("%w: memory_mb must be >= 32 (got %d)", ErrInvalidConfig, c.Limits.MemoryMB)
	}
	if c.Limits.CPUQuotaPct < 10 {
		return fmt.Errorf("%w: cpu_quota_pct must be >= 10 (got %d)", ErrInvalidConfig, c.Limits.CPUQuotaPct)
	}
	if c.Limits.MaxPIDs < 4 {
		return fmt.Errorf("%w: max_pids must be >= 4 (got %d)", ErrInvalidConfig, c.Limits.MaxPIDs)
	}
	if c.Limits.WorkTmpfsMB < 4 {
		return fmt.Errorf("%w: work_tmpfs_mb must be >= 4 (got %d)", ErrInvalidConfig, c.Limits.WorkTmpfsMB)
	}
	if c.StartupTimeout <= 0 {
		return fmt.Errorf("%w: startup_timeout must be > 0", ErrInvalidConfig)
	}
	return nil
}

// ProviderCapabilities advertises isolation and lifecycle features of a SandboxProvider.
type ProviderCapabilities struct {
	Namespaces      bool `json:"namespaces"`
	NetworkIsolated bool `json:"network_isolated"`
	SeccompBPF      bool `json:"seccomp_bpf"`
	CgroupV2        bool `json:"cgroup_v2"`
	StatefulWorker  bool `json:"stateful_worker"`
}

// StreamEvent is emitted in real time during Exec for SSE/WebSocket forwarding.
type StreamEvent struct {
	Type      string    `json:"type"` // stdout | stderr | metrics | security_event | artifact | done
	Data      string    `json:"data"`
	Timestamp time.Time `json:"timestamp"`
}

// ExecRequest specifies a single code execution inside a stateful sandbox session.
type ExecRequest struct {
	Code    string                  `json:"code"`
	Files   map[string][]byte       `json:"-"`
	Timeout time.Duration           `json:"timeout"`
	OnEvent func(event StreamEvent) `json:"-"`
}

// Artifact describes a generated file (e.g. PNG chart or CSV diff) extracted from /work.
type Artifact struct {
	Name      string `json:"name"`
	Mime      string `json:"mime"`
	SizeBytes int64  `json:"size_bytes"`
	PathOrURL string `json:"path_or_url,omitempty"`
	Data      []byte `json:"-"`
}

// ExecMetrics holds latency and peak resource measurements for an execution.
type ExecMetrics struct {
	AcquireMS    int64   `json:"acquire_ms"`
	ExecMS       int64   `json:"exec_ms"`
	MemoryPeakMB float64 `json:"memory_peak_mb"`
}

// ExecResult aligns directly with the REST/SSE and M4 MCP response contract.
type ExecResult struct {
	OK              bool        `json:"ok"`
	SessionID       string      `json:"session_id,omitempty"`
	ExitCode        int         `json:"exit_code"`
	Stdout          string      `json:"stdout"`
	Stderr          string      `json:"stderr"`
	Artifacts       []Artifact  `json:"artifacts,omitempty"`
	Metrics         ExecMetrics `json:"metrics"`
	SecurityBlocked bool        `json:"security_blocked"`
	BlockReason     string      `json:"block_reason,omitempty"`
	Error           string      `json:"error,omitempty"`
}
