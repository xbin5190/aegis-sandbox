package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/xbin5190/aegis-sandbox/internal/isolation"
	"github.com/xbin5190/aegis-sandbox/internal/worker"
)

// BwrapProvider launches native Linux micro-sandboxes using Bubblewrap +
// Seccomp-BPF + systemd user cgroup v2 + prlimit + Unix Domain Socket worker.
type BwrapProvider struct{}

func NewBwrapProvider() *BwrapProvider {
	return &BwrapProvider{}
}

func (p *BwrapProvider) Name() string {
	return "bwrap"
}

func (p *BwrapProvider) Capabilities() ProviderCapabilities {
	return ProviderCapabilities{
		Namespaces:      isolation.HasBwrap(),
		NetworkIsolated: isolation.HasBwrap(),
		SeccompBPF:      isolation.HasBwrap(),
		CgroupV2:        isolation.HasSystemdUserScope(),
		StatefulWorker:  true,
	}
}

func (p *BwrapProvider) Create(ctx context.Context, cfg SandboxConfig) (SandboxInstance, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if !isolation.HasBwrap() {
		return nil, fmt.Errorf("%w: bwrap binary not found in PATH", ErrInvalidConfig)
	}

	// Prepare native Linux runtime directory structure:
	//   <RuntimeDir>/ipc/worker.sock
	//   <RuntimeDir>/worker.py
	//   <RuntimeDir>/seccomp.bpf
	ipcDir := filepath.Join(cfg.RuntimeDir, "ipc")
	if err := os.MkdirAll(ipcDir, 0o750); err != nil {
		return nil, fmt.Errorf("bwrap: mkdir runtime dir: %w", err)
	}
	cleanupOnErr := true
	defer func() {
		if cleanupOnErr {
			_ = os.RemoveAll(cfg.RuntimeDir)
		}
	}()

	workerScriptPath := filepath.Join(cfg.RuntimeDir, "worker.py")
	if cfg.WorkerScript != "" {
		workerScriptPath = cfg.WorkerScript
	} else if err := worker.WriteWorkerScript(workerScriptPath); err != nil {
		return nil, fmt.Errorf("bwrap: write embedded worker.py: %w", err)
	}

	seccompPath := ""
	if cfg.Limits.SeccompEnabled {
		seccompPath = filepath.Join(cfg.RuntimeDir, "seccomp.bpf")
		if err := isolation.WriteSeccompBPF(seccompPath); err != nil {
			return nil, fmt.Errorf("bwrap: write seccomp.bpf: %w", err)
		}
	}

	sockPath := filepath.Join(ipcDir, "worker.sock")
	ln, err := worker.Listen(sockPath)
	if err != nil {
		return nil, fmt.Errorf("bwrap: listen ipc: %w", err)
	}
	defer ln.Close()

	extraMounts := make([]isolation.MountSpec, 0, len(cfg.ExtraMounts))
	for _, m := range cfg.ExtraMounts {
		extraMounts = append(extraMounts, isolation.MountSpec{
			Source:   m.Source,
			Target:   m.Target,
			ReadOnly: m.ReadOnly,
		})
	}
	spec := isolation.BwrapSpec{
		PythonBin:       cfg.PythonBin,
		ExtraMounts:     extraMounts,
		MemoryMB:        cfg.Limits.MemoryMB,
		CPUQuotaPct:     cfg.Limits.CPUQuotaPct,
		MaxPIDs:         cfg.Limits.MaxPIDs,
		WorkTmpfsMB:     cfg.Limits.WorkTmpfsMB,
		TmpTmpfsMB:      cfg.Limits.TmpTmpfsMB,
		MaxFileSizeMB:   cfg.Limits.MaxFileSizeMB,
		NetworkDisabled: cfg.Limits.NetworkDisabled,
		SeccompEnabled:  cfg.Limits.SeccompEnabled,
	}

	unitName := sanitizeUnitName(fmt.Sprintf("aegis-%s-%d", cfg.SandboxID, time.Now().UnixNano()))
	launch, err := isolation.BuildLaunchCommand(spec, ipcDir, workerScriptPath, seccompPath, unitName)
	if err != nil {
		return nil, err
	}

	var stderrBuf bytes.Buffer
	launch.Cmd.Stderr = &stderrBuf

	if err := launch.Cmd.Start(); err != nil {
		return nil, fmt.Errorf("bwrap: start sandbox process: %w", err)
	}

	// Persist crash-recovery metadata on native Linux /tmp for the Reconciler.
	meta := struct {
		SandboxID string    `json:"sandbox_id"`
		PID       int       `json:"pid"`
		ScopeUnit string    `json:"scope_unit,omitempty"`
		OwnerPID  int       `json:"owner_pid"`
		CreatedAt time.Time `json:"created_at"`
	}{
		SandboxID: cfg.SandboxID,
		PID:       launch.Cmd.Process.Pid,
		ScopeUnit: launch.ScopeUnit,
		OwnerPID:  os.Getpid(),
		CreatedAt: time.Now().UTC(),
	}
	if rawMeta, merr := json.Marshal(meta); merr == nil {
		_ = os.WriteFile(filepath.Join(cfg.RuntimeDir, "meta.json"), rawMeta, 0o640)
	}

	inst := &bwrapInstance{
		id:         cfg.SandboxID,
		runtimeDir: cfg.RuntimeDir,
		scopeUnit:  launch.ScopeUnit,
		usingCgrp2: launch.UsingCgrp2,
		memoryMB:   cfg.Limits.MemoryMB,
		cmd:        launch.Cmd,
		pid:        launch.Cmd.Process.Pid,
		waitDone:   make(chan struct{}),
		stderrBuf:  &stderrBuf,
	}

	go func() {
		inst.waitErr = launch.Cmd.Wait()
		close(inst.waitDone)
	}()

	startCtx, cancel := context.WithTimeout(ctx, cfg.StartupTimeout)
	defer cancel()

	// Race worker UDS reverse-connect against early process exit
	acceptCh := make(chan struct {
		client *worker.Client
		err    error
	}, 1)
	go func() {
		c, aerr := ln.Accept(startCtx)
		acceptCh <- struct {
			client *worker.Client
			err    error
		}{c, aerr}
	}()

	select {
	case res := <-acceptCh:
		if res.err != nil {
			_ = inst.Close(context.Background())
			return nil, fmt.Errorf("bwrap: worker failed to connect (%w); stderr=%s", res.err, strings.TrimSpace(stderrBuf.String()))
		}
		inst.client = res.client
	case <-inst.waitDone:
		cancel()
		_ = inst.Close(context.Background())
		return nil, fmt.Errorf("bwrap: sandbox exited before worker connected (err=%v); stderr=%s", inst.waitErr, strings.TrimSpace(stderrBuf.String()))
	case <-startCtx.Done():
		_ = inst.Close(context.Background())
		return nil, fmt.Errorf("bwrap: startup timed out (%w); stderr=%s", startCtx.Err(), strings.TrimSpace(stderrBuf.String()))
	}

	// Verify initial worker liveness via ping
	if err := inst.Ping(startCtx); err != nil {
		_ = inst.Close(context.Background())
		return nil, fmt.Errorf("bwrap: initial ping failed: %w", err)
	}

	cleanupOnErr = false
	return inst, nil
}

type bwrapInstance struct {
	id         string
	runtimeDir string
	scopeUnit  string
	usingCgrp2 bool
	memoryMB   int
	cmd        *exec.Cmd
	pid        int
	client     *worker.Client
	stderrBuf  *bytes.Buffer

	waitDone chan struct{}
	waitErr  error

	mu     sync.Mutex
	closed atomic.Bool
}

func (b *bwrapInstance) ID() string           { return b.id }
func (b *bwrapInstance) ProviderName() string { return "bwrap" }
func (b *bwrapInstance) RuntimeDir() string   { return b.runtimeDir }
func (b *bwrapInstance) PID() int             { return b.pid }

func (b *bwrapInstance) Ping(ctx context.Context) error {
	if b.closed.Load() {
		return ErrClosed
	}
	resp, err := b.client.Ping(ctx)
	if err != nil {
		return err
	}
	if !resp.OK {
		return fmt.Errorf("%w: ping not ok (%s)", ErrWorkerBroken, resp.Error)
	}
	return nil
}

func (b *bwrapInstance) Upload(ctx context.Context, files map[string][]byte) error {
	if b.closed.Load() {
		return ErrClosed
	}
	payloads, err := toFilePayloads(files)
	if err != nil {
		return err
	}
	resp, err := b.client.Upload(ctx, payloads)
	if err != nil {
		return err
	}
	if !resp.OK {
		return fmt.Errorf("bwrap: upload failed: %s", resp.Error)
	}
	return nil
}

func (b *bwrapInstance) Exec(ctx context.Context, req ExecRequest) (*ExecResult, error) {
	if b.closed.Load() {
		return nil, ErrClosed
	}
	payloads, err := toFilePayloads(req.Files)
	if err != nil {
		return nil, err
	}

	execCtx := ctx
	var cancel context.CancelFunc
	if req.Timeout > 0 {
		execCtx, cancel = context.WithTimeout(ctx, req.Timeout)
		defer cancel()
	}

	var onChunk func(stream, data string)
	if req.OnEvent != nil {
		onChunk = func(stream, data string) {
			req.OnEvent(StreamEvent{
				Type:      stream,
				Data:      data,
				Timestamp: time.Now(),
			})
		}
	}

	t0 := time.Now()
	frame, err := b.client.Exec(execCtx, req.Code, payloads, req.Timeout, onChunk)
	elapsedMS := time.Since(t0).Milliseconds()

	if err != nil {
		// Case 1: Execution timed out -> hard SIGKILL entire process group & scope
		if errors.Is(err, context.DeadlineExceeded) || (req.Timeout > 0 && execCtx.Err() == context.DeadlineExceeded) {
			b.hardKill()
			return &ExecResult{
				OK:              false,
				SessionID:       b.id,
				ExitCode:        137,
				Metrics:         ExecMetrics{ExecMS: elapsedMS},
				SecurityBlocked: true,
				BlockReason:     "execution_timeout_killed",
				Error:           ErrTimeout.Error(),
			}, ErrTimeout
		}

		// Case 2: Worker died mid-exec (e.g. cgroup v2 OOM kill or seccomp KILL_PROCESS)
		oomKills := isolation.ReadCgroupOOMKills(b.scopeUnit)
		peakMB := isolation.ReadCgroupMemoryPeakMB(b.scopeUnit)
		exited := false
		// Brief wait for kernel cgroup memory.events and waitErr to settle if process is dying
		if oomKills == 0 {
			select {
			case <-b.waitDone:
				exited = true
				oomKills = isolation.ReadCgroupOOMKills(b.scopeUnit)
				if p := isolation.ReadCgroupMemoryPeakMB(b.scopeUnit); p > peakMB {
					peakMB = p
				}
			case <-time.After(200 * time.Millisecond):
			}
		}
		// On some systemd versions (e.g. Ubuntu 24.04), systemd removes the empty .scope
		// directory within milliseconds of an OOM SIGKILL, causing ReadCgroupOOMKills to see ENOENT.
		// Detect that case cleanly via exit status 137 / SIGKILL when we did not kill it ourselves.
		killedByKernelOOM := oomKills > 0 || (exited && b.usingCgrp2 && !b.closed.Load() && isSIGKILLExit(b.waitErr))
		if killedByKernelOOM {
			if peakMB == 0 && b.memoryMB > 0 {
				peakMB = float64(b.memoryMB)
			}
			b.hardKill()
			return &ExecResult{
				OK:              false,
				SessionID:       b.id,
				ExitCode:        137,
				Metrics:         ExecMetrics{ExecMS: elapsedMS, MemoryPeakMB: peakMB},
				SecurityBlocked: true,
				BlockReason:     "oom_killed",
				Error:           "sandbox memory limit exceeded (cgroup v2 OOM kill)",
			}, ErrSecurityBlocked
		}

		return &ExecResult{
			OK:        false,
			SessionID: b.id,
			ExitCode:  -1,
			Metrics:   ExecMetrics{ExecMS: elapsedMS, MemoryPeakMB: peakMB},
			Error:     err.Error(),
		}, fmt.Errorf("%w: %v", ErrWorkerBroken, err)
	}

	artifacts := make([]Artifact, 0, len(frame.Artifacts))
	for _, a := range frame.Artifacts {
		raw, derr := a.Decode()
		if derr != nil {
			continue
		}
		artifacts = append(artifacts, Artifact{
			Name:      a.Name,
			Mime:      a.Mime,
			SizeBytes: a.SizeBytes,
			Data:      raw,
		})
	}

	peakMB := frame.MemoryPeakMB
	if cgPeak := isolation.ReadCgroupMemoryPeakMB(b.scopeUnit); cgPeak > peakMB {
		peakMB = cgPeak
	}

	res := &ExecResult{
		OK:        frame.OK,
		SessionID: b.id,
		ExitCode:  frame.ExitCode,
		Stdout:    frame.Stdout,
		Stderr:    frame.Stderr,
		Artifacts: artifacts,
		Metrics: ExecMetrics{
			ExecMS:       maxInt64(frame.ExecMS, elapsedMS),
			MemoryPeakMB: peakMB,
		},
		Error: frame.Error,
	}

	if req.OnEvent != nil {
		req.OnEvent(StreamEvent{Type: "done", Timestamp: time.Now()})
	}
	return res, nil
}

func (b *bwrapInstance) Reset(ctx context.Context) error {
	if b.closed.Load() {
		return ErrClosed
	}
	resp, err := b.client.Reset(ctx)
	if err != nil {
		return err
	}
	if !resp.OK {
		return fmt.Errorf("bwrap: reset failed: %s", resp.Error)
	}
	return nil
}

func (b *bwrapInstance) Close(ctx context.Context) error {
	if !b.closed.CompareAndSwap(false, true) {
		return nil
	}

	// 1. Try graceful shutdown briefly if client exists
	if b.client != nil {
		shutCtx, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
		_ = b.client.Shutdown(shutCtx)
		cancel()
		_ = b.client.Close()
	}

	// 2. Wait briefly for clean exit, else SIGKILL entire process group + systemd scope
	select {
	case <-b.waitDone:
	case <-time.After(300 * time.Millisecond):
		b.hardKill()
	}

	// 3. Remove runtime directory on native Linux FS
	_ = os.RemoveAll(b.runtimeDir)
	return nil
}

func (b *bwrapInstance) hardKill() {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.pid > 0 {
		// Kill the entire process group (-pgid)
		_ = syscall.Kill(-b.pid, syscall.SIGKILL)
		_ = syscall.Kill(b.pid, syscall.SIGKILL)
	}
	if b.usingCgrp2 && b.scopeUnit != "" {
		killCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		isolation.KillScope(killCtx, b.scopeUnit)
		cancel()
	}
	select {
	case <-b.waitDone:
	case <-time.After(2 * time.Second):
	}
}

func toFilePayloads(files map[string][]byte) ([]worker.FilePayload, error) {
	if len(files) == 0 {
		return nil, nil
	}
	out := make([]worker.FilePayload, 0, len(files))
	for k, v := range files {
		fp, err := worker.NewFilePayload(k, v)
		if err != nil {
			return nil, err
		}
		out = append(out, fp)
	}
	return out, nil
}

func sanitizeUnitName(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	return b.String()
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

func isSIGKILLExit(err error) bool {
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		return false
	}
	if exitErr.ExitCode() == 137 {
		return true
	}
	if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok {
		return ws.Signaled() && ws.Signal() == syscall.SIGKILL
	}
	return false
}
