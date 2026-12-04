package reconciler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/xbin5190/aegis-sandbox/internal/isolation"
)

// SandboxMeta matches the meta.json persisted by BwrapProvider in each runtime directory.
type SandboxMeta struct {
	SandboxID string    `json:"sandbox_id"`
	PID       int       `json:"pid"`
	ScopeUnit string    `json:"scope_unit,omitempty"`
	OwnerPID  int       `json:"owner_pid"`
	CreatedAt time.Time `json:"created_at"`
}

// Config configures the K8s-style Reconciler loop.
type Config struct {
	RuntimeBaseDir string
	Interval       time.Duration
	MinOrphanAge   time.Duration
	ActiveIDs      func() map[string]struct{}
}

// Report summarizes one reconciliation pass.
type Report struct {
	DirsRemoved     int       `json:"dirs_removed"`
	SocketsRemoved  int       `json:"sockets_removed"`
	ProcessesKilled int       `json:"processes_killed"`
	ScopesKilled    int       `json:"scopes_killed"`
	Timestamp       time.Time `json:"timestamp"`
}

// Stats aggregates lifetime reconciliation metrics.
type Stats struct {
	Runs            int64     `json:"runs"`
	DirsRemoved     int64     `json:"dirs_removed"`
	SocketsRemoved  int64     `json:"sockets_removed"`
	ProcessesKilled int64     `json:"processes_killed"`
	ScopesKilled    int64     `json:"scopes_killed"`
	LastRunAt       time.Time `json:"last_run_at,omitempty"`
}

// Reconciler periodically reconciles desired live sandboxes (reported by Warm Pool)
// against actual host state (runtime directories, stale Unix sockets, stray bwrap/worker
// processes, and systemd user scopes), preventing resource leaks across crashes.
type Reconciler struct {
	cfg Config

	mu       sync.Mutex
	started  bool
	closed   bool
	stats    Stats
	bgCtx    context.Context
	bgCancel context.CancelFunc
	wg       sync.WaitGroup
}

// New constructs a Reconciler for RuntimeBaseDir.
func New(cfg Config) (*Reconciler, error) {
	if strings.TrimSpace(cfg.RuntimeBaseDir) == "" || !filepath.IsAbs(cfg.RuntimeBaseDir) {
		return nil, errors.New("reconciler: runtime_base_dir must be an absolute path")
	}
	if strings.HasPrefix(cfg.RuntimeBaseDir, "/mnt/") {
		return nil, errors.New("reconciler: runtime_base_dir must reside on native Linux FS")
	}
	if cfg.Interval <= 0 {
		cfg.Interval = 15 * time.Second
	}
	if cfg.MinOrphanAge < 0 {
		cfg.MinOrphanAge = 0
	}
	if cfg.ActiveIDs == nil {
		cfg.ActiveIDs = func() map[string]struct{} { return nil }
	}
	return &Reconciler{cfg: cfg}, nil
}

// Start runs an immediate startup crash-recovery pass, then reconciles periodically.
func (r *Reconciler) Start(ctx context.Context) Report {
	r.mu.Lock()
	if r.started || r.closed {
		r.mu.Unlock()
		return Report{}
	}
	r.started = true
	r.bgCtx, r.bgCancel = context.WithCancel(ctx)
	r.mu.Unlock()

	initial := r.ReconcileOnce(ctx, true)

	r.wg.Add(1)
	go r.loop()
	return initial
}

// Close stops the periodic reconciliation loop cleanly.
func (r *Reconciler) Close(ctx context.Context) error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	started := r.started
	if r.bgCancel != nil {
		r.bgCancel()
	}
	r.mu.Unlock()

	if !started {
		return nil
	}

	done := make(chan struct{})
	go func() {
		r.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Stats returns a thread-safe snapshot of cumulative reconciliation activity.
func (r *Reconciler) Stats() Stats {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stats
}

// ReconcileOnce executes one full desired-vs-actual sweep.
// When startupRecovery is true, orphan directories owned by previous crashed PIDs
// are cleaned immediately without waiting for MinOrphanAge.
func (r *Reconciler) ReconcileOnce(ctx context.Context, startupRecovery bool) Report {
	rep := Report{Timestamp: time.Now()}
	active := r.cfg.ActiveIDs()
	myPID := os.Getpid()

	// Phase 1: Sweep orphan directories, stale sockets, recorded PIDs and systemd scopes
	entries, err := os.ReadDir(r.cfg.RuntimeBaseDir)
	if err == nil {
		for _, de := range entries {
			if ctx.Err() != nil {
				break
			}
			name := de.Name()
			if _, isLive := active[name]; isLive {
				continue
			}

			fullPath := filepath.Join(r.cfg.RuntimeBaseDir, name)
			info, statErr := de.Info()
			if statErr != nil {
				continue
			}

			// Handle stray top-level socket files
			if !de.IsDir() {
				if strings.HasSuffix(name, ".sock") && os.Remove(fullPath) == nil {
					rep.SocketsRemoved++
				}
				continue
			}

			// Read meta.json if present
			var meta SandboxMeta
			hasMeta := false
			if raw, rerr := os.ReadFile(filepath.Join(fullPath, "meta.json")); rerr == nil {
				if json.Unmarshal(raw, &meta) == nil {
					hasMeta = true
				}
			}

			// Guard newly creating directories owned by our own live process
			if !startupRecovery && r.cfg.MinOrphanAge > 0 {
				ownedByUs := !hasMeta || meta.OwnerPID == myPID
				if ownedByUs && time.Since(info.ModTime()) < r.cfg.MinOrphanAge {
					continue
				}
			}

			// Re-check ActiveIDs right before destructive cleanup to eliminate TOCTOU
			if _, isLiveNow := r.cfg.ActiveIDs()[name]; isLiveNow {
				continue
			}

			if hasMeta {
				if meta.PID > 1 && meta.PID != myPID && isSandboxProcess(meta.PID, r.cfg.RuntimeBaseDir) {
					if killProcessGroup(meta.PID) {
						rep.ProcessesKilled++
					}
				}
				if strings.HasPrefix(meta.ScopeUnit, "aegis-") {
					kctx, cancel := context.WithTimeout(ctx, 2*time.Second)
					isolation.KillScope(kctx, meta.ScopeUnit)
					cancel()
					rep.ScopesKilled++
				}
			}

			// Count stale sockets inside directory before removing directory
			sockPath := filepath.Join(fullPath, "ipc", "worker.sock")
			if _, serr := os.Stat(sockPath); serr == nil {
				rep.SocketsRemoved++
			}

			if os.RemoveAll(fullPath) == nil {
				rep.DirsRemoved++
			}
		}
	}

	// Phase 2: Scan /proc for any stray bwrap/worker process referencing RuntimeBaseDir
	// whose sandbox directory is no longer in ActiveIDs (covers missing meta.json).
	rep.ProcessesKilled += r.sweepStrayProc(active, myPID)

	r.mu.Lock()
	r.stats.Runs++
	r.stats.DirsRemoved += int64(rep.DirsRemoved)
	r.stats.SocketsRemoved += int64(rep.SocketsRemoved)
	r.stats.ProcessesKilled += int64(rep.ProcessesKilled)
	r.stats.ScopesKilled += int64(rep.ScopesKilled)
	r.stats.LastRunAt = rep.Timestamp
	r.mu.Unlock()

	return rep
}

func (r *Reconciler) loop() {
	defer r.wg.Done()
	ticker := time.NewTicker(r.cfg.Interval)
	defer ticker.Stop()

	for {
		select {
		case <-r.bgCtx.Done():
			return
		case <-ticker.C:
			r.ReconcileOnce(r.bgCtx, false)
		}
	}
}

func (r *Reconciler) sweepStrayProc(active map[string]struct{}, myPID int) int {
	procEntries, err := os.ReadDir("/proc")
	if err != nil {
		return 0
	}
	prefix := filepath.Clean(r.cfg.RuntimeBaseDir) + "/"
	killed := 0

	for _, pe := range procEntries {
		if !pe.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(pe.Name())
		if err != nil || pid <= 1 || pid == myPID {
			continue
		}
		raw, err := os.ReadFile(filepath.Join("/proc", pe.Name(), "cmdline"))
		if err != nil || len(raw) == 0 {
			continue
		}
		cmdline := string(bytes.ReplaceAll(raw, []byte{0}, []byte{' '}))
		idx := strings.Index(cmdline, prefix)
		if idx < 0 {
			continue
		}
		// Extract sandbox ID right after RuntimeBaseDir/
		rest := cmdline[idx+len(prefix):]
		sbxID := rest
		if sep := strings.IndexAny(rest, "/ \t\n"); sep >= 0 {
			sbxID = rest[:sep]
		}
		if sbxID == "" {
			continue
		}
		if _, isLive := active[sbxID]; isLive {
			continue
		}
		if killProcessGroup(pid) {
			killed++
		}
	}
	return killed
}

func isSandboxProcess(pid int, runtimeBaseDir string) bool {
	raw, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "cmdline"))
	if err != nil || len(raw) == 0 {
		return false
	}
	cmdline := string(bytes.ReplaceAll(raw, []byte{0}, []byte{' '}))
	if strings.Contains(cmdline, runtimeBaseDir) {
		return true
	}
	for _, marker := range []string{"bwrap", "worker.py", "systemd-run", "prlimit"} {
		if strings.Contains(cmdline, marker) {
			return true
		}
	}
	return false
}

func killProcessGroup(pid int) bool {
	// Check alive first
	if err := syscall.Kill(pid, 0); err != nil {
		return false
	}
	_ = syscall.Kill(-pid, syscall.SIGKILL)
	_ = syscall.Kill(pid, syscall.SIGKILL)
	return true
}
