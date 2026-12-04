package scheduler

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xbin5190/aegis-sandbox/internal/pool"
	"github.com/xbin5190/aegis-sandbox/internal/provider"
)

var (
	ErrQueueFull       = errors.New("scheduler: task queue full (backpressure 429)")
	ErrSchedulerClosed = errors.New("scheduler: scheduler is closed")
	ErrSessionNotFound = errors.New("scheduler: session not found")
)

// Config controls bounded queue backpressure, worker concurrency, and lease reaping.
type Config struct {
	MaxConcurrentExecs int
	MaxQueueDepth      int
	DefaultExecTimeout time.Duration
	DefaultLeaseTTL    time.Duration
	LeaseSweepInterval time.Duration
}

// DefaultConfig returns production-safe backpressure and lease defaults.
func DefaultConfig() Config {
	return Config{
		MaxConcurrentExecs: 4,
		MaxQueueDepth:      32,
		DefaultExecTimeout: 15 * time.Second,
		DefaultLeaseTTL:    5 * time.Minute,
		LeaseSweepInterval: 1 * time.Second,
	}
}

func (c *Config) normalize() {
	if c.MaxConcurrentExecs <= 0 {
		c.MaxConcurrentExecs = 4
	}
	if c.MaxQueueDepth <= 0 {
		c.MaxQueueDepth = 32
	}
	if c.DefaultExecTimeout <= 0 {
		c.DefaultExecTimeout = 15 * time.Second
	}
	if c.DefaultLeaseTTL <= 0 {
		c.DefaultLeaseTTL = 5 * time.Minute
	}
	if c.LeaseSweepInterval <= 0 {
		c.LeaseSweepInterval = 1 * time.Second
	}
}

// SessionInfo describes an acquired or renewed sandbox session lease.
type SessionInfo struct {
	SessionID      string    `json:"session_id"`
	SandboxID      string    `json:"sandbox_id"`
	Provider       string    `json:"provider"`
	WarmHit        bool      `json:"warm_hit"`
	AcquireMS      int64     `json:"acquire_ms"`
	LeaseExpiresAt time.Time `json:"lease_expires_at"`
}

// ExecTask describes a code execution submitted through the Scheduler.
type ExecTask struct {
	SessionID  string
	AutoCreate bool // If true and session does not exist yet, acquire one from Warm Pool
	LeaseTTL   time.Duration
	Code       string
	Files      map[string][]byte
	Timeout    time.Duration
	OnEvent    func(event provider.StreamEvent)
}

// Stats exposes live backpressure, queue depth, and execution outcome counters.
type Stats struct {
	MaxConcurrentExecs        int   `json:"max_concurrent_execs"`
	MaxQueueDepth             int   `json:"max_queue_depth"`
	Queued                    int   `json:"queued"`
	InFlight                  int64 `json:"in_flight"`
	TotalSubmitted            int64 `json:"total_submitted"`
	TotalCompleted            int64 `json:"total_completed"`
	TotalRejectedBackpressure int64 `json:"total_rejected_backpressure"`
	TotalTimeouts             int64 `json:"total_timeouts"`
	TotalSecurityBlocks       int64 `json:"total_security_blocks"`
	TotalLeasesExpired        int64 `json:"total_leases_expired"`
}

type queuedItem struct {
	ctx    context.Context
	task   ExecTask
	result chan execOutcome
}

type execOutcome struct {
	res *provider.ExecResult
	err error
}

// Scheduler coordinates bounded-queue execution, backpressure (429), per-session
// serialization, lease heartbeat renewal, expiry sweeping, and fault self-healing.
type Scheduler struct {
	pool *pool.Pool
	cfg  Config

	taskCh chan *queuedItem

	mu          sync.Mutex
	started     bool
	closed      bool
	sessionLock map[string]*sync.Mutex

	bgCtx    context.Context
	bgCancel context.CancelFunc
	wg       sync.WaitGroup

	inFlight                  atomic.Int64
	totalSubmitted            atomic.Int64
	totalCompleted            atomic.Int64
	totalRejectedBackpressure atomic.Int64
	totalTimeouts             atomic.Int64
	totalSecurityBlocks       atomic.Int64
	totalLeasesExpired        atomic.Int64
}

// New creates a Scheduler backed by the given Warm Pool.
func New(p *pool.Pool, cfg Config) (*Scheduler, error) {
	if p == nil {
		return nil, errors.New("scheduler: pool is nil")
	}
	cfg.normalize()
	return &Scheduler{
		pool:        p,
		cfg:         cfg,
		taskCh:      make(chan *queuedItem, cfg.MaxQueueDepth),
		sessionLock: make(map[string]*sync.Mutex),
	}, nil
}

// Start launches bounded execution workers and the background lease reaper.
func (s *Scheduler) Start(ctx context.Context) {
	s.mu.Lock()
	if s.started || s.closed {
		s.mu.Unlock()
		return
	}
	s.started = true
	s.bgCtx, s.bgCancel = context.WithCancel(ctx)
	s.mu.Unlock()

	for i := 0; i < s.cfg.MaxConcurrentExecs; i++ {
		s.wg.Add(1)
		go s.execWorker()
	}

	s.wg.Add(1)
	go s.leaseReaperLoop()
}

// CreateOrGetSession leases a warm sandbox or renews an existing active session.
func (s *Scheduler) CreateOrGetSession(ctx context.Context, sessionID string, ttl time.Duration) (*SessionInfo, error) {
	if s.isClosed() {
		return nil, ErrSchedulerClosed
	}
	if ttl <= 0 {
		ttl = s.cfg.DefaultLeaseTTL
	}
	lease, err := s.pool.Acquire(ctx, sessionID, ttl)
	if err != nil {
		return nil, err
	}
	return &SessionInfo{
		SessionID:      lease.SessionID,
		SandboxID:      lease.SandboxID,
		Provider:       lease.Instance.ProviderName(),
		WarmHit:        lease.WarmHit,
		AcquireMS:      lease.AcquireMS,
		LeaseExpiresAt: lease.LeaseExpiresAt,
	}, nil
}

// Heartbeat extends the lease TTL of an active session.
func (s *Scheduler) Heartbeat(sessionID string, ttl time.Duration) (time.Time, error) {
	if s.isClosed() {
		return time.Time{}, ErrSchedulerClosed
	}
	if ttl <= 0 {
		ttl = s.cfg.DefaultLeaseTTL
	}
	exp, err := s.pool.Renew(sessionID, ttl)
	if errors.Is(err, pool.ErrSessionNotFound) {
		return time.Time{}, ErrSessionNotFound
	}
	return exp, err
}

// ReleaseSession releases a session's sandbox to Dirty->Recycled and cleans up its session lock.
func (s *Scheduler) ReleaseSession(sessionID string, reason string) error {
	err := s.pool.Release(sessionID, reason)
	s.deleteSessionLock(sessionID)
	if errors.Is(err, pool.ErrSessionNotFound) {
		return ErrSessionNotFound
	}
	return err
}

// Execute enqueues an execution task with immediate backpressure (ErrQueueFull) if saturated.
func (s *Scheduler) Execute(ctx context.Context, task ExecTask) (*provider.ExecResult, error) {
	if s.isClosed() {
		return nil, ErrSchedulerClosed
	}
	if task.Timeout <= 0 {
		task.Timeout = s.cfg.DefaultExecTimeout
	}
	if task.LeaseTTL <= 0 {
		task.LeaseTTL = s.cfg.DefaultLeaseTTL
	}

	item := &queuedItem{
		ctx:    ctx,
		task:   task,
		result: make(chan execOutcome, 1),
	}

	// Non-blocking enqueue enforces strict bounded-queue backpressure
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, ErrSchedulerClosed
	}
	select {
	case s.taskCh <- item:
		s.totalSubmitted.Add(1)
		s.mu.Unlock()
	default:
		s.totalRejectedBackpressure.Add(1)
		s.mu.Unlock()
		return nil, ErrQueueFull
	}

	select {
	case out := <-item.result:
		return out.res, out.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Stats returns a thread-safe snapshot of scheduler counters.
func (s *Scheduler) Stats() Stats {
	return Stats{
		MaxConcurrentExecs:        s.cfg.MaxConcurrentExecs,
		MaxQueueDepth:             s.cfg.MaxQueueDepth,
		Queued:                    len(s.taskCh),
		InFlight:                  s.inFlight.Load(),
		TotalSubmitted:            s.totalSubmitted.Load(),
		TotalCompleted:            s.totalCompleted.Load(),
		TotalRejectedBackpressure: s.totalRejectedBackpressure.Load(),
		TotalTimeouts:             s.totalTimeouts.Load(),
		TotalSecurityBlocks:       s.totalSecurityBlocks.Load(),
		TotalLeasesExpired:        s.totalLeasesExpired.Load(),
	}
}

// Close stops accepting new tasks, drains workers cleanly, and exits the lease reaper.
func (s *Scheduler) Close(ctx context.Context) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	started := s.started
	if s.bgCancel != nil {
		s.bgCancel()
	}
	s.mu.Unlock()

	if !started {
		return nil
	}

	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Scheduler) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

func (s *Scheduler) getSessionLock(sessionID string) *sync.Mutex {
	s.mu.Lock()
	defer s.mu.Unlock()
	mu, ok := s.sessionLock[sessionID]
	if !ok {
		mu = &sync.Mutex{}
		s.sessionLock[sessionID] = mu
	}
	return mu
}

func (s *Scheduler) deleteSessionLock(sessionID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessionLock, sessionID)
}

func (s *Scheduler) execWorker() {
	defer s.wg.Done()
	for {
		select {
		case <-s.bgCtx.Done():
			return
		case item := <-s.taskCh:
			if item.ctx.Err() != nil {
				item.result <- execOutcome{err: item.ctx.Err()}
				continue
			}
			s.inFlight.Add(1)
			res, err := s.runItem(item.ctx, item.task)
			s.inFlight.Add(-1)
			s.totalCompleted.Add(1)
			item.result <- execOutcome{res: res, err: err}
		}
	}
}

func (s *Scheduler) runItem(ctx context.Context, task ExecTask) (*provider.ExecResult, error) {
	var lease *pool.Lease
	var acquireMS int64

	if task.SessionID != "" {
		if existing, ok := s.pool.Get(task.SessionID); ok {
			lease = existing
		}
	}
	if lease == nil {
		if !task.AutoCreate && task.SessionID != "" {
			return nil, fmt.Errorf("%w: %s", ErrSessionNotFound, task.SessionID)
		}
		acquired, err := s.pool.Acquire(ctx, task.SessionID, task.LeaseTTL)
		if err != nil {
			return nil, err
		}
		lease = acquired
		acquireMS = acquired.AcquireMS
	}

	// Serialize executions targeting the same stateful session
	sessMu := s.getSessionLock(lease.SessionID)
	sessMu.Lock()
	defer sessMu.Unlock()

	// Renew lease before executing so long code isn't prematurely reaped
	_, _ = s.pool.Renew(lease.SessionID, task.LeaseTTL+task.Timeout)

	res, err := lease.Instance.Exec(ctx, provider.ExecRequest{
		Code:    task.Code,
		Files:   task.Files,
		Timeout: task.Timeout,
		OnEvent: task.OnEvent,
	})
	if res != nil {
		res.SessionID = lease.SessionID
		res.Metrics.AcquireMS = acquireMS
	}

	if err != nil {
		if errors.Is(err, provider.ErrTimeout) {
			s.totalTimeouts.Add(1)
			s.totalSecurityBlocks.Add(1)
			// Sandbox was SIGKILLed; recycle & let Warm Pool self-heal
			_ = s.pool.Release(lease.SessionID, "execution_timeout_killed")
			s.deleteSessionLock(lease.SessionID)
			return res, err
		}
		if errors.Is(err, provider.ErrSecurityBlocked) {
			s.totalSecurityBlocks.Add(1)
			_ = s.pool.Release(lease.SessionID, "security_blocked")
			s.deleteSessionLock(lease.SessionID)
			return res, err
		}
		if errors.Is(err, provider.ErrWorkerBroken) {
			_ = s.pool.Release(lease.SessionID, "worker_broken")
			s.deleteSessionLock(lease.SessionID)
			return res, err
		}
		return res, err
	}

	// Refresh lease after successful execution
	_, _ = s.pool.Renew(lease.SessionID, task.LeaseTTL)
	return res, nil
}

func (s *Scheduler) leaseReaperLoop() {
	defer s.wg.Done()
	ticker := time.NewTicker(s.cfg.LeaseSweepInterval)
	defer ticker.Stop()

	for {
		select {
		case <-s.bgCtx.Done():
			return
		case now := <-ticker.C:
			expired := s.pool.ExpireLeases(now)
			if len(expired) > 0 {
				s.totalLeasesExpired.Add(int64(len(expired)))
				for _, sid := range expired {
					s.deleteSessionLock(sid)
				}
			}
		}
	}
}
