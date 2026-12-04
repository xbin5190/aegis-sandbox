package pool

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xbin5190/aegis-sandbox/internal/provider"
)

type entry struct {
	id             string
	state          State
	inst           provider.SandboxInstance
	createdAt      time.Time
	sessionID      string
	leasedAt       time.Time
	leaseExpiresAt time.Time
	dirtyReason    string
}

// Pool manages a pre-warmed fleet of isolated sandboxes with asynchronous
// low/high watermark replenishment and dirty sandbox recycling.
type Pool struct {
	prov provider.SandboxProvider
	cfg  Config

	mu              sync.Mutex
	started         bool
	closed          bool
	warming         int
	warmingIDs      map[string]struct{}
	idle            []*entry
	leased          map[string]*entry // sessionID -> entry
	dirtyQueue      []*entry
	dirtyInFlight   int
	pendingDemand   int
	recycledTotal   int64
	warmHits        int64
	coldMisses      int64
	totalAcquired   int64
	totalReleased   int64
	totalCreateErrs int64

	notifyCh      chan struct{}
	replenishCh   chan struct{}
	dirtySignalCh chan struct{}
	warmSem       chan struct{}

	bgCtx    context.Context
	bgCancel context.CancelFunc

	loopWG    sync.WaitGroup
	warmWG    sync.WaitGroup
	recycleWG sync.WaitGroup

	idSeq atomic.Uint64
}

// New constructs a Warm Pool. Call Start(ctx) to begin background warming and recycling.
func New(prov provider.SandboxProvider, cfg Config) (*Pool, error) {
	if prov == nil {
		return nil, fmt.Errorf("%w: provider is nil", ErrInvalidConfig)
	}
	if err := cfg.normalizeAndValidate(); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cfg.RuntimeBaseDir, 0o750); err != nil {
		return nil, fmt.Errorf("pool: mkdir runtime base dir: %w", err)
	}
	return &Pool{
		prov:          prov,
		cfg:           cfg,
		warmingIDs:    make(map[string]struct{}),
		leased:        make(map[string]*entry),
		notifyCh:      make(chan struct{}),
		replenishCh:   make(chan struct{}, 1),
		dirtySignalCh: make(chan struct{}, 1),
		warmSem:       make(chan struct{}, cfg.MaxWarmConcurrency),
	}, nil
}

// Start launches the asynchronous replenisher, idle trimmer, and recycler workers.
func (p *Pool) Start(ctx context.Context) {
	p.mu.Lock()
	if p.started || p.closed {
		p.mu.Unlock()
		return
	}
	p.started = true
	p.bgCtx, p.bgCancel = context.WithCancel(ctx)
	p.mu.Unlock()

	for i := 0; i < p.cfg.RecycleWorkers; i++ {
		p.recycleWG.Add(1)
		go p.recycleWorker()
	}

	p.loopWG.Add(1)
	go p.replenishLoop()

	p.signalReplenish()
}

// WaitReady blocks until at least minIdle sandboxes are Idle or ctx is canceled.
func (p *Pool) WaitReady(ctx context.Context, minIdle int) error {
	if minIdle <= 0 {
		return nil
	}
	for {
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return ErrPoolClosed
		}
		if len(p.idle) >= minIdle {
			p.mu.Unlock()
			return nil
		}
		ch := p.notifyCh
		p.mu.Unlock()

		p.signalReplenish()

		select {
		case <-ch:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// Acquire leases an idle sandbox from the Warm Pool (fast path <30ms).
// If sessionID already holds an active lease, it is returned idempotently.
func (p *Pool) Acquire(ctx context.Context, sessionID string, ttl time.Duration) (*Lease, error) {
	t0 := time.Now()
	if ttl <= 0 {
		ttl = p.cfg.DefaultLeaseTTL
	}
	if sessionID == "" {
		sessionID = fmt.Sprintf("sess-%d", p.idSeq.Add(1))
	}

	var waited bool
	var demandTracked bool
	defer func() {
		if demandTracked {
			p.mu.Lock()
			p.pendingDemand--
			p.mu.Unlock()
		}
	}()

	for {
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return nil, ErrPoolClosed
		}

		// Idempotent re-acquire for an already-leased active session
		if existing, ok := p.leased[sessionID]; ok {
			now := time.Now()
			if now.Before(existing.leaseExpiresAt) {
				existing.leaseExpiresAt = now.Add(ttl)
				lease := &Lease{
					SessionID:      sessionID,
					SandboxID:      existing.id,
					Instance:       existing.inst,
					WarmHit:        true,
					AcquireMS:      time.Since(t0).Milliseconds(),
					LeasedAt:       existing.leasedAt,
					LeaseExpiresAt: existing.leaseExpiresAt,
				}
				p.mu.Unlock()
				return lease, nil
			}
			// Expired lease: recycle and allocate fresh
			delete(p.leased, sessionID)
			p.enqueueDirtyLocked(existing, "lease_expired")
		}

		// Fast path: pop a warm idle instance
		if len(p.idle) > 0 {
			ent := p.idle[0]
			p.idle[0] = nil
			p.idle = p.idle[1:]

			p.mustTransitionLocked(ent, StateLeased)
			now := time.Now()
			ent.sessionID = sessionID
			ent.leasedAt = now
			ent.leaseExpiresAt = now.Add(ttl)
			p.leased[sessionID] = ent

			p.totalAcquired++
			warmHit := !waited
			if warmHit {
				p.warmHits++
			} else {
				p.coldMisses++
			}
			needRefill := len(p.idle)+p.warming < p.cfg.MinIdle

			lease := &Lease{
				SessionID:      sessionID,
				SandboxID:      ent.id,
				Instance:       ent.inst,
				WarmHit:        warmHit,
				AcquireMS:      time.Since(t0).Milliseconds(),
				LeasedAt:       ent.leasedAt,
				LeaseExpiresAt: ent.leaseExpiresAt,
			}
			p.mu.Unlock()

			if needRefill {
				p.signalReplenish()
			}
			return lease, nil
		}

		// Pool currently empty: register demand & wait for replenishment or recycled slot
		waited = true
		if !demandTracked {
			p.pendingDemand++
			demandTracked = true
		}
		atCap := p.activeCountLocked() >= p.cfg.MaxTotal
		ch := p.notifyCh
		p.mu.Unlock()

		p.signalReplenish()

		select {
		case <-ch:
		case <-ctx.Done():
			if atCap {
				return nil, fmt.Errorf("%w: %v", ErrPoolExhausted, ctx.Err())
			}
			return nil, ctx.Err()
		}
	}
}

// Get returns the active Lease for sessionID if present and not expired.
func (p *Pool) Get(sessionID string) (*Lease, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	ent, ok := p.leased[sessionID]
	if !ok {
		return nil, false
	}
	return &Lease{
		SessionID:      sessionID,
		SandboxID:      ent.id,
		Instance:       ent.inst,
		WarmHit:        true,
		LeasedAt:       ent.leasedAt,
		LeaseExpiresAt: ent.leaseExpiresAt,
	}, true
}

// Renew extends the lease expiration timestamp for an active session.
func (p *Pool) Renew(sessionID string, ttl time.Duration) (time.Time, error) {
	if ttl <= 0 {
		ttl = p.cfg.DefaultLeaseTTL
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return time.Time{}, ErrPoolClosed
	}
	ent, ok := p.leased[sessionID]
	if !ok {
		return time.Time{}, ErrSessionNotFound
	}
	ent.leaseExpiresAt = time.Now().Add(ttl)
	return ent.leaseExpiresAt, nil
}

// Release transitions a leased sandbox to Dirty and schedules asynchronous recycling.
func (p *Pool) Release(sessionID string, reason string) error {
	p.mu.Lock()
	ent, ok := p.leased[sessionID]
	if !ok {
		p.mu.Unlock()
		return ErrSessionNotFound
	}
	delete(p.leased, sessionID)
	p.totalReleased++
	p.enqueueDirtyLocked(ent, reason)
	p.broadcastLocked()
	p.mu.Unlock()

	p.signalReplenish()
	return nil
}

// ExpireLeases sweeps leased sessions past their lease deadline and schedules recycling.
func (p *Pool) ExpireLeases(now time.Time) []string {
	var expired []string
	p.mu.Lock()
	for sid, ent := range p.leased {
		if !now.Before(ent.leaseExpiresAt) {
			delete(p.leased, sid)
			p.totalReleased++
			p.enqueueDirtyLocked(ent, "lease_expired")
			expired = append(expired, sid)
		}
	}
	if len(expired) > 0 {
		p.broadcastLocked()
	}
	p.mu.Unlock()

	if len(expired) > 0 {
		p.signalReplenish()
	}
	return expired
}

// Stats returns a thread-safe snapshot of Warm Pool state and metrics.
func (p *Pool) Stats() Stats {
	p.mu.Lock()
	defer p.mu.Unlock()
	return Stats{
		Warming:           p.warming,
		Idle:              len(p.idle),
		Leased:            len(p.leased),
		Dirty:             len(p.dirtyQueue) + p.dirtyInFlight,
		RecycledTotal:     p.recycledTotal,
		WarmHits:          p.warmHits,
		ColdMisses:        p.coldMisses,
		TotalAcquired:     p.totalAcquired,
		TotalReleased:     p.totalReleased,
		TotalCreateErrors: p.totalCreateErrs,
		LowWatermark:      p.cfg.MinIdle,
		HighWatermark:     p.cfg.TargetIdle,
		MaxTotal:          p.cfg.MaxTotal,
	}
}

// ActiveSandboxIDs returns all sandbox IDs currently managed by the Pool
// (Warming, Idle, Leased, or pending Dirty recycle) so the Reconciler never sweeps live sandboxes.
func (p *Pool) ActiveSandboxIDs() map[string]struct{} {
	p.mu.Lock()
	defer p.mu.Unlock()
	ids := make(map[string]struct{}, len(p.warmingIDs)+len(p.idle)+len(p.leased)+len(p.dirtyQueue))
	for id := range p.warmingIDs {
		ids[id] = struct{}{}
	}
	for _, ent := range p.idle {
		ids[ent.id] = struct{}{}
	}
	for _, ent := range p.leased {
		ids[ent.id] = struct{}{}
	}
	for _, ent := range p.dirtyQueue {
		ids[ent.id] = struct{}{}
	}
	return ids
}

// Close shuts down background loops and recycles all Idle, Leased, Warming, and Dirty sandboxes.
func (p *Pool) Close(ctx context.Context) error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	if p.bgCancel != nil {
		p.bgCancel()
	}

	// Move all Idle and Leased entries into Dirty for cleanup
	for _, ent := range p.idle {
		p.enqueueDirtyLocked(ent, "pool_closed")
	}
	p.idle = nil
	for sid, ent := range p.leased {
		delete(p.leased, sid)
		p.enqueueDirtyLocked(ent, "pool_closed")
	}
	p.broadcastLocked()
	started := p.started
	p.mu.Unlock()

	if !started {
		// Pool was never started; close any queued entries directly
		p.drainDirtySync(ctx)
		return nil
	}

	p.signalReplenish()
	p.signalDirty()

	done := make(chan struct{})
	go func() {
		p.loopWG.Wait()
		p.warmWG.Wait()
		// Signal recyclers once all warming goroutines are done
		p.signalDirty()
		p.recycleWG.Wait()
		close(done)
	}()

	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (p *Pool) activeCountLocked() int {
	return p.warming + len(p.idle) + len(p.leased)
}

func (p *Pool) mustTransitionLocked(ent *entry, next State) {
	if !CanTransition(ent.state, next) {
		panic(fmt.Sprintf("pool: illegal state transition %s -> %s for %s", ent.state, next, ent.id))
	}
	ent.state = next
}

func (p *Pool) broadcastLocked() {
	close(p.notifyCh)
	p.notifyCh = make(chan struct{})
}

func (p *Pool) enqueueDirtyLocked(ent *entry, reason string) {
	if ent.state != StateDirty {
		p.mustTransitionLocked(ent, StateDirty)
	}
	ent.dirtyReason = reason
	p.dirtyQueue = append(p.dirtyQueue, ent)
	select {
	case p.dirtySignalCh <- struct{}{}:
	default:
	}
}

func (p *Pool) signalReplenish() {
	select {
	case p.replenishCh <- struct{}{}:
	default:
	}
}

func (p *Pool) signalDirty() {
	select {
	case p.dirtySignalCh <- struct{}{}:
	default:
	}
}

func (p *Pool) replenishLoop() {
	defer p.loopWG.Done()
	ticker := time.NewTicker(p.cfg.IdleTrimInterval)
	defer ticker.Stop()

	for {
		p.maybeScheduleWarming()

		select {
		case <-p.bgCtx.Done():
			return
		case <-p.replenishCh:
		case <-ticker.C:
			p.trimExcessIdle()
		}
	}
}

func (p *Pool) maybeScheduleWarming() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}

	available := len(p.idle) + p.warming
	// Replenish when below low watermark OR when callers are actively waiting on an empty pool
	desired := 0
	if available < p.cfg.MinIdle {
		desired = p.cfg.TargetIdle - available
	}
	if p.pendingDemand > available {
		demandNeed := p.pendingDemand - available
		if demandNeed > desired {
			desired = demandNeed
		}
	}

	headroom := p.cfg.MaxTotal - p.activeCountLocked()
	if desired > headroom {
		desired = headroom
	}
	if desired <= 0 {
		p.mu.Unlock()
		return
	}

	// Reserve warming slots before releasing lock so MaxTotal is never exceeded
	p.warming += desired
	p.warmWG.Add(desired)
	p.mu.Unlock()

	for i := 0; i < desired; i++ {
		go p.warmOne()
	}
}

func (p *Pool) warmOne() {
	defer p.warmWG.Done()

	// Respect bounded warming concurrency semaphore
	select {
	case p.warmSem <- struct{}{}:
		defer func() { <-p.warmSem }()
	case <-p.bgCtx.Done():
		p.mu.Lock()
		p.warming--
		p.broadcastLocked()
		p.mu.Unlock()
		p.signalDirty()
		return
	}

	id := fmt.Sprintf("sbx-%d", p.idSeq.Add(1))
	runtimeDir := filepath.Join(p.cfg.RuntimeBaseDir, id)
	cfg := p.cfg.BaseConfig(id, runtimeDir)
	ent := &entry{
		id:        id,
		state:     StateWarming,
		createdAt: time.Now(),
	}
	p.mu.Lock()
	p.warmingIDs[id] = struct{}{}
	p.mu.Unlock()

	inst, err := p.prov.Create(p.bgCtx, cfg)
	if err != nil {
		p.mu.Lock()
		delete(p.warmingIDs, id)
		p.warming--
		p.mustTransitionLocked(ent, StateRecycled)
		p.totalCreateErrs++
		p.broadcastLocked()
		p.mu.Unlock()
		p.signalDirty()
		return
	}

	ent.inst = inst

	p.mu.Lock()
	delete(p.warmingIDs, id)
	p.warming--
	if p.closed {
		// Pool closed while creating: immediately recycle
		p.mustTransitionLocked(ent, StateRecycled)
		p.recycledTotal++
		p.broadcastLocked()
		p.mu.Unlock()

		closeCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = inst.Close(closeCtx)
		cancel()
		p.signalDirty()
		return
	}

	p.mustTransitionLocked(ent, StateIdle)
	p.idle = append(p.idle, ent)
	p.broadcastLocked()
	p.mu.Unlock()
}

func (p *Pool) trimExcessIdle() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	for len(p.idle) > p.cfg.TargetIdle {
		last := len(p.idle) - 1
		ent := p.idle[last]
		p.idle[last] = nil
		p.idle = p.idle[:last]
		p.enqueueDirtyLocked(ent, "idle_trim")
	}
	p.mu.Unlock()
}

func (p *Pool) recycleWorker() {
	defer p.recycleWG.Done()
	for {
		p.mu.Lock()
		if len(p.dirtyQueue) > 0 {
			ent := p.dirtyQueue[0]
			p.dirtyQueue[0] = nil
			p.dirtyQueue = p.dirtyQueue[1:]
			p.dirtyInFlight++
			p.mu.Unlock()

			if ent.inst != nil {
				closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				_ = ent.inst.Close(closeCtx)
				cancel()
			}

			p.mu.Lock()
			p.dirtyInFlight--
			p.mustTransitionLocked(ent, StateRecycled)
			p.recycledTotal++
			p.broadcastLocked()
			p.mu.Unlock()
			continue
		}
		if p.closed && p.warming == 0 {
			p.mu.Unlock()
			return
		}
		p.mu.Unlock()

		select {
		case <-p.dirtySignalCh:
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func (p *Pool) drainDirtySync(ctx context.Context) {
	for {
		p.mu.Lock()
		if len(p.dirtyQueue) == 0 {
			p.mu.Unlock()
			return
		}
		ent := p.dirtyQueue[0]
		p.dirtyQueue[0] = nil
		p.dirtyQueue = p.dirtyQueue[1:]
		p.mu.Unlock()

		if ent.inst != nil {
			_ = ent.inst.Close(ctx)
		}
		p.mu.Lock()
		p.mustTransitionLocked(ent, StateRecycled)
		p.recycledTotal++
		p.mu.Unlock()
	}
}
