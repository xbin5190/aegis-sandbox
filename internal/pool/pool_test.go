package pool_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xbin5190/aegis-sandbox/internal/pool"
	"github.com/xbin5190/aegis-sandbox/internal/provider"
)

type mockInstance struct {
	id         string
	runtimeDir string
	closed     atomic.Bool
	closeCount atomic.Int32
}

func (m *mockInstance) ID() string                                              { return m.id }
func (m *mockInstance) ProviderName() string                                    { return "mock" }
func (m *mockInstance) RuntimeDir() string                                      { return m.runtimeDir }
func (m *mockInstance) PID() int                                                { return 0 }
func (m *mockInstance) Ping(ctx context.Context) error                          { return nil }
func (m *mockInstance) Upload(ctx context.Context, _ map[string][]byte) error   { return nil }
func (m *mockInstance) Reset(ctx context.Context) error                         { return nil }
func (m *mockInstance) Exec(ctx context.Context, req provider.ExecRequest) (*provider.ExecResult, error) {
	return &provider.ExecResult{OK: true, SessionID: m.id, Stdout: req.Code}, nil
}
func (m *mockInstance) Close(ctx context.Context) error {
	m.closed.Store(true)
	m.closeCount.Add(1)
	return nil
}

type mockProvider struct {
	createDelay time.Duration
	created     atomic.Int64
	active      atomic.Int64
	maxActive   atomic.Int64
}

func (m *mockProvider) Name() string { return "mock" }
func (m *mockProvider) Capabilities() provider.ProviderCapabilities {
	return provider.ProviderCapabilities{StatefulWorker: true}
}
func (m *mockProvider) Create(ctx context.Context, cfg provider.SandboxConfig) (provider.SandboxInstance, error) {
	if m.createDelay > 0 {
		select {
		case <-time.After(m.createDelay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	m.created.Add(1)
	cur := m.active.Add(1)
	for {
		old := m.maxActive.Load()
		if cur <= old || m.maxActive.CompareAndSwap(old, cur) {
			break
		}
	}
	return &trackedMockInstance{
		mockInstance: &mockInstance{id: cfg.SandboxID, runtimeDir: cfg.RuntimeDir},
		active:       &m.active,
	}, nil
}

type trackedMockInstance struct {
	*mockInstance
	active *atomic.Int64
}

func (t *trackedMockInstance) Close(ctx context.Context) error {
	if t.mockInstance.closed.CompareAndSwap(false, true) {
		t.active.Add(-1)
	}
	t.mockInstance.closeCount.Add(1)
	return nil
}

func TestStateMachineTransitions(t *testing.T) {
	valid := [][2]pool.State{
		{pool.StateWarming, pool.StateIdle},
		{pool.StateWarming, pool.StateRecycled},
		{pool.StateIdle, pool.StateLeased},
		{pool.StateIdle, pool.StateDirty},
		{pool.StateLeased, pool.StateDirty},
		{pool.StateDirty, pool.StateRecycled},
	}
	for _, pair := range valid {
		if !pool.CanTransition(pair[0], pair[1]) {
			t.Fatalf("expected %s -> %s to be valid", pair[0], pair[1])
		}
	}
	invalid := [][2]pool.State{
		{pool.StateWarming, pool.StateLeased},
		{pool.StateLeased, pool.StateIdle},
		{pool.StateDirty, pool.StateIdle},
		{pool.StateRecycled, pool.StateIdle},
		{pool.StateIdle, pool.StateRecycled},
	}
	for _, pair := range invalid {
		if pool.CanTransition(pair[0], pair[1]) {
			t.Fatalf("expected %s -> %s to be invalid", pair[0], pair[1])
		}
	}
}

func TestWarmPoolWatermarksAndHighConcurrencyRace(t *testing.T) {
	baseDir, err := os.MkdirTemp("/tmp", "aegis-pool-race-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	defer os.RemoveAll(baseDir)

	mp := &mockProvider{createDelay: 5 * time.Millisecond}
	cfg := pool.DefaultConfig()
	cfg.RuntimeBaseDir = baseDir
	cfg.MinIdle = 3
	cfg.TargetIdle = 5
	cfg.MaxTotal = 10
	cfg.MaxWarmConcurrency = 4
	cfg.RecycleWorkers = 3

	p, err := pool.New(mp, cfg)
	if err != nil {
		t.Fatalf("pool.New: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	p.Start(ctx)

	if err := p.WaitReady(ctx, cfg.MinIdle); err != nil {
		t.Fatalf("WaitReady: %v", err)
	}

	// Hammer the pool with 50 concurrent goroutines under -race
	const workers = 50
	var wg sync.WaitGroup
	errCh := make(chan error, workers)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			sid := fmt.Sprintf("sess-race-%d", idx)
			lease, err := p.Acquire(ctx, sid, 2*time.Second)
			if err != nil {
				errCh <- fmt.Errorf("worker %d Acquire: %w", idx, err)
				return
			}
			// Idempotent re-acquire must return the same sandbox
			lease2, err := p.Acquire(ctx, sid, 2*time.Second)
			if err != nil || lease2.SandboxID != lease.SandboxID {
				errCh <- fmt.Errorf("worker %d idempotent Acquire mismatch: %v", idx, err)
				return
			}
			if _, err := p.Renew(sid, 3*time.Second); err != nil {
				errCh <- fmt.Errorf("worker %d Renew: %w", idx, err)
				return
			}
			_ = p.Stats()
			time.Sleep(2 * time.Millisecond)
			if err := p.Release(sid, "done"); err != nil {
				errCh <- fmt.Errorf("worker %d Release: %w", idx, err)
				return
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	// Pool should replenish back up to at least MinIdle
	if err := p.WaitReady(ctx, cfg.MinIdle); err != nil {
		t.Fatalf("post-burst WaitReady: %v", err)
	}
	st := p.Stats()
	t.Logf("Post-race stats: %+v maxActive=%d", st, mp.maxActive.Load())
	if st.TotalAcquired < workers {
		t.Fatalf("expected >=%d acquisitions, got %d", workers, st.TotalAcquired)
	}

	// Close must recycle every single created sandbox (0 leaked instances)
	if err := p.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if active := mp.active.Load(); active != 0 {
		t.Fatalf("expected 0 active instances after Close, got %d", active)
	}
}

func TestWarmPoolExhaustedBackpressureAndLeaseExpiry(t *testing.T) {
	baseDir, err := os.MkdirTemp("/tmp", "aegis-pool-cap-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	defer os.RemoveAll(baseDir)

	mp := &mockProvider{createDelay: 2 * time.Millisecond}
	cfg := pool.DefaultConfig()
	cfg.RuntimeBaseDir = baseDir
	cfg.MinIdle = 1
	cfg.TargetIdle = 2
	cfg.MaxTotal = 2

	p, err := pool.New(mp, cfg)
	if err != nil {
		t.Fatalf("pool.New: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	p.Start(ctx)
	defer p.Close(context.Background())

	if err := p.WaitReady(ctx, 2); err != nil {
		t.Fatalf("WaitReady: %v", err)
	}

	// Lease both slots with short TTL
	if _, err := p.Acquire(ctx, "s1", 80*time.Millisecond); err != nil {
		t.Fatalf("Acquire s1: %v", err)
	}
	if _, err := p.Acquire(ctx, "s2", 80*time.Millisecond); err != nil {
		t.Fatalf("Acquire s2: %v", err)
	}

	// Third acquire must hit MaxTotal backpressure
	shortCtx, shortCancel := context.WithTimeout(ctx, 40*time.Millisecond)
	defer shortCancel()
	if _, err := p.Acquire(shortCtx, "s3", time.Second); !errors.Is(err, pool.ErrPoolExhausted) {
		t.Fatalf("expected ErrPoolExhausted, got %v", err)
	}

	// Expire leases -> slots recycled -> s3 succeeds
	time.Sleep(100 * time.Millisecond)
	expired := p.ExpireLeases(time.Now())
	if len(expired) != 2 {
		t.Fatalf("expected 2 expired leases, got %v", expired)
	}
	lease3, err := p.Acquire(ctx, "s3", time.Second)
	if err != nil || lease3 == nil {
		t.Fatalf("Acquire s3 after expiry failed: %v", err)
	}
}

func TestWarmPoolRealBwrapWarmHitUnder30ms(t *testing.T) {
	bp := provider.NewBwrapProvider()
	if !bp.Capabilities().Namespaces {
		t.Skip("bwrap unavailable")
	}

	baseDir, err := os.MkdirTemp("/tmp", "aegis-pool-bwrap-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	defer os.RemoveAll(baseDir)

	cfg := pool.DefaultConfig()
	cfg.RuntimeBaseDir = filepath.Join(baseDir, "pool")
	cfg.MinIdle = 2
	cfg.TargetIdle = 2
	cfg.MaxTotal = 4
	cfg.MaxWarmConcurrency = 2

	p, err := pool.New(bp, cfg)
	if err != nil {
		t.Fatalf("pool.New: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	p.Start(ctx)
	defer p.Close(context.Background())

	if err := p.WaitReady(ctx, 2); err != nil {
		t.Fatalf("WaitReady(2): %v", err)
	}

	// Acquire from Warm Pool: must be a WarmHit with AcquireMS < 30ms!
	lease, err := p.Acquire(ctx, "bwrap-warm-1", 30*time.Second)
	if err != nil {
		t.Fatalf("Acquire: %v", err)
	}
	t.Logf("Real Bwrap Warm Pool Acquire: sandbox=%s warm_hit=%v acquire_ms=%d",
		lease.SandboxID, lease.WarmHit, lease.AcquireMS)
	if !lease.WarmHit {
		t.Fatalf("expected WarmHit=true")
	}
	if lease.AcquireMS >= 30 {
		t.Fatalf("expected Warm Pool acquire_ms < 30ms, got %dms", lease.AcquireMS)
	}

	// Execute real Python code inside the leased sandbox
	res, err := lease.Instance.Exec(ctx, provider.ExecRequest{
		Code:    `print("warm_pool_ok", 6 * 7)`,
		Timeout: 5 * time.Second,
	})
	if err != nil || !res.OK || strings.TrimSpace(res.Stdout) != "warm_pool_ok 42" {
		t.Fatalf("Exec on leased bwrap sandbox failed: res=%+v err=%v", res, err)
	}

	// Release triggers async recycle + auto replenishment back to Idle == 2
	if err := p.Release(lease.SessionID, "test_done"); err != nil {
		t.Fatalf("Release: %v", err)
	}
	if err := p.WaitReady(ctx, 2); err != nil {
		t.Fatalf("WaitReady after release: %v", err)
	}

	st := p.Stats()
	t.Logf("Real Bwrap Pool Stats before Close: %+v", st)
	if st.Idle < 2 || st.WarmHits < 1 {
		t.Fatalf("unexpected pool stats: %+v", st)
	}

	if err := p.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
}
