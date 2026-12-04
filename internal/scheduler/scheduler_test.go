package scheduler_test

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
	"github.com/xbin5190/aegis-sandbox/internal/scheduler"
)

type slowMockInstance struct {
	id        string
	execDelay time.Duration
	inExec    atomic.Int32
	maxInExec atomic.Int32
}

func (m *slowMockInstance) ID() string                                            { return m.id }
func (m *slowMockInstance) ProviderName() string                                  { return "mock" }
func (m *slowMockInstance) RuntimeDir() string                                    { return "/tmp/mock" }
func (m *slowMockInstance) PID() int                                              { return 0 }
func (m *slowMockInstance) Ping(ctx context.Context) error                        { return nil }
func (m *slowMockInstance) Upload(ctx context.Context, _ map[string][]byte) error { return nil }
func (m *slowMockInstance) Reset(ctx context.Context) error                       { return nil }
func (m *slowMockInstance) Close(ctx context.Context) error                       { return nil }
func (m *slowMockInstance) Exec(ctx context.Context, req provider.ExecRequest) (*provider.ExecResult, error) {
	cur := m.inExec.Add(1)
	for {
		old := m.maxInExec.Load()
		if cur <= old || m.maxInExec.CompareAndSwap(old, cur) {
			break
		}
	}
	defer m.inExec.Add(-1)

	select {
	case <-time.After(m.execDelay):
		return &provider.ExecResult{OK: true, Stdout: req.Code}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

type slowMockProvider struct {
	execDelay time.Duration
	mu        sync.Mutex
	instances []*slowMockInstance
}

func (p *slowMockProvider) Name() string { return "mock" }
func (p *slowMockProvider) Capabilities() provider.ProviderCapabilities {
	return provider.ProviderCapabilities{StatefulWorker: true}
}
func (p *slowMockProvider) Create(ctx context.Context, cfg provider.SandboxConfig) (provider.SandboxInstance, error) {
	inst := &slowMockInstance{id: cfg.SandboxID, execDelay: p.execDelay}
	p.mu.Lock()
	p.instances = append(p.instances, inst)
	p.mu.Unlock()
	return inst, nil
}

func TestSchedulerBackpressureQueueFullAndSessionSerialization(t *testing.T) {
	baseDir, err := os.MkdirTemp("/tmp", "aegis-sched-bp-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	defer os.RemoveAll(baseDir)

	mp := &slowMockProvider{execDelay: 80 * time.Millisecond}
	pcfg := pool.DefaultConfig()
	pcfg.RuntimeBaseDir = baseDir
	pcfg.MinIdle = 2
	pcfg.TargetIdle = 2
	pcfg.MaxTotal = 4

	p, err := pool.New(mp, pcfg)
	if err != nil {
		t.Fatalf("pool.New: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	p.Start(ctx)
	defer p.Close(context.Background())

	if err := p.WaitReady(ctx, 2); err != nil {
		t.Fatalf("WaitReady: %v", err)
	}

	scfg := scheduler.DefaultConfig()
	scfg.MaxConcurrentExecs = 1
	scfg.MaxQueueDepth = 2
	scfg.LeaseSweepInterval = 50 * time.Millisecond

	sched, err := scheduler.New(p, scfg)
	if err != nil {
		t.Fatalf("scheduler.New: %v", err)
	}
	sched.Start(ctx)
	defer sched.Close(context.Background())

	// Submit 10 simultaneous tasks with MaxConcurrentExecs=1 and MaxQueueDepth=2 -> must reject excess with ErrQueueFull!
	var wg sync.WaitGroup
	var okCount, rejectedCount atomic.Int32
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			res, err := sched.Execute(ctx, scheduler.ExecTask{
				SessionID:  "shared-sess",
				AutoCreate: true,
				Code:       fmt.Sprintf("job-%d", i),
				Timeout:    2 * time.Second,
			})
			if errors.Is(err, scheduler.ErrQueueFull) {
				rejectedCount.Add(1)
				return
			}
			if err == nil && res != nil && res.OK {
				okCount.Add(1)
			}
		}(i)
	}
	wg.Wait()

	st := sched.Stats()
	t.Logf("Backpressure test: ok=%d rejected=%d stats=%+v", okCount.Load(), rejectedCount.Load(), st)
	if rejectedCount.Load() == 0 || st.TotalRejectedBackpressure == 0 {
		t.Fatalf("expected backpressure rejections, got rejected=%d stats=%+v", rejectedCount.Load(), st)
	}
	if okCount.Load() == 0 {
		t.Fatalf("expected at least 1 task to succeed")
	}

	// Verify per-session serialization: max concurrent exec inside the same instance must be 1
	mp.mu.Lock()
	for _, inst := range mp.instances {
		if inst.maxInExec.Load() > 1 {
			t.Fatalf("instance %s executed concurrently (%d) on same session", inst.id, inst.maxInExec.Load())
		}
	}
	mp.mu.Unlock()
}

func TestSchedulerLeaseHeartbeatAndAutoExpiry(t *testing.T) {
	baseDir, err := os.MkdirTemp("/tmp", "aegis-sched-lease-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	defer os.RemoveAll(baseDir)

	mp := &slowMockProvider{execDelay: 5 * time.Millisecond}
	pcfg := pool.DefaultConfig()
	pcfg.RuntimeBaseDir = baseDir
	pcfg.MinIdle = 1
	pcfg.TargetIdle = 2
	pcfg.MaxTotal = 2

	p, err := pool.New(mp, pcfg)
	if err != nil {
		t.Fatalf("pool.New: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	p.Start(ctx)
	defer p.Close(context.Background())

	if err := p.WaitReady(ctx, 1); err != nil {
		t.Fatalf("WaitReady: %v", err)
	}

	scfg := scheduler.DefaultConfig()
	scfg.LeaseSweepInterval = 25 * time.Millisecond
	sched, err := scheduler.New(p, scfg)
	if err != nil {
		t.Fatalf("scheduler.New: %v", err)
	}
	sched.Start(ctx)
	defer sched.Close(context.Background())

	info, err := sched.CreateOrGetSession(ctx, "hb-sess", 80*time.Millisecond)
	if err != nil {
		t.Fatalf("CreateOrGetSession: %v", err)
	}

	// Heartbeat extends TTL past initial 80ms
	time.Sleep(40 * time.Millisecond)
	if _, err := sched.Heartbeat(info.SessionID, 120*time.Millisecond); err != nil {
		t.Fatalf("Heartbeat failed: %v", err)
	}
	time.Sleep(60 * time.Millisecond)
	if _, ok := p.Get(info.SessionID); !ok {
		t.Fatalf("session expired despite heartbeat renewal")
	}

	// Stop heartbeating -> lease reaper automatically expires and recycles it
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := p.Get(info.SessionID); !ok && sched.Stats().TotalLeasesExpired >= 1 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("lease reaper did not expire abandoned session; stats=%+v", sched.Stats())
}

func TestSchedulerRealBwrapTimeoutAutoRecyclesAndSelfHeals(t *testing.T) {
	bp := provider.NewBwrapProvider()
	if !bp.Capabilities().Namespaces {
		t.Skip("bwrap unavailable")
	}

	baseDir, err := os.MkdirTemp("/tmp", "aegis-sched-bwrap-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	defer os.RemoveAll(baseDir)

	pcfg := pool.DefaultConfig()
	pcfg.RuntimeBaseDir = filepath.Join(baseDir, "pool")
	pcfg.MinIdle = 2
	pcfg.TargetIdle = 2
	pcfg.MaxTotal = 4

	p, err := pool.New(bp, pcfg)
	if err != nil {
		t.Fatalf("pool.New: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	p.Start(ctx)
	defer p.Close(context.Background())

	if err := p.WaitReady(ctx, 2); err != nil {
		t.Fatalf("WaitReady: %v", err)
	}

	sched, err := scheduler.New(p, scheduler.DefaultConfig())
	if err != nil {
		t.Fatalf("scheduler.New: %v", err)
	}
	sched.Start(ctx)
	defer sched.Close(context.Background())

	// 1. Trigger a timeout attack -> Scheduler kills sandbox and releases it to Dirty->Recycled
	res, err := sched.Execute(ctx, scheduler.ExecTask{
		SessionID:  "bad-loop",
		AutoCreate: true,
		Code:       "import time\nwhile True:\n    time.sleep(0.05)\n",
		Timeout:    300 * time.Millisecond,
	})
	if !errors.Is(err, provider.ErrTimeout) || res == nil || !res.SecurityBlocked {
		t.Fatalf("expected timeout security block, got res=%+v err=%v", res, err)
	}
	if _, ok := p.Get("bad-loop"); ok {
		t.Fatalf("timed-out session must be auto-released from pool")
	}

	// 2. Next healthy session immediately succeeds from Warm Pool!
	goodRes, err := sched.Execute(ctx, scheduler.ExecTask{
		SessionID:  "healthy-next",
		AutoCreate: true,
		Code:       "print('self_healed_ok')",
		Timeout:    5 * time.Second,
	})
	if err != nil || !goodRes.OK || strings.TrimSpace(goodRes.Stdout) != "self_healed_ok" {
		t.Fatalf("healthy session failed after timeout attack: res=%+v err=%v", goodRes, err)
	}
	_ = sched.ReleaseSession("healthy-next", "done")
	if err := p.WaitReady(ctx, 2); err != nil {
		t.Fatalf("pool did not self-heal back to MinIdle=2: %v", err)
	}
	t.Logf("Scheduler stats: %+v | Pool stats: %+v", sched.Stats(), p.Stats())
}
