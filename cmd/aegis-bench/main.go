package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xbin5190/aegis-sandbox/internal/pool"
	"github.com/xbin5190/aegis-sandbox/internal/provider"
	"github.com/xbin5190/aegis-sandbox/internal/reconciler"
	"github.com/xbin5190/aegis-sandbox/internal/scheduler"
)

type LatencyStats struct {
	Count int     `json:"count"`
	MinMS float64 `json:"min_ms"`
	P50MS float64 `json:"p50_ms"`
	P95MS float64 `json:"p95_ms"`
	P99MS float64 `json:"p99_ms"`
	MaxMS float64 `json:"max_ms"`
	AvgMS float64 `json:"avg_ms"`
}

type ColdBenchReport struct {
	Runs       int          `json:"runs"`
	Errors     int          `json:"errors"`
	DurationMS float64      `json:"duration_ms"`
	QPS        float64      `json:"qps"`
	CreateMS   LatencyStats `json:"create_ms"`
	ExecMS     LatencyStats `json:"exec_ms"`
	E2EMS      LatencyStats `json:"e2e_ms"`
}

type WarmSteadyReport struct {
	Runs        int          `json:"runs"`
	Concurrency int          `json:"concurrency"`
	Errors      int          `json:"errors"`
	WarmHits    int64        `json:"warm_hits"`
	ColdMisses  int64        `json:"cold_misses"`
	WarmHitRate float64      `json:"warm_hit_rate_pct"`
	DurationMS  float64      `json:"duration_ms"`
	QPS         float64      `json:"qps"`
	AcquireMS   LatencyStats `json:"acquire_ms"`
	ExecMS      LatencyStats `json:"exec_ms"`
	E2EMS       LatencyStats `json:"e2e_ms"`
}

type StatefulThroughputReport struct {
	Sessions     int          `json:"sessions"`
	TotalExecs   int          `json:"total_execs"`
	Concurrency  int          `json:"concurrency"`
	Errors       int          `json:"errors"`
	DurationMS   float64      `json:"duration_ms"`
	SustainedQPS float64      `json:"sustained_qps"`
	ExecMS       LatencyStats `json:"exec_ms"`
}

type BurstStressReport struct {
	Runs        int          `json:"runs"`
	Concurrency int          `json:"concurrency"`
	Errors      int          `json:"errors"`
	WarmHits    int64        `json:"warm_hits"`
	ColdMisses  int64        `json:"cold_misses"`
	DurationMS  float64      `json:"duration_ms"`
	QPS         float64      `json:"qps"`
	AcquireMS   LatencyStats `json:"acquire_ms"`
	E2EMS       LatencyStats `json:"e2e_ms"`
}

type OrphanAudit struct {
	ReconcilerDirsRemoved     int `json:"reconciler_dirs_removed"`
	ReconcilerSocketsRemoved  int `json:"reconciler_sockets_removed"`
	ReconcilerProcessesKilled int `json:"reconciler_processes_killed"`
	RemainingDirs             int `json:"remaining_dirs"`
	ZeroOrphansVerified       bool `json:"zero_orphans_verified"`
}

type FullBenchReport struct {
	Timestamp          string                       `json:"timestamp"`
	GoVersion          string                       `json:"go_version"`
	CPUCores           int                          `json:"cpu_cores"`
	Provider           string                       `json:"provider"`
	Capabilities       provider.ProviderCapabilities `json:"capabilities"`
	ColdStart          ColdBenchReport              `json:"cold_start"`
	WarmPoolSteady     WarmSteadyReport             `json:"warm_pool_steady"`
	StatefulThroughput StatefulThroughputReport     `json:"stateful_throughput"`
	BurstStress        BurstStressReport            `json:"burst_stress"`
	WarmSpeedupP95     float64                      `json:"warm_vs_cold_acquire_speedup_p95"`
	OrphanAudit        OrphanAudit                  `json:"orphan_audit"`
}

const benchCode = `total = sum(i * i for i in range(500)); print(total)`

func main() {
	coldRuns := flag.Int("cold-runs", 16, "number of cold-start benchmark runs")
	warmRuns := flag.Int("warm-runs", 24, "number of steady-state warm pool session runs")
	warmConc := flag.Int("warm-concurrency", 2, "concurrency for steady-state warm pool benchmark")
	statefulRuns := flag.Int("stateful-runs", 4000, "total execs for stateful high-concurrency throughput test")
	statefulSessions := flag.Int("stateful-sessions", 8, "number of persistent warm sessions for throughput test")
	burstRuns := flag.Int("burst-runs", 24, "number of brand-new sessions for burst stress test")
	burstConc := flag.Int("burst-concurrency", 6, "concurrency for burst stress test")
	outPath := flag.String("out", "eval/bench_report.json", "output JSON report path")
	flag.Parse()

	bp := provider.NewBwrapProvider()
	caps := bp.Capabilities()
	if !caps.Namespaces {
		fmt.Fprintln(os.Stderr, "ERROR: bwrap is not available on this host")
		os.Exit(1)
	}

	rootDir, err := os.MkdirTemp("/tmp", "aegis-bench-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: mkdirtemp: %v\n", err)
		os.Exit(1)
	}
	defer os.RemoveAll(rootDir)

	ctx := context.Background()

	fmt.Println("=== [1/4] Cold Start Benchmark (direct BwrapProvider Create -> Exec -> Close) ===")
	coldRep := runColdBench(ctx, bp, filepath.Join(rootDir, "cold"), *coldRuns)
	fmt.Printf("  Cold Create P50=%.2fms P95=%.2fms P99=%.2fms | E2E P50=%.2fms P95=%.2fms | QPS=%.2f | Errors=%d\n",
		coldRep.CreateMS.P50MS, coldRep.CreateMS.P95MS, coldRep.CreateMS.P99MS,
		coldRep.E2EMS.P50MS, coldRep.E2EMS.P95MS, coldRep.QPS, coldRep.Errors)

	fmt.Println("=== [2/4] Warm Pool Steady-State Benchmark (Acquire -> Exec -> Release) ===")
	warmDir := filepath.Join(rootDir, "warm")
	warmRep := runWarmSteadyBench(ctx, bp, warmDir, *warmRuns, *warmConc)
	fmt.Printf("  Warm Acquire P50=%.2fms P95=%.2fms P99=%.2fms | E2E P50=%.2fms P95=%.2fms | WarmHit=%.1f%% | QPS=%.2f | Errors=%d\n",
		warmRep.AcquireMS.P50MS, warmRep.AcquireMS.P95MS, warmRep.AcquireMS.P99MS,
		warmRep.E2EMS.P50MS, warmRep.E2EMS.P95MS, warmRep.WarmHitRate, warmRep.QPS, warmRep.Errors)

	fmt.Println("=== [3/4] Stateful Warm Pool High-Concurrency Throughput (Multi-Turn UDS + Go Scheduler) ===")
	statefulDir := filepath.Join(rootDir, "stateful")
	statefulRep := runStatefulThroughputBench(ctx, bp, statefulDir, *statefulSessions, *statefulRuns)
	fmt.Printf("  Exec P50=%.2fms P95=%.2fms P99=%.2fms | Sustained QPS=%.2f | Errors=%d\n",
		statefulRep.ExecMS.P50MS, statefulRep.ExecMS.P95MS, statefulRep.ExecMS.P99MS,
		statefulRep.SustainedQPS, statefulRep.Errors)

	fmt.Println("=== [4/4] Burst Stress Benchmark (New Sessions Under High Concurrency) ===")
	burstDir := filepath.Join(rootDir, "burst")
	burstRep := runBurstBench(ctx, bp, burstDir, *burstRuns, *burstConc)
	fmt.Printf("  Acquire P50=%.2fms P95=%.2fms | E2E P50=%.2fms P95=%.2fms | WarmHits=%d ColdMisses=%d | QPS=%.2f | Errors=%d\n",
		burstRep.AcquireMS.P50MS, burstRep.AcquireMS.P95MS,
		burstRep.E2EMS.P50MS, burstRep.E2EMS.P95MS,
		burstRep.WarmHits, burstRep.ColdMisses, burstRep.QPS, burstRep.Errors)

	// Audit post-benchmark cleanup via Reconciler across all subdirs
	audit := auditOrphans(ctx, []string{filepath.Join(rootDir, "cold"), warmDir, statefulDir, burstDir})
	fmt.Printf("=== Post-Benchmark Orphan Audit ===\n  reconciler_dirs=%d reconciler_procs=%d remaining_dirs=%d zero_orphans=%v\n",
		audit.ReconcilerDirsRemoved, audit.ReconcilerProcessesKilled, audit.RemainingDirs, audit.ZeroOrphansVerified)

	speedup := 0.0
	if warmRep.AcquireMS.P95MS > 0 {
		speedup = round2(coldRep.CreateMS.P95MS / warmRep.AcquireMS.P95MS)
	}

	full := FullBenchReport{
		Timestamp:          time.Now().Format(time.RFC3339),
		GoVersion:          runtime.Version(),
		CPUCores:           runtime.NumCPU(),
		Provider:           bp.Name(),
		Capabilities:       caps,
		ColdStart:          coldRep,
		WarmPoolSteady:     warmRep,
		StatefulThroughput: statefulRep,
		BurstStress:        burstRep,
		WarmSpeedupP95:     speedup,
		OrphanAudit:        audit,
	}

	if *outPath != "" {
		if err := os.MkdirAll(filepath.Dir(*outPath), 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "ERROR: mkdir out dir: %v\n", err)
			os.Exit(1)
		}
		raw, err := json.MarshalIndent(full, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "ERROR: marshal report: %v\n", err)
			os.Exit(1)
		}
		if err := os.WriteFile(*outPath, raw, 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "ERROR: write report: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("\nSaved JSON benchmark report to %s\n", *outPath)
	}

	if coldRep.Errors > 0 || warmRep.Errors > 0 || statefulRep.Errors > 0 || burstRep.Errors > 0 || !audit.ZeroOrphansVerified {
		os.Exit(1)
	}
}

func runColdBench(ctx context.Context, bp *provider.BwrapProvider, dir string, runs int) ColdBenchReport {
	_ = os.MkdirAll(dir, 0o750)
	createLat := make([]float64, 0, runs)
	execLat := make([]float64, 0, runs)
	e2eLat := make([]float64, 0, runs)
	errs := 0

	tAll := time.Now()
	for i := 0; i < runs; i++ {
		id := fmt.Sprintf("cold-%d", i)
		cfg := provider.DefaultSandboxConfig(id, filepath.Join(dir, id))
		t0 := time.Now()
		inst, err := bp.Create(ctx, cfg)
		if err != nil {
			errs++
			continue
		}
		cMS := durMS(time.Since(t0))

		tExec := time.Now()
		res, err := inst.Exec(ctx, provider.ExecRequest{Code: benchCode, Timeout: 5 * time.Second})
		eMS := durMS(time.Since(tExec))
		e2eMS := durMS(time.Since(t0))
		_ = inst.Close(ctx)

		if err != nil || res == nil || !res.OK || strings.TrimSpace(res.Stdout) != "41541750" {
			errs++
			continue
		}
		createLat = append(createLat, cMS)
		execLat = append(execLat, eMS)
		e2eLat = append(e2eLat, e2eMS)
	}
	totalMS := durMS(time.Since(tAll))
	return ColdBenchReport{
		Runs:       runs,
		Errors:     errs,
		DurationMS: round2(totalMS),
		QPS:        round2(float64(len(e2eLat)) / (totalMS / 1000.0)),
		CreateMS:   computeStats(createLat),
		ExecMS:     computeStats(execLat),
		E2EMS:      computeStats(e2eLat),
	}
}

func runWarmSteadyBench(ctx context.Context, bp *provider.BwrapProvider, dir string, runs, conc int) WarmSteadyReport {
	pcfg := pool.DefaultConfig()
	pcfg.RuntimeBaseDir = dir
	pcfg.MinIdle = 6
	pcfg.TargetIdle = 8
	pcfg.MaxTotal = 16
	pcfg.MaxWarmConcurrency = 4
	pcfg.RecycleWorkers = 4

	p, err := pool.New(bp, pcfg)
	if err != nil {
		panic(err)
	}
	p.Start(ctx)
	defer p.Close(context.Background())

	if err := p.WaitReady(ctx, pcfg.TargetIdle); err != nil {
		panic(err)
	}

	scfg := scheduler.DefaultConfig()
	scfg.MaxConcurrentExecs = conc * 2
	scfg.MaxQueueDepth = runs * 2
	sched, err := scheduler.New(p, scfg)
	if err != nil {
		panic(err)
	}
	sched.Start(ctx)
	defer sched.Close(context.Background())

	var mu sync.Mutex
	acquireLat := make([]float64, 0, runs)
	execLat := make([]float64, 0, runs)
	e2eLat := make([]float64, 0, runs)
	var errCount atomic.Int32

	jobs := make(chan int, runs)
	for i := 0; i < runs; i++ {
		jobs <- i
	}
	close(jobs)

	tAll := time.Now()
	var wg sync.WaitGroup
	for w := 0; w < conc; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				sid := fmt.Sprintf("warm-steady-%d", idx)
				t0 := time.Now()
				info, err := sched.CreateOrGetSession(ctx, sid, 30*time.Second)
				acqMS := durMS(time.Since(t0))
				if err != nil || info == nil {
					errCount.Add(1)
					continue
				}

				tExec := time.Now()
				res, err := sched.Execute(ctx, scheduler.ExecTask{
					SessionID: sid,
					Code:      benchCode,
					Timeout:   5 * time.Second,
				})
				exMS := durMS(time.Since(tExec))
				totMS := durMS(time.Since(t0))
				_ = sched.ReleaseSession(sid, "bench_done")

				if err != nil || res == nil || !res.OK || strings.TrimSpace(res.Stdout) != "41541750" {
					errCount.Add(1)
					continue
				}

				mu.Lock()
				acquireLat = append(acquireLat, acqMS)
				execLat = append(execLat, exMS)
				e2eLat = append(e2eLat, totMS)
				mu.Unlock()

				// Steady pacing (~35ms) lets background async replenisher maintain watermark
				time.Sleep(35 * time.Millisecond)
			}
		}()
	}
	wg.Wait()
	totalMS := durMS(time.Since(tAll))
	st := p.Stats()
	hitRate := 0.0
	if st.TotalAcquired > 0 {
		hitRate = round2(float64(st.WarmHits) * 100.0 / float64(st.TotalAcquired))
	}

	return WarmSteadyReport{
		Runs:        runs,
		Concurrency: conc,
		Errors:      int(errCount.Load()),
		WarmHits:    st.WarmHits,
		ColdMisses:  st.ColdMisses,
		WarmHitRate: hitRate,
		DurationMS:  round2(totalMS),
		QPS:         round2(float64(len(e2eLat)) / (totalMS / 1000.0)),
		AcquireMS:   computeStats(acquireLat),
		ExecMS:      computeStats(execLat),
		E2EMS:       computeStats(e2eLat),
	}
}

func runStatefulThroughputBench(ctx context.Context, bp *provider.BwrapProvider, dir string, sessions, totalExecs int) StatefulThroughputReport {
	pcfg := pool.DefaultConfig()
	pcfg.RuntimeBaseDir = dir
	pcfg.MinIdle = sessions
	pcfg.TargetIdle = sessions
	pcfg.MaxTotal = sessions + 2
	pcfg.MaxWarmConcurrency = 4
	pcfg.RecycleWorkers = 4

	p, err := pool.New(bp, pcfg)
	if err != nil {
		panic(err)
	}
	p.Start(ctx)
	defer p.Close(context.Background())

	if err := p.WaitReady(ctx, sessions); err != nil {
		panic(err)
	}

	scfg := scheduler.DefaultConfig()
	scfg.MaxConcurrentExecs = sessions
	scfg.MaxQueueDepth = sessions*4 + 16
	sched, err := scheduler.New(p, scfg)
	if err != nil {
		panic(err)
	}
	sched.Start(ctx)
	defer sched.Close(context.Background())

	sessionIDs := make([]string, sessions)
	for i := 0; i < sessions; i++ {
		sid := fmt.Sprintf("stateful-s-%d", i)
		if _, err := sched.CreateOrGetSession(ctx, sid, time.Minute); err != nil {
			panic(err)
		}
		sessionIDs[i] = sid
	}

	var mu sync.Mutex
	execLat := make([]float64, 0, totalExecs)
	var errCount atomic.Int32
	perSession := totalExecs / sessions

	tAll := time.Now()
	var wg sync.WaitGroup
	for s := 0; s < sessions; s++ {
		wg.Add(1)
		go func(sid string) {
			defer wg.Done()
			for k := 0; k < perSession; k++ {
				t0 := time.Now()
				res, err := sched.Execute(ctx, scheduler.ExecTask{
					SessionID: sid,
					Code:      benchCode,
					Timeout:   5 * time.Second,
				})
				dt := durMS(time.Since(t0))
				if err != nil || res == nil || !res.OK || strings.TrimSpace(res.Stdout) != "41541750" {
					errCount.Add(1)
					continue
				}
				mu.Lock()
				execLat = append(execLat, dt)
				mu.Unlock()
			}
		}(sessionIDs[s])
	}
	wg.Wait()
	totalMS := durMS(time.Since(tAll))

	for _, sid := range sessionIDs {
		_ = sched.ReleaseSession(sid, "throughput_done")
	}

	return StatefulThroughputReport{
		Sessions:     sessions,
		TotalExecs:   len(execLat),
		Concurrency:  sessions,
		Errors:       int(errCount.Load()),
		DurationMS:   round2(totalMS),
		SustainedQPS: round2(float64(len(execLat)) / (totalMS / 1000.0)),
		ExecMS:       computeStats(execLat),
	}
}

func runBurstBench(ctx context.Context, bp *provider.BwrapProvider, dir string, runs, conc int) BurstStressReport {
	pcfg := pool.DefaultConfig()
	pcfg.RuntimeBaseDir = dir
	pcfg.MinIdle = 4
	pcfg.TargetIdle = 6
	pcfg.MaxTotal = 12
	pcfg.MaxWarmConcurrency = 4
	pcfg.RecycleWorkers = 4

	p, err := pool.New(bp, pcfg)
	if err != nil {
		panic(err)
	}
	p.Start(ctx)
	defer p.Close(context.Background())

	if err := p.WaitReady(ctx, pcfg.TargetIdle); err != nil {
		panic(err)
	}

	scfg := scheduler.DefaultConfig()
	scfg.MaxConcurrentExecs = conc
	scfg.MaxQueueDepth = runs * 2
	sched, err := scheduler.New(p, scfg)
	if err != nil {
		panic(err)
	}
	sched.Start(ctx)
	defer sched.Close(context.Background())

	var mu sync.Mutex
	acquireLat := make([]float64, 0, runs)
	e2eLat := make([]float64, 0, runs)
	var errCount atomic.Int32

	jobs := make(chan int, runs)
	for i := 0; i < runs; i++ {
		jobs <- i
	}
	close(jobs)

	tAll := time.Now()
	var wg sync.WaitGroup
	for w := 0; w < conc; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				sid := fmt.Sprintf("burst-%d", idx)
				t0 := time.Now()
				info, err := sched.CreateOrGetSession(ctx, sid, 30*time.Second)
				acqMS := durMS(time.Since(t0))
				if err != nil || info == nil {
					errCount.Add(1)
					continue
				}
				res, err := sched.Execute(ctx, scheduler.ExecTask{
					SessionID: sid,
					Code:      benchCode,
					Timeout:   5 * time.Second,
				})
				totMS := durMS(time.Since(t0))
				_ = sched.ReleaseSession(sid, "burst_done")
				if err != nil || res == nil || !res.OK {
					errCount.Add(1)
					continue
				}
				mu.Lock()
				acquireLat = append(acquireLat, acqMS)
				e2eLat = append(e2eLat, totMS)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	totalMS := durMS(time.Since(tAll))
	st := p.Stats()

	return BurstStressReport{
		Runs:        runs,
		Concurrency: conc,
		Errors:      int(errCount.Load()),
		WarmHits:    st.WarmHits,
		ColdMisses:  st.ColdMisses,
		DurationMS:  round2(totalMS),
		QPS:         round2(float64(len(e2eLat)) / (totalMS / 1000.0)),
		AcquireMS:   computeStats(acquireLat),
		E2EMS:       computeStats(e2eLat),
	}
}

func auditOrphans(ctx context.Context, dirs []string) OrphanAudit {
	var audit OrphanAudit
	for _, d := range dirs {
		rec, err := reconciler.New(reconciler.Config{
			RuntimeBaseDir: d,
			ActiveIDs:      func() map[string]struct{} { return nil },
		})
		if err != nil {
			continue
		}
		rep := rec.ReconcileOnce(ctx, true)
		audit.ReconcilerDirsRemoved += rep.DirsRemoved
		audit.ReconcilerSocketsRemoved += rep.SocketsRemoved
		audit.ReconcilerProcessesKilled += rep.ProcessesKilled

		if entries, err := os.ReadDir(d); err == nil {
			audit.RemainingDirs += len(entries)
		}
	}
	audit.ZeroOrphansVerified = audit.ReconcilerDirsRemoved == 0 &&
		audit.ReconcilerSocketsRemoved == 0 &&
		audit.ReconcilerProcessesKilled == 0 &&
		audit.RemainingDirs == 0
	return audit
}

func computeStats(samples []float64) LatencyStats {
	if len(samples) == 0 {
		return LatencyStats{}
	}
	cp := append([]float64(nil), samples...)
	sort.Float64s(cp)
	sum := 0.0
	for _, v := range cp {
		sum += v
	}
	return LatencyStats{
		Count: len(cp),
		MinMS: round2(cp[0]),
		P50MS: round2(percentile(cp, 0.50)),
		P95MS: round2(percentile(cp, 0.95)),
		P99MS: round2(percentile(cp, 0.99)),
		MaxMS: round2(cp[len(cp)-1]),
		AvgMS: round2(sum / float64(len(cp))),
	}
}

func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(math.Ceil(p*float64(len(sorted)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func durMS(d time.Duration) float64 {
	return float64(d.Microseconds()) / 1000.0
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
