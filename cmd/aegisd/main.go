package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/xbin5190/aegis-sandbox/internal/mcp"
	"github.com/xbin5190/aegis-sandbox/internal/pool"
	"github.com/xbin5190/aegis-sandbox/internal/provider"
	"github.com/xbin5190/aegis-sandbox/internal/reconciler"
	"github.com/xbin5190/aegis-sandbox/internal/scheduler"
	"github.com/xbin5190/aegis-sandbox/internal/streaming"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8090", "HTTP/SSE + MCP Streamable HTTP listen address")
	mcpStdio := flag.Bool("mcp-stdio", false, "run as standard MCP stdio server (logs redirected to stderr)")
	runtimeDir := flag.String("runtime-dir", "/tmp/aegis-sandbox/pool", "native Linux runtime directory for sandboxes")
	minIdle := flag.Int("min-idle", 2, "Warm Pool low watermark")
	targetIdle := flag.Int("target-idle", 4, "Warm Pool high watermark")
	maxTotal := flag.Int("max-total", 8, "Warm Pool hard max total sandboxes")
	maxConc := flag.Int("max-concurrent", 4, "max concurrent executions")
	maxQueue := flag.Int("max-queue", 32, "bounded scheduler queue depth")
	memoryMB := flag.Int("memory-mb", 512, "per-sandbox cgroup v2 MemoryMax in MiB")
	venvDir := flag.String("venv", defaultVenvDir(), "optional read-only Python venv directory mounted at /opt/venv")
	webDir := flag.String("web-dir", "web", "directory serving the static monitoring & playground console")
	secReport := flag.String("security-report", "eval/security_suite/report.json", "path to M3 20-case security JSON report")
	benchReport := flag.String("bench-report", "eval/bench_report.json", "path to M2 benchmark JSON report")
	flag.Parse()

	if *mcpStdio {
		log.SetOutput(os.Stderr)
	}

	bp := provider.NewBwrapProvider()
	caps := bp.Capabilities()
	log.Printf("aegisd starting: provider=%s capabilities=%+v runtime_dir=%s", bp.Name(), caps, *runtimeDir)
	if !caps.Namespaces {
		log.Fatalf("aegisd: bubblewrap (bwrap) unavailable on host")
	}

	pcfg := pool.DefaultConfig()
	pcfg.RuntimeBaseDir = *runtimeDir
	pcfg.MinIdle = *minIdle
	pcfg.TargetIdle = *targetIdle
	pcfg.MaxTotal = *maxTotal
	pcfg.BaseConfig = func(id, rdir string) provider.SandboxConfig {
		cfg := provider.DefaultSandboxConfig(id, rdir)
		cfg.Limits.MemoryMB = *memoryMB
		if *venvDir != "" {
			cfg = cfg.WithReadOnlyVenv(*venvDir)
		}
		return cfg
	}

	p, err := pool.New(bp, pcfg)
	if err != nil {
		log.Fatalf("aegisd: pool.New: %v", err)
	}

	scfg := scheduler.DefaultConfig()
	scfg.MaxConcurrentExecs = *maxConc
	scfg.MaxQueueDepth = *maxQueue
	sched, err := scheduler.New(p, scfg)
	if err != nil {
		log.Fatalf("aegisd: scheduler.New: %v", err)
	}

	rec, err := reconciler.New(reconciler.Config{
		RuntimeBaseDir: *runtimeDir,
		Interval:       15 * time.Second,
		MinOrphanAge:   3 * time.Second,
		ActiveIDs:      p.ActiveSandboxIDs,
	})
	if err != nil {
		log.Fatalf("aegisd: reconciler.New: %v", err)
	}

	rootCtx, rootCancel := context.WithCancel(context.Background())
	defer rootCancel()

	// 1. Reconcile orphans from any prior crashed control-plane instance first
	initReport := rec.Start(rootCtx)
	log.Printf("aegisd: startup reconcile complete: %+v", initReport)

	// 2. Start Warm Pool & Scheduler
	p.Start(rootCtx)
	sched.Start(rootCtx)

	readyCtx, readyCancel := context.WithTimeout(rootCtx, 10*time.Second)
	if err := p.WaitReady(readyCtx, *minIdle); err != nil {
		log.Printf("aegisd: warm pool initial wait warning: %v", err)
	}
	readyCancel()
	log.Printf("aegisd: warm pool ready: %+v", p.Stats())

	srv := streaming.NewServer(streaming.Dependencies{
		Provider:           bp,
		Pool:               p,
		Scheduler:          sched,
		Reconciler:         rec,
		WebDir:             *webDir,
		SecurityReportPath: *secReport,
		BenchReportPath:    *benchReport,
	})
	mcpSrv := mcp.NewServer(sched, srv.Artifacts())
	srv.Mux().Handle("/mcp", mcpSrv)

	if *mcpStdio {
		log.Printf("aegisd: serving standard MCP over stdio")
		if err := mcpSrv.ServeStdio(rootCtx, os.Stdin, os.Stdout); err != nil && !errors.Is(err, context.Canceled) {
			log.Printf("aegisd: mcp stdio exited with error: %v", err)
		}
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer shutCancel()
		_ = sched.Close(shutCtx)
		_ = rec.Close(shutCtx)
		_ = p.Close(shutCtx)
		return
	}

	httpServer := &http.Server{
		Addr:              *addr,
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		log.Printf("aegisd: HTTP/SSE + MCP (/mcp) listening on http://%s", *addr)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("aegisd: ListenAndServe: %v", err)
		}
	}()

	sig := <-sigCh
	log.Printf("aegisd: received signal %v, shutting down cleanly...", sig)

	shutCtx, shutCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutCancel()
	_ = httpServer.Shutdown(shutCtx)
	_ = sched.Close(shutCtx)
	_ = rec.Close(shutCtx)
	_ = p.Close(shutCtx)
	log.Printf("aegisd: shutdown complete, all sandboxes recycled.")
}

func defaultVenvDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	candidate := filepath.Join(home, ".venvs", "aegis-worker")
	if _, err := os.Stat(filepath.Join(candidate, "bin", "python")); err == nil {
		return candidate
	}
	return ""
}
