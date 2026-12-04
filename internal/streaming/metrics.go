package streaming

import (
	"fmt"
	"net/http"
	"strings"
)

// handleMetrics exposes zero-dependency Prometheus text exposition format (0.0.4)
// covering Warm Pool watermarks, scheduler backpressure/security counters, and reconciler sweeps.
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	p := s.pool.Stats()
	sc := s.sched.Stats()

	var b strings.Builder
	b.Grow(2048)

	b.WriteString("# HELP aegis_pool_sandboxes Current number of sandboxes in each Warm Pool state.\n")
	b.WriteString("# TYPE aegis_pool_sandboxes gauge\n")
	fmt.Fprintf(&b, "aegis_pool_sandboxes{state=\"warming\"} %d\n", p.Warming)
	fmt.Fprintf(&b, "aegis_pool_sandboxes{state=\"idle\"} %d\n", p.Idle)
	fmt.Fprintf(&b, "aegis_pool_sandboxes{state=\"leased\"} %d\n", p.Leased)
	fmt.Fprintf(&b, "aegis_pool_sandboxes{state=\"dirty\"} %d\n", p.Dirty)

	b.WriteString("# HELP aegis_pool_watermarks Configured Warm Pool watermarks and max capacity.\n")
	b.WriteString("# TYPE aegis_pool_watermarks gauge\n")
	fmt.Fprintf(&b, "aegis_pool_watermarks{kind=\"low\"} %d\n", p.LowWatermark)
	fmt.Fprintf(&b, "aegis_pool_watermarks{kind=\"high\"} %d\n", p.HighWatermark)
	fmt.Fprintf(&b, "aegis_pool_watermarks{kind=\"max\"} %d\n", p.MaxTotal)

	b.WriteString("# HELP aegis_pool_acquired_total Total sandbox lease acquisitions.\n")
	b.WriteString("# TYPE aegis_pool_acquired_total counter\n")
	fmt.Fprintf(&b, "aegis_pool_acquired_total %d\n", p.TotalAcquired)

	b.WriteString("# HELP aegis_pool_warm_hits_total Total Warm Pool instant cache hits.\n")
	b.WriteString("# TYPE aegis_pool_warm_hits_total counter\n")
	fmt.Fprintf(&b, "aegis_pool_warm_hits_total %d\n", p.WarmHits)

	b.WriteString("# HELP aegis_pool_cold_misses_total Total Warm Pool cold misses.\n")
	b.WriteString("# TYPE aegis_pool_cold_misses_total counter\n")
	fmt.Fprintf(&b, "aegis_pool_cold_misses_total %d\n", p.ColdMisses)

	b.WriteString("# HELP aegis_pool_released_total Total sandbox lease releases.\n")
	b.WriteString("# TYPE aegis_pool_released_total counter\n")
	fmt.Fprintf(&b, "aegis_pool_released_total %d\n", p.TotalReleased)

	b.WriteString("# HELP aegis_pool_recycled_total Total sandboxes recycled and cleaned up.\n")
	b.WriteString("# TYPE aegis_pool_recycled_total counter\n")
	fmt.Fprintf(&b, "aegis_pool_recycled_total %d\n", p.RecycledTotal)

	b.WriteString("# HELP aegis_pool_create_errors_total Total sandbox creation failures.\n")
	b.WriteString("# TYPE aegis_pool_create_errors_total counter\n")
	fmt.Fprintf(&b, "aegis_pool_create_errors_total %d\n", p.TotalCreateErrors)

	b.WriteString("# HELP aegis_scheduler_inflight Currently running sandbox executions.\n")
	b.WriteString("# TYPE aegis_scheduler_inflight gauge\n")
	fmt.Fprintf(&b, "aegis_scheduler_inflight %d\n", sc.InFlight)

	b.WriteString("# HELP aegis_scheduler_queued Tasks waiting in bounded scheduler queue.\n")
	b.WriteString("# TYPE aegis_scheduler_queued gauge\n")
	fmt.Fprintf(&b, "aegis_scheduler_queued %d\n", sc.Queued)

	b.WriteString("# HELP aegis_scheduler_submitted_total Total submitted execution tasks.\n")
	b.WriteString("# TYPE aegis_scheduler_submitted_total counter\n")
	fmt.Fprintf(&b, "aegis_scheduler_submitted_total %d\n", sc.TotalSubmitted)

	b.WriteString("# HELP aegis_scheduler_completed_total Total completed execution tasks.\n")
	b.WriteString("# TYPE aegis_scheduler_completed_total counter\n")
	fmt.Fprintf(&b, "aegis_scheduler_completed_total %d\n", sc.TotalCompleted)

	b.WriteString("# HELP aegis_scheduler_backpressure_rejected_total Total requests rejected with 429 backpressure.\n")
	b.WriteString("# TYPE aegis_scheduler_backpressure_rejected_total counter\n")
	fmt.Fprintf(&b, "aegis_scheduler_backpressure_rejected_total %d\n", sc.TotalRejectedBackpressure)

	b.WriteString("# HELP aegis_scheduler_timeouts_total Total executions killed on timeout.\n")
	b.WriteString("# TYPE aegis_scheduler_timeouts_total counter\n")
	fmt.Fprintf(&b, "aegis_scheduler_timeouts_total %d\n", sc.TotalTimeouts)

	b.WriteString("# HELP aegis_scheduler_security_blocks_total Total executions blocked by security limits (timeout/OOM).\n")
	b.WriteString("# TYPE aegis_scheduler_security_blocks_total counter\n")
	fmt.Fprintf(&b, "aegis_scheduler_security_blocks_total %d\n", sc.TotalSecurityBlocks)

	b.WriteString("# HELP aegis_scheduler_leases_expired_total Total abandoned session leases reaped.\n")
	b.WriteString("# TYPE aegis_scheduler_leases_expired_total counter\n")
	fmt.Fprintf(&b, "aegis_scheduler_leases_expired_total %d\n", sc.TotalLeasesExpired)

	if s.rec != nil {
		rs := s.rec.Stats()
		b.WriteString("# HELP aegis_reconciler_runs_total Total reconciler sweep passes.\n")
		b.WriteString("# TYPE aegis_reconciler_runs_total counter\n")
		fmt.Fprintf(&b, "aegis_reconciler_runs_total %d\n", rs.Runs)

		b.WriteString("# HELP aegis_reconciler_dirs_removed_total Total orphan sandbox directories removed.\n")
		b.WriteString("# TYPE aegis_reconciler_dirs_removed_total counter\n")
		fmt.Fprintf(&b, "aegis_reconciler_dirs_removed_total %d\n", rs.DirsRemoved)

		b.WriteString("# HELP aegis_reconciler_processes_killed_total Total orphan sandbox processes killed.\n")
		b.WriteString("# TYPE aegis_reconciler_processes_killed_total counter\n")
		fmt.Fprintf(&b, "aegis_reconciler_processes_killed_total %d\n", rs.ProcessesKilled)

		b.WriteString("# HELP aegis_reconciler_scopes_killed_total Total orphan systemd scopes cleaned.\n")
		b.WriteString("# TYPE aegis_reconciler_scopes_killed_total counter\n")
		fmt.Fprintf(&b, "aegis_reconciler_scopes_killed_total %d\n", rs.ScopesKilled)
	}

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(b.String()))
}
