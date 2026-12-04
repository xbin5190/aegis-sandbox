package security_suite_test

import (
	"context"
	"testing"
	"time"

	"github.com/xbin5190/aegis-sandbox/eval/security_suite"
)

func TestSecuritySuiteTwentyAdversarialCases(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	rep, err := security_suite.RunSuite(ctx)
	if err != nil {
		t.Fatalf("RunSuite failed: %v", err)
	}

	for _, c := range rep.Cases {
		status := "PASS"
		if !c.Passed {
			status = "FAIL"
		}
		t.Logf("[%s] %s (%s) | %s | healed=%v (%dms) | %s",
			status, c.ID, c.Category, c.Name, c.PoolSelfHealed, c.CanaryLatencyMS, c.Evidence)
	}

	t.Logf("Summary: %d/%d (%.1f%%) passed | all_self_healed=%v | orphan_dirs=%d orphan_procs=%d | total=%dms",
		rep.PassedCases, rep.TotalCases, rep.PassRatePct, rep.AllSelfHealed,
		rep.PostSuiteOrphanDirs, rep.PostSuiteOrphanProcs, rep.TotalDurationMS)

	if rep.PassedCases != 20 || rep.TotalCases != 20 {
		t.Fatalf("security gate failed: %d/%d passed", rep.PassedCases, rep.TotalCases)
	}
	if !rep.AllSelfHealed {
		t.Fatalf("pool failed self-healing canary check after one or more attacks")
	}
	if !rep.HostZeroImpact {
		t.Fatalf("host zero-impact check failed: orphan_dirs=%d orphan_procs=%d",
			rep.PostSuiteOrphanDirs, rep.PostSuiteOrphanProcs)
	}
}
