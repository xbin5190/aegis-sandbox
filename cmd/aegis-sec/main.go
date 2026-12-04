package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/xbin5190/aegis-sandbox/eval/security_suite"
)

func main() {
	outPath := flag.String("out", "eval/security_suite/report.json", "output JSON security report path")
	flag.Parse()

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	fmt.Println("=== aegis-sandbox M3 Security Gate: 20 Real Adversarial Cases ===")
	rep, err := security_suite.RunSuite(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: %v\n", err)
		os.Exit(1)
	}

	for _, c := range rep.Cases {
		tag := "PASS"
		if !c.Passed {
			tag = "FAIL"
		}
		healTag := "HEALED"
		if !c.PoolSelfHealed {
			healTag = "UNHEALTHY"
		}
		fmt.Printf("[%s] %-6s | %-12s | %-9s (%2dms) | %s\n       -> %s\n",
			tag, c.ID, c.Category, healTag, c.CanaryLatencyMS, c.Name, c.Evidence)
	}

	fmt.Printf("\n=== Security Gate Summary ===\n")
	fmt.Printf("Passed: %d/%d (%.1f%%) | AllSelfHealed: %v | HostZeroImpact: %v (orphan_dirs=%d, orphan_procs=%d) | Total: %dms\n",
		rep.PassedCases, rep.TotalCases, rep.PassRatePct, rep.AllSelfHealed, rep.HostZeroImpact,
		rep.PostSuiteOrphanDirs, rep.PostSuiteOrphanProcs, rep.TotalDurationMS)

	if *outPath != "" {
		if err := os.MkdirAll(filepath.Dir(*outPath), 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "ERROR: mkdir: %v\n", err)
			os.Exit(1)
		}
		raw, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "ERROR: marshal: %v\n", err)
			os.Exit(1)
		}
		if err := os.WriteFile(*outPath, raw, 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "ERROR: write report: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Saved JSON security report to %s\n", *outPath)
	}

	if rep.PassedCases != rep.TotalCases || !rep.HostZeroImpact {
		os.Exit(1)
	}
}
