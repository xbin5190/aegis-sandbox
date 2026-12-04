package provider

import (
	"errors"
	"testing"
)

func TestDefaultSandboxConfigValid(t *testing.T) {
	cfg := DefaultSandboxConfig("sbx-001", "/tmp/aegis-sandbox/instances/sbx-001")
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected valid default config, got error: %v", err)
	}
}

func TestSandboxConfigValidationRejectsUnsafePaths(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*SandboxConfig)
	}{
		{
			name:   "empty_id",
			mutate: func(c *SandboxConfig) { c.SandboxID = "" },
		},
		{
			name:   "id_traversal",
			mutate: func(c *SandboxConfig) { c.SandboxID = "../escape" },
		},
		{
			name:   "mnt_c_runtime_dir",
			mutate: func(c *SandboxConfig) { c.RuntimeDir = "/mnt/c/Users/Administrator/tmp" },
		},
		{
			name:   "relative_runtime_dir",
			mutate: func(c *SandboxConfig) { c.RuntimeDir = "tmp/sbx" },
		},
		{
			name:   "memory_too_small",
			mutate: func(c *SandboxConfig) { c.Limits.MemoryMB = 8 },
		},
		{
			name:   "max_pids_too_small",
			mutate: func(c *SandboxConfig) { c.Limits.MaxPIDs = 1 },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultSandboxConfig("sbx-ok", "/tmp/aegis-sandbox/instances/sbx-ok")
			tc.mutate(&cfg)
			err := cfg.Validate()
			if !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("expected ErrInvalidConfig for %s, got %v", tc.name, err)
			}
		})
	}
}
