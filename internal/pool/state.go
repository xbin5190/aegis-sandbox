package pool

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/xbin5190/aegis-sandbox/internal/provider"
)

// State represents the explicit lifecycle state of a pooled sandbox instance.
// Transitions follow: Warming -> Idle -> Leased -> Dirty -> Recycled
// (with direct Warming -> Recycled on create failure and Idle -> Dirty on eviction).
type State string

const (
	StateWarming  State = "Warming"
	StateIdle     State = "Idle"
	StateLeased   State = "Leased"
	StateDirty    State = "Dirty"
	StateRecycled State = "Recycled"
)

var (
	ErrPoolClosed      = errors.New("pool: warm pool is closed")
	ErrPoolExhausted   = errors.New("pool: max capacity reached and no idle sandbox available")
	ErrSessionNotFound = errors.New("pool: leased session not found")
	ErrInvalidConfig   = errors.New("pool: invalid warm pool config")
)

// CanTransition enforces the explicit Warm Pool state machine transitions.
func CanTransition(from, to State) bool {
	switch from {
	case StateWarming:
		return to == StateIdle || to == StateRecycled
	case StateIdle:
		return to == StateLeased || to == StateDirty
	case StateLeased:
		return to == StateDirty
	case StateDirty:
		return to == StateRecycled
	default:
		return false
	}
}

// Config controls Warm Pool watermarks, concurrency, and lifecycle timings.
type Config struct {
	RuntimeBaseDir     string
	MinIdle            int // Low watermark: triggers async replenishment when idle+warming < MinIdle
	TargetIdle         int // High watermark: async replenisher warms up to TargetIdle
	MaxTotal           int // Hard cap across Warming + Idle + Leased
	MaxWarmConcurrency int // Semaphore limiting parallel cold-start creations
	RecycleWorkers     int // Concurrent background cleanup workers
	DefaultLeaseTTL    time.Duration
	IdleTrimInterval   time.Duration
	BaseConfig         func(id, runtimeDir string) provider.SandboxConfig
}

// DefaultConfig returns sensible defaults for a local 16-core / 7.6GiB WSL2 host.
func DefaultConfig() Config {
	return Config{
		RuntimeBaseDir:     "/tmp/aegis-sandbox/pool",
		MinIdle:            2,
		TargetIdle:         4,
		MaxTotal:           8,
		MaxWarmConcurrency: 2,
		RecycleWorkers:     2,
		DefaultLeaseTTL:    5 * time.Minute,
		IdleTrimInterval:   30 * time.Second,
		BaseConfig:         provider.DefaultSandboxConfig,
	}
}

func (c *Config) normalizeAndValidate() error {
	if strings.TrimSpace(c.RuntimeBaseDir) == "" {
		c.RuntimeBaseDir = "/tmp/aegis-sandbox/pool"
	}
	if !filepath.IsAbs(c.RuntimeBaseDir) || strings.HasPrefix(c.RuntimeBaseDir, "/mnt/") {
		return fmt.Errorf("%w: runtime_base_dir must be native Linux absolute path (got %q)", ErrInvalidConfig, c.RuntimeBaseDir)
	}
	if c.MinIdle < 0 {
		return fmt.Errorf("%w: min_idle must be >= 0", ErrInvalidConfig)
	}
	if c.TargetIdle < c.MinIdle {
		c.TargetIdle = c.MinIdle
	}
	if c.MaxTotal < 1 {
		return fmt.Errorf("%w: max_total must be >= 1", ErrInvalidConfig)
	}
	if c.TargetIdle > c.MaxTotal {
		return fmt.Errorf("%w: target_idle (%d) exceeds max_total (%d)", ErrInvalidConfig, c.TargetIdle, c.MaxTotal)
	}
	if c.MaxWarmConcurrency <= 0 {
		c.MaxWarmConcurrency = 2
	}
	if c.RecycleWorkers <= 0 {
		c.RecycleWorkers = 2
	}
	if c.DefaultLeaseTTL <= 0 {
		c.DefaultLeaseTTL = 5 * time.Minute
	}
	if c.IdleTrimInterval <= 0 {
		c.IdleTrimInterval = 30 * time.Second
	}
	if c.BaseConfig == nil {
		c.BaseConfig = provider.DefaultSandboxConfig
	}
	return nil
}

// Lease represents an active session's exclusive rental of a sandbox instance.
type Lease struct {
	SessionID      string
	SandboxID      string
	Instance       provider.SandboxInstance
	WarmHit        bool
	AcquireMS      int64
	LeasedAt       time.Time
	LeaseExpiresAt time.Time
}

// Stats exposes a point-in-time snapshot of Warm Pool health and watermarks.
type Stats struct {
	Warming           int   `json:"warming"`
	Idle              int   `json:"idle"`
	Leased            int   `json:"leased"`
	Dirty             int   `json:"dirty"`
	RecycledTotal     int64 `json:"recycled_total"`
	WarmHits          int64 `json:"warm_hits"`
	ColdMisses        int64 `json:"cold_misses"`
	TotalAcquired     int64 `json:"total_acquired"`
	TotalReleased     int64 `json:"total_released"`
	TotalCreateErrors int64 `json:"total_create_errors"`
	LowWatermark      int   `json:"low_watermark"`
	HighWatermark     int   `json:"high_watermark"`
	MaxTotal          int   `json:"max_total"`
}
