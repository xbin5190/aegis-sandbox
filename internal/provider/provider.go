package provider

import "context"

// SandboxInstance represents one live, isolated sandbox backed by a persistent worker.
type SandboxInstance interface {
	ID() string
	ProviderName() string
	RuntimeDir() string
	// PID returns the host-visible root process / PGID for diagnostics and reconciler cleanup.
	PID() int

	Ping(ctx context.Context) error
	Upload(ctx context.Context, files map[string][]byte) error
	Exec(ctx context.Context, req ExecRequest) (*ExecResult, error)
	Reset(ctx context.Context) error
	Close(ctx context.Context) error
}

// SandboxProvider is the pluggable backend abstraction (BwrapProvider in M1-M3;
// DockerProvider / RunscProvider can be plugged in without changing scheduler or pool).
type SandboxProvider interface {
	Name() string
	Capabilities() ProviderCapabilities
	Create(ctx context.Context, cfg SandboxConfig) (SandboxInstance, error)
}
