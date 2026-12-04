package worker

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// Listener accepts the reverse-connect Unix Domain Socket from a newly started sandbox worker.
// Host listens before spawning bwrap so startup has zero polling delay.
type Listener struct {
	ln       *net.UnixListener
	sockPath string
	closed   atomic.Bool
}

// Listen creates a fresh Unix Domain Socket at sockPath with mode 0660.
func Listen(sockPath string) (*Listener, error) {
	_ = os.Remove(sockPath)
	addr, err := net.ResolveUnixAddr("unix", sockPath)
	if err != nil {
		return nil, fmt.Errorf("worker: resolve unix addr: %w", err)
	}
	ln, err := net.ListenUnix("unix", addr)
	if err != nil {
		return nil, fmt.Errorf("worker: listen unix %s: %w", sockPath, err)
	}
	if err := os.Chmod(sockPath, 0o660); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return nil, fmt.Errorf("worker: chmod unix sock: %w", err)
	}
	return &Listener{ln: ln, sockPath: sockPath}, nil
}

// SocketPath returns the underlying Unix socket path.
func (l *Listener) SocketPath() string {
	return l.sockPath
}

// Accept waits for the worker to connect until ctx is canceled or times out.
func (l *Listener) Accept(ctx context.Context) (*Client, error) {
	if deadline, ok := ctx.Deadline(); ok {
		_ = l.ln.SetDeadline(deadline)
	}
	stop := context.AfterFunc(ctx, func() {
		_ = l.ln.SetDeadline(time.Now())
	})
	defer stop()
	defer func() { _ = l.ln.SetDeadline(time.Time{}) }()

	conn, err := l.ln.AcceptUnix()
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("worker: accept timeout/canceled: %w", ctx.Err())
		}
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return nil, fmt.Errorf("worker: accept timeout: %w", context.DeadlineExceeded)
		}
		return nil, fmt.Errorf("worker: accept unix: %w", err)
	}
	return NewClient(conn), nil
}

// Close closes the listening socket and removes the socket file.
func (l *Listener) Close() error {
	if !l.closed.CompareAndSwap(false, true) {
		return nil
	}
	err := l.ln.Close()
	_ = os.Remove(l.sockPath)
	return err
}

// Dial connects directly to an existing worker Unix Domain Socket.
func Dial(ctx context.Context, sockPath string) (*Client, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", sockPath)
	if err != nil {
		return nil, fmt.Errorf("worker: dial unix %s: %w", sockPath, err)
	}
	return NewClient(conn), nil
}

// Client is a concurrency-safe RPC client over a single worker Unix Domain Socket.
type Client struct {
	mu     sync.Mutex
	conn   net.Conn
	seq    atomic.Uint64
	closed atomic.Bool
}

// NewClient wraps an established net.Conn (typically *net.UnixConn).
func NewClient(conn net.Conn) *Client {
	return &Client{conn: conn}
}

func (c *Client) nextID(op OpType) string {
	n := c.seq.Add(1)
	return fmt.Sprintf("%s-%d", op, n)
}

// Ping checks worker liveness and returns worker PID metadata.
func (c *Client) Ping(ctx context.Context) (*Frame, error) {
	return c.call(ctx, Request{ID: c.nextID(OpPing), Op: OpPing}, nil)
}

// Upload writes binary-safe files into the sandbox /work directory.
func (c *Client) Upload(ctx context.Context, files []FilePayload) (*Frame, error) {
	for _, f := range files {
		if _, err := CleanSandboxRelPath(f.Path); err != nil {
			return nil, err
		}
	}
	return c.call(ctx, Request{
		ID:    c.nextID(OpUpload),
		Op:    OpUpload,
		Files: files,
	}, nil)
}

// Exec runs Python code inside the persistent worker namespace.
// If onChunk is non-nil, Stream is enabled and intermediate stdout/stderr chunks are forwarded.
func (c *Client) Exec(
	ctx context.Context,
	code string,
	files []FilePayload,
	timeout time.Duration,
	onChunk func(stream, data string),
) (*Frame, error) {
	for _, f := range files {
		if _, err := CleanSandboxRelPath(f.Path); err != nil {
			return nil, err
		}
	}
	req := Request{
		ID:        c.nextID(OpExec),
		Op:        OpExec,
		Code:      code,
		TimeoutMS: timeout.Milliseconds(),
		Files:     files,
		Stream:    onChunk != nil,
	}
	return c.call(ctx, req, onChunk)
}

// Reset clears user variables and temporary files inside the worker without respawning bwrap.
func (c *Client) Reset(ctx context.Context) (*Frame, error) {
	return c.call(ctx, Request{ID: c.nextID(OpReset), Op: OpReset}, nil)
}

// Shutdown asks the worker to exit cleanly and closes the socket.
func (c *Client) Shutdown(ctx context.Context) error {
	_, err := c.call(ctx, Request{ID: c.nextID(OpShutdown), Op: OpShutdown}, nil)
	closeErr := c.Close()
	if err != nil && !errors.Is(err, net.ErrClosed) {
		return err
	}
	return closeErr
}

// Close closes the underlying Unix Domain Socket.
func (c *Client) Close() error {
	if !c.closed.CompareAndSwap(false, true) {
		return nil
	}
	return c.conn.Close()
}

func (c *Client) call(ctx context.Context, req Request, onChunk func(stream, data string)) (*Frame, error) {
	if c.closed.Load() {
		return nil, net.ErrClosed
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.closed.Load() {
		return nil, net.ErrClosed
	}

	if deadline, ok := ctx.Deadline(); ok {
		_ = c.conn.SetDeadline(deadline)
	}
	stop := context.AfterFunc(ctx, func() {
		_ = c.conn.SetDeadline(time.Now())
	})
	defer stop()
	defer func() { _ = c.conn.SetDeadline(time.Time{}) }()

	if err := WriteFrame(c.conn, req); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return nil, context.DeadlineExceeded
		}
		return nil, err
	}

	for {
		var frame Frame
		if err := ReadFrame(c.conn, &frame); err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if errors.Is(err, os.ErrDeadlineExceeded) {
				return nil, context.DeadlineExceeded
			}
			return nil, err
		}
		if frame.ID != "" && frame.ID != req.ID {
			return nil, fmt.Errorf("%w: response id mismatch (want %q, got %q)", ErrProtocol, req.ID, frame.ID)
		}
		switch frame.Kind {
		case FrameKindChunk:
			if onChunk != nil {
				onChunk(frame.Stream, frame.Data)
			}
		case FrameKindResponse, "":
			return &frame, nil
		default:
			return nil, fmt.Errorf("%w: unknown frame kind %q", ErrProtocol, frame.Kind)
		}
	}
}
