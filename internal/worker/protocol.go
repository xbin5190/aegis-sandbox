package worker

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
)

const (
	// MaxFrameBytes caps any single IPC frame (16 MiB) so a compromised worker
	// cannot OOM the Go control plane with a forged length prefix.
	MaxFrameBytes uint32 = 16 * 1024 * 1024
)

var (
	ErrFrameTooLarge = errors.New("worker: ipc frame exceeds max size")
	ErrEmptyFrame    = errors.New("worker: empty ipc frame")
	ErrInvalidPath   = errors.New("worker: invalid sandbox file path")
	ErrProtocol      = errors.New("worker: protocol violation")
)

type OpType string

const (
	OpPing     OpType = "ping"
	OpExec     OpType = "exec"
	OpUpload   OpType = "upload"
	OpReset    OpType = "reset"
	OpShutdown OpType = "shutdown"
)

type FrameKind string

const (
	FrameKindChunk    FrameKind = "chunk"
	FrameKindResponse FrameKind = "response"
)

// FilePayload transports a single file into sandbox /work in a binary-safe way.
type FilePayload struct {
	Path          string `json:"path"`
	ContentBase64 string `json:"content_base64"`
}

// NewFilePayload validates the relative path and encodes raw bytes as base64.
func NewFilePayload(relPath string, content []byte) (FilePayload, error) {
	cleaned, err := CleanSandboxRelPath(relPath)
	if err != nil {
		return FilePayload{}, err
	}
	return FilePayload{
		Path:          cleaned,
		ContentBase64: base64.StdEncoding.EncodeToString(content),
	}, nil
}

// CleanSandboxRelPath rejects absolute paths, backslashes, NUL bytes, and parent traversal.
func CleanSandboxRelPath(p string) (string, error) {
	if p == "" || strings.ContainsRune(p, '\x00') || strings.Contains(p, "\\") {
		return "", fmt.Errorf("%w: %q", ErrInvalidPath, p)
	}
	if strings.HasPrefix(p, "/") {
		return "", fmt.Errorf("%w: absolute path not allowed (%q)", ErrInvalidPath, p)
	}
	cleaned := path.Clean(p)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", fmt.Errorf("%w: path traversal not allowed (%q)", ErrInvalidPath, p)
	}
	return cleaned, nil
}

// Request is sent from the Go control plane to the sandboxed Python worker.
type Request struct {
	ID        string        `json:"id"`
	Op        OpType        `json:"op"`
	Code      string        `json:"code,omitempty"`
	TimeoutMS int64         `json:"timeout_ms,omitempty"`
	Files     []FilePayload `json:"files,omitempty"`
	Stream    bool          `json:"stream,omitempty"`
}

// ArtifactPayload carries a generated file returned by the worker from /work.
type ArtifactPayload struct {
	Name          string `json:"name"`
	Mime          string `json:"mime"`
	SizeBytes     int64  `json:"size_bytes"`
	ContentBase64 string `json:"content_base64"`
}

// Decode returns the raw artifact bytes.
func (a ArtifactPayload) Decode() ([]byte, error) {
	return base64.StdEncoding.DecodeString(a.ContentBase64)
}

// Frame is sent from the sandboxed worker back to the Go control plane.
// A single request may produce zero or more FrameKindChunk frames followed by one FrameKindResponse.
type Frame struct {
	ID           string            `json:"id"`
	Kind         FrameKind         `json:"kind"`
	Stream       string            `json:"stream,omitempty"` // "stdout" | "stderr" when Kind == chunk
	Data         string            `json:"data,omitempty"`   // chunk payload when Kind == chunk
	OK           bool              `json:"ok,omitempty"`
	Op           OpType            `json:"op,omitempty"`
	ExitCode     int               `json:"exit_code,omitempty"`
	Stdout       string            `json:"stdout,omitempty"`
	Stderr       string            `json:"stderr,omitempty"`
	Artifacts    []ArtifactPayload `json:"artifacts,omitempty"`
	ExecMS       int64             `json:"exec_ms,omitempty"`
	MemoryPeakMB float64           `json:"memory_peak_mb,omitempty"`
	WorkerPID    int               `json:"worker_pid,omitempty"`
	Error        string            `json:"error,omitempty"`
}

// WriteFrame encodes v as JSON and writes [4-byte big-endian length][JSON bytes].
func WriteFrame(w io.Writer, v any) error {
	payload, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("worker: marshal frame: %w", err)
	}
	if len(payload) == 0 {
		return ErrEmptyFrame
	}
	if uint64(len(payload)) > uint64(MaxFrameBytes) {
		return fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, len(payload), MaxFrameBytes)
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err = w.Write(payload)
	return err
}

// ReadFrame reads [4-byte big-endian length][JSON bytes] into dst while enforcing MaxFrameBytes.
func ReadFrame(r io.Reader, dst any) error {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 {
		return ErrEmptyFrame
	}
	if n > MaxFrameBytes {
		return fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, n, MaxFrameBytes)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return err
	}
	if err := json.Unmarshal(buf, dst); err != nil {
		return fmt.Errorf("%w: unmarshal json: %v", ErrProtocol, err)
	}
	return nil
}
