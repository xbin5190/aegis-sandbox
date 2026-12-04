package worker

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCleanSandboxRelPath(t *testing.T) {
	valid := []string{"orders.csv", "nested/dir/report.png", "./a/b.txt"}
	for _, p := range valid {
		if _, err := CleanSandboxRelPath(p); err != nil {
			t.Fatalf("expected %q to be valid, got %v", p, err)
		}
	}

	invalid := []string{"", "/etc/passwd", "../secret.txt", "a/../../etc/shadow", "..", ".", "a\\b.txt", "bad\x00name"}
	for _, p := range invalid {
		if _, err := CleanSandboxRelPath(p); !errors.Is(err, ErrInvalidPath) {
			t.Fatalf("expected ErrInvalidPath for %q, got %v", p, err)
		}
	}
}

func TestReadFrameRejectsOversizedAndEmptyFrames(t *testing.T) {
	var oversized bytes.Buffer
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], MaxFrameBytes+1)
	oversized.Write(hdr[:])

	var dst Frame
	if err := ReadFrame(&oversized, &dst); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("expected ErrFrameTooLarge, got %v", err)
	}

	var empty bytes.Buffer
	binary.BigEndian.PutUint32(hdr[:], 0)
	empty.Write(hdr[:])
	if err := ReadFrame(&empty, &dst); !errors.Is(err, ErrEmptyFrame) {
		t.Fatalf("expected ErrEmptyFrame, got %v", err)
	}
}

func TestUnixSocketReverseConnectAllOpsAndStreaming(t *testing.T) {
	// Always place Unix socket under native Linux /tmp, never /mnt/c
	dir, err := os.MkdirTemp("/tmp", "aegis-uds-test-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	defer os.RemoveAll(dir)

	sockPath := filepath.Join(dir, "worker.sock")
	ln, err := Listen(sockPath)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	// Simulated sandbox worker connecting back to host listener
	workerDone := make(chan error, 1)
	go func() {
		conn, err := net.Dial("unix", sockPath)
		if err != nil {
			workerDone <- err
			return
		}
		defer conn.Close()

		state := map[string]string{}
		for {
			var req Request
			if err := ReadFrame(conn, &req); err != nil {
				workerDone <- err
				return
			}
			switch req.Op {
			case OpPing:
				_ = WriteFrame(conn, Frame{ID: req.ID, Kind: FrameKindResponse, OK: true, Op: OpPing, WorkerPID: 4242})
			case OpUpload:
				for _, f := range req.Files {
					raw, _ := base64.StdEncoding.DecodeString(f.ContentBase64)
					state[f.Path] = string(raw)
				}
				_ = WriteFrame(conn, Frame{ID: req.ID, Kind: FrameKindResponse, OK: true, Op: OpUpload})
			case OpExec:
				if req.Stream {
					_ = WriteFrame(conn, Frame{ID: req.ID, Kind: FrameKindChunk, Stream: "stdout", Data: "line1\n"})
					_ = WriteFrame(conn, Frame{ID: req.ID, Kind: FrameKindChunk, Stream: "stderr", Data: "warn1\n"})
				}
				artBytes := []byte("fake-png-bytes")
				_ = WriteFrame(conn, Frame{
					ID:       req.ID,
					Kind:     FrameKindResponse,
					OK:       true,
					Op:       OpExec,
					ExitCode: 0,
					Stdout:   fmt.Sprintf("ran:%s|file=%s", req.Code, state["orders.csv"]),
					Stderr:   "warn1\n",
					Artifacts: []ArtifactPayload{{
						Name:          "diff.png",
						Mime:          "image/png",
						SizeBytes:     int64(len(artBytes)),
						ContentBase64: base64.StdEncoding.EncodeToString(artBytes),
					}},
					ExecMS:       7,
					MemoryPeakMB: 18.5,
				})
			case OpReset:
				clear(state)
				_ = WriteFrame(conn, Frame{ID: req.ID, Kind: FrameKindResponse, OK: true, Op: OpReset})
			case OpShutdown:
				_ = WriteFrame(conn, Frame{ID: req.ID, Kind: FrameKindResponse, OK: true, Op: OpShutdown})
				workerDone <- nil
				return
			}
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	client, err := ln.Accept(ctx)
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	defer client.Close()

	// 1. Ping
	pingResp, err := client.Ping(ctx)
	if err != nil || !pingResp.OK || pingResp.WorkerPID != 4242 {
		t.Fatalf("Ping failed: resp=%+v err=%v", pingResp, err)
	}

	// 2. Upload
	fp, err := NewFilePayload("orders.csv", []byte("id,amount\n1,259.00\n"))
	if err != nil {
		t.Fatalf("NewFilePayload: %v", err)
	}
	if upResp, err := client.Upload(ctx, []FilePayload{fp}); err != nil || !upResp.OK {
		t.Fatalf("Upload failed: resp=%+v err=%v", upResp, err)
	}

	// 3. Exec with streaming callback and artifact decoding
	var chunks []string
	execResp, err := client.Exec(ctx, "sum_orders()", nil, 2*time.Second, func(stream, data string) {
		chunks = append(chunks, stream+":"+data)
	})
	if err != nil || !execResp.OK || execResp.ExitCode != 0 {
		t.Fatalf("Exec failed: resp=%+v err=%v", execResp, err)
	}
	if len(chunks) != 2 || chunks[0] != "stdout:line1\n" || chunks[1] != "stderr:warn1\n" {
		t.Fatalf("unexpected chunks: %#v", chunks)
	}
	if len(execResp.Artifacts) != 1 {
		t.Fatalf("expected 1 artifact, got %d", len(execResp.Artifacts))
	}
	rawArt, err := execResp.Artifacts[0].Decode()
	if err != nil || string(rawArt) != "fake-png-bytes" {
		t.Fatalf("artifact decode mismatch: %q err=%v", string(rawArt), err)
	}

	// 4. Reset
	if resetResp, err := client.Reset(ctx); err != nil || !resetResp.OK {
		t.Fatalf("Reset failed: resp=%+v err=%v", resetResp, err)
	}

	// 5. Shutdown
	if err := client.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown failed: %v", err)
	}
	if err := <-workerDone; err != nil {
		t.Fatalf("mock worker error: %v", err)
	}
}

func TestClientContextTimeoutCancelsBlockedExec(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "aegis-uds-timeout-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	defer os.RemoveAll(dir)

	sockPath := filepath.Join(dir, "worker.sock")
	ln, err := Listen(sockPath)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	unblock := make(chan struct{})
	defer close(unblock)

	go func() {
		conn, err := net.Dial("unix", sockPath)
		if err != nil {
			return
		}
		defer conn.Close()
		var req Request
		_ = ReadFrame(conn, &req)
		<-unblock // Hang deliberately without replying
	}()

	acceptCtx, acceptCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer acceptCancel()
	client, err := ln.Accept(acceptCtx)
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	defer client.Close()

	execCtx, execCancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer execCancel()

	start := time.Now()
	_, err = client.Exec(execCtx, "while True: pass", nil, 100*time.Millisecond, nil)
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v", err)
	}
	if elapsed > time.Second {
		t.Fatalf("timeout took too long: %v", elapsed)
	}
}
