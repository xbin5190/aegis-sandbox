package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/xbin5190/aegis-sandbox/internal/provider"
	"github.com/xbin5190/aegis-sandbox/internal/scheduler"
	"github.com/xbin5190/aegis-sandbox/internal/streaming"
)

const (
	DefaultProtocolVersion = "2025-03-26"
	ServerName             = "aegis-sandbox"
	ServerVersion          = "0.4.0"
)

// JSON-RPC 2.0 wire types for standard MCP (Streamable HTTP & stdio).
type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type toolDefinition struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

type textContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type toolCallResult struct {
	Content           []textContent `json:"content"`
	StructuredContent any           `json:"structuredContent,omitempty"`
	IsError           bool          `json:"isError"`
}

// Server exposes aegis-sandbox over standard Model Context Protocol (MCP)
// via both Streamable HTTP (/mcp) and stdio transports.
type Server struct {
	sched     *scheduler.Scheduler
	artifacts *streaming.ArtifactStore
}

// NewServer constructs an MCP Server backed by Scheduler and ArtifactStore.
func NewServer(sched *scheduler.Scheduler, artifacts *streaming.ArtifactStore) *Server {
	if artifacts == nil {
		artifacts = streaming.NewArtifactStore(256)
	}
	return &Server{
		sched:     sched,
		artifacts: artifacts,
	}
}

// HandleRPC processes a single JSON-RPC 2.0 MCP message.
// Returns (nil, nil) for notifications that expect no response body.
func (s *Server) HandleRPC(ctx context.Context, raw []byte) (*rpcResponse, error) {
	var req rpcRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return &rpcResponse{
			JSONRPC: "2.0",
			Error:   &rpcError{Code: -32700, Message: "parse error: " + err.Error()},
		}, nil
	}
	if req.JSONRPC != "" && req.JSONRPC != "2.0" {
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32600, Message: "invalid jsonrpc version"},
		}, nil
	}

	// Notifications have no id or begin with notifications/
	if strings.HasPrefix(req.Method, "notifications/") && len(req.ID) == 0 {
		return nil, nil
	}

	switch req.Method {
	case "initialize":
		return s.handleInitialize(req), nil
	case "notifications/initialized":
		return nil, nil
	case "ping":
		return &rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}, nil
	case "tools/list":
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": s.toolDefinitions()},
		}, nil
	case "tools/call":
		return s.handleToolsCall(ctx, req), nil
	default:
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: "method not found: " + req.Method},
		}, nil
	}
}

// ServeHTTP implements Streamable HTTP MCP transport on /mcp.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"protocol": "mcp",
			"version":  DefaultProtocolVersion,
			"server":   ServerName,
			"tools":    []string{"sandbox_create_or_get_session", "sandbox_exec_python", "sandbox_release_session"},
		})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 16<<20))
	if err != nil {
		http.Error(w, "read body failed", http.StatusBadRequest)
		return
	}

	resp, _ := s.HandleRPC(r.Context(), body)
	if resp == nil {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

// ServeStdio serves line-delimited JSON-RPC 2.0 MCP requests over r/w until EOF or ctx cancel.
func (s *Server) ServeStdio(ctx context.Context, r io.Reader, w io.Writer) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	enc := json.NewEncoder(w)

	for sc.Scan() {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		resp, err := s.HandleRPC(ctx, []byte(line))
		if err != nil {
			return err
		}
		if resp != nil {
			if err := enc.Encode(resp); err != nil {
				return err
			}
		}
	}
	return sc.Err()
}

func (s *Server) handleInitialize(req rpcRequest) *rpcResponse {
	var params struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	_ = json.Unmarshal(req.Params, &params)
	proto := params.ProtocolVersion
	if proto == "" {
		proto = DefaultProtocolVersion
	}
	return &rpcResponse{
		JSONRPC: "2.0",
		ID:      req.ID,
		Result: map[string]any{
			"protocolVersion": proto,
			"capabilities": map[string]any{
				"tools": map[string]any{"listChanged": false},
			},
			"serverInfo": map[string]any{
				"name":    ServerName,
				"version": ServerVersion,
			},
		},
	}
}

func (s *Server) toolDefinitions() []toolDefinition {
	return []toolDefinition{
		{
			Name:        "sandbox_create_or_get_session",
			Description: "Lease a pre-warmed Linux isolated Python sandbox session from the Warm Pool (<30ms target) or renew an existing session.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"session_id": map[string]any{
						"type":        "string",
						"description": "Optional session identifier. If omitted, a new session ID is generated.",
					},
					"ttl_sec": map[string]any{
						"type":        "integer",
						"description": "Optional lease TTL in seconds (default 300).",
					},
				},
			},
		},
		{
			Name:        "sandbox_exec_python",
			Description: "Execute Python code inside a persistent 6-layer isolated Linux sandbox session. Supports multi-turn in-memory state, inline CSV/JSON file mounts under /work, and automatic PNG/CSV artifact extraction.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"session_id", "code"},
				"properties": map[string]any{
					"session_id": map[string]any{
						"type":        "string",
						"description": "Target sandbox session ID (auto-created if not yet leased).",
					},
					"code": map[string]any{
						"type":        "string",
						"description": "Python 3 source code to run in the stateful sandbox worker.",
					},
					"files": map[string]any{
						"type":                 "object",
						"additionalProperties": map[string]any{"type": "string"},
						"description":          "Optional map of relative path under /work to UTF-8 text content (e.g. orders.csv).",
					},
					"timeout_sec": map[string]any{
						"type":        "number",
						"description": "Optional execution timeout in seconds (default 15).",
					},
				},
			},
		},
		{
			Name:        "sandbox_release_session",
			Description: "Release and recycle a dirty sandbox session back to the Warm Pool so a clean replacement is warmed asynchronously.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"session_id"},
				"properties": map[string]any{
					"session_id": map[string]any{
						"type":        "string",
						"description": "Session ID to release and recycle.",
					},
				},
			},
		},
	}
}

func (s *Server) handleToolsCall(ctx context.Context, req rpcRequest) *rpcResponse {
	var params struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(req.Params, &params); err != nil {
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32602, Message: "invalid tools/call params: " + err.Error()},
		}
	}

	switch params.Name {
	case "sandbox_create_or_get_session":
		return s.callCreateOrGetSession(ctx, req.ID, params.Arguments)
	case "sandbox_exec_python":
		return s.callExecPython(ctx, req.ID, params.Arguments)
	case "sandbox_release_session":
		return s.callReleaseSession(req.ID, params.Arguments)
	default:
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32602, Message: "unknown tool: " + params.Name},
		}
	}
}

func (s *Server) callCreateOrGetSession(ctx context.Context, id json.RawMessage, rawArgs json.RawMessage) *rpcResponse {
	var args struct {
		SessionID string `json:"session_id"`
		TTLSec    int    `json:"ttl_sec"`
	}
	if len(rawArgs) > 0 {
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return toolErrorResp(id, "invalid arguments: "+err.Error())
		}
	}
	var ttl time.Duration
	if args.TTLSec > 0 {
		ttl = time.Duration(args.TTLSec) * time.Second
	}
	info, err := s.sched.CreateOrGetSession(ctx, args.SessionID, ttl)
	if err != nil {
		return toolErrorResp(id, err.Error())
	}
	return toolSuccessResp(id, info, false)
}

func (s *Server) callExecPython(ctx context.Context, id json.RawMessage, rawArgs json.RawMessage) *rpcResponse {
	var args struct {
		SessionID  string            `json:"session_id"`
		Code       string            `json:"code"`
		Files      map[string]string `json:"files"`
		TimeoutSec float64           `json:"timeout_sec"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return toolErrorResp(id, "invalid arguments: "+err.Error())
	}
	if strings.TrimSpace(args.Code) == "" {
		return toolErrorResp(id, "code is required")
	}

	var files map[string][]byte
	if len(args.Files) > 0 {
		files = make(map[string][]byte, len(args.Files))
		for k, v := range args.Files {
			files[k] = []byte(v)
		}
	}
	var timeout time.Duration
	if args.TimeoutSec > 0 {
		timeout = time.Duration(args.TimeoutSec * float64(time.Second))
	}

	res, err := s.sched.Execute(ctx, scheduler.ExecTask{
		SessionID:  args.SessionID,
		AutoCreate: true,
		Code:       args.Code,
		Files:      files,
		Timeout:    timeout,
	})
	if res == nil {
		if err == nil {
			err = errors.New("execution failed with empty result")
		}
		return toolErrorResp(id, err.Error())
	}

	// Store generated artifacts in ArtifactStore and populate path_or_url per contract
	for i := range res.Artifacts {
		art := &res.Artifacts[i]
		if len(art.Data) > 0 && art.PathOrURL == "" {
			aid := s.artifacts.Put(art.Name, art.Mime, art.Data)
			art.PathOrURL = "/api/v1/artifacts/" + aid
		}
	}

	return toolSuccessResp(id, res, !res.OK)
}

func (s *Server) callReleaseSession(id json.RawMessage, rawArgs json.RawMessage) *rpcResponse {
	var args struct {
		SessionID string `json:"session_id"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return toolErrorResp(id, "invalid arguments: "+err.Error())
	}
	if strings.TrimSpace(args.SessionID) == "" {
		return toolErrorResp(id, "session_id is required")
	}
	if err := s.sched.ReleaseSession(args.SessionID, "mcp_release"); err != nil {
		return toolErrorResp(id, err.Error())
	}
	return toolSuccessResp(id, map[string]any{
		"ok":         true,
		"session_id": args.SessionID,
		"released":   true,
	}, false)
}

func toolSuccessResp(id json.RawMessage, payload any, isErr bool) *rpcResponse {
	raw, err := json.Marshal(payload)
	if err != nil {
		return toolErrorResp(id, fmt.Sprintf("marshal tool result: %v", err))
	}
	return &rpcResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result: toolCallResult{
			Content:           []textContent{{Type: "text", Text: string(raw)}},
			StructuredContent: payload,
			IsError:           isErr,
		},
	}
}

func toolErrorResp(id json.RawMessage, msg string) *rpcResponse {
	payload := map[string]any{"ok": false, "error": msg}
	raw, _ := json.Marshal(payload)
	return &rpcResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result: toolCallResult{
			Content:           []textContent{{Type: "text", Text: string(raw)}},
			StructuredContent: payload,
			IsError:           true,
		},
	}
}

// Keep provider imported cleanly for callers inspecting ExecResult via MCP.
var _ = provider.ExecResult{}
