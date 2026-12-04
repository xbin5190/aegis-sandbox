package streaming

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/xbin5190/aegis-sandbox/internal/pool"
	"github.com/xbin5190/aegis-sandbox/internal/provider"
	"github.com/xbin5190/aegis-sandbox/internal/reconciler"
	"github.com/xbin5190/aegis-sandbox/internal/scheduler"
)

// Server exposes the Go control-plane REST + SSE API for sessions, streaming execution,
// artifact retrieval, and live pool/scheduler/reconciler observability.
type Server struct {
	prov               provider.SandboxProvider
	pool               *pool.Pool
	sched              *scheduler.Scheduler
	rec                *reconciler.Reconciler
	artifacts          *ArtifactStore
	webDir             string
	securityReportPath string
	benchReportPath    string
	mux                *http.ServeMux
}

// Dependencies wires control-plane components into the HTTP/SSE Server.
type Dependencies struct {
	Provider           provider.SandboxProvider
	Pool               *pool.Pool
	Scheduler          *scheduler.Scheduler
	Reconciler         *reconciler.Reconciler
	Artifacts          *ArtifactStore
	WebDir             string
	SecurityReportPath string
	BenchReportPath    string
}

// NewServer builds the HTTP/SSE Server handler.
func NewServer(deps Dependencies) *Server {
	arts := deps.Artifacts
	if arts == nil {
		arts = NewArtifactStore(256)
	}
	s := &Server{
		prov:               deps.Provider,
		pool:               deps.Pool,
		sched:              deps.Scheduler,
		rec:                deps.Reconciler,
		artifacts:          arts,
		webDir:             deps.WebDir,
		securityReportPath: deps.SecurityReportPath,
		benchReportPath:    deps.BenchReportPath,
		mux:                http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

// Artifacts returns the server's ArtifactStore so MCP or other handlers can share it.
func (s *Server) Artifacts() *ArtifactStore {
	return s.artifacts
}

// Mux returns the underlying ServeMux for mounting additional routes (e.g. M4 MCP or web UI).
func (s *Server) Mux() *http.ServeMux {
	return s.mux
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Accept")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	s.mux.ServeHTTP(w, r)
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("GET /healthz", s.handleHealth)
	s.mux.HandleFunc("GET /metrics", s.handleMetrics)
	s.mux.HandleFunc("GET /api/v1/stats", s.handleStats)
	s.mux.HandleFunc("POST /api/v1/sessions", s.handleCreateSession)
	s.mux.HandleFunc("POST /api/v1/sessions/{id}/heartbeat", s.handleHeartbeat)
	s.mux.HandleFunc("DELETE /api/v1/sessions/{id}", s.handleReleaseSession)
	s.mux.HandleFunc("POST /api/v1/exec", s.handleExecSync)
	s.mux.HandleFunc("POST /api/v1/exec/stream", s.handleExecStream)
	s.mux.HandleFunc("GET /api/v1/artifacts/{id}", s.handleGetArtifact)
	s.mux.HandleFunc("GET /api/v1/reports/security", s.handleReportFile(s.securityReportPath))
	s.mux.HandleFunc("GET /api/v1/reports/bench", s.handleReportFile(s.benchReportPath))
	if s.webDir != "" {
		if info, err := os.Stat(s.webDir); err == nil && info.IsDir() {
			s.mux.Handle("/", http.FileServer(http.Dir(s.webDir)))
		}
	}
}

func (s *Server) handleReportFile(path string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if strings.TrimSpace(path) == "" {
			writeError(w, http.StatusNotFound, "report path not configured")
			return
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			writeError(w, http.StatusNotFound, "report not found: "+err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw)
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"provider":     s.prov.Name(),
		"capabilities": s.prov.Capabilities(),
		"timestamp":    time.Now().UTC().Format(time.RFC3339),
	})
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	resp := map[string]any{
		"provider":     s.prov.Name(),
		"capabilities": s.prov.Capabilities(),
		"pool":         s.pool.Stats(),
		"scheduler":    s.sched.Stats(),
	}
	if s.rec != nil {
		resp["reconciler"] = s.rec.Stats()
	}
	writeJSON(w, http.StatusOK, resp)
}

type createSessionReq struct {
	SessionID string `json:"session_id,omitempty"`
	TTLSec    int    `json:"ttl_sec,omitempty"`
}

func (s *Server) handleCreateSession(w http.ResponseWriter, r *http.Request) {
	var req createSessionReq
	if r.ContentLength > 0 {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid json body: "+err.Error())
			return
		}
	}
	var ttl time.Duration
	if req.TTLSec > 0 {
		ttl = time.Duration(req.TTLSec) * time.Second
	}
	info, err := s.sched.CreateOrGetSession(r.Context(), req.SessionID, ttl)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, info)
}

type heartbeatReq struct {
	TTLSec int `json:"ttl_sec,omitempty"`
}

func (s *Server) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req heartbeatReq
	if r.ContentLength > 0 {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid json body: "+err.Error())
			return
		}
	}
	var ttl time.Duration
	if req.TTLSec > 0 {
		ttl = time.Duration(req.TTLSec) * time.Second
	}
	exp, err := s.sched.Heartbeat(id, ttl)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"session_id":       id,
		"lease_expires_at": exp,
	})
}

func (s *Server) handleReleaseSession(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.sched.ReleaseSession(id, "api_release"); err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"session_id": id,
		"released":   true,
	})
}

type execHTTPReq struct {
	SessionID  string            `json:"session_id,omitempty"`
	Code       string            `json:"code"`
	Files      map[string]string `json:"files,omitempty"`
	TimeoutSec float64           `json:"timeout_sec,omitempty"`
	AutoCreate *bool             `json:"auto_create,omitempty"`
}

func (s *Server) parseExecReq(w http.ResponseWriter, r *http.Request) (scheduler.ExecTask, bool) {
	var req execHTTPReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<20)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json body: "+err.Error())
		return scheduler.ExecTask{}, false
	}
	if strings.TrimSpace(req.Code) == "" {
		writeError(w, http.StatusBadRequest, "code is required")
		return scheduler.ExecTask{}, false
	}
	autoCreate := true
	if req.AutoCreate != nil {
		autoCreate = *req.AutoCreate
	}
	var files map[string][]byte
	if len(req.Files) > 0 {
		files = make(map[string][]byte, len(req.Files))
		for k, v := range req.Files {
			files[k] = []byte(v)
		}
	}
	var timeout time.Duration
	if req.TimeoutSec > 0 {
		timeout = time.Duration(req.TimeoutSec * float64(time.Second))
	}
	return scheduler.ExecTask{
		SessionID:  req.SessionID,
		AutoCreate: autoCreate,
		Code:       req.Code,
		Files:      files,
		Timeout:    timeout,
	}, true
}

func (s *Server) storeArtifacts(res *provider.ExecResult) {
	if res == nil || len(res.Artifacts) == 0 {
		return
	}
	for i := range res.Artifacts {
		art := &res.Artifacts[i]
		if len(art.Data) > 0 && art.PathOrURL == "" {
			id := s.artifacts.Put(art.Name, art.Mime, art.Data)
			art.PathOrURL = "/api/v1/artifacts/" + id
		}
	}
}

func (s *Server) handleExecSync(w http.ResponseWriter, r *http.Request) {
	task, ok := s.parseExecReq(w, r)
	if !ok {
		return
	}
	res, err := s.sched.Execute(r.Context(), task)
	if res != nil {
		s.storeArtifacts(res)
		// Security blocks / timeouts still carry structured ExecResult for caller inspection
		writeJSON(w, http.StatusOK, res)
		return
	}
	writeMappedError(w, err)
}

func (s *Server) handleExecStream(w http.ResponseWriter, r *http.Request) {
	task, ok := s.parseExecReq(w, r)
	if !ok {
		return
	}

	sse, err := NewSSEWriter(w)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer sse.MarkClosed()

	task.OnEvent = func(ev provider.StreamEvent) {
		switch ev.Type {
		case "stdout", "stderr":
			_ = sse.WriteEvent(ev.Type, map[string]any{
				"data":      ev.Data,
				"timestamp": ev.Timestamp.UTC().Format(time.RFC3339Nano),
			})
		}
	}

	res, execErr := s.sched.Execute(r.Context(), task)
	if res == nil {
		_ = sse.WriteEvent("security_event", map[string]any{
			"security_blocked": false,
			"error":            execErr.Error(),
		})
		_ = sse.WriteEvent("done", map[string]any{
			"ok":    false,
			"error": execErr.Error(),
		})
		return
	}

	s.storeArtifacts(res)

	if res.SecurityBlocked {
		_ = sse.WriteEvent("security_event", map[string]any{
			"session_id":       res.SessionID,
			"security_blocked": true,
			"block_reason":     res.BlockReason,
			"error":            res.Error,
		})
	}

	for _, art := range res.Artifacts {
		_ = sse.WriteEvent("artifact", art)
	}

	_ = sse.WriteEvent("metrics", res.Metrics)
	_ = sse.WriteEvent("done", res)
}

func (s *Server) handleGetArtifact(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	art, ok := s.artifacts.Get(id)
	if !ok {
		writeError(w, http.StatusNotFound, "artifact not found")
		return
	}
	mime := art.Mime
	if mime == "" {
		mime = "application/octet-stream"
	}
	w.Header().Set("Content-Type", mime)
	w.Header().Set("Content-Disposition", `inline; filename="`+art.Name+`"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(art.Data)
}

func writeMappedError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, scheduler.ErrQueueFull), errors.Is(err, pool.ErrPoolExhausted):
		writeError(w, http.StatusTooManyRequests, err.Error())
	case errors.Is(err, scheduler.ErrSessionNotFound), errors.Is(err, pool.ErrSessionNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, provider.ErrInvalidConfig):
		writeError(w, http.StatusBadRequest, err.Error())
	default:
		writeError(w, http.StatusInternalServerError, err.Error())
	}
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{
		"ok":    false,
		"error": msg,
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
