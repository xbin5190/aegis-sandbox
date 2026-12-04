package streaming

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// SSEWriter writes standard Server-Sent Events frames (`event: <type>\ndata: <json>\n\n`)
// with mutex protection and immediate flushing.
type SSEWriter struct {
	mu      sync.Mutex
	w       http.ResponseWriter
	flusher http.Flusher
	closed  bool
}

// NewSSEWriter configures SSE headers and prepares a flushing writer.
func NewSSEWriter(w http.ResponseWriter) (*SSEWriter, error) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		return nil, fmt.Errorf("streaming: response writer does not support flushing")
	}
	h := w.Header()
	h.Set("Content-Type", "text/event-stream; charset=utf-8")
	h.Set("Cache-Control", "no-cache, no-transform")
	h.Set("Connection", "keep-alive")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()
	return &SSEWriter{w: w, flusher: flusher}, nil
}

// WriteEvent serializes payload as single-line JSON and flushes immediately.
func (s *SSEWriter) WriteEvent(eventType string, payload any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	if _, err := fmt.Fprintf(s.w, "event: %s\ndata: %s\n\n", eventType, raw); err != nil {
		return err
	}
	s.flusher.Flush()
	return nil
}

// MarkClosed stops any late async callbacks from writing after handler exit.
func (s *SSEWriter) MarkClosed() {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
}

// StoredArtifact holds generated sandbox output bytes for HTTP download (/api/v1/artifacts/{id}).
type StoredArtifact struct {
	ID        string
	Name      string
	Mime      string
	Data      []byte
	CreatedAt time.Time
}

// ArtifactStore is a concurrency-safe, bounded FIFO in-memory store for generated artifacts.
type ArtifactStore struct {
	mu       sync.RWMutex
	maxItems int
	order    []string
	items    map[string]StoredArtifact
	seq      atomic.Uint64
}

// NewArtifactStore creates an ArtifactStore keeping at most maxItems recent artifacts.
func NewArtifactStore(maxItems int) *ArtifactStore {
	if maxItems <= 0 {
		maxItems = 256
	}
	return &ArtifactStore{
		maxItems: maxItems,
		items:    make(map[string]StoredArtifact, maxItems),
	}
}

// Put stores artifact bytes and returns a unique artifact ID.
func (a *ArtifactStore) Put(name, mime string, data []byte) string {
	id := fmt.Sprintf("art-%d-%d", time.Now().UnixMilli(), a.seq.Add(1))
	cp := append([]byte(nil), data...)
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.order) >= a.maxItems {
		oldest := a.order[0]
		a.order = a.order[1:]
		delete(a.items, oldest)
	}
	a.order = append(a.order, id)
	a.items[id] = StoredArtifact{
		ID:        id,
		Name:      name,
		Mime:      mime,
		Data:      cp,
		CreatedAt: time.Now().UTC(),
	}
	return id
}

// Get retrieves a stored artifact by ID.
func (a *ArtifactStore) Get(id string) (StoredArtifact, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	item, ok := a.items[id]
	return item, ok
}
