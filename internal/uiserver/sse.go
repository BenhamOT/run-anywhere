package uiserver

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"time"
)

// Live updates: the server polls the disk and pushes snapshots over SSE.
// One shared poller runs while anyone is subscribed and stops when the
// last subscriber leaves. Each tick is one session.List — a ReadDir, a few
// small ReadFiles, a flock probe per session — hashed and broadcast ONLY
// on change, so an idle machine costs a hash per second and no traffic.
//
// Deliberately not fsnotify: it is a non-trivial third-party dependency in
// a project whose pitch is boring auditable dependencies; state.json is
// written temp+rename, exactly the pattern naive watchers miss or
// double-fire on; and it could not replace the poll anyway, because
// Info.Live comes from a flock probe and a dying daemon touches no file.
//
// The stream carries no secrets and the client consumes it with fetch + a
// reader — never EventSource, which cannot set the token header.
const (
	maxSubscribers    = 8
	heartbeatInterval = 15 * time.Second
	// diskSampleEvery spaces out DiskBytes, a WalkDir over the whole VM
	// dir — too heavy for every tick, cheap every tenth.
	diskSampleEvery = 10
)

// heartbeat is the SSE comment subscribers write through as-is; a comment
// line keeps proxies and the client's reader aware the stream is alive.
var heartbeat = []byte(": heartbeat")

type sseHub struct {
	s *Server

	mu       sync.Mutex
	subs     map[chan []byte]struct{}
	stopPoll chan struct{}

	lastHash  [sha256.Size]byte
	diskCache map[string]int64
	ticks     int
}

func newSSEHub(s *Server) *sseHub {
	return &sseHub{s: s, subs: map[chan []byte]struct{}{}}
}

var errTooManySubscribers = errors.New("too many live-update subscribers (cap 8) — close another RunAnywhere tab")

// subscribe registers a listener, starting the shared poller when it is
// the first one.
func (h *sseHub) subscribe() (chan []byte, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.subs) >= maxSubscribers {
		return nil, errTooManySubscribers
	}
	ch := make(chan []byte, 8)
	h.subs[ch] = struct{}{}
	if len(h.subs) == 1 {
		h.stopPoll = make(chan struct{})
		h.lastHash = [sha256.Size]byte{}
		go h.poll(h.stopPoll)
	}
	return ch, nil
}

func (h *sseHub) unsubscribe(ch chan []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.subs, ch)
	if len(h.subs) == 0 && h.stopPoll != nil {
		close(h.stopPoll)
		h.stopPoll = nil
	}
}

// active reports whether the shared poller is running (tests).
func (h *sseHub) active() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.stopPoll != nil
}

// snapshot builds the session list payload the stream and its first event
// share. Disk sizes ride the snapshot from a cache refreshed every tenth
// tick — DiskBytes walks the whole VM dir and must not run at poll rate.
func (h *sseHub) snapshot(sampleDisk bool) []byte {
	infos, err := h.s.ops.List()
	if err != nil {
		b, _ := json.Marshal(apiError{Error: err.Error(), Kind: "unknown", Source: "disk"})
		return b
	}
	h.mu.Lock()
	if h.diskCache == nil || sampleDisk {
		h.diskCache = map[string]int64{}
		for _, in := range infos {
			if in.State.Spec.Persist {
				name := in.State.Spec.Name
				h.mu.Unlock()
				size := h.s.ops.DiskBytes(name)
				h.mu.Lock()
				h.diskCache[name] = size
			}
		}
	}
	cache := h.diskCache
	h.mu.Unlock()

	rows := make([]sessionRow, 0, len(infos))
	for _, in := range infos {
		row := makeRow(in)
		row.DiskBytes = cache[in.State.Spec.Name]
		rows = append(rows, row)
	}
	b, _ := json.Marshal(sessionsView{Sessions: rows, Source: "disk"})
	return b
}

func (h *sseHub) poll(stop chan struct{}) {
	// Seed the hash from the state each subscriber's initial snapshot just
	// showed them, so the first tick broadcasts only if something has
	// actually moved since.
	seed := sha256.Sum256(h.snapshot(true))
	h.mu.Lock()
	h.lastHash = seed
	h.mu.Unlock()

	ticker := time.NewTicker(h.s.poll)
	defer ticker.Stop()
	lastSent := time.Now()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			h.mu.Lock()
			h.ticks++
			sample := h.ticks%diskSampleEvery == 0
			h.mu.Unlock()

			payload := h.snapshot(sample)
			hash := sha256.Sum256(payload)
			h.mu.Lock()
			changed := hash != h.lastHash
			if changed {
				h.lastHash = hash
			}
			h.mu.Unlock()
			switch {
			case changed:
				h.broadcast(payload)
				lastSent = time.Now()
			case time.Since(lastSent) >= heartbeatInterval:
				h.broadcast(heartbeat)
				lastSent = time.Now()
			}
		}
	}
}

// broadcast never blocks the poller: a subscriber that has stopped reading
// misses a frame and catches up on the next change.
func (h *sseHub) broadcast(payload []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.subs {
		select {
		case ch <- payload:
		default:
		}
	}
}

// handleEvents is GET /api/events: the token-authenticated SSE stream. The
// browser consumes it with fetch + response.body.getReader() — EventSource
// cannot set the token header, and a token in a query string is not
// recoverable from logs and history.
func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		writeAPIError(w, http.StatusInternalServerError, apiError{Error: "streaming unsupported", Kind: "unknown", Source: "disk"})
		return
	}
	ch, err := s.sse.subscribe()
	if err != nil {
		writeAPIError(w, http.StatusServiceUnavailable, apiError{Error: err.Error(), Kind: "unknown", Source: "disk"})
		return
	}
	defer s.sse.unsubscribe(ch)

	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	writeEvent(w, s.sse.snapshot(true))
	fl.Flush()

	for {
		select {
		case <-r.Context().Done():
			return
		case payload := <-ch:
			writeEvent(w, payload)
			fl.Flush()
		}
	}
}

// writeEvent frames one payload: comments (heartbeats) pass through as-is,
// data gets the "data:" prefix. Payloads are single-line JSON.
func writeEvent(w http.ResponseWriter, payload []byte) {
	if len(payload) > 0 && payload[0] == ':' {
		w.Write(append(payload, '\n', '\n'))
		return
	}
	w.Write([]byte("data: "))
	w.Write(payload)
	w.Write([]byte("\n\n"))
}
