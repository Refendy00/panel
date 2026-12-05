package main

import (
	"io"
	"log"
	"os"
	"sync"
	"sync/atomic"
)

// debugAccounting enables per-chunk accounting logs (SSH_DEBUG_ACCOUNTING=1).
// Intended only for troubleshooting; never enable in production (log spam).
var debugAccounting = os.Getenv("SSH_DEBUG_ACCOUNTING") == "1"

// sessionConn is the minimal interface a tracked SSH session must satisfy.
// *ssh.ServerConn implements it; tests use a fake.
type sessionConn interface {
	Close() error
}

// UserTracker holds one user's live sessions and byte counter.
type UserTracker struct {
	UsedBytes atomic.Uint64
	mu        sync.Mutex
	sessions  []sessionConn
}

// TrackerRegistry maps username -> *UserTracker.
type TrackerRegistry struct {
	mu       sync.RWMutex
	trackers map[string]*UserTracker
}

func NewTrackerRegistry() *TrackerRegistry {
	return &TrackerRegistry{trackers: make(map[string]*UserTracker)}
}

func (r *TrackerRegistry) getOrCreate(username string) *UserTracker {
	r.mu.RLock()
	t, ok := r.trackers[username]
	r.mu.RUnlock()
	if ok {
		return t
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if t, ok := r.trackers[username]; ok {
		return t
	}
	t = &UserTracker{}
	r.trackers[username] = t
	return t
}

// SessionCount returns the number of live sessions for a user.
func (r *TrackerRegistry) SessionCount(username string) int {
	r.mu.RLock()
	t, ok := r.trackers[username]
	r.mu.RUnlock()
	if !ok {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.sessions)
}

// Register records a new session. If the session count exceeds maxIP,
// the OLDEST session is closed (blueprint v1 behaviour, §3.6).
// maxIP < 1 is treated as 1.
func (r *TrackerRegistry) Register(username string, conn sessionConn, maxIP int) sessionConn {
	if maxIP < 1 {
		maxIP = 1
	}
	t := r.getOrCreate(username)
	t.mu.Lock()
	defer t.mu.Unlock()
	t.sessions = append(t.sessions, conn)
	for len(t.sessions) > maxIP {
		oldest := t.sessions[0]
		t.sessions = t.sessions[1:]
		// Close in a goroutine: Close() can block briefly on a live
		// connection and must not stall the new session's login.
		go oldest.Close()
	}
	return conn
}

// Unregister removes a session that ended on its own (or was kicked).
func (r *TrackerRegistry) Unregister(username string, conn sessionConn) {
	r.mu.RLock()
	t, ok := r.trackers[username]
	r.mu.RUnlock()
	if !ok {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for i, s := range t.sessions {
		if s == conn {
			t.sessions = append(t.sessions[:i], t.sessions[i+1:]...)
			return
		}
	}
}

// Kick closes ALL live sessions of a user (internal API /kick).
func (r *TrackerRegistry) Kick(username string) int {
	r.mu.RLock()
	t, ok := r.trackers[username]
	r.mu.RUnlock()
	if !ok {
		return 0
	}
	t.mu.Lock()
	sessions := append([]sessionConn(nil), t.sessions...)
	t.sessions = nil
	t.mu.Unlock()
	for _, s := range sessions {
		_ = s.Close()
	}
	return len(sessions)
}

// AddBytes adds n bytes to a user's counter (both directions of a relay).
func (r *TrackerRegistry) AddBytes(username string, n uint64) {
	if n == 0 {
		return
	}
	r.getOrCreate(username).UsedBytes.Add(n)
	if debugAccounting {
		log.Printf("DEBUG accounting: user=%s +%d total=%d", username, n, r.getOrCreate(username).UsedBytes.Load())
	}
}

// SnapshotAndReset atomically swaps every user's counter to 0 and returns
// the deltas (only users with > 0 bytes). Called by GET /stats every
// 10s by the panel job; a delta lost after a failed panel write is an
// accepted trade-off (same as the Xray node-stats pattern, §4.5).
func (r *TrackerRegistry) SnapshotAndReset() map[string]uint64 {
	out := make(map[string]uint64)
	r.mu.RLock()
	trackers := make(map[string]*UserTracker, len(r.trackers))
	for k, v := range r.trackers {
		trackers[k] = v
	}
	r.mu.RUnlock()
	for username, t := range trackers {
		if v := t.UsedBytes.Swap(0); v > 0 {
			out[username] = v
		}
	}
	return out
}

// countingWriter wraps a writer and adds every successfully written byte
// to the user's counter.
type countingWriter struct {
	w        io.Writer
	registry *TrackerRegistry
	username string
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	if n > 0 {
		c.registry.AddBytes(c.username, uint64(n))
	}
	return n, err
}

// relayCounted copies src -> dst, counting every byte written to the user.
// It returns when either side closes/errors.
func relayCounted(dst io.Writer, src io.Reader, username string, r *TrackerRegistry) error {
	_, err := relayCountedN(dst, src, username, r)
	return err
}

// relayCountedN is relayCounted that also reports the byte count copied.
func relayCountedN(dst io.Writer, src io.Reader, username string, r *TrackerRegistry) (int64, error) {
	return io.Copy(&countingWriter{w: dst, registry: r, username: username}, src)
}
