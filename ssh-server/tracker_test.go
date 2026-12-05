package main

import (
	"sync/atomic"
	"testing"
	"time"
)

type fakeConn struct {
	closed atomic.Bool
}

func (f *fakeConn) Close() error { f.closed.Store(true); return nil }

// TestTrackerMaxIP verifies Register closes the OLDEST session when the
// session count exceeds max_ip.
func TestTrackerMaxIP(t *testing.T) {
	r := NewTrackerRegistry()
	c1, c2, c3 := &fakeConn{}, &fakeConn{}, &fakeConn{}
	r.Register("alice", c1, 2)
	r.Register("alice", c2, 2)
	if c1.closed.Load() || c2.closed.Load() {
		t.Fatal("no session should be closed within max_ip=2")
	}
	r.Register("alice", c3, 2)
	// Give the async oldest.Close() a moment.
	deadline := time.Now().Add(2 * time.Second)
	for !c1.closed.Load() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !c1.closed.Load() {
		t.Fatal("oldest session (c1) was not closed when max_ip exceeded")
	}
	if c2.closed.Load() || c3.closed.Load() {
		t.Fatal("newer sessions must stay open")
	}
	if n := r.SessionCount("alice"); n != 2 {
		t.Fatalf("SessionCount = %d, want 2", n)
	}
	// Unregister the remaining ones; count drops.
	r.Unregister("alice", c2)
	if n := r.SessionCount("alice"); n != 1 {
		t.Fatalf("SessionCount after Unregister = %d, want 1", n)
	}
}

func TestTrackerKickAndStats(t *testing.T) {
	r := NewTrackerRegistry()
	c1, c2 := &fakeConn{}, &fakeConn{}
	r.Register("bob", c1, 5)
	r.Register("bob", c2, 5)
	r.AddBytes("bob", 100)
	r.AddBytes("bob", 50)
	r.AddBytes("carol", 7)

	stats := r.SnapshotAndReset()
	if stats["bob"] != 150 || stats["carol"] != 7 {
		t.Fatalf("stats = %v, want bob=150 carol=7", stats)
	}
	// Second snapshot must be empty (atomic swap to 0).
	if stats2 := r.SnapshotAndReset(); len(stats2) != 0 {
		t.Fatalf("second snapshot = %v, want empty", stats2)
	}

	if kicked := r.Kick("bob"); kicked != 2 {
		t.Fatalf("Kick returned %d, want 2", kicked)
	}
	if !c1.closed.Load() || !c2.closed.Load() {
		t.Fatal("Kick did not close all sessions")
	}
	if n := r.SessionCount("bob"); n != 0 {
		t.Fatalf("SessionCount after Kick = %d, want 0", n)
	}
	if kicked := r.Kick("nobody"); kicked != 0 {
		t.Fatalf("Kick unknown user = %d, want 0", kicked)
	}
}

func TestAuthRateLimiter(t *testing.T) {
	l := NewAuthRateLimiter()
	ip := "1.2.3.4"
	if !l.Allow(ip) {
		t.Fatal("fresh IP must be allowed")
	}
	for i := 0; i < 4; i++ {
		if blocked := l.RecordFailure(ip); blocked {
			t.Fatalf("failure %d should not block yet", i+1)
		}
	}
	if blocked := l.RecordFailure(ip); !blocked {
		t.Fatal("5th failure in a minute must trigger a block")
	}
	if l.Allow(ip) {
		t.Fatal("blocked IP must not be allowed")
	}
	l.RecordSuccess(ip)
	if !l.Allow(ip) {
		t.Fatal("success must clear the block")
	}
}
