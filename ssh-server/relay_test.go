package main

import (
	"bytes"
	"io"
	"strings"
	"sync"
	"testing"
)

// TestRelayCounted verifies bytes flowing through relayCounted are
// actually added to the user's counter (regression test: an e2e run
// showed relay working but /stats empty).
func TestRelayCounted(t *testing.T) {
	r := NewTrackerRegistry()
	src := strings.NewReader("hello world, this is counted data")
	var dst bytes.Buffer
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := relayCounted(&dst, src, "alice", r); err != nil {
			t.Errorf("relayCounted: %v", err)
		}
	}()
	wg.Wait()
	if dst.String() != "hello world, this is counted data" {
		t.Fatalf("dst = %q", dst.String())
	}
	stats := r.SnapshotAndReset()
	if stats["alice"] != uint64(len("hello world, this is counted data")) {
		t.Fatalf("stats = %v, want alice=%d", stats, len("hello world, this is counted data"))
	}
}

// TestRelayCountedPipe exercises relayCounted over a real net.Pipe pair,
// like the SSH channel <-> TCP target path.
func TestRelayCountedPipe(t *testing.T) {
	r := NewTrackerRegistry()
	pr, pw := io.Pipe()
	var dst bytes.Buffer
	done := make(chan struct{})
	go func() {
		_ = relayCounted(&dst, pr, "bob", r)
		close(done)
	}()
	payload := []byte("pipe-payload-12345")
	if _, err := pw.Write(payload); err != nil {
		t.Fatal(err)
	}
	_ = pw.Close()
	<-done
	if !bytes.Equal(dst.Bytes(), payload) {
		t.Fatalf("dst = %q want %q", dst.Bytes(), payload)
	}
	if stats := r.SnapshotAndReset(); stats["bob"] != uint64(len(payload)) {
		t.Fatalf("stats = %v, want bob=%d", stats, len(payload))
	}
}
