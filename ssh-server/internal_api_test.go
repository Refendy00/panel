package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

const testSecret = "test-secret-that-is-long-enough"

func TestInternalAPI(t *testing.T) {
	r := NewTrackerRegistry()
	r.AddBytes("alice", 123)
	r.AddBytes("bob", 456)
	c := &fakeConn{}
	r.Register("alice", c, 5)

	srv := httptest.NewServer(newInternalAPIMux(testSecret, r))
	defer srv.Close()

	// No secret -> 401.
	resp, err := http.Get(srv.URL + "/health")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("health without secret = %d, want 401", resp.StatusCode)
	}
	_ = resp.Body.Close()

	// Wrong secret -> 401.
	req, _ := http.NewRequest("GET", srv.URL+"/health", nil)
	req.Header.Set("X-SSH-Service-Secret", "wrong-secret")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("health with wrong secret = %d, want 401", resp.StatusCode)
	}
	_ = resp.Body.Close()

	get := func(path string) (int, []byte) {
		t.Helper()
		req, _ := http.NewRequest("GET", srv.URL+path, nil)
		req.Header.Set("X-SSH-Service-Secret", testSecret)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, body
	}

	// /health ok.
	if code, body := get("/health"); code != 200 || string(body) != "{\"status\":\"ok\"}\n" {
		t.Fatalf("health = %d %q", code, body)
	}
	// /stats returns deltas, then resets.
	code, body := get("/stats")
	if code != 200 {
		t.Fatalf("stats code = %d", code)
	}
	var stats map[string]uint64
	if err := json.Unmarshal(body, &stats); err != nil {
		t.Fatal(err)
	}
	if stats["alice"] != 123 || stats["bob"] != 456 {
		t.Fatalf("stats = %v", stats)
	}
	if code, body := get("/stats"); code != 200 || string(body) != "{}\n" {
		t.Fatalf("second stats = %d %q, want empty", code, body)
	}

	// /kick closes alice's session.
	req, _ = http.NewRequest("POST", srv.URL+"/kick?username=alice", nil)
	req.Header.Set("X-SSH-Service-Secret", testSecret)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("kick = %d %s", resp.StatusCode, body)
	}
	var kicked map[string]any
	if err := json.Unmarshal(body, &kicked); err != nil {
		t.Fatal(err)
	}
	if kicked["kicked"] != float64(1) {
		t.Fatalf("kick response = %v, want kicked=1", kicked)
	}
	if !c.closed.Load() {
		t.Fatal("kick did not close the session")
	}
}
