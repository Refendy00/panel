package main

import (
	"database/sql"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/ssh"
	_ "modernc.org/sqlite"
)

// TestE2ERealSSH spins up the real server config on a loopback listener,
// dials it with a real x/crypto/ssh client, opens a direct-tcpip channel
// to a local echo server, and checks that /stats accounting sees bytes.
func TestE2ERealSSH(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "panel.db")
	wdb, err := sql.Open("sqlite", "file:"+dbPath+"?cache=shared&_busy_timeout=5000")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wdb.Exec(`CREATE TABLE users (
		username TEXT PRIMARY KEY, proxy_settings TEXT NOT NULL DEFAULT '{}',
		status TEXT NOT NULL DEFAULT 'active', data_limit INTEGER,
		used_traffic INTEGER NOT NULL DEFAULT 0, expire TEXT)`); err != nil {
		t.Fatal(err)
	}
	hash, _ := bcrypt.GenerateFromPassword([]byte("pw123"), bcrypt.MinCost)
	ps := fmt.Sprintf(`{"ssh":{"password_hash":%q,"max_ip":2,"enabled":true}}`, string(hash))
	if _, err := wdb.Exec(`INSERT INTO users (username, proxy_settings, status) VALUES ('alice', ?, 'active')`, ps); err != nil {
		t.Fatal(err)
	}
	_ = wdb.Close()

	db, err := openDB(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	trackers := NewTrackerRegistry()
	limiter := NewAuthRateLimiter()
	sshCfg, err := newServerConfig(db, trackers, limiter, filepath.Join(dir, "hostkey"))
	if err != nil {
		t.Fatal(err)
	}

	// Echo target.
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	echoAddr := echoLn.Addr().(*net.TCPAddr)

	// SSH server listener.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handleSSHConn(c, sshCfg, trackers)
		}
	}()

	clientCfg := &ssh.ClientConfig{
		User:            "alice",
		Auth:            []ssh.AuthMethod{ssh.Password("pw123")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}
	client, err := ssh.Dial("tcp", ln.Addr().String(), clientCfg)
	if err != nil {
		t.Fatalf("ssh dial: %v", err)
	}
	defer client.Close()

	conn, err := client.Dial("tcp", echoAddr.String())
	if err != nil {
		t.Fatalf("direct-tcpip dial: %v", err)
	}
	payload := []byte("hello-counted-bytes-0123456789")
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	// Half-close the write side (like `ssh -W` with stdin EOF from a
	// pipe): the echo reply must STILL come back. A relay that fully
	// closes the target on first-direction end loses the reply —
	// regression test for that exact bug.
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		if err := cw.CloseWrite(); err != nil {
			t.Fatalf("CloseWrite: %v", err)
		}
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != string(payload) {
		t.Fatalf("echo mismatch: %q", buf)
	}
	_ = conn.Close()
	// Give relay goroutines a moment to flush the counter.
	deadline := time.Now().Add(2 * time.Second)
	var stats map[string]uint64
	for time.Now().Before(deadline) {
		stats = trackers.SnapshotAndReset()
		if stats["alice"] > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
		// NOTE: SnapshotAndReset zeroes the counter each poll; the loop
		// only breaks once a non-zero delta is seen.
		_ = os.Getenv
	}
	// payload went client->target and back: expect >= 2*len(payload)... in
	// practice at least len(payload) each way; total 2x.
	want := uint64(2 * len(payload))
	if stats["alice"] < want {
		t.Fatalf("stats alice = %d, want >= %d (payload %d bytes each way)", stats["alice"], want, len(payload))
	}
}
