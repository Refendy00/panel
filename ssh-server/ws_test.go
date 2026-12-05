package main

import (
	"crypto/sha1"
	"encoding/base64"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// TestUpgradeWS verifies the 101 reply and, critically, that SSH bytes
// already buffered by the bufio reader are NOT lost (peekedConn).
func TestUpgradeWS(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()

	// Client sends HTTP upgrade headers + the first SSH bytes in one go.
	sshBytes := "SSH-2.0-OpenSSH_9.6\r\n"
	req := "GET / HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n" + sshBytes
	go func() {
		_, _ = io.WriteString(client, req)
		// Read the 101 response.
		buf := make([]byte, 4096)
		_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := client.Read(buf)
		if err != nil {
			t.Errorf("client read 101: %v", err)
			return
		}
		resp := string(buf[:n])
		if !strings.Contains(resp, "101 Switching Protocols") {
			t.Errorf("expected 101, got %q", resp)
		}
		// RFC 6455 accept for key "dGhlIHNhbXBsZSBub25jZQ==" is "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=".
		h := sha1.Sum([]byte("dGhlIHNhbXBsZSBub25jZQ==" + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		want := base64.StdEncoding.EncodeToString(h[:])
		if !strings.Contains(resp, "Sec-WebSocket-Accept: "+want) {
			t.Errorf("missing/wrong Sec-WebSocket-Accept, got %q want %s", resp, want)
		}
	}()

	upgraded, err := upgradeWS(server)
	if err != nil {
		t.Fatalf("upgradeWS: %v", err)
	}
	// The buffered SSH bytes must still be readable from the upgraded conn.
	_ = upgraded.SetReadDeadline(time.Now().Add(2 * time.Second))
	got := make([]byte, len(sshBytes))
	if _, err := io.ReadFull(upgraded, got); err != nil {
		t.Fatalf("buffered SSH bytes lost: %v", err)
	}
	if string(got) != sshBytes {
		t.Fatalf("buffered bytes mismatch: got %q want %q", got, sshBytes)
	}
}

func TestUpgradeWSRejectsNonWS(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	go func() {
		_, _ = io.WriteString(client, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
		_ = client.Close()
	}()
	if _, err := upgradeWS(server); err == nil {
		t.Fatal("expected error for non-websocket request")
	}
}

// TestUpgradeWSInjectorPayload mirrors a real HTTP Custom "bug host"
// payload: a decoy GET, then the real PATCH carrying Upgrade: websocket,
// then a "[split]" fragment. The upgrade must succeed and the fragment
// must not leak into the SSH handshake.
func TestUpgradeWSInjectorPayload(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()

	sshBytes := "SSH-2.0-OpenSSH_9.6\r\n"
	req := "GET / HTTP/1.1\r\nHost: edu.ruangguru.com\r\n\r\n" +
		"PATCH / HTTP/1.1\r\nHost: testssh.bvpn.my.id\r\nUpgrade: websocket\r\n\r\n" +
		"HTTP/ 69\r\n\r\n" + sshBytes
	go func() {
		_, _ = io.WriteString(client, req)
		buf := make([]byte, 4096)
		_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := client.Read(buf)
		if err != nil {
			t.Errorf("client read 101: %v", err)
			return
		}
		if !strings.Contains(string(buf[:n]), "101 Switching Protocols") {
			t.Errorf("expected 101, got %q", string(buf[:n]))
		}
	}()

	upgraded, err := upgradeWS(server)
	if err != nil {
		t.Fatalf("upgradeWS: %v", err)
	}
	_ = upgraded.SetReadDeadline(time.Now().Add(2 * time.Second))
	got := make([]byte, len(sshBytes))
	if _, err := io.ReadFull(upgraded, got); err != nil {
		t.Fatalf("buffered SSH bytes lost: %v", err)
	}
	if string(got) != sshBytes {
		t.Fatalf("buffered bytes mismatch: got %q want %q", got, sshBytes)
	}
}
