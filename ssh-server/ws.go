package main

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"strings"
	"time"
)

// peekedConn wraps a net.Conn whose bufio.Reader may already hold bytes
// that belong to the SSH handshake (client sent them together with the
// HTTP headers). Reads drain the buffered bytes first, then the conn.
type peekedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *peekedConn) Read(b []byte) (int, error) {
	return c.r.Read(b)
}

// upgradeWS reads a (fake) WebSocket upgrade request, replies
// "101 Switching Protocols", and returns the same connection for raw SSH.
// After the 101 the stream is raw SSH, NOT RFC 6455 frames — this is the
// "fake handshake" HTTP Custom / DarkTunnel / NetMod use (BLUEPRINT §2).
//
// A deadline of 10s guards against slowloris-style stalls; it is cleared
// on success so long-lived SSH sessions are unaffected.
//
// Injector compatibility (HTTP Custom "bug host" payloads, verified
// 2026-12-05): those clients send TWO pipelined requests in one stream —
// a decoy GET with a bug Host, then the real PATCH/GET carrying
// "Upgrade: websocket" — plus a trailing "[split]" fragment such as
// "HTTP/ 69\r\n\r\n" after the upgrade headers. So instead of failing on
// the first header block, we scan blocks until one carries the Upgrade
// header (max 5 blocks, 3s for each follow-up block), and after the 101
// we discard a leading "HTTP/..." garbage fragment if one is already
// buffered, so it never reaches the SSH handshake.
func upgradeWS(conn net.Conn) (net.Conn, error) {
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	defer conn.SetReadDeadline(time.Time{})

	r := bufio.NewReader(conn)
	var wsKey string
	isWS := false
	// Scan header blocks until one carries "Upgrade: websocket".
	for block := 0; block < 5; block++ {
		if block > 0 {
			// Follow-up blocks arrive back-to-back in injector payloads;
			// don't wait the full 10s for a plain non-WS client.
			_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		}
		blockIsWS := false
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return nil, err
			}
			lower := strings.ToLower(strings.TrimSpace(line))
			if strings.HasPrefix(lower, "upgrade:") && strings.Contains(lower, "websocket") {
				blockIsWS = true
			}
			if strings.HasPrefix(lower, "sec-websocket-key:") {
				if parts := strings.SplitN(line, ":", 2); len(parts) == 2 {
					wsKey = strings.TrimSpace(parts[1])
				}
			}
			if line == "\r\n" || line == "\n" {
				break
			}
			// Safety valve: a request header block that never ends.
			if r.Buffered() > 64*1024 {
				return nil, errors.New("header request terlalu besar")
			}
		}
		if blockIsWS {
			isWS = true
			break
		}
		// Decoy block (e.g. bug-host GET) — discard and read the next one.
	}
	if !isWS {
		return nil, errors.New("bukan permintaan websocket upgrade")
	}
	resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
	if wsKey != "" {
		// RFC 6455 §4.2.2 — only when the client sent a key; injector
		// clients usually do not.
		h := sha1.Sum([]byte(wsKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		resp += "Sec-WebSocket-Accept: " + base64.StdEncoding.EncodeToString(h[:]) + "\r\n"
	}
	resp += "\r\n"
	if _, err := io.WriteString(conn, resp); err != nil {
		return nil, err
	}
	// Discard a leading "[split]" garbage fragment ("HTTP/ ...\r\n\r\n")
	// that injector clients send right after the upgrade headers, so the
	// SSH handshake sees "SSH-2.0-..." as its first bytes. Only bytes
	// already buffered are inspected, so a real SSH banner is untouched.
	if err := discardSplitFragment(r); err != nil {
		return nil, err
	}
	// IMPORTANT: the bufio reader may already have swallowed the first
	// bytes of the SSH handshake. Wrap the conn so they are not lost.
	return &peekedConn{Conn: conn, r: r}, nil
}

// discardSplitFragment drops one leading "HTTP/..." line-block from the
// buffered reader, if present. Anything else (e.g. an "SSH-2.0-" banner)
// is left untouched.
func discardSplitFragment(r *bufio.Reader) error {
	if r.Buffered() == 0 {
		return nil
	}
	head, err := r.Peek(5)
	if err != nil && len(head) == 0 {
		return nil
	}
	if !strings.HasPrefix(string(head), "HTTP/") {
		return nil
	}
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return err
		}
		if line == "\r\n" || line == "\n" {
			return nil
		}
		if r.Buffered() > 64*1024 {
			return errors.New("header request terlalu besar")
		}
	}
}
