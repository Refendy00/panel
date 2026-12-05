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
func upgradeWS(conn net.Conn) (net.Conn, error) {
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	defer conn.SetReadDeadline(time.Time{})

	r := bufio.NewReader(conn)
	var wsKey string
	isWS := false
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		lower := strings.ToLower(strings.TrimSpace(line))
		if strings.HasPrefix(lower, "upgrade:") && strings.Contains(lower, "websocket") {
			isWS = true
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
	// IMPORTANT: the bufio reader may already have swallowed the first
	// bytes of the SSH handshake. Wrap the conn so they are not lost.
	return &peekedConn{Conn: conn, r: r}, nil
}
