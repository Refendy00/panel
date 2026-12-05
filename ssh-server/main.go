// Command pasarguard-ssh is the PasarGuard SSH / SSH-WS sidecar service.
//
// One binary, three listeners (BLUEPRINT_V2.md §3.2):
//   - WS listener (default 127.0.0.1:8880): HTTP upgrade -> raw SSH
//   - TLS listener (default 0.0.0.0:444):   TLS terminate in Go -> raw SSH
//   - Raw listener (default 0.0.0.0:143):   raw SSH direct
//
// Plus an internal API on loopback only (default 127.0.0.1:8881):
// /stats, /kick, /health — all behind X-SSH-Service-Secret.
//
// The service reads the panel database read-only, authenticates users
// against bcrypt hashes in users.proxy_settings["ssh"], allows ONLY
// direct-tcpip channels (tunneling), counts bytes per user and enforces
// max_ip. It never writes to the panel DB.
package main

import (
	"crypto/tls"
	"errors"
	"log"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"golang.org/x/crypto/ssh"
)

func main() {
	log.SetFlags(log.LstdFlags | log.Lshortfile)
	if err := run(); err != nil {
		log.Fatalf("pasarguard-ssh: %v", err)
	}
}

func run() error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	db, err := openDB(cfg.DBPath)
	if err != nil {
		return err
	}
	defer db.Close()

	trackers := NewTrackerRegistry()
	limiter := NewAuthRateLimiter()
	sshCfg, err := newServerConfig(db, trackers, limiter, cfg.HostKeyPath)
	if err != nil {
		return err
	}

	// Internal API first: if the secret/listener is broken we want to
	// fail before opening public SSH ports.
	go func() {
		if err := serveInternalAPI(cfg.InternalAPI, cfg.ServiceSecret, trackers); err != nil {
			log.Printf("internal API stopped: %v", err)
		}
	}()

	var wg sync.WaitGroup

	serve := func(ln net.Listener, name string) {
		defer wg.Done()
		log.Printf("%s listening on %s", name, ln.Addr())
		for {
			conn, err := ln.Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}
				log.Printf("%s accept error: %v", name, err)
				continue
			}
			go handleSSHConn(conn, sshCfg, trackers)
		}
	}

	var listeners []net.Listener
	defer func() {
		for _, ln := range listeners {
			_ = ln.Close()
		}
	}()

	// WS listener: HTTP upgrade -> raw SSH.
	if cfg.WSListen != "" {
		ln, err := net.Listen("tcp", cfg.WSListen)
		if err != nil {
			return err
		}
		listeners = append(listeners, ln)
		wg.Add(1)
		go func() {
			defer wg.Done()
			log.Printf("WS listener on %s", ln.Addr())
			for {
				conn, err := ln.Accept()
				if err != nil {
					if errors.Is(err, net.ErrClosed) {
						return
					}
					log.Printf("WS accept error: %v", err)
					continue
				}
				go func(c net.Conn) {
					upgraded, err := upgradeWS(c)
					if err != nil {
						log.Printf("WS upgrade failed from %s: %v", c.RemoteAddr(), err)
						_ = c.Close()
						return
					}
					handleSSHConn(upgraded, sshCfg, trackers)
				}(conn)
			}
		}()
	}

	// TLS listener: TLS terminate in Go -> raw SSH.
	if cfg.TLSListen != "" {
		cert, err := tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSKeyFile)
		if err != nil {
			return err
		}
		tlsCfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
		ln, err := tls.Listen("tcp", cfg.TLSListen, tlsCfg)
		if err != nil {
			return err
		}
		listeners = append(listeners, ln)
		wg.Add(1)
		go serve(ln, "TLS listener")
	}

	// Raw SSH listener.
	if cfg.RawListen != "" {
		ln, err := net.Listen("tcp", cfg.RawListen)
		if err != nil {
			return err
		}
		listeners = append(listeners, ln)
		wg.Add(1)
		go serve(ln, "raw SSH listener")
	}

	log.Printf("pasarguard-ssh started (ws=%q tls=%q raw=%q internal=%q)", cfg.WSListen, cfg.TLSListen, cfg.RawListen, cfg.InternalAPI)

	// Graceful shutdown on SIGINT/SIGTERM.
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	sig := <-sigCh
	log.Printf("received %s, shutting down", sig)
	for _, ln := range listeners {
		_ = ln.Close()
	}
	wg.Wait()
	return nil
}

// handleSSHConn runs the SSH handshake on conn and, on success, serves
// its channels until the connection ends.
func handleSSHConn(conn net.Conn, sshCfg *ssh.ServerConfig, trackers *TrackerRegistry) {
	serverConn, chans, reqs, err := ssh.NewServerConn(conn, sshCfg)
	if err != nil {
		// Auth failures etc. are already logged in PasswordCallback.
		_ = conn.Close()
		return
	}
	log.Printf("ssh connected: user=%s from=%s", serverConn.User(), serverConn.RemoteAddr())
	handleConn(serverConn, chans, reqs, trackers)
	log.Printf("ssh disconnected: user=%s from=%s", serverConn.User(), serverConn.RemoteAddr())
}
