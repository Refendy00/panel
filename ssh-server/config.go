package main

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

// Config holds all runtime settings, read from the environment
// (BLUEPRINT_V2.md §3.9). No secrets are ever logged.
type Config struct {
	WSListen      string // e.g. 127.0.0.1:8880 (empty = disabled)
	TLSListen     string // e.g. 0.0.0.0:444   (empty = disabled)
	RawListen     string // e.g. 0.0.0.0:143   (empty = disabled)
	InternalAPI   string // e.g. 127.0.0.1:8881 (must be loopback)
	DBPath        string // SQLite path, or SQLALCHEMY_DATABASE_URL value
	ServiceSecret string // X-SSH-Service-Secret, REQUIRED, non-empty
	HostKeyPath   string
	TLSCertFile   string
	TLSKeyFile    string
}

// env returns the env var or def when unset. An explicitly empty value
// returns "" (used to disable a listener).
func env(key, def string) string {
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return def
}

// loadConfig reads env vars and validates the mandatory ones.
// It fails closed: the service refuses to start on bad config.
func loadConfig() (*Config, error) {
	cfg := &Config{
		WSListen:      env("SSH_WS_LISTEN", "127.0.0.1:8880"),
		TLSListen:     env("SSH_TLS_LISTEN", "0.0.0.0:444"),
		RawListen:     env("SSH_RAW_LISTEN", "0.0.0.0:143"),
		InternalAPI:   env("SSH_INTERNAL_API", "127.0.0.1:8881"),
		ServiceSecret: os.Getenv("SSH_SERVICE_SECRET"),
		HostKeyPath:   env("SSH_HOST_KEY_PATH", "/var/lib/pasarguard/ssh/ssh_host_ed25519_key"),
		TLSCertFile:   os.Getenv("SSH_TLS_CERTFILE"),
		TLSKeyFile:    os.Getenv("SSH_TLS_KEYFILE"),
	}

	// DB: SSH_DB_PATH wins, then SQLALCHEMY_DATABASE_URL (panel env),
	// then the documented default.
	cfg.DBPath = env("SSH_DB_PATH", "")
	if cfg.DBPath == "" {
		cfg.DBPath = os.Getenv("SQLALCHEMY_DATABASE_URL")
	}
	if cfg.DBPath == "" {
		cfg.DBPath = "/var/lib/pasarguard/db.sqlite3"
	}

	if strings.TrimSpace(cfg.ServiceSecret) == "" {
		return nil, errors.New("SSH_SERVICE_SECRET is empty: the SSH service refuses to start without an internal-API secret (set a random 32+ character value)")
	}
	if len(cfg.ServiceSecret) < 16 {
		return nil, errors.New("SSH_SERVICE_SECRET is too short: use at least 16 characters (32+ recommended)")
	}
	if cfg.WSListen == "" && cfg.TLSListen == "" && cfg.RawListen == "" {
		return nil, errors.New("all SSH listeners are disabled: set at least one of SSH_WS_LISTEN, SSH_TLS_LISTEN, SSH_RAW_LISTEN")
	}
	if cfg.InternalAPI == "" {
		return nil, errors.New("SSH_INTERNAL_API is empty")
	}
	// Internal API must stay on loopback — it carries the service secret
	// and exposes /kick. Never bind it to a public address.
	if !isLoopbackAddr(cfg.InternalAPI) {
		return nil, fmt.Errorf("SSH_INTERNAL_API must bind to loopback (127.0.0.1 or ::1), got %q", cfg.InternalAPI)
	}
	// WS listener is expected behind nginx on loopback too, but unlike the
	// internal API it is a public-facing SSH endpoint, so no loopback check.
	if cfg.TLSListen != "" && (cfg.TLSCertFile == "" || cfg.TLSKeyFile == "") {
		return nil, errors.New("SSH_TLS_LISTEN is set but SSH_TLS_CERTFILE / SSH_TLS_KEYFILE are not both set")
	}
	if cfg.HostKeyPath == "" {
		return nil, errors.New("SSH_HOST_KEY_PATH is empty")
	}
	return cfg, nil
}

// isLoopbackAddr reports whether addr (host:port) is a loopback address.
func isLoopbackAddr(addr string) bool {
	host := addr
	if i := strings.LastIndex(addr, ":"); i >= 0 {
		host = addr[:i]
	}
	host = strings.Trim(host, "[]")
	return host == "127.0.0.1" || host == "localhost" || host == "::1"
}
