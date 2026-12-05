package main

import (
	"crypto/subtle"
	"encoding/json"
	"log"
	"net/http"
	"time"
)

// checkSecret compares the request secret with the configured one in
// constant time. A length mismatch is rejected without leaking, via
// comparing fixed-size hashes would be ideal, but subtle.ConstantTimeCompare
// on the raw values after an explicit length check is the standard
// constant-time pattern for this use (timing of the length check itself
// reveals only the length, which is not secret here — the value is).
func checkSecret(r *http.Request, secret string) bool {
	got := r.Header.Get("X-SSH-Service-Secret")
	if len(got) != len(secret) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(secret)) == 1
}

// requireSecret is middleware: every internal-API call must carry the
// correct X-SSH-Service-Secret header.
func requireSecret(secret string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !checkSecret(r, secret) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// newInternalAPIMux builds the internal API handler (127.0.0.1 only).
//
//	GET  /stats  -> {"username": delta_bytes, ...}; counters atomically swapped to 0
//	POST /kick?username=... -> closes all sessions of that user
//	GET  /health -> {"status": "ok"}
func newInternalAPIMux(secret string, trackers *TrackerRegistry) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /stats", requireSecret(secret, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, trackers.SnapshotAndReset())
	}))

	mux.HandleFunc("POST /kick", requireSecret(secret, func(w http.ResponseWriter, r *http.Request) {
		username := r.URL.Query().Get("username")
		if username == "" {
			http.Error(w, "username wajib diisi", http.StatusBadRequest)
			return
		}
		kicked := trackers.Kick(username)
		log.Printf("kick: user=%s sessions=%d", username, kicked)
		writeJSON(w, http.StatusOK, map[string]any{"username": username, "kicked": kicked})
	}))

	mux.HandleFunc("GET /health", requireSecret(secret, func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	}))

	return mux
}

// serveInternalAPI runs the internal API server; it only ever binds
// loopback (enforced in loadConfig).
func serveInternalAPI(addr, secret string, trackers *TrackerRegistry) error {
	srv := &http.Server{
		Addr:         addr,
		Handler:      newInternalAPIMux(secret, trackers),
		ReadTimeout:  5 * time.Second,
		WriteTimeout: 5 * time.Second,
	}
	log.Printf("internal API listening on %s", addr)
	return srv.ListenAndServe()
}
