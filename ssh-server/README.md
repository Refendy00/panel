# pasarguard-ssh — Go SSH / SSH-WS sidecar service

One binary, three SSH listeners, plus a loopback-only internal API.
See `../BLUEPRINT_V2.md` §3 for the design.

## What it does

- Reads the PasarGuard panel database **read-only** (`users` table).
- Authenticates users against the bcrypt hash in
  `users.proxy_settings["ssh"]`:
  `{"password_hash": "$2b$12$...", "max_ip": 2, "enabled": true}`.
  Plaintext passwords are never stored or logged.
- Rejects login when status != `active` (including `on_hold`, `disabled`,
  `limited`, `expired`), when `expire` has passed, when
  `used_traffic >= data_limit`, or when SSH is disabled / has no hash.
- Allows **only** `direct-tcpip` channels (tunneling). `session`/`exec`/
  `pty`/`tcpip-forward`/`direct-streamlocal` are rejected — no shell,
  no SFTP, no remote port-forward.
- Counts bytes per user (atomic) and enforces `max_ip` by closing the
  oldest session when the limit is exceeded.
- Rate-limits failed auth attempts per source IP: 5 failures in a minute
  blocks that IP for 1 minute (`MaxAuthTries: 3` per connection as well).
- Host key Ed25519 is generated once on first start and persisted
  (`SSH_HOST_KEY_PATH`); it is never regenerated.

## Listeners

| Listener | Default | Protocol |
|---|---|---|
| WS | `127.0.0.1:8880` | HTTP upgrade → raw SSH (fake WebSocket handshake, 101, then raw SSH — not RFC 6455 frames) |
| TLS | `0.0.0.0:444` | TLS terminated in Go → raw SSH |
| Raw | `0.0.0.0:143` | Raw SSH direct |

## Internal API (loopback only, `127.0.0.1:8881`)

Every call needs header `X-SSH-Service-Secret` (constant-time compare).
The service refuses to start if the secret is empty.

- `GET /stats` → `{"username": delta_bytes, ...}`; counters are atomically
  swapped to 0 on read (panel job pulls every 10s and folds into
  `users.used_traffic`).
- `POST /kick?username=<username>` → closes all sessions of that user.
- `GET /health` → `{"status": "ok"}`.

## Configuration (env)

```text
SSH_WS_LISTEN=127.0.0.1:8880
SSH_TLS_LISTEN=0.0.0.0:444
SSH_RAW_LISTEN=0.0.0.0:143
SSH_INTERNAL_API=127.0.0.1:8881
SSH_DB_PATH=/var/lib/pasarguard/db.sqlite3   # or SQLALCHEMY_DATABASE_URL
SSH_SERVICE_SECRET=<random 32+ chars, REQUIRED>
SSH_HOST_KEY_PATH=/var/lib/pasarguard/ssh/ssh_host_ed25519_key
SSH_TLS_CERTFILE=/var/lib/pasarguard/certs/fullchain.pem
SSH_TLS_KEYFILE=/var/lib/pasarguard/certs/privkey.pem
```

Set a listener env var to empty to disable that listener. `SSH_DB_PATH`
also accepts a MySQL DSN (`mysql://user:pass@tcp(host:3306)/db` or a bare
`user:pass@tcp(...)/db` DSN). A PostgreSQL DSN is **rejected at start**
with a clear message — no pgx driver is compiled in yet.

## Build & run

```bash
export PATH=$HOME/workspace/go/bin:$PATH
go vet ./...
go build -o /tmp/pasarguard-ssh .
go test ./...

# run (example, staging)
SSH_SERVICE_SECRET="$(openssl rand -hex 24)" \
SSH_DB_PATH=/var/lib/pasarguard/db.sqlite3 \
SSH_TLS_CERTFILE=/var/lib/pasarguard/certs/fullchain.pem \
SSH_TLS_KEYFILE=/var/lib/pasarguard/certs/privkey.pem \
/tmp/pasarguard-ssh
```

## Assumptions / integration notes

- `proxy_settings.ssh` shape is exactly as in BLUEPRINT §6.1. `max_ip`
  missing or < 1 is treated as 1; `enabled` missing defaults to `false`
  (Go zero value) — the panel must send `enabled: true` explicitly.
- `expire` may be stored as RFC3339 or as `YYYY-MM-DD HH:MM:SS[.frac]`
  (naive values are read as UTC, matching the panel's UTC storage).
- Quota is checked at login only. Mid-session quota exhaustion is the
  panel's job: its review job flips status to `limited` and calls
  `/kick` (BLUEPRINT §4.4–§4.5).
- No allowlist/denylist on `direct-tcpip` targets by default (BLUEPRINT
  §8: a deployment decision, not a code default). If the operator wants
  to block RFC1918/loopback targets, that belongs in `handleDirectTCPIP`.
- `/stats` deltas are lost if the panel fails to write them to the DB
  after fetching — accepted trade-off, same as Xray node stats.

## Troubleshooting

- `SSH_DEBUG_ACCOUNTING=1` enables per-chunk accounting logs plus
  channel/direct-tcpip debug lines (log spam — staging only, never
  production).
- Refusal to start without `SSH_SERVICE_SECRET`, with a PostgreSQL DSN,
  or with a non-loopback `SSH_INTERNAL_API` is deliberate fail-closed
  behaviour; read the error message, it names the fix.
