# Deploy — PasarGuard + SSH

File-file di direktori ini adalah **contoh konfigurasi deployment** untuk VPS
(BLUEPRINT_V2.md §7 dan §9). Belum diuji di VPS — baca catatan di bawah
sebelum memasang.

## File

| File | Pasang ke |
|---|---|
| `nginx/pasarguard-ssh.conf` | `/etc/nginx/conf.d/pasarguard-ssh.conf` |
| `systemd/pasarguard-ssh.service` | `/etc/systemd/system/pasarguard-ssh.service` |

## Variabel `.env` yang wajib ada

Satu file `.env` yang sama dipakai panel dan Go service
(`EnvironmentFile=/opt/pasarguard/.env` di unit systemd). **Nilai secret harus
sama di kedua sisi** — panel dan Go service saling memverifikasi lewat
`SSH_SERVICE_SECRET`.

```env
# --- Go service (ssh-server/, dibaca dari environment) ---
SSH_SERVICE_SECRET=<redacted>            # WAJIB, min. 16 karakter (disarankan 32+)
SSH_WS_LISTEN=127.0.0.1:8880                 # WS di belakang Nginx; kosongkan = nonaktif
SSH_TLS_LISTEN=0.0.0.0:444                   # TLS langsung; butuh cert di bawah
SSH_RAW_LISTEN=0.0.0.0:143                   # SSH mentah (port 143)
SSH_INTERNAL_API=127.0.0.1:8881              # WAJIB loopback
SSH_DB_PATH=/var/lib/pasarguard/db.sqlite3   # atau SQLALCHEMY_DATABASE_URL
SSH_HOST_KEY_PATH=/var/lib/pasarguard/ssh/ssh_host_ed25519_key
SSH_TLS_CERTFILE=/var/lib/pasarguard/certs/fullchain.pem
SSH_TLS_KEYFILE=/var/lib/pasarguard/certs/privkey.pem

# --- Panel (config.py: SSHServiceSettings + job interval) ---
SSH_SERVICE_API_URL=http://127.0.0.1:8881    # default sudah ini
# SSH_SERVICE_SECRET=<redacted>                 # sama seperti di atas
JOB_RECORD_SSH_USAGES_INTERVAL=10             # detik; default sudah 10
```

## Urutan pasang (VPS staging dulu, BUKAN production)

1. Backup `/var/lib/pasarguard` (DB + certs).
2. **Cek dulu hal yang belum terverifikasi** (blueprint §11):
   - Path absolut file SQLite produksi — `ls -la /var/lib/pasarguard/db.sqlite3`
     (jangan hardcode sebelum dicek).
   - Lokasi sertifikat TLS — cek `.env`: `UVICORN_SSL_CERTFILE`.
   - Siapa pemegang port 80/443 — bila Xray memegang 443 langsung (REALITY),
     konfigurasi Nginx di sini **tidak berlaku** tanpa memindah Xray ke port
     internal.
3. Build & pasang binary Go:
   `cd ssh-server && go build -o /usr/local/bin/pasarguard-ssh .`
4. Pasang unit systemd, `systemctl daemon-reload && systemctl enable --now
   pasarguard-ssh`, cek `systemctl status pasarguard-ssh`.
5. Pasang konfigurasi Nginx, `nginx -t && systemctl reload nginx`.
6. Jalankan checklist §10 blueprint secara berurutan (unit → fungsional panel
   → fungsional SSH → kuota/limit → operasional). Yang paling penting dan
   belum bisa dites di VM ini: **klien HTTP Custom / DarkTunnel sungguhan**
   terhadap WS 101 + raw SSH, dan **uji client per aplikasi** (bila ada client
   yang mengirim frame WebSocket RFC 6455 asli, service ini tidak bekerja
   untuk client itu).

## Yang sudah dites di VM build (2026-12-05)

- `go vet`, `go build`, `go test` di `ssh-server/` — lolos.
- Smoke test E2E Go service dengan OpenSSH client sungguhan: auth bcrypt,
  tunneling SOCKS (`direct-tcpip`), byte counting via `/stats`
  (terverifikasi 300 byte: 88 up + 212 down), session/PTY ditolak, password
  salah ditolak, kuota habis ditolak, `/kick` mematikan sesi, `max_ip=2`
  menutup sesi tertua saat login ke-3, WS upgrade balas `101` + banner
  `SSH-2.0-Go`, internal API 401 tanpa secret.
- Full test suite panel: 1619 passed, 36 skipped.
- Dashboard: `bun run typecheck` + `bun run build` lolos.

## Yang BELUM dites (butuh VPS user)

- HTTP Custom / DarkTunnel / NetMod sungguhan (WS port 80 & 443).
- Listener TLS :444 (butuh sertifikat asli).
- Alur panel → job `record_ssh_usages` → `used_traffic` di dashboard
  (job teruji terisolasi; loop penuh butuh panel + Go service hidup bersama).
- `nginx -t` atas konfigurasi di atas (tidak ada Nginx di VM build).
- Path absolut SQLite produksi, lokasi sertifikat TLS, pemegang port 80/443.
