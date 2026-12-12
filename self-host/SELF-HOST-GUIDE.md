# Kachd Self-Host Guide

Run your own Kachd instance: communities, channels, threads, polls, file vault,
voice/video, friends, and end-to-end encrypted (OpenMLS) DMs and group DMs, all
served by one Rust binary (`kachd-server`) backed by PostgreSQL.

- [What you get](#what-you-get)
- [Requirements](#requirements)
- [Quickstart with Docker Compose](#quickstart-with-docker-compose)
- [HTTPS with Caddy](#https-with-caddy)
- [Bare-metal install (systemd)](#bare-metal-install-systemd)
- [Configuration reference](#configuration-reference)
- [Accounts: local auth vs OIDC](#accounts-local-auth-vs-oidc)
- [File storage: local disk vs S3/R2/SeaweedFS](#file-storage-local-disk-vs-s3r2seaweedfs)
- [Voice and video with LiveKit](#voice-and-video-with-livekit)
- [Paid vault offers with Stripe](#paid-vault-offers-with-stripe)
- [Connecting mobile and desktop apps](#connecting-mobile-and-desktop-apps)
- [Backup and restore](#backup-and-restore)
- [Upgrades](#upgrades)
- [Operations: doctor, health, logs](#operations-doctor-health-logs)
- [Security notes](#security-notes)
- [Troubleshooting](#troubleshooting)

---

## What you get

| Component | Required | Notes |
|---|---|---|
| `kachd-server` | yes | Axum + Tokio. REST API, WebSocket realtime (`/api/v1/ws`), OpenMLS Delivery Service (`/api/secure/v1/*`). Runs database migrations on start. |
| PostgreSQL 14+ | yes | 16 recommended (the compose file uses `postgres:16-alpine`). |
| Reverse proxy with TLS | for production | Caddy config included (`tls` profile). |
| S3-compatible storage | optional | Local disk is the default. SeaweedFS is included (`s3` profile). |
| LiveKit | optional | Voice/video channels and DM calls (`voice` profile). |
| OIDC provider | optional | Keycloak, Authentik, Zitadel, Google, Entra ID, … |
| Stripe | optional | Only needed for **paid** vault offers. Free claims always work. |

Community channels are hosted by your server and readable by it, so apps never
label them end-to-end encrypted. Only OpenMLS DMs and group DMs are end-to-end
encrypted: the server stores and orders ciphertext but cannot read it.

## Requirements

- Linux host (x86_64 or arm64). 1 vCPU and 1 GB RAM is enough for a small community.
- Docker 24+ with Compose v2, **or** a Rust toolchain (1.88+) and PostgreSQL for bare metal.
- A DNS name pointing at the host, if you want HTTPS (strongly recommended).

## Quickstart with Docker Compose

```bash
git clone https://github.com/rmb707/kachd-server.git && cd kachd-server/self-host
cp .env.example .env
# Edit .env: at minimum set POSTGRES_PASSWORD and KACHD_PUBLIC_URL.
sed -i "s/change-me-postgres-password/$(openssl rand -hex 24)/" .env

docker compose up -d --build
docker compose logs -f kachd-server     # wait for "kachd-server listening"
curl -s http://127.0.0.1:8080/.well-known/kachd-instance | jq .
```

**The first account you register becomes the instance owner.** Register right
away. Afterwards you can switch `KACHD_REGISTRATION_MODE` to `invite_only` or
`closed` and restart.

```bash
curl -s http://127.0.0.1:8080/api/v1/auth/register \
  -H 'content-type: application/json' \
  -d '{"email":"you@example.com","username":"you","password":"a-long-passphrase"}' | jq .data.user
```

The compose stack binds the server to `127.0.0.1:8080`. Expose it publicly only
through a TLS proxy (see the next section).

Services and data:

| Service | Volume | Contents |
|---|---|---|
| `postgres` | `postgres-data` | All metadata and messages; MLS ciphertext logs |
| `kachd-server` | `kachd-data` (`/data/uploads`) | Uploaded attachments, vault files, encrypted MLS blobs (local storage mode) |
| `caddy` | `caddy-data`, `caddy-config` | TLS certificates |
| `seaweedfs` | `s3-data` | Objects (S3 mode) |

The server container runs as uid **10001** with a read-only root filesystem, all
Linux capabilities dropped and `no-new-privileges`. PostgreSQL sits on a
back-end network and never publishes a port.

## HTTPS with Caddy

1. Point DNS for your domain (for example `chat.example.com`) at the host and open ports 80 and 443.
2. In `.env`, set:
   ```dotenv
   KACHD_DOMAIN=chat.example.com
   ACME_EMAIL=you@example.com
   KACHD_PUBLIC_URL=https://chat.example.com
   ```
3. Start the stack with the TLS profile:
   ```bash
   docker compose --profile tls up -d
   ```

Caddy obtains and renews certificates automatically and proxies REST and
WebSocket traffic. `KACHD_PUBLIC_URL` must match the URL users type. It is the
canonical origin advertised to apps and used in upload and download URLs.

To use another proxy (nginx, Traefik, HAProxy), forward everything to
`127.0.0.1:8080`, allow WebSocket upgrades on `/api/v1/ws`, disable proxy
read timeouts for that path, and allow request bodies up to
`KACHD_MAX_UPLOAD_BYTES`.

## Bare-metal install (systemd)

```bash
# 1. PostgreSQL
sudo apt install postgresql
sudo -u postgres psql -c "CREATE ROLE kachd LOGIN PASSWORD 'change-me';"
sudo -u postgres createdb -O kachd kachd

# 2. Build the binary (from the repository root)
cd rust && cargo build --release -p kachd-server
sudo install -Dm0755 target/release/kachd-server /usr/local/bin/kachd-server

# 3. User, directories, config
sudo useradd --system --home-dir /var/lib/kachd --shell /usr/sbin/nologin kachd
sudo install -d -o kachd -g kachd -m 0750 /var/lib/kachd /var/lib/kachd/uploads
sudo install -Dm0640 -o root -g kachd ../self-host/.env.example /etc/kachd/kachd.env
sudoedit /etc/kachd/kachd.env
#   DATABASE_URL=postgres://kachd:change-me@127.0.0.1:5432/kachd
#   KACHD_PUBLIC_URL=https://chat.example.com
#   KACHD_STORAGE_DIR=/var/lib/kachd/uploads

# 4. Service
sudo install -Dm0644 ../self-host/kachd.service /etc/systemd/system/kachd.service
sudo systemctl daemon-reload
sudo -u kachd env $(sudo cat /etc/kachd/kachd.env | grep -v '^#' | xargs) kachd-server doctor
sudo systemctl enable --now kachd
journalctl -u kachd -f
```

The unit binds to `127.0.0.1:8080` and runs `kachd-server migrate` before every
start. It is sandboxed: `ProtectSystem=strict`, no capabilities, a syscall
allow-list, and write access to `/var/lib/kachd` only. Put Caddy in front: use
the included `Caddyfile` with the upstream changed to `127.0.0.1:8080` and the
`{$…}` placeholders replaced with your values.

## Configuration reference

All configuration comes from environment variables. Empty values count as unset.

| Variable | Default | Description |
|---|---|---|
| `KACHD_BIND` | `0.0.0.0:8080` | Listen address. |
| `DATABASE_URL` | `postgres://kachd:kachd@127.0.0.1:5432/kachd` | PostgreSQL URL (`?sslmode=require` supported). |
| `KACHD_DB_MAX_CONNECTIONS` | `20` | Pool size. |
| `KACHD_PUBLIC_URL` | `http://127.0.0.1:8080` | Canonical public origin. |
| `KACHD_INSTANCE_NAME` | `Kachd` | Display name in discovery and apps. |
| `KACHD_REGISTRATION_MODE` | `open` | `open`, `invite_only` (requires a community invite code at sign-up) or `closed`. |
| `KACHD_OWNER_EMAIL` | (none) | This email can always register and becomes an instance owner. |
| `KACHD_STORAGE_DIR` | `./data/uploads` | Local upload directory. |
| `KACHD_MAX_UPLOAD_BYTES` | `104857600` | Per-file upload limit. |
| `KACHD_SESSION_TTL_DAYS` | `30` | Bearer session lifetime. |
| `KACHD_CORS_ORIGINS` | (any) | Comma-separated allowed browser origins. |
| `KACHD_S3_BUCKET`, `KACHD_S3_REGION`, `KACHD_S3_ENDPOINT`, `KACHD_S3_ACCESS_KEY_ID`, `KACHD_S3_SECRET_ACCESS_KEY`, `KACHD_S3_PATH_STYLE` | (unset) | Enable S3-compatible storage. |
| `LIVEKIT_URL`, `LIVEKIT_API_KEY`, `LIVEKIT_API_SECRET` | (unset) | Enable voice/video. Set all three or none. |
| `KACHD_OIDC_ISSUER`, `KACHD_OIDC_CLIENT_ID`, `KACHD_OIDC_CLIENT_SECRET`, `KACHD_OIDC_SCOPES`, `KACHD_OIDC_DISPLAY_NAME` | (unset) | Enable OIDC single sign-on. |
| `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET` | (unset) | Enable paid vault offers. |
| `VAPID_PUBLIC_KEY` | (unset) | Web key only. Does not enable native delivery. |
| `KACHD_LOG`, `KACHD_LOG_FORMAT` | `info,…`, `text` | Log filter and `json` or `text` output. |

`GET /.well-known/kachd-instance` returns the effective capability map, so apps
enable exactly the features you configured.

## Accounts: local auth vs OIDC

**Local accounts** are always available. Passwords are hashed with Argon2id.
Sign-in issues an opaque bearer token per device. Only its SHA-256 hash is
stored, and each device appears in *Settings → Devices*, where it can be
revoked. Changing a password signs out every other device. Failed sign-ins are
rate limited per account.

**Registration modes**:
- `open`: anyone can register.
- `invite_only`: sign-up requires a valid community invite code, and the new account joins that community.
- `closed`: nobody can register except the very first account and `KACHD_OWNER_EMAIL`.

**OIDC single sign-on** (optional, alongside local accounts):

1. At your IdP, create a confidential client with redirect URI
   `https://chat.example.com/api/v1/auth/oidc/callback`.
2. Set `KACHD_OIDC_ISSUER` (the exact issuer URL), `KACHD_OIDC_CLIENT_ID` and
   `KACHD_OIDC_CLIENT_SECRET`, then restart.
3. Run `kachd-server doctor` to confirm the discovery document is reachable.

The flow uses authorization code + PKCE (S256), single-use state, nonce
checking, and RFC 9207 issuer verification. Users are keyed by
`(issuer, subject)`. An existing local account is linked only when the IdP
asserts `email_verified=true` for the same email. New OIDC accounts obey the
registration mode. Without OIDC configured, the OIDC endpoints return a clean
`503 oidc_not_configured`.

## File storage: local disk vs S3/R2/SeaweedFS

**Local disk** (default): files stream to `KACHD_STORAGE_DIR` under
server-generated names (`attachments/<uuid>`, `vault/<uuid>`, `mls/<uuid>`).
Client file names never reach the filesystem. Every upload uses a single-use,
expiring, hash-stored token bound to a declared size. The server computes
SHA-256 on the fly and rejects mismatches. Downloads require authentication and
are served with `nosniff` and a sandboxing CSP. Only safe media types render
inline.

**S3-compatible** storage: set `KACHD_S3_BUCKET` and the credentials. Clients
upload and download directly through short-lived SigV4 presigned URLs, which
the server signs itself without the AWS SDK. `KACHD_S3_ENDPOINT` must be
reachable by clients, not just by the server.

- AWS S3: `KACHD_S3_REGION=eu-central-1`, leave the endpoint empty, `KACHD_S3_PATH_STYLE=false`.
- Cloudflare R2: `KACHD_S3_ENDPOINT=https://<account>.r2.cloudflarestorage.com`, `KACHD_S3_REGION=auto`.
- Bundled SeaweedFS: set `KACHD_S3_BUCKET=kachd`, `KACHD_S3_ACCESS_KEY_ID`,
  `KACHD_S3_SECRET_ACCESS_KEY` (these also become SeaweedFS's credentials) and
  `KACHD_S3_ENDPOINT` to a URL that clients can reach for port 8333, for example
  `https://s3.chat.example.com` behind your proxy. Then run
  `docker compose --profile s3 up -d`, which also creates the bucket.
- MinIO, Garage and other S3 servers work the same way (path-style URLs).

Do not switch storage modes on a live instance without copying the objects
across. The storage keys are identical in both modes, so any S3
sync tool (`rclone copy`, `aws s3 sync`, …) can copy them across.

## Voice and video with LiveKit

1. Generate an API key and a secret of at least 32 characters, then set
   `LIVEKIT_API_KEY`, `LIVEKIT_API_SECRET` and `LIVEKIT_URL` (for example
   `wss://chat.example.com:7880`, or your LiveKit Cloud URL).
2. Bundled SFU: `docker compose --profile voice up -d`. Open TCP 7880-7881 and
   UDP 50000-50100. Behind NAT, adjust `livekit.yaml` (`use_external_ip`,
   `node_ip`).
3. `kachd-server doctor` validates the configuration.

`kachd-server` mints short-lived HS256 access tokens per room
(`POST /api/v1/livekit/token`) after checking channel or call membership.
Media never touches the Kachd server. Without LiveKit, voice presence still
works and token requests return `503 livekit_not_configured`.

## Paid vault offers with Stripe

Free vault files can always be claimed. To sell files:

1. Set `STRIPE_SECRET_KEY` (an `sk_live_…` key, or `sk_test_…` for testing).
2. In the Stripe dashboard, add a webhook endpoint
   `https://chat.example.com/api/v1/vault/stripe/webhook` for
   `checkout.session.completed`, then set `STRIPE_WEBHOOK_SECRET`.

Purchases go through Stripe Checkout. Access is granted only after a webhook
with a valid signature arrives. With `STRIPE_SECRET_KEY` unset, paid offers
return `503 stripe_not_configured`, and the instance advertises
`vaultCommerce: false`.

## Connecting mobile and desktop apps

1. In the app, choose **Add server** and enter your public URL, for example
   `https://chat.example.com`. The app reads `/.well-known/kachd-instance` to
   discover the instance name, auth methods and features.
2. Sign in with a password, or with **Sign in with browser**. The browser option
   opens the system auth sheet (ASWebAuthenticationSession or Android Custom
   Tabs), you approve the device on the web, and the app claims a token with
   PKCE. This also works with OIDC-only setups.
3. Each app install is a separate device session. Review and revoke devices
   under *Settings → Devices*.
4. End-to-end encrypted DMs: each device enrolls an OpenMLS identity with the
   server's Delivery Service and publishes key packages automatically. If you
   lose all devices, recovery uses the encrypted recovery backup created during
   enrollment.

Apps keep accounts on different servers strictly separated, so you can use your
self-hosted instance and other instances side by side.

## Backup and restore

Back up **PostgreSQL** and **uploaded files** together. Take the database dump
first, then the files: a file without a database row is harmless, but a row
without its file is a broken download.

```bash
# Metadata snapshot (schema version + row counts) for verification
docker compose exec kachd-server kachd-server backup-meta > backup-meta-$(date +%F).json

# Database
docker compose exec -T postgres pg_dump -U kachd -Fc kachd > kachd-$(date +%F).dump

# Files (local storage mode)
docker run --rm -v kachd_kachd-data:/data -v "$PWD":/backup debian:bookworm-slim \
  tar czf /backup/kachd-uploads-$(date +%F).tgz -C /data uploads
```

On bare metal, use `pg_dump -Fc` and `tar` on `/var/lib/kachd/uploads`. In S3
mode, enable bucket versioning, replication, or `rclone sync` instead.

**Restore** (onto a fresh stack with the same version):

```bash
docker compose up -d postgres
docker compose exec -T postgres pg_restore -U kachd -d kachd --clean --if-exists < kachd-2026-01-01.dump
docker run --rm -v kachd_kachd-data:/data -v "$PWD":/backup debian:bookworm-slim \
  tar xzf /backup/kachd-uploads-2026-01-01.tgz -C /data
docker compose up -d
docker compose exec kachd-server kachd-server backup-meta   # compare with the saved JSON
```

Encrypted DM content is stored only as ciphertext. A restore preserves it, but
nothing in a backup lets the operator decrypt it.

## Upgrades

```bash
cd kachd && git pull
docker compose exec kachd-server kachd-server backup-meta > pre-upgrade.json
docker compose exec -T postgres pg_dump -U kachd -Fc kachd > pre-upgrade.dump
docker compose up -d --build
docker compose exec kachd-server kachd-server doctor
```

Migrations are embedded in the binary and applied automatically at start-up
(or explicitly with `kachd-server migrate`). They are forward-only. To roll
back, restore the pre-upgrade dump and run the previous image.
`GET /api/health/db` reports `upToDate: true` once the schema matches the binary.

## Operations: doctor, health, logs

| Command / endpoint | Purpose |
|---|---|
| `kachd-server doctor` | JSON report: config, database, migrations, storage writability or S3 reachability, LiveKit, OIDC discovery, Stripe key, VAPID key and local native provider configuration. Exits 1 on any `fail`. |
| `kachd-server backup-meta` | Schema version and per-table row counts as JSON. |
| `kachd-server migrate` | Apply migrations and exit. |
| `./smoke-test.sh [url]` | End-to-end check: registers a throw-away account, creates and deletes a community, round-trips a message (needs `curl` and `jq`). |
| `kachd-server healthcheck` | Exits 0 if the local `/api/health` responds (used by the Docker HEALTHCHECK). |
| `GET /api/health` | Liveness. |
| `GET /api/health/db` | Readiness (database reachable and schema version). |
| `GET /api/version` | Server, protocol and schema versions. |

Logs go to stderr. Set `KACHD_LOG_FORMAT=json` (the container default) for log
shippers and `KACHD_LOG=debug` for troubleshooting.

## Security notes

- Serve production traffic over HTTPS only, and set `KACHD_PUBLIC_URL` to the `https://` origin.
- Keep PostgreSQL off the public internet. The compose file never publishes its port.
- Private API responses carry `Cache-Control: no-store`. Every response has
  `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` and
  `Referrer-Policy: no-referrer`.
- Permissions are enforced server-side on every request and every WebSocket
  subscription:
  - Community owners and admins bypass channel overrides.
  - Banned, timed-out and non-member users are refused.
  - AutoMod keyword rules run on every message send and edit.
  - Blocked users are excluded from DMs, search and feeds.
- Rotate secrets by editing `.env` and running `docker compose up -d`. Rotating
  `LIVEKIT_API_SECRET` must happen on both the SFU and the server.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `failed to connect to PostgreSQL` | Check `DATABASE_URL` and that the database exists. In compose, `docker compose ps postgres` should show `healthy`. |
| Apps say the server is unreachable or uses the wrong URL | `KACHD_PUBLIC_URL` must be the exact public origin (`https://…`, no trailing slash). |
| Uploads fail with `413` | Raise `KACHD_MAX_UPLOAD_BYTES` and your proxy's body limit. |
| Uploads fail in S3 mode | `KACHD_S3_ENDPOINT` must be reachable by clients; check bucket CORS for browser uploads (allow `PUT` from your origin). |
| Voice tokens return `503` | Set all three `LIVEKIT_*` variables. |
| `registration_closed` for new users | Expected with `KACHD_REGISTRATION_MODE=closed`. Use `invite_only` with community invites instead. |
| WebSocket disconnects every 60 s behind a proxy | Disable proxy read timeouts for `/api/v1/ws`. The server pings every 25 s. |


## Optional native alerts

Inbox and realtime work without push. Enable only providers for applications **you control**. An unrelated self-hosted Firebase project or APNs key cannot deliver to the official builds. Clients opt in separately per installation and login. Build instructions: the Android and Apple READMEs in the client repo. Use HTTPS for client connections.

- For token-based APNs set `KACHD_APNS_TEAM_ID`, `KACHD_APNS_KEY_ID`, `KACHD_APNS_KEY_FILE` (path to a P-256 PKCS#8 `.p8` file), and `KACHD_APNS_IOS_TOPIC` and/or `KACHD_APNS_MACOS_TOPIC` (exact signed bundle IDs). Use a key valid for the chosen topics and environments. Set `KACHD_APNS_ENVIRONMENT` to `production` (default) for distribution, `sandbox` for development, or `both` **only** if the key supports both. If upgrading a development server, set this explicitly before restarting. `GET /api/v1/push/capabilities?apnsEnvironment=sandbox` filters Apple availability for a development client. Registration and dispatch enforce the same scope, including old queued jobs.
- For Android set `KACHD_FCM_SERVICE_ACCOUNT_FILE` to a service-account JSON path with FCM HTTP v1 send permission for the **same project** as the Android client. This is not the client’s `google-services.json`.
- For certificate-based APNs, use `KACHD_APNS_IDENTITY_FILE` instead of the team, key ID and key file. Mount a PEM chain (leaf first) and matching unencrypted PKCS#8 private key together via a protected runtime credential. Never use a signing/distribution certificate. Select the exact bundle ID with the iOS and/or macOS topic settings; both must match if set together. Set the environment as above. Verify topic, expiry, trust and environment before rollout; renew before the certificate expires. The client identity is only used for Apple HTTP/2, without a JWT.
- Use the host secret manager or a read-only mount. For Compose, add a read-only volume such as `/srv/kachd/push:/run/kachd-push:ro` to the server service in a local override. Use container paths under `/run/kachd-push/` in `.env`. Restrict reads to the server process. Never commit keys or bake them into an image. Restart the server after rotating them. Partial or unreadable configuration fails startup.
- `doctor` reports local configuration, **not** live delivery. Allow outbound TLS/HTTP2 to Apple's production/sandbox push endpoints and/or Google OAuth and FCM. Authenticated `GET /api/v1/push/capabilities` reports `ios`, `macos`, `android`. Verify opt-in, a DM and a mention with the app backgrounded, tap navigation, quiet hours, logout and a second account on actual devices before enabling broadly.

Migration 4 makes old device rows inert until re-registration. New rows bind to the session; revocation removes them. Before dispatch, the worker checks inbox and conversation read markers, message deletion, current ringing state for calls, access, blocks, preferences and local quiet hours. Reading a message on a second device suppresses a pending alert without clearing the inbox item. The durable outbox expires after 15 minutes, retries temporary failures with backoff, and can replay a delivery after a crash. Providers may hold an accepted alert for up to five more minutes; revocation cannot recall it. Only opaque notification/device identifiers and generic alert text go to providers, not message text, actor, or room. Providers still see the device token and timing. Protect the database and backups accordingly.

### Operator-owned relay (optional)

Instead of mounting provider keys on the API host, you can run **your own** compatible delivery service. There is no public relay or fallback. The service receives device addresses, so do not point it at a third party. Only use direct provider settings for platforms **not** listed in the relay. Overlap fails startup; delivery never falls back to another transport. Configure these three settings together and use the same APNs environment on both ends:

- `KACHD_PUSH_RELAY_ORIGIN`: canonical HTTPS origin without a trailing slash, credentials, path or query. No redirects.
- `KACHD_PUSH_RELAY_SEED_FILE`: read-only secret mount containing a newly generated **raw 32-byte Ed25519 seed**, not PEM. Give only the corresponding public key to the relay. Do not reuse Apple or Google provider keys.
- `KACHD_PUSH_RELAY_PLATFORMS`: comma-separated `android`, `ios`, `macos`; list only providers actually available. The API cannot validate remote bindings on startup.

Optionally set both `KACHD_PUSH_RELAY_DAILY_LIMIT` (1–10000 attempts per UTC day) and `KACHD_PUSH_RELAY_LEDGER` (existing, absolute, writable directory on durable storage with atomic exclusive create and directory sync). Mount the same directory on every replica, outside uploads. Each relay attempt, including retries, consumes a slot before network I/O. Empty markers contain no device information. Keep the directory intact across restarts and rollbacks; never remove markers for the current day. Storage errors or exhaustion skip relay delivery without deleting the device or inbox item. This limits outgoing attempts, not external traffic to your service or charges elsewhere on a shared account.

The outbox POSTs UTF-8 JSON to `/api/internal/native-alert` with only `deviceId`, `notificationId`, `platform`, `environment` and `token`. Android installation IDs have a `fid:` prefix. Verify `x-kachd-signature` (unpadded base64url Ed25519) over `Kachd-Push-v1\n<absolute URL>\n<x-kachd-issued>\n<exact JSON bytes>` using literal LF separators and no trailing LF. Require a trusted origin, current Unix seconds (30 s tolerance) and an explicit platform and environment grant. Protect request logs and handle a replay by notification/device pair. The provider payload must contain only generic alert text and the two opaque IDs. Return HTTP 204 with `x-kachd-push-result: accepted` for provider acceptance, or 410 with `x-kachd-push-result: unregistered` only for confirmed invalid destinations. HTTP 408, 429 and 5xx retry; other responses reject the job without pruning. Disable a relay by removing all relay and budget settings, restarting the API and removing the verification grant.
