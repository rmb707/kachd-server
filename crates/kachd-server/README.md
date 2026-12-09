# `kachd-server`

Self-hostable Rust backend for Kachd communities, real-time messaging, private OpenMLS direct messages, shared vault files, voice signaling, and optional OIDC/LiveKit/Stripe/S3 integrations.

## Features

- **Single self-contained binary** built on Axum, Tokio, and SQLx (PostgreSQL 16+).
- **Zero-dependency default auth** via Argon2id local accounts plus optional OIDC (PKCE + RFC 9207 issuer check).
- **Built-in WebSocket realtime hub** (`/api/v1/ws`) with channel broadcasts, typing indicators, presence, mention notifications, and session/kick eviction.
- **OpenMLS Delivery Service** (`/api/secure/v1/*`) for private 1:1 and group DMs. Community channels are server-hosted and moderated (not E2EE).
- **Storage backends**: local filesystem by default or any S3-compatible object store (e.g. SeaweedFS, Cloudflare R2, AWS S3).
- **Operator CLI**:
  - `kachd-server serve` — run migrations (optional) and start the HTTP + WebSocket server.
  - `kachd-server migrate` — apply embedded SQLx PostgreSQL migrations.
  - `kachd-server doctor` — verify database, storage, secrets, and optional integrations.
  - `kachd-server create-admin` — bootstrap an instance administrator account.
  - `kachd-server backup-meta` — inspect schema migration version and backup readiness.

## Account deletion

A signed-in user can permanently delete their account on this instance with `DELETE /api/v1/account` and a JSON body containing `confirmUsername`. The server requires an exact username and a session created within the past 15 minutes. A successful deletion returns HTTP 204, revokes every device session, and queues the account’s stored files for removal.

A sole-member community is deleted with its owner. A shared community passes to its longest-serving active administrator. If it has no eligible administrator, the owner must first promote one. The last active instance owner must arrange a successor. Operators must also move `KACHD_OWNER_EMAIL` away from a departing account before deleting it.

## Quick start

For turnkey Docker Compose, Caddy TLS, SeaweedFS S3, LiveKit, and systemd deployment, see [`self-host/SELF-HOST-GUIDE.md`](../../self-host/SELF-HOST-GUIDE.md) and [`self-host/.env.example`](../../self-host/.env.example).

### Build & test from source

```sh
# Requires Rust 1.88+ and a PostgreSQL 16+ database
export DATABASE_URL="postgres://kachd:kachd@127.0.0.1:5432/kachd"
export KACHD_JWT_SECRET="$(openssl rand -hex 32)"

cargo build --manifest-path ../../rust/Cargo.toml -p kachd-server --release
cargo test --manifest-path ../../rust/Cargo.toml -p kachd-server
```

## Licensing

Open-source preparation is in progress. See [`docs/open-source/LICENSING.md`](../../docs/open-source/LICENSING.md) before redistributing.
