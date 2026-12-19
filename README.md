# kachd-server

**Open-source, self-hostable Rust server for [Kachd](https://github.com/rmb707/kachd) — Axum + PostgreSQL 16 + built-in WebSocket realtime + local/S3 storage + OpenMLS Delivery Service.**

[![License: AGPL-3.0-only](https://img.shields.io/badge/license-AGPL--3.0--only-5E6AD2.svg)](LICENSE)
[![Official Clients: ANC-1.0](https://img.shields.io/badge/clients-kachd%20(ANC--1.0)-16181D.svg)](https://github.com/rmb707/kachd)

## Quick Start (Docker Compose)

```sh
git clone https://github.com/rmb707/kachd-server.git
cd kachd-server/self-host
cp .env.example .env
# Set POSTGRES_PASSWORD, KACHD_PUBLIC_URL, and KACHD_DOMAIN in .env
docker compose up -d
./smoke-test.sh
```

Add optional profiles as needed:
- **Automatic HTTPS (Caddy):** `docker compose --profile tls up -d`
- **S3-compatible object storage (SeaweedFS):** `docker compose --profile s3 up -d`
- **Optional native alerts:** [Configure APNs and FCM](self-host/SELF-HOST-GUIDE.md) for your own app builds. Inbox and realtime do not require provider credentials.
- **Moving a community:** [Preview and import selected Slack or Discord channels](tools/chat-import/README.md) into a private community. Preview is offline; private messages and attachments are not imported.
- **Voice & video rooms (LiveKit SFU):** `docker compose --profile voice up -d`

Then open any official Kachd app ([iOS, iPadOS, macOS, Android, Windows, Linux](https://github.com/rmb707/kachd)), tap **Switch**, enter your server URL, and sign in.

## What's Included

- **Single Rust binary (`crates/kachd-server`):** Axum HTTP/WebSocket server, SQLx PostgreSQL 16 migrations, Argon2id local auth + OIDC (PKCE + RFC 9207), RBAC bitfield roles & channel overrides, polls, threads, reactions, pins, AutoMod, audit logs, webhooks, Vault files (local disk or S3/R2), optional Stripe Connect commerce, and the OpenMLS Delivery Service (`/api/secure/v1/*`).
- **Operator CLI:** `kachd-server serve`, `migrate`, `doctor`, `create-admin`, `backup-meta`, `healthcheck`.
- **Turnkey `self-host/` kit:** Non-root multi-stage `Dockerfile`, `docker-compose.yml`, `Caddyfile`, `livekit.yaml`, hardened `kachd.service` systemd unit, `smoke-test.sh`, and [SELF-HOST-GUIDE.md](self-host/SELF-HOST-GUIDE.md).

## Building From Source

Requires Rust 1.88+ and PostgreSQL 16:

```sh
cargo build --release -p kachd-server
./target/release/kachd-server doctor
./target/release/kachd-server serve
```

For a fresh database, a restart check and optional real-client integration tests, see [Disposable end-to-end checks](scripts/qa/README.md). No production credentials are required.

## Licensing & Commercial Model

- **Server & self-host kit (`crates/kachd-server`, `self-host/`):** **[AGPL-3.0-only](LICENSE)**. Anyone running a modified version over a network must provide corresponding source code under AGPL-3.0-only.
- **Shared wire protocol (`crates/kachd-protocol`):** **[ANC-1.0](LICENSE-ANC-1.0)** (Apache 2.0 + NO CLAUDE License) (see [NOTICE](NOTICE)).
- **Official native clients:** **[`rmb707/kachd`](https://github.com/rmb707/kachd)** (ANC-1.0).
- **Commercial licensing:** Organizations requiring proprietary server modifications without AGPL-3.0 source disclosure, enterprise SLAs, or white-label rights can license `kachd-server` commercially from NorfBay LLC (`sales@norfbay.com`). See [docs/LICENSING.md](docs/LICENSING.md).
