# Self-Hosting Kachd

Boot `kachd-server` + PostgreSQL 16 in one command:

```sh
cp .env.example .env
# Edit .env with your domain and generated secrets
docker compose up -d
./smoke-test.sh
```

Combine optional profiles as needed:

```sh
# Automatic HTTPS via Caddy
docker compose --profile tls up -d

# Built-in S3-compatible storage (SeaweedFS)
docker compose --profile tls --profile s3 up -d

# Voice & video rooms (LiveKit SFU)
docker compose --profile tls --profile voice up -d
```

See [SELF-HOST-GUIDE.md](SELF-HOST-GUIDE.md) for DNS, Caddy TLS, OIDC, S3/R2 storage, LiveKit, backups, and bare-metal `systemd` setup (`kachd.service`).
