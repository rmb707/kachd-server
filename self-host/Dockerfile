# syntax=docker/dockerfile:1.7
#
# Kachd server image. Build from the REPOSITORY ROOT:
#
#   docker build -f self-host/Dockerfile -t kachd-server .
#
# Multi-stage: compile with the official Rust image, run as uid 10001 on a slim
# Debian base. The binary uses rustls (no OpenSSL) and runs migrations on start.

ARG RUST_VERSION=1
ARG DEBIAN_RELEASE=bookworm

# ─── Build ────────────────────────────────────────────────────────────────────
FROM rust:${RUST_VERSION}-${DEBIAN_RELEASE} AS build
WORKDIR /src

COPY Cargo.toml Cargo.lock ./
COPY crates/ crates/

RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p kachd-server \
 && install -Dm0755 target/release/kachd-server /out/kachd-server

# ─── Runtime ──────────────────────────────────────────────────────────────────
FROM debian:${DEBIAN_RELEASE}-slim AS runtime

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates tini \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --system --gid 10001 kachd \
 && useradd --system --uid 10001 --gid 10001 --home-dir /data --shell /usr/sbin/nologin kachd \
 && mkdir -p /data/uploads \
 && chown -R 10001:10001 /data

COPY --from=build /out/kachd-server /usr/local/bin/kachd-server

ENV KACHD_BIND=0.0.0.0:8080 \
    KACHD_STORAGE_DIR=/data/uploads \
    KACHD_LOG_FORMAT=json \
    KACHD_LOG=info,sqlx=warn,tower_http=info

USER 10001:10001
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=40s --retries=3 \
  CMD ["/usr/local/bin/kachd-server", "healthcheck"]

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/kachd-server"]
CMD ["serve"]

LABEL org.opencontainers.image.title="kachd-server" \
      org.opencontainers.image.description="Open-source self-hostable Kachd server" \
      org.opencontainers.image.source="https://github.com/rmb707/kachd-server"
