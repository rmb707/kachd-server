# Disposable end-to-end checks

Run as a non-root user on macOS or Linux. Install PostgreSQL 16 (`initdb`, `postgres`), Python 3.10+, Bash, `curl` and `jq`. Start in the server repository root:

```sh
cargo build --locked -p kachd-server
python3 -B scripts/qa/kachd-live.py
```

Use `--server-bin PATH` for another local server executable. No Docker, Node, provider credentials, client repository or existing database is needed for the default checks. Leave loopback ports 19472 (PostgreSQL) and 18645 (HTTP) unused. Do not run two copies at once.

The runner creates a SCRAM-authenticated cluster and disposable storage. It runs [smoke-test.sh](../../self-host/smoke-test.sh) three times by default (`--iterations 1` through `10`), checking discovery, schema, registration, first-owner status, private community creation, message readback, deletion and logout. It restarts the server with the same database and checks that another signup cannot claim ownership.

## Native client integration

Use Rust 1.91+ and a matching [Kachd client](https://github.com/rmb707/kachd) checkout. For example, with `kachd` next to `kachd-server`:

```sh
python3 -B scripts/qa/kachd-live.py --native-client ../kachd
```

The runner checks protocol parity, then builds the [four integration tests](native/client_e2e.rs) with an isolated Cargo lockfile. A temporary workspace links the two source trees without changing either manifest or adding OpenMLS to the normal server build. Build output defaults to `target/native-qa` unless `CARGO_TARGET_DIR` is set. Pre-cache dependencies to use `CARGO_NET_OFFLINE=true`.

These tests use real Rust engines, separate encrypted stores, ephemeral HTTP/WebSocket servers and disposable PostgreSQL databases. They cover messaging, attachments, vault, calls and notifications, encrypted DM privacy, read suppression, admission to future messages and read-only history transfers. The provider substitute captures opaque delivery identifiers. This does not verify physical devices, media hardware or external push providers. `--server-bin` controls smoke/browser tests; the native suite links the server **source** in this checkout.

## Optional browser checks

Use the [client browser QA instructions](https://github.com/rmb707/kachd/blob/main/docs/qa/KACHD-E2E.md#optional-browser-regression-tests) to prepare the test dependencies and a compatible local Next.js production build. Neither repository includes the hosted web application. Supply only a trusted test build, with no credentials or external services configured, including in `.env.production` or compiled assets. Leave 18411 (web) and 18647 (intentionally unavailable media) free.

```sh
python3 -B scripts/qa/kachd-live.py --browser-qa ../kachd/qa/browser --web-root /path/to/local-ui
```

This can be combined with `--native-client ../kachd`. The runner requires 10 initial Chrome passes, 16 repeats and 1 failed-media-connection case without skips, retries or flaky results. The media test uses a local token issuer, not an external LiveKit service.

## Results

Each run prints a new `target/kachd-results-*` directory. Completed stages write separate JSON summaries. Check the exit status: missing stages, timeouts and interrupted runs are not passes. An ordinary exit, Ctrl-C or SIGTERM removes temporary services, the cluster, browser output and test accounts. Keep only the summaries; do not share raw browser output, session data or the database.
