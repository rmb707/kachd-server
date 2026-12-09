# Contributing to Kachd Server

Thank you for contributing to `kachd-server`!

## Running Tests

```sh
# Unit tests (no database required)
cargo test --lib --bins

# Full PostgreSQL 16 integration suite
DATABASE_URL=postgres://kachd:kachd@127.0.0.1:5432/kachd_test cargo test --workspace
```

Looking for the native iOS, iPadOS, macOS, Android, Windows, and Linux apps? See **[rmb707/kachd](https://github.com/rmb707/kachd)** (Apache-2.0).

## Licensing

Contributions to `crates/kachd-server/` and `self-host/` are licensed under **AGPL-3.0-only** ([LICENSE](LICENSE)). Contributions to `crates/kachd-protocol/` are licensed under **Apache-2.0** ([LICENSE-APACHE-2.0](LICENSE-APACHE-2.0)).
