# kachd-protocol

Shared wire DTOs, Discord-style 16-bit community permissions, API response envelopes (`ApiEnvelope<T>`), WebSocket realtime frames (`WsClientFrame` / `WsServerEvent`), and the canonical JSON FFI contract (`FfiCommand` / `AppStateSnapshot`) shared across `kachd-server`, `kachd-client`, `kachd-ffi`, `kachd-desktop`, `apps/apple`, and `apps/android`.

## Test

```sh
cargo test --manifest-path ../../Cargo.toml -p kachd-protocol
```
