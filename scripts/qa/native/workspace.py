"""Compose a temporary Cargo test workspace from two local public checkouts."""

import json
import os
import subprocess
from pathlib import Path

SERVER = Path(__file__).resolve().parents[3]


def prepare(root: Path, client: Path):
    client = client.resolve()
    engine = client / "rust/crates/kachd-client"
    protocol = SERVER / "crates/kachd-protocol"
    if not (engine / "Cargo.toml").is_file():
        raise ValueError("expected a Kachd native client checkout")

    def contract(crate):
        return {file.relative_to(crate): file.read_bytes() for file in (crate / "src").rglob("*.rs")}

    expected = contract(protocol)
    if not expected or expected != contract(client / "rust/crates/kachd-protocol"):
        raise ValueError("client and server protocol sources differ; use matching revisions")

    # Keep the normal self-host build independent of the client and OpenMLS.
    # Only manifests are generated. Rust sources and migrations are read in place.
    rust = root / "rust"
    server = rust / "crates/kachd-server"
    (server / "tests").mkdir(parents=True)
    (root / "packages").symlink_to(client / "packages", target_is_directory=True)
    (rust / "crates/kachd-client").symlink_to(engine, target_is_directory=True)
    (rust / "crates/kachd-protocol").symlink_to(protocol, target_is_directory=True)
    for item in ("src", "migrations", "tests/common"):
        (server / item).symlink_to(SERVER / "crates/kachd-server" / item, target_is_directory=True)
    (server / "tests/client_e2e.rs").symlink_to(Path(__file__).with_name("client_e2e.rs").resolve())
    manifest = (client / "rust/Cargo.toml").read_text()
    _, package = manifest.split("[workspace.package]", 1)
    (rust / "Cargo.toml").write_text(
        '[workspace]\nresolver = "2"\nmembers = ["crates/kachd-server", "crates/kachd-protocol", "crates/kachd-client"]\n\n'
        + "[workspace.package]"
        + package
    )
    server_manifest = (SERVER / "crates/kachd-server/Cargo.toml").read_text()
    if server_manifest.count("[dev-dependencies]") != 1:
        raise ValueError("expected one server dev-dependencies table")
    (server / "Cargo.toml").write_text(
        server_manifest.replace("[dev-dependencies]", "[dev-dependencies]\nkachd-client.workspace = true")
    )
    (rust / "Cargo.lock").write_bytes(Path(__file__).with_name("Cargo.lock").read_bytes())
    return rust


def build(root: Path, client: Path):
    rust = prepare(root, client)
    # Resolve packages before starting the throwaway database. Cargo does not
    # receive the test URL. Run only the single linked test binary afterwards.
    target = Path(os.environ.get("CARGO_TARGET_DIR", SERVER / "target/native-qa")).resolve()
    output = subprocess.run(
        [
            "cargo",
            "test",
            "--locked",
            "--no-run",
            "-p",
            "kachd-server",
            "--test",
            "client_e2e",
            "--message-format=json-render-diagnostics",
            "--target-dir",
            target,
        ],
        cwd=rust,
        check=True,
        stdout=subprocess.PIPE,
        timeout=1800,
    )
    for line in output.stdout.splitlines():
        message = json.loads(line)
        if (
            message.get("reason") == "compiler-artifact"
            and message["target"]["name"] == "client_e2e"
            and message.get("executable")
        ):
            return Path(message["executable"])
    raise RuntimeError("missing client_e2e executable")
