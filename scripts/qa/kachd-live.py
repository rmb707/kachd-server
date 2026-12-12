#!/usr/bin/env python3
"""Exercise self-hosting and optionally a local Kachd web build on a disposable stack."""

import argparse
import json
import os
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

ROOT = Path(__file__).resolve().parents[2]
API = "http://127.0.0.1:18645"
SITE = "http://127.0.0.1:18411"
PG = 19472


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise RuntimeError("Unexpected redirect from disposable service")


http = build_opener(ProxyHandler({}), NoRedirect())


@contextmanager
def process(cmd, cwd, env, *, capture=False):
    # Each server and the browser runner own separate process groups.
    with subprocess.Popen(
        cmd,
        cwd=cwd,
        env=env,
        start_new_session=True,
        stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    ) as child:
        try:
            yield child
        finally:
            if child.poll() is None:
                os.killpg(child.pid, signal.SIGTERM)
                try:
                    child.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    os.killpg(child.pid, signal.SIGKILL)
                    child.wait()


def ready(child, address):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if child.poll() is not None:
            raise RuntimeError(f"Service exited before serving {address}")
        try:
            if isinstance(address, int):
                with socket.create_connection(("127.0.0.1", address), timeout=1):
                    return
            with http.open(address, timeout=2) as response:
                if response.status == 200:
                    return
        except OSError:
            pass
        time.sleep(0.1)
    raise RuntimeError(f"Service not ready: {address}")


def save(receipts, label, summary):
    pending = receipts / (label + ".tmp")
    pending.write_text(json.dumps(summary, indent=2) + "\n")
    pending.replace(receipts / (label + ".json"))


def smoke(work, env, receipts, label, *, owner):
    with process(["bash", ROOT / "self-host/smoke-test.sh", API], work, env, capture=True) as runner:
        output, _ = runner.communicate(timeout=60)
    role = b"owner=true" if owner else b"owner=false"
    passed = runner.returncode == 0 and role in output and b"upToDate=true" in output
    save(receipts, label, {"passed": passed, "exit": runner.returncode})
    if not passed:
        raise RuntimeError(f"{label}: check schema, owner bootstrap and the self-host smoke test")
    print(f"PASS {label}", flush=True)


def register():
    username, password = "qa" + secrets.token_hex(6), secrets.token_urlsafe(24)
    body = {"username": username, "email": username + "@example.invalid", "password": password}
    req = Request(
        API + "/api/v1/auth/register", json.dumps(body).encode(), {"Content-Type": "application/json"}
    )
    with http.open(req, timeout=10) as response:
        if not json.load(response)["ok"]:
            raise RuntimeError("Disposable registration failed")
    return username, password


def suite(qa, label, count, args, env, work, receipts):
    # Full JSON, service output, and any browser attachments must not enter receipts.
    report = work / (label + ".json")
    cmd = [
        "node",
        "node_modules/@playwright/test/cli.js",
        "test",
        "--workers=1",
        "--reporter=json",
        "--output",
        work / label,
        *args,
    ]
    with process(cmd, qa, dict(env, PLAYWRIGHT_JSON_OUTPUT_FILE=str(report))) as runner:
        rc = runner.wait(timeout=360)
    if not report.exists():
        raise RuntimeError(f"{label}: no Playwright result (exit {rc})")
    result = json.loads(report.read_text())
    stats = result["stats"]
    summary = {key: stats[key] for key in ("expected", "unexpected", "flaky", "skipped")}
    summary["exit"] = rc
    summary["cases"] = [
        {"title": case["title"], "status": test["status"]}
        for group in result["suites"]
        for case in group["specs"]
        for test in case["tests"]
    ]
    save(receipts, label, summary)
    if (
        rc
        or result["errors"]
        or stats["expected"] != count
        or stats["unexpected"]
        or stats["flaky"]
        or stats["skipped"]
    ):
        raise RuntimeError(f"{label}: expected {count} clean passes; inspect {receipts}")
    print(f"PASS {label}: {count}", flush=True)


def browser_checks(server, web_root, qa, backend, work, env, receipts):
    web = dict(
        env,
        BETTER_AUTH_SECRET=secrets.token_hex(32),
        BETTER_AUTH_URL=SITE,
        NEXT_PUBLIC_APP_URL=SITE,
        NEXT_PUBLIC_PUSHER_KEY="",
        NEXT_PUBLIC_PUSHER_CLUSTER="",
        NEXT_PUBLIC_LIVEKIT_URL="",
    )
    chrome = dict(env, BASE_URL=SITE, KACHD_E2E_DISPOSABLE="1", KACHD_E2E_API_ORIGIN=API)
    web_cmd = ["node", "node_modules/next/dist/bin/next", "start", "-H", "127.0.0.1", "-p", "18411"]
    with process(web_cmd, web_root, web) as site:
        ready(site, SITE + "/sign-in?server=" + API)
        with process([server], work, backend) as api:
            ready(api, API + "/api/health/db")
            recovery = chrome.copy()
            for key in "AB":
                recovery["KACHD_E2E_USER_" + key], recovery["KACHD_E2E_PASSWORD_" + key] = register()
            suite(qa, "all", 10, [], recovery, work, receipts)
            suite(qa, "repeat", 16, ["kachd-live-switching", "--repeat-each=2"], chrome, work, receipts)
        # Issue real local tokens, but leave the loopback media port unused.
        unavailable = dict(
            backend,
            LIVEKIT_URL="ws://127.0.0.1:18647",
            LIVEKIT_API_KEY=secrets.token_hex(12),
            LIVEKIT_API_SECRET=secrets.token_hex(32),
        )
        with process([server], work, unavailable) as api:
            ready(api, API + "/api/health/db")
            suite(
                qa,
                "outage",
                1,
                ["kachd-live-switching", "-g", "unavailable voice"],
                dict(chrome, KACHD_E2E_MEDIA_OUTAGE="1"),
                work,
                receipts,
            )


def native_checks(executable, database, work, env, receipts):
    native = dict(env, KACHD_TEST_DATABASE_URL=database)
    with process([executable, "--test-threads=2"], work, native, capture=True) as runner:
        output, _ = runner.communicate(timeout=300)
    # Preserve names only, never panic text, keys or database connection strings.
    passed = [
        line.split()[1].decode("ascii")
        for line in output.splitlines()
        if line.startswith(b"test ") and line.endswith(b" ... ok")
    ]
    save(receipts, "native", {"passed": passed, "exit": runner.returncode})
    if runner.returncode or len(passed) != 4 or b"4 passed; 0 failed; 0 ignored" not in output:
        raise RuntimeError("expected four passing native integration tests")
    print("PASS native: 4", flush=True)


def run(args, work, receipts):
    ports = [PG, 18645]
    if args.web_root:
        ports.extend([18411, 18647])
    native = None
    if args.native_client:
        from native.workspace import build

        native = build(work / "native", args.native_client)
    # Check immediately before starting services. Allow a previous run's
    # TIME_WAIT sockets, but never reuse a port with an active listener.
    for port in ports:
        with socket.create_server(("127.0.0.1", port)):
            pass
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(work),
        "TMPDIR": str(work),
        "LANG": "en_US.UTF-8",
        "NEXT_TELEMETRY_DISABLED": "1",
        "NO_PROXY": "127.0.0.1,localhost",
    }
    password = secrets.token_hex(24)
    cluster = work / "pg"
    subprocess.run(
        [
            "initdb",
            "-D",
            cluster,
            "-U",
            "postgres",
            "--encoding=UTF8",
            "--locale=C",
            "-A",
            "scram-sha-256",
            "--pwfile=/dev/stdin",
        ],
        cwd=work,
        env=env,
        input=(password + "\n").encode(),
        stdout=subprocess.DEVNULL,
        check=True,
        timeout=60,
    )
    backend = dict(
        env,
        DATABASE_URL=f"postgres://postgres:{password}@127.0.0.1:{PG}/postgres",
        KACHD_BIND="127.0.0.1:18645",
        KACHD_PUBLIC_URL=API,
        KACHD_CORS_ORIGINS=SITE,
        KACHD_REGISTRATION_MODE="open",
        KACHD_STORAGE_DIR=str(work / "uploads"),
    )
    pg_cmd = ["postgres", "-D", cluster, "-h", "127.0.0.1", "-p", str(PG), "-k", ""]
    with process(pg_cmd, work, env) as pg:
        ready(pg, PG)
        with process([args.server_bin], work, backend) as api:
            ready(api, API + "/api/health/db")
            for i in range(args.iterations):
                smoke(work, env, receipts, f"smoke-{i + 1}", owner=i == 0)
        # The next registration must not take ownership after a restart.
        with process([args.server_bin], work, backend) as restarted:
            ready(restarted, API + "/api/health/db")
            smoke(work, env, receipts, "after-restart", owner=False)
        if native:
            native_checks(native, backend["DATABASE_URL"], work, env, receipts)
        if args.web_root:
            browser_checks(args.server_bin, args.web_root, args.browser_qa, backend, work, env, receipts)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server-bin", type=Path, default=ROOT / "target/debug/kachd-server")
    parser.add_argument("--iterations", type=int, default=3, help="smoke runs before restart (1–10)")
    parser.add_argument("--native-client", type=Path, help="optional local native client repository root")
    parser.add_argument("--browser-qa", type=Path, help="optional kachd/qa/browser directory")
    parser.add_argument("--web-root", type=Path, help="optional compatible, locally built Next.js UI")
    args = parser.parse_args()
    if not 1 <= args.iterations <= 10:
        parser.error("--iterations must be between 1 and 10")
    args.server_bin = args.server_bin.resolve()
    if not args.server_bin.is_file() or not os.access(args.server_bin, os.X_OK):
        parser.error("build kachd-server first or provide --server-bin")
    if bool(args.web_root) != bool(args.browser_qa):
        parser.error("pass --web-root and --browser-qa together")
    if args.web_root:
        for path in [
            args.web_root / ".next/BUILD_ID",
            args.web_root / "node_modules/next/dist/bin/next",
            args.browser_qa / "node_modules/@playwright/test/cli.js",
            args.browser_qa / "playwright.config.ts",
        ]:
            if not path.is_file():
                parser.error(f"missing local browser prerequisite: {path}")
        for name in [".env", ".env.local", ".env.production.local"]:
            if (args.web_root / name).exists():
                parser.error(f"use an isolated web build without {name}")
    os.umask(0o077)
    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, lambda signum, frame: sys.exit(128 + signum))
    target = ROOT / "target"
    target.mkdir(exist_ok=True)
    receipts = Path(tempfile.mkdtemp(prefix="kachd-results-", dir=target))
    print(f"Receipts: {receipts}", flush=True)
    # Keep Unix socket paths short even when the checkout has a long absolute path.
    with tempfile.TemporaryDirectory(prefix="kachd-live-") as scratch:
        run(args, Path(scratch).resolve(), receipts)
    print("PASS disposable stack removed")


if __name__ == "__main__":
    main()
