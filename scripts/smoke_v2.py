#!/usr/bin/env python3
"""End-to-end smoke for meowgate 1.1 (two-step login + hot reload).

Only the standard library is used.  Everything happens under a temporary
directory on 127.0.0.1 with high ports, so it is safe to run on a dev box.

    python scripts/smoke_v2.py

Part A starts a real `meowgate serve` process and walks the two-step login with
plain HTTP requests.  Part B adds a target through the real `targets add` CLI
and proves the route changes without restarting the server:

  * on POSIX it drives the real `meowgate reload` CLI (SIGHUP) against that
    serve process;
  * on Windows (no SIGHUP) it starts the same GatewayHTTPServer in-process and
    calls `reload_gateway_config`, which is exactly the function the SIGHUP
    handler runs, and prints why the signal route cannot be used there.
"""

from __future__ import annotations

import http.client
import http.server
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import meowgate as m  # noqa: E402

SCRIPT = os.path.join(ROOT, "meowgate.py")
BASE_DOMAIN = "gw.smoke.test"
PASSWORD = "smoke-password-v2"


def free_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = int(sock.getsockname()[1])
    sock.close()
    return port


def env_utf8() -> dict:
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUTF8"] = "1"
    return env


class Upstream:
    """Tiny HTTP backend used as a proxy target."""

    def __init__(self, label: str):
        owner = self
        self.label = label

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                body = f"UPSTREAM-{owner.label} path={self.path}\n".encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)
                self.close_connection = True

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    @property
    def port(self) -> int:
        return int(self.httpd.server_address[1])

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2)


def request(port, method, path, *, host=BASE_DOMAIN, body=None, cookies=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    headers = {"Host": host}
    if cookies:
        headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
    if body is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    conn.request(method, path, body=body, headers=headers)
    response = conn.getresponse()
    payload = response.read()
    headers_out = response.getheaders()
    conn.close()
    return response.status, headers_out, payload


def header(headers, name, default=""):
    for key, value in headers:
        if key.lower() == name.lower():
            return value
    return default


def set_cookie_headers(headers):
    return [value for key, value in headers if key.lower() == "set-cookie"]


def update_jar(jar, headers):
    for raw in set_cookie_headers(headers):
        name, _, rest = raw.partition("=")
        value = rest.split(";", 1)[0]
        attributes = raw.lower()
        if "max-age=0" in attributes:
            jar.pop(name.strip(), None)
        else:
            jar[name.strip()] = value
    return jar


def extract_csrf(html_bytes: bytes) -> str:
    marker = b'name="csrf" value="'
    start = html_bytes.find(marker)
    if start < 0:
        raise SystemExit("CSRF field not found in page")
    start += len(marker)
    end = html_bytes.find(b'"', start)
    return html_bytes[start:end].decode("utf-8")


def show(label, status, headers, body=b""):
    location = header(headers, "Location")
    extra = f" Location: {location}" if location else ""
    print(f"  {label:<46} -> {status}{extra}")
    if body and len(body) < 200:
        text = body.decode("utf-8", "replace").strip().replace("\n", " ")
        if text:
            print(f"      body: {text}")


def wait_health(port, timeout=15.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            status, _, _ = request(port, "GET", "/__healthz")
            if status == 200:
                return True
        except OSError:
            pass
        time.sleep(0.05)
    return False


def run_cli(*args):
    result = subprocess.run(
        [sys.executable, SCRIPT, *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
        env=env_utf8(),
    )
    print(f"  $ meowgate {' '.join(args)}")
    print(f"    exit={result.returncode}")
    for stream_name, stream in (("stdout", result.stdout), ("stderr", result.stderr)):
        for line in (stream or "").strip().splitlines():
            print(f"    {stream_name}: {line}")
    return result


def build_config(listen_port, pid_path, demo_port):
    cfg = m.Config(
        listen=f"127.0.0.1:{listen_port}",
        public_url=f"http://{BASE_DOMAIN}:{listen_port}",
        base_domain=BASE_DOMAIN,
        cookie_domain="." + BASE_DOMAIN,
        secure_cookie=False,
        pid_file=pid_path,
        session_secret=m.b64url_encode(b"s" * 32),
        auth=m.AuthConfig(
            username="admin",
            password_hash=m.hash_password(PASSWORD),
            totp_secret=m.generate_totp_secret(20),
            totp_issuer="meowgate-smoke",
            totp_account=f"admin@{BASE_DOMAIN}",
        ),
        targets=[m.Target(name="demo", port=demo_port)],
    )
    m.validate_config(cfg)
    return cfg


def part_a(workdir, cfg, listen_port, password_file):
    """Two-step login against a real `serve` process."""
    print("\n== A. two-step login (real serve process) ==")
    config_path = os.path.join(workdir, "meowgate.json")
    m.write_config_file(config_path, cfg, force=True)
    log_path = os.path.join(workdir, "serve.log")
    log_handle = open(log_path, "w", encoding="utf-8")
    process = subprocess.Popen(
        [sys.executable, SCRIPT, "serve", "-config", config_path],
        stdout=log_handle,
        stderr=subprocess.STDOUT,
        env=env_utf8(),
    )
    try:
        if not wait_health(listen_port):
            process.kill()
            print(log_handle.name)
            raise SystemExit("serve did not become healthy; see " + log_path)
        print(f"  serve pid={process.pid} listening on 127.0.0.1:{listen_port}")
        print(f"  pid_file: {cfg.pid_file} exists={os.path.exists(cfg.pid_file)}")

        jar = {}
        status, headers, body = request(listen_port, "GET", "/__auth/login?next=%2F")
        update_jar(jar, headers)
        show("GET /__auth/login", status, headers)
        print(
            "      has username/password fields: "
            f"{b'name=\"username\"' in body}/{b'name=\"password\"' in body}, "
            f"has totp field: {b'name=\"totp\"' in body}"
        )
        csrf = extract_csrf(body)

        status, headers, body = request(
            listen_port,
            "POST",
            "/__auth/login",
            body=urllib.parse.urlencode(
                {"username": "admin", "password": PASSWORD, "csrf": csrf, "next": "/"}
            ),
            cookies=jar,
        )
        update_jar(jar, headers)
        show("POST /__auth/login (password only)", status, headers)
        print(f"      step-2 page: {b'name=\"totp\"' in body}, "
              f"pending cookie: {m.PENDING_COOKIE_NAME in jar}, "
              f"session cookie: {'meowgate_session' in jar}")

        status, headers, _ = request(listen_port, "GET", "/", cookies=jar)
        show("GET / (pending cookie only)", status, headers)
        status, headers, _ = request(
            listen_port, "GET", "/", host="demo." + BASE_DOMAIN, cookies=jar
        )
        show("GET demo.gw.smoke.test/ (pending cookie only)", status, headers)

        csrf = extract_csrf(body)
        code = m.totp_at(cfg.auth.totp_secret, time.time())
        status, headers, _ = request(
            listen_port,
            "POST",
            "/__auth/totp",
            body=urllib.parse.urlencode({"totp": code, "csrf": csrf, "next": "/"}),
            cookies=jar,
        )
        update_jar(jar, headers)
        show("POST /__auth/totp (correct code)", status, headers)
        print(f"      session cookie now: {'meowgate_session' in jar}, "
              f"pending cookie now: {m.PENDING_COOKIE_NAME in jar}")

        status, headers, _ = request(listen_port, "GET", "/", cookies=jar)
        show("GET / (session cookie)", status, headers)
        status, headers, body = request(
            listen_port, "GET", "/", host="demo." + BASE_DOMAIN, cookies=jar
        )
        show("GET demo.gw.smoke.test/ (session cookie)", status, headers, body)
        return config_path, process
    finally:
        log_handle.close()


def part_b_in_process(cfg, config_path, upstream2):
    """Windows/no-SIGHUP fallback: same reload function, no signal."""
    print("\n== B. targets add + hot reload (no SIGHUP on this platform) ==")
    loaded, _ = m.load_config(config_path)
    port = free_port()
    loaded.listen = f"127.0.0.1:{port}"
    m.validate_config(loaded)
    app = m.GatewayApp(loaded)
    server = m.GatewayHTTPServer(("127.0.0.1", port), app)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        status, _, _ = request(port, "GET", "/", host="smoke." + BASE_DOMAIN)
        show("GET smoke.gw.smoke.test/ before add", status, {})
        print(f"      server object id={id(server)}, app id={id(app)} (will not be recreated)")

        added = run_cli(
            "targets", "add", str(upstream2.port), "--name", "smoke",
            "-config", config_path,
        )
        if added.returncode != 0:
            raise SystemExit("targets add failed")
        run_cli("targets", "list", "--no-probe", "-config", config_path)

        print("  calling meowgate.reload_gateway_config() - the exact function the SIGHUP handler runs")
        ok = m.reload_gateway_config(app, config_path)
        print(f"    reload_gateway_config -> {ok}, targets now {len(app.cfg.targets)}")
        status, _, _ = request(port, "GET", "/", host="smoke." + BASE_DOMAIN)
        show("GET smoke.gw.smoke.test/ after reload", status, {})
        print(f"      server object id={id(server)}, app id={id(app)} (same instance)")

        run_cli("reload", "-config", config_path)

        with open(config_path, "w", encoding="utf-8") as handle:
            handle.write("{ broken json")
        print("  config file intentionally corrupted; calling reload again")
        ok = m.reload_gateway_config(app, config_path)
        print(f"    reload_gateway_config -> {ok}, targets still {len(app.cfg.targets)}")
        status, _, _ = request(port, "GET", "/__healthz")
        show("GET /__healthz (old config still serving)", status, {})
        status, _, _ = request(port, "GET", "/", host="smoke." + BASE_DOMAIN)
        show("GET smoke.gw.smoke.test/ (old route still serving)", status, {})

        run_cli("reload", "-config", config_path)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def main() -> int:
    workdir = tempfile.mkdtemp(prefix="meowgate-smoke-")
    print(f"workdir: {workdir}")
    demo = Upstream("DEMO")
    other = Upstream("SMOKE")
    listen_port = free_port()
    cfg = build_config(listen_port, os.path.join(workdir, "meowgate.pid"), demo.port)
    password_file = os.path.join(workdir, "password.txt")
    with open(password_file, "w", encoding="utf-8") as handle:
        handle.write(PASSWORD + "\n")

    process = None
    try:
        config_path, process = part_a(workdir, cfg, listen_port, password_file)
        status, _, _ = request(
            listen_port, "GET", "/", host="smoke." + BASE_DOMAIN
        )
        show("GET smoke.gw.smoke.test/ before add (serve)", status, {})
        if hasattr(__import__("signal"), "SIGHUP"):
            print("\n== B. targets add + SIGHUP reload (POSIX) ==")
            run_cli(
                "targets", "add", str(other.port), "--name", "smoke",
                "-config", config_path,
            )
            run_cli("reload", "-config", config_path)
            deadline = time.time() + 5
            while time.time() < deadline:
                status, _, _ = request(
                    listen_port, "GET", "/", host="smoke." + BASE_DOMAIN
                )
                if status == 302:
                    break
                time.sleep(0.05)
            show("GET smoke.gw.smoke.test/ after SIGHUP reload", status, {})
            with open(config_path, "w", encoding="utf-8") as handle:
                handle.write("{ broken json")
            run_cli("reload", "-config", config_path)
            status, _, _ = request(listen_port, "GET", "/__healthz")
            show("GET /__healthz (bad config, old config kept)", status, {})
            status, _, _ = request(
                listen_port, "GET", "/", host="smoke." + BASE_DOMAIN
            )
            show("GET smoke.gw.smoke.test/ (old route still serving)", status, {})
        else:
            part_b_in_process(cfg, config_path, other)
    finally:
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
        demo.close()
        other.close()
    print("\nSMOKE DONE")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
