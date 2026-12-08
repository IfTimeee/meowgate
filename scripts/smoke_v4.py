#!/usr/bin/env python3
"""End-to-end smoke for meowgate 1.3 (TOTP first, then the console form).

Only the standard library is used.  Everything runs under a temporary directory
on 127.0.0.1 with high ports, so it is safe on a dev box:

    python scripts/smoke_v4.py

The script starts a real `meowgate serve` subprocess, logs in with the real
two-step flow (password -> TOTP), then drives the new web-console order over
plain HTTP:

  1. console page has exactly one "＋ 添加面板" button and links to
     `/__admin/verify?next=%2F__admin%2Ftargets%2Fnew`;
  2. that link shows the TOTP page ("本次操作：添加面板"), not the form;
  3. a hostile `next` (`//evil.com`) is refused with `/?verify_error=bad_next`;
  4. the login code replayed on the TOTP page -> 401 "这个验证码刚用过";
  5. after the authenticator rolls to the next 30s window -> 303 to
     `/__admin/targets/new`; the form renders and the config file is untouched;
  6. a duplicate name -> 400 and the *same* step-up credential still works, so
     the corrected POST writes the config, creates `<config>.bak`, hot-reloads;
  7. the console shows "已添加面板 smoke", `smoke.gw.smoke.test` goes 404 -> 302
     without the serve pid changing;
  8. replaying the captured step-up credential -> 403.
"""

from __future__ import annotations

import http.client
import http.server
import json
import os
import re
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
PASSWORD = "smoke-password-v4"
ADD_NEXT = "/__admin/targets/new"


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


def request(port, method, path, *, host=BASE_DOMAIN, body=None, cookies=None, extra=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    headers = {"Host": host}
    if cookies:
        headers["Cookie"] = "; ".join(f"{key}={value}" for key, value in cookies.items())
    if extra:
        headers.update(extra)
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
        if "max-age=0" in raw.lower():
            jar.pop(name.strip(), None)
        else:
            jar[name.strip()] = value
    return jar


def issued_cookie_value(headers, name):
    """Read the credential a response handed out (before it is cleared)."""
    for raw in set_cookie_headers(headers):
        cookie_name, _, rest = raw.partition("=")
        if cookie_name.strip() != name:
            continue
        value = rest.split(";", 1)[0]
        if value and "max-age=0" not in raw.lower():
            return value
    return ""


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
    print(f"  {label:<56} -> {status}{extra}")
    if body and len(body) < 300:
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
    if cfg.web_admin.step_up_ttl_seconds != 300:
        raise SystemExit(
            "expected the default step_up_ttl_seconds=300, got "
            f"{cfg.web_admin.step_up_ttl_seconds}"
        )
    m.validate_config(cfg)
    return cfg


def current_step() -> int:
    return int(time.time() // m.TOTP_PERIOD)


def wait_for_new_step(used_step: int, timeout: float = 45.0) -> int:
    deadline = time.time() + timeout
    while time.time() < deadline:
        step = current_step()
        if step > used_step:
            return step
        time.sleep(0.2)
    raise SystemExit("timed out waiting for the next 30s TOTP window")


def login(port, cfg, jar):
    print("\n== A. two-step login (real serve process) ==")
    status, headers, body = request(port, "GET", "/__auth/login?next=%2F")
    update_jar(jar, headers)
    show("GET /__auth/login", status, headers)
    csrf = extract_csrf(body)
    status, headers, body = request(
        port,
        "POST",
        "/__auth/login",
        body=urllib.parse.urlencode(
            {"username": "admin", "password": PASSWORD, "csrf": csrf, "next": "/"}
        ),
        cookies=jar,
    )
    update_jar(jar, headers)
    show("POST /__auth/login (password only)", status, headers)
    print(
        f"      step-2 page: {b'name=\"totp\"' in body}, "
        f"pending cookie: {m.PENDING_COOKIE_NAME in jar}, "
        f"session cookie: {'meowgate_session' in jar}"
    )
    csrf = extract_csrf(body)
    used_step = current_step()
    code = m.totp_at(cfg.auth.totp_secret, time.time())
    status, headers, _ = request(
        port,
        "POST",
        "/__auth/totp",
        body=urllib.parse.urlencode({"totp": code, "csrf": csrf, "next": "/"}),
        cookies=jar,
    )
    update_jar(jar, headers)
    show("POST /__auth/totp (login code)", status, headers)
    print(f"      session cookie now: {'meowgate_session' in jar}")
    return code, used_step


def main() -> int:
    workdir = tempfile.mkdtemp(prefix="meowgate-smoke-v4-")
    print(f"workdir: {workdir}")
    demo = Upstream("DEMO")
    other = Upstream("SMOKE")
    listen_port = free_port()
    cfg = build_config(listen_port, os.path.join(workdir, "meowgate.pid"), demo.port)
    config_path = os.path.join(workdir, "meowgate.json")
    m.write_config_file(config_path, cfg, force=True)
    with open(config_path, "rb") as handle:
        original_config = handle.read()
    print(
        f"config: {config_path} (targets: {[t.name for t in cfg.targets]}, "
        f"step_up_ttl={cfg.web_admin.step_up_ttl_seconds}s)"
    )

    log_path = os.path.join(workdir, "serve.log")
    log_handle = open(log_path, "w", encoding="utf-8")
    process = subprocess.Popen(
        [sys.executable, SCRIPT, "serve", "-config", config_path],
        stdout=log_handle,
        stderr=subprocess.STDOUT,
        env=env_utf8(),
    )
    jar = {}
    try:
        if not wait_health(listen_port):
            process.kill()
            print(log_path)
            raise SystemExit("serve did not become healthy; see " + log_path)
        pid = process.pid
        print(f"  serve pid={pid} listening on 127.0.0.1:{listen_port}")
        code_at_login, login_step = login(listen_port, cfg, jar)

        status, _, _ = request(
            listen_port, "GET", "/", host="smoke." + BASE_DOMAIN, cookies=jar
        )
        show('GET smoke.gw.smoke.test/ BEFORE add (Host header)', status, {})

        print("\n== B. one button, and it opens the TOTP page first ==")
        status, _, body = request(listen_port, "GET", "/", host=BASE_DOMAIN, cookies=jar)
        show("GET / (console, logged in)", status, {})
        page = body.decode("utf-8")
        verify_href = "/__admin/verify?next=%2F__admin%2Ftargets%2Fnew"
        print(
            f"      add button count: {page.count('＋ 添加面板')}, "
            f"verify href: {verify_href in page}, "
            f"delete link: {'/__admin/targets/delete?name=demo' in page}"
        )
        status, headers, body = request(
            listen_port,
            "GET",
            "/__admin/verify?next=" + urllib.parse.quote(ADD_NEXT, safe=""),
            cookies=jar,
        )
        update_jar(jar, headers)
        show("GET /__admin/verify?next=... (click add)", status, headers)
        text = body.decode("utf-8")
        print(
            f"      asks TOTP: {b'name=\"totp\"' in body}, "
            f"shows action: {'本次操作' in text and '添加面板' in text}, "
            f"form fields visible: {b'name=\"port\"' in body}"
        )

        status, headers, body = request(
            listen_port,
            "GET",
            "/__admin/verify?next=" + urllib.parse.quote("//evil.com", safe=""),
            cookies=jar,
        )
        show("GET /__admin/verify?next=//evil.com", status, headers)
        print(f"      rejected bad_next: {header(headers, 'Location') == '/?verify_error=bad_next'}")

        status, headers, body = request(
            listen_port, "GET", "/__admin/targets/new", cookies=jar
        )
        update_jar(jar, headers)
        show("GET /__admin/targets/new (no credential yet)", status, headers)
        print(
            "      bounced to verify: "
            f"{header(headers, 'Location') == '/__admin/verify?next=%2F__admin%2Ftargets%2Fnew'}"
        )

        print("\n== C. TOTP page: replay rejected, fresh code issues the credential ==")
        status, headers, body = request(
            listen_port,
            "GET",
            "/__admin/verify?next=" + urllib.parse.quote(ADD_NEXT, safe=""),
            cookies=jar,
        )
        update_jar(jar, headers)
        csrf = extract_csrf(body)
        status, headers, body = request(
            listen_port,
            "POST",
            "/__admin/verify",
            body=urllib.parse.urlencode(
                {"csrf": csrf, "next": ADD_NEXT, "totp": code_at_login}
            ),
            cookies=jar,
        )
        update_jar(jar, headers)
        show("POST /__admin/verify (same code as login)", status, headers)
        replay_text = body.decode("utf-8")
        print(
            "      replay hint: "
            f"{'这个验证码刚用过' in replay_text}, "
            f"30s hint: {'30 秒' in replay_text}, "
            f"step-up cookie: {m.STEPUP_COOKIE_NAME in jar}"
        )

        new_step = wait_for_new_step(login_step)
        print(f"  authenticator rolled to the next 30s window (step {login_step} -> {new_step})")
        code = m.totp_at(cfg.auth.totp_secret, time.time())
        status, headers, body = request(
            listen_port,
            "GET",
            "/__admin/verify?next=" + urllib.parse.quote(ADD_NEXT, safe=""),
            cookies=jar,
        )
        update_jar(jar, headers)
        csrf = extract_csrf(body)
        status, headers, _ = request(
            listen_port,
            "POST",
            "/__admin/verify",
            body=urllib.parse.urlencode({"csrf": csrf, "next": ADD_NEXT, "totp": code}),
            cookies=jar,
        )
        step_up_token = issued_cookie_value(headers, m.STEPUP_COOKIE_NAME)
        update_jar(jar, headers)
        show("POST /__admin/verify (fresh code)", status, headers)
        print(
            f"      303 to the form: {header(headers, 'Location') == ADD_NEXT}, "
            f"step-up cookie issued: {bool(step_up_token)}, "
            f"config unchanged: {open(config_path, 'rb').read() == original_config}"
        )

        print("\n== D. form page: a validation error does not burn the credential ==")
        status, headers, body = request(
            listen_port, "GET", "/__admin/targets/new", cookies=jar
        )
        update_jar(jar, headers)
        show("GET /__admin/targets/new (credential accepted)", status, headers)
        print(f"      form rendered: {b'name=\"port\"' in body}, step 2: {'第 2 步' in body.decode('utf-8')}")
        csrf = extract_csrf(body)
        status, headers, body = request(
            listen_port,
            "POST",
            "/__admin/targets/new",
            body=urllib.parse.urlencode(
                {
                    "csrf": csrf,
                    "name": "demo",
                    "port": str(other.port),
                    "host": "127.0.0.1",
                    "path_mode": "1",
                }
            ),
            cookies=jar,
        )
        update_jar(jar, headers)
        show("POST /__admin/targets/new (duplicate name)", status, headers)
        print(
            f"      error shown: {'重名' in body.decode('utf-8')}, "
            f"credential still present: {m.STEPUP_COOKIE_NAME in jar}, "
            f"config unchanged: {open(config_path, 'rb').read() == original_config}"
        )

        status, headers, body = request(
            listen_port, "GET", "/__admin/targets/new", cookies=jar
        )
        update_jar(jar, headers)
        csrf = extract_csrf(body)
        status, headers, body = request(
            listen_port,
            "POST",
            "/__admin/targets/new",
            body=urllib.parse.urlencode(
                {
                    "csrf": csrf,
                    "name": "smoke",
                    "port": str(other.port),
                    "notes": "added from the web console",
                    "host": "127.0.0.1",
                    "path_mode": "1",
                }
            ),
            cookies=jar,
        )
        update_jar(jar, headers)
        show("POST /__admin/targets/new (corrected, same credential)", status, headers)
        written = open(config_path, "rb").read()
        stored = json.loads(written.decode("utf-8"))
        print(
            f"      targets in file now: {[item['name'] for item in stored['targets']]}, "
            f"backup exists: {os.path.exists(config_path + '.bak')}, "
            f"credential cleared: {m.STEPUP_COOKIE_NAME not in jar}"
        )
        with open(config_path + ".bak", "rb") as handle:
            backup_bytes = handle.read()
        print(f"      .bak == previous config: {backup_bytes == original_config}")

        status, _, body = request(
            listen_port, "GET", "/?added=smoke", host=BASE_DOMAIN, cookies=jar
        )
        show("GET /?added=smoke (success notice)", status, {})
        print(f"      notice: {'已添加面板 smoke' in body.decode('utf-8')}")

        print("\n== E. hot reload: 404 -> 302, same pid ==")
        status, _, _ = request(listen_port, "GET", "/", host="smoke." + BASE_DOMAIN)
        show("GET smoke.gw.smoke.test/ AFTER add (no cookie)", status, {})
        status, _, body = request(
            listen_port, "GET", "/", host="smoke." + BASE_DOMAIN, cookies=jar
        )
        show("GET smoke.gw.smoke.test/ AFTER add (logged in)", status, {}, body)
        print(f"      upstream body: {body.decode('utf-8', 'replace').strip()}")
        print(
            f"      serve pid still {process.pid}, alive: {process.poll() is None} "
            f"(same pid {pid})"
        )

        run_cli("targets", "list", "--no-probe", "-config", config_path)

        print("\n== F. the step-up credential is single use ==")
        status, headers, info = request(
            listen_port, "GET", "/", host=BASE_DOMAIN, cookies=jar
        )
        update_jar(jar, headers)
        csrf = extract_csrf(info)
        replay_jar = dict(jar)
        replay_jar[m.STEPUP_COOKIE_NAME] = step_up_token
        status, headers, body = request(
            listen_port,
            "POST",
            "/__admin/targets/new",
            body=urllib.parse.urlencode(
                {"csrf": csrf, "name": "replayed", "port": "18081"}
            ),
            cookies=replay_jar,
        )
        show("POST /__admin/targets/new (replayed credential)", status, headers)
        print(
            f"      403: {status == 403}, "
            f"targets still 2: {len(json.loads(open(config_path).read())['targets']) == 2}"
        )
    finally:
        log_handle.close()
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
        demo.close()
        other.close()

    print("\n== G. audit trail (tail of serve.log) ==")
    with open(log_path, "r", encoding="utf-8", errors="replace") as handle:
        lines = [line.rstrip() for line in handle if "event=" in line]
    for line in lines[-8:]:
        print("  " + line)
    print("\nSMOKE DONE")
    print(f"serve log: {log_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
