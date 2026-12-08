"""Unit and integration tests for meowgate (stdlib unittest only)."""

from __future__ import annotations

import base64
import gzip
import http.client
import http.cookies
import http.server
import json
import logging
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
import urllib.parse
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import meowgate as m  # noqa: E402

SCRIPT = os.path.join(ROOT, "meowgate.py")


PASSWORD = "correct horse battery staple"
PASSWORD_HASH = m.hash_password(PASSWORD)
TOTP_SECRET = m.generate_totp_secret()
SESSION_SECRET = m.b64url_encode(b"s" * 32)


def free_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = int(sock.getsockname()[1])
    sock.close()
    return port


def wrong_totp(secret=TOTP_SECRET, at=None) -> str:
    current = m.totp_at(secret, at)
    return "000000" if current != "000000" else "111111"


def cli_env() -> dict:
    """Force UTF-8 for CLI subprocesses so assertions do not depend on the console codepage."""
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUTF8"] = "1"
    return env


class FakeClock:
    def __init__(self, timestamp: float = 1_700_000_000.0):
        self.timestamp = timestamp

    def __call__(self) -> float:
        return self.timestamp

    def advance(self, seconds: float) -> None:
        self.timestamp += seconds


def make_config(targets=None, **overrides):
    target_list = list(targets or [])
    values = dict(
        listen="127.0.0.1:8099",
        public_url="http://gw.test",
        base_domain="gw.test",
        cookie_domain=".gw.test",
        cookie_name="meowgate_session",
        session_ttl_hours=12,
        secure_cookie=False,
        trusted_proxies=["127.0.0.1/32", "::1/128"],
        sliding_renewal=False,
        session_secret=SESSION_SECRET,
        auth=m.AuthConfig(
            username="admin",
            password_hash=PASSWORD_HASH,
            totp_secret=TOTP_SECRET,
            totp_issuer="meowgate-test",
            totp_account="admin@gw.test",
        ),
        security=m.SecurityConfig(
            max_failures=5,
            lockout_seconds=300,
            fail_window_seconds=900,
            bind_session_ip=False,
            totp_replay_protection=True,
            max_body_bytes=0,
            allow_non_loopback_targets=False,
            read_header_timeout_seconds=5,
            idle_timeout_seconds=10,
            max_header_bytes=16384,
        ),
        targets=target_list,
    )
    values.update(overrides)
    return m.Config(**values)


HTML = """<!doctype html><html><head><link rel="stylesheet" href="/assets/app.css"></head>
<body><a href="/page?x=1&amp;y=2">page</a>
<form action="/submit"><img src="/logo.png"></form>
<script>fetch("/api/items"); const app = '/js/app.js';</script>
<style>.bg{background:url(/img/bg.png)}</style>
</body></html>"""

GZIP_HTML = gzip.compress(HTML.encode("utf-8"))
BINARY = bytes(range(256)) * 4
GZIP_BINARY = gzip.compress(BINARY)


class Backend:
    """Local upstream used by proxy tests."""

    def __init__(self):
        self.records = []
        owner = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            rbufsize = 0

            def log_message(self, fmt, *args):
                pass

            def _read_body(self):
                length = int(self.headers.get("Content-Length", "0") or "0")
                return self.rfile.read(length) if length else b""

            def _record(self, body=b""):
                record = {
                    "method": self.command,
                    "path": self.path,
                    "host": self.headers.get("Host", ""),
                    "cookie": self.headers.get("Cookie", ""),
                    "xff": self.headers.get("X-Forwarded-For", ""),
                    "xreal": self.headers.get("X-Real-IP", ""),
                    "xproto": self.headers.get("X-Forwarded-Proto", ""),
                    "xhost": self.headers.get("X-Forwarded-Host", ""),
                    "upgrade": self.headers.get("Upgrade", ""),
                    "body": body,
                }
                owner.records.append(record)
                return record

            def _reply(self, status, body, content_type="text/plain; charset=utf-8", headers=None):
                if isinstance(body, str):
                    body = body.encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                for name, value in headers or []:
                    self.send_header(name, value)
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)
                    self.wfile.flush()
                self.close_connection = True

            def _handle(self):
                body = self._read_body()
                self._record(body)
                parsed = urllib.parse.urlsplit(self.path)
                path = parsed.path
                if self.headers.get("Upgrade"):
                    self.send_response(101)
                    self.send_header("Upgrade", "websocket")
                    self.send_header("Connection", "Upgrade")
                    self.send_header("Sec-WebSocket-Accept", "test-accept")
                    self.end_headers()
                    self.wfile.flush()
                    self.close_connection = True
                    while True:
                        data = self.connection.recv(4096)
                        if not data:
                            break
                        self.connection.sendall(data)
                    return
                if path == "/html":
                    self._reply(200, HTML, "text/html; charset=utf-8")
                    return
                if path == "/gzip-html":
                    self._reply(
                        200,
                        GZIP_HTML,
                        "text/html; charset=utf-8",
                        [("Content-Encoding", "gzip")],
                    )
                    return
                if path == "/binary":
                    self._reply(200, GZIP_BINARY, "application/octet-stream", [("Content-Encoding", "gzip")])
                    return
                if path == "/redirect":
                    self._reply(302, b"go", headers=[("Location", "/after?x=1")])
                    return
                if path == "/redirect-absolute":
                    location = f"http://127.0.0.1:{self.server.server_address[1]}/after"
                    self._reply(302, b"go", headers=[("Location", location)])
                    return
                if path == "/setcookie":
                    self._reply(
                        200,
                        b"cookie set",
                        headers=[("Set-Cookie", "app=value; Path=/; HttpOnly")],
                    )
                    return
                if path == "/sse":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Cache-Control", "no-cache")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.close_connection = True
                    self.wfile.write(b"data: one\n\n")
                    self.wfile.flush()
                    time.sleep(0.25)
                    self.wfile.write(b"data: two\n\n")
                    self.wfile.flush()
                    return
                payload = (
                    f"path={self.path}\nhost={self.headers.get('Host', '')}\n"
                    f"cookie={self.headers.get('Cookie', '')}\n"
                    f"xff={self.headers.get('X-Forwarded-For', '')}\n"
                    f"xreal={self.headers.get('X-Real-IP', '')}\n"
                    f"xproto={self.headers.get('X-Forwarded-Proto', '')}\n"
                    f"xhost={self.headers.get('X-Forwarded-Host', '')}\n"
                ).encode("utf-8")
                self._reply(200, payload)

            do_GET = _handle
            do_POST = _handle
            do_PUT = _handle
            do_DELETE = _handle
            do_PATCH = _handle

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        self.httpd.owner = self
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    @property
    def port(self) -> int:
        return int(self.httpd.server_address[1])

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=2)


class Gateway:
    def __init__(self, backend: Backend, **overrides):
        self.backend = backend
        self.clock = overrides.pop("clock", FakeClock())
        target_overrides = overrides.pop("target_overrides", {})
        config_path = overrides.pop("config_path", "")
        target = m.Target(
            name="portainer",
            port=backend.port,
            scheme="http",
            host="127.0.0.1",
            path_mode=True,
            rewrite_html=True,
            notes="container management",
        )
        for key, value in target_overrides.items():
            setattr(target, key, value)
        self.cfg = make_config([target], **overrides)
        m.validate_config(self.cfg)
        self.app = m.GatewayApp(self.cfg, clock=self.clock, config_path=config_path)
        self.server = m.GatewayHTTPServer(("127.0.0.1", 0), self.app)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def port(self) -> int:
        return int(self.server.server_address[1])

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.backend.close()


class Response:
    def __init__(self, status, headers, body):
        self.status = status
        self.headers = headers
        self.body = body

    def header(self, name):
        name = name.lower()
        for key, value in self.headers:
            if key.lower() == name:
                return value
        return None

    def header_all(self, name):
        name = name.lower()
        return [value for key, value in self.headers if key.lower() == name]


class Client:
    def __init__(self, gateway: Gateway, host: str = "gw.test"):
        self.gateway = gateway
        self.host = host
        self.cookies = {}

    def request(self, method, path, *, host=None, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.gateway.port, timeout=5)
        request_headers = {"Host": host or self.host}
        if self.cookies:
            request_headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        if body is not None and not isinstance(body, bytes):
            body = body.encode("utf-8")
        if body is not None:
            request_headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
        for key, value in (headers or {}).items():
            if key.lower() == "cookie" and self.cookies:
                request_headers["Cookie"] = request_headers["Cookie"] + "; " + value
            else:
                request_headers[key] = value
        conn.request(method, path, body=body, headers=request_headers)
        response = conn.getresponse()
        payload = response.read()
        headers_list = response.getheaders()
        set_cookies = response.headers.get_all("Set-Cookie") or []
        for raw in set_cookies:
            jar = http.cookies.SimpleCookie()
            try:
                jar.load(raw)
            except http.cookies.CookieError:
                continue
            for name, morsel in jar.items():
                if morsel["max-age"] == "0":
                    self.cookies.pop(name, None)
                else:
                    self.cookies[name] = morsel.value
        conn.close()
        return Response(response.status, headers_list, payload)

    def fetch_login_csrf(self, next_value="/"):
        response = self.request(
            "GET", "/__auth/login?next=" + urllib.parse.quote(next_value, safe="")
        )
        if response.status != 200:
            raise AssertionError(f"login page status {response.status}")
        match = re.search(rb'name="csrf" value="([^"]*)"', response.body)
        if not match:
            raise AssertionError("csrf field missing")
        return match.group(1).decode("utf-8"), response

    def login(
        self,
        *,
        next_value="/",
        username="admin",
        password=PASSWORD,
        code=None,
    ):
        """Full login against either the two-step (default) or one-step flow."""
        csrf, _ = self.fetch_login_csrf(next_value)
        if code is None:
            code = m.totp_at(TOTP_SECRET, self.gateway.clock.timestamp)
        body = urllib.parse.urlencode(
            {
                "username": username,
                "password": password,
                "totp": code,
                "csrf": csrf,
                "next": next_value,
            }
        )
        response = self.request(
            "POST",
            "/__auth/login",
            body=body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        if response.status != 200 or b'name="totp"' not in response.body:
            return response
        # Two-step login: the password step returned the TOTP page.
        match = re.search(rb'name="csrf" value="([^"]*)"', response.body)
        if not match:
            raise AssertionError("step-2 csrf field missing")
        step_two_body = urllib.parse.urlencode(
            {
                "totp": code,
                "csrf": match.group(1).decode("utf-8"),
                "next": next_value,
            }
        )
        return self.request(
            "POST",
            "/__auth/totp",
            body=step_two_body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )

    def begin_login(self, *, next_value="/", username="admin", password=PASSWORD):
        """Step 1 only: returns the password-step response (200 or an error page)."""
        csrf, _ = self.fetch_login_csrf(next_value)
        body = urllib.parse.urlencode(
            {"username": username, "password": password, "csrf": csrf, "next": next_value}
        )
        return self.request(
            "POST",
            "/__auth/login",
            body=body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )

    def totp_page_csrf(self, *, next_value="/"):
        response = self.request(
            "GET", "/__auth/totp?next=" + urllib.parse.quote(next_value, safe="")
        )
        if response.status != 200:
            raise AssertionError(f"totp page status {response.status}")
        match = re.search(rb'name="csrf" value="([^"]*)"', response.body)
        if not match:
            raise AssertionError("totp page csrf missing")
        return match.group(1).decode("utf-8"), response

    def submit_totp(self, code, *, next_value="/", csrf=None):
        if csrf is None:
            csrf, _ = self.totp_page_csrf(next_value=next_value)
        body = urllib.parse.urlencode({"totp": code, "csrf": csrf, "next": next_value})
        return self.request(
            "POST",
            "/__auth/totp",
            body=body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )

    def dashboard_csrf(self):
        response = self.request("GET", "/")
        if response.status != 200:
            raise AssertionError(f"dashboard status {response.status}")
        match = re.search(rb'name="csrf" value="([^"]*)"', response.body)
        if not match:
            raise AssertionError("dashboard csrf missing")
        return match.group(1).decode("utf-8")


class GatewayTestCase(unittest.TestCase):
    def make_gateway(self, **overrides) -> Gateway:
        backend = Backend()
        gateway = Gateway(backend, **overrides)
        self.addCleanup(gateway.close)
        return gateway


class TestTOTP(unittest.TestCase):
    def test_rfc6238_vectors(self):
        secret = base64.b32encode(b"12345678901234567890").decode("ascii")
        vectors = {
            59: "94287082",
            1111111109: "07081804",
            1111111111: "14050471",
            1234567890: "89005924",
            2000000000: "69279037",
            20000000000: "65353130",
        }
        for timestamp, expected in vectors.items():
            self.assertEqual(m.totp_at(secret, timestamp, digits=8), expected)
            self.assertEqual(m.totp_at(secret, timestamp, digits=6), expected[-6:])

    def test_hotp_and_uri(self):
        secret = m.generate_totp_secret()
        self.assertEqual(m.hotp(base64.b32decode(secret + "=" * (-len(secret) % 8)), 1), m.totp_at(secret, 30))
        uri = m.build_otpauth_uri(secret, issuer="meowgate", account="admin@example.com")
        self.assertTrue(uri.startswith("otpauth://totp/"))
        self.assertIn("secret=" + secret, uri)
        self.assertIn("issuer=meowgate", uri)

    def test_window_and_replay(self):
        clock = FakeClock(1_700_000_000.0)
        verifier = m.TotpVerifier(TOTP_SECRET, replay_protection=True, clock=clock)
        code = m.totp_at(TOTP_SECRET, clock.timestamp)
        self.assertTrue(verifier.verify(code))
        self.assertFalse(verifier.verify(code), "same TOTP must not be replayable")
        previous = m.totp_at(TOTP_SECRET, clock.timestamp - 30)
        self.assertTrue(verifier.verify(previous), "±1 window should accept the previous step")
        self.assertFalse(verifier.verify(previous))

    def test_wrong_and_invalid_codes(self):
        clock = FakeClock(1_700_000_000.0)
        verifier = m.TotpVerifier(TOTP_SECRET, clock=clock)
        self.assertFalse(verifier.verify("000000" if m.totp_at(TOTP_SECRET, clock.timestamp) != "000000" else "111111"))
        self.assertFalse(verifier.verify("abcdef"))
        self.assertFalse(verifier.verify("12345"))


class TestPasswords(unittest.TestCase):
    def test_hash_format_and_verify(self):
        encoded = m.hash_password("s3cret-password")
        parts = encoded.split("$")
        self.assertEqual(parts[0], "pbkdf2-sha256")
        self.assertEqual(int(parts[1]), m.PBKDF2_ITERATIONS)
        self.assertEqual(len(base64.b64decode(parts[2])), 16)
        self.assertTrue(m.verify_password("s3cret-password", encoded))
        self.assertFalse(m.verify_password("wrong", encoded))

    def test_malformed_hashes(self):
        for bad in ("", "plaintext", "pbkdf2-sha256$1$x$y", "bcrypt$600000$x$y", "pbkdf2-sha256$not-int$x$y"):
            self.assertFalse(m.verify_password("x", bad))
            with self.assertRaises(ValueError):
                m.parse_password_hash(bad)

    def test_fixed_salt_deterministic(self):
        first = m.hash_password("pw", iterations=100000, salt=b"0123456789abcdef")
        second = m.hash_password("pw", iterations=100000, salt=b"0123456789abcdef")
        self.assertEqual(first, second)
        self.assertTrue(m.verify_password("pw", first))


class TestSessionsAndCSRF(unittest.TestCase):
    def test_session_sign_verify_tamper_expire(self):
        clock = FakeClock()
        sessions = m.SessionManager(
            b"x" * 32,
            ttl_seconds=3600,
            username="admin",
            bind_ip=False,
            clock=clock,
        )
        token, payload = sessions.issue()
        self.assertIsNotNone(sessions.verify(token))
        tampered = token[:-1] + ("A" if token[-1] != "A" else "B")
        self.assertIsNone(sessions.verify(tampered))
        self.assertIsNone(sessions.verify(token + "x"))
        clock.advance(3601)
        self.assertIsNone(sessions.verify(token))

    def test_session_ip_binding(self):
        sessions = m.SessionManager(
            b"y" * 32,
            ttl_seconds=3600,
            username="admin",
            bind_ip=True,
        )
        token, _ = sessions.issue(ip="192.0.2.10")
        self.assertIsNotNone(sessions.verify(token, ip="192.0.2.10"))
        self.assertIsNone(sessions.verify(token, ip="192.0.2.11"))

    def test_csrf_one_time_and_tamper(self):
        clock = FakeClock()
        csrf = m.CSRFManager(b"z" * 32, clock=clock)
        token = csrf.issue()
        self.assertTrue(csrf.validate(token, token))
        self.assertFalse(csrf.validate(token, token), "CSRF token must be one-time")
        other = csrf.issue()
        self.assertFalse(csrf.validate(other, other + "x"))
        clock.advance(4000)
        self.assertFalse(csrf.validate(other, other))


class TestHelpersAndConfig(unittest.TestCase):
    def test_safe_next(self):
        self.assertEqual(m.safe_next_url("//evil.test/x", "gw.test"), "/")
        self.assertEqual(m.safe_next_url("https://evil.test/x", "gw.test"), "/")
        self.assertEqual(m.safe_next_url("https://gw.test/x", "gw.test"), "https://gw.test/x")
        self.assertEqual(m.safe_next_url("https://app.gw.test/x", "gw.test"), "https://app.gw.test/x")
        self.assertEqual(m.safe_next_url("/__p/portainer/", "gw.test"), "/__p/portainer/")
        self.assertEqual(m.safe_next_url("/\\evil.test", "gw.test"), "/")
        self.assertEqual(m.safe_next_url("javascript:alert(1)", "gw.test"), "/")

    def test_host_header_parsing(self):
        self.assertEqual(m.normalize_host_header("App.GW.Test:443"), "app.gw.test")
        self.assertEqual(m.normalize_host_header("[::1]:8099"), "::1")
        with self.assertRaises(ValueError):
            m.normalize_host_header("app.gw.test/path")

    def test_config_valid_and_default_trusted_proxies(self):
        cfg = make_config()
        warnings = m.validate_config(cfg)
        self.assertIsInstance(warnings, list)
        default = m.Config()
        self.assertEqual(default.trusted_proxies, ["127.0.0.1/32", "::1/128"])

    def test_config_errors(self):
        cfg = make_config()
        cfg.base_domain = ""
        with self.assertRaises(m.ConfigError):
            m.validate_config(cfg)

        cfg = make_config()
        cfg.public_url = "https://other.test"
        with self.assertRaises(m.ConfigError):
            m.validate_config(cfg)

        cfg = make_config()
        cfg.targets = [
            m.Target(name="a", port=9000),
            m.Target(name="a", port=9001),
        ]
        with self.assertRaises(m.ConfigError):
            m.validate_config(cfg)

        cfg = make_config()
        cfg.targets = [
            m.Target(name="a", port=9000),
            m.Target(name="b", port=9000),
        ]
        with self.assertRaises(m.ConfigError):
            m.validate_config(cfg)

        cfg = make_config()
        cfg.targets = [m.Target(name="remote", port=9000, host="192.0.2.10")]
        with self.assertRaises(m.ConfigError):
            m.validate_config(cfg)
        cfg.security.allow_non_loopback_targets = True
        self.assertTrue(any("非 loopback" in w for w in m.validate_config(cfg)))

        cfg = make_config()
        cfg.trusted_proxies = ["not-a-cidr"]
        with self.assertRaises(m.ConfigError):
            m.validate_config(cfg)

    def test_invalid_target_port_and_listen(self):
        with self.assertRaises(m.ConfigError):
            m.Config.from_dict({"targets": [{"name": "x", "port": 70000}]})
        with self.assertRaises(m.ConfigError):
            m.parse_listen_address("127.0.0.1")
        with self.assertRaises(m.ConfigError):
            m.parse_listen_address("127.0.0.1:99999")

    def test_unknown_config_field_rejected(self):
        with self.assertRaises(m.ConfigError):
            m.Config.from_dict({"base_domain": "x", "typo": True})


class TestAuthIntegration(GatewayTestCase):
    def test_unauth_redirect_json_and_health(self):
        gw = self.make_gateway()
        client = Client(gw)
        response = client.request("GET", "/")
        self.assertEqual(response.status, 302)
        self.assertIn("/__auth/login", response.header("Location"))
        response = client.request("GET", "/__p/portainer/", headers={"Accept": "application/json"})
        self.assertEqual(response.status, 401)
        self.assertEqual(json.loads(response.body)["error"], "authentication_required")
        response = client.request("GET", "/__healthz")
        self.assertEqual(response.status, 200)
        self.assertEqual(response.body, b"ok")
        response = client.request("GET", "/", host="unknown.test")
        self.assertEqual(response.status, 404)

    def test_login_failure_generic_and_success(self):
        gw = self.make_gateway()
        client = Client(gw)
        bad = client.login(password="wrong-password")
        self.assertEqual(bad.status, 401)
        self.assertIn("用户名、密码或动态验证码错误".encode("utf-8"), bad.body)
        current = m.totp_at(TOTP_SECRET, gw.clock.timestamp)
        wrong = "000000" if current != "000000" else "111111"
        bad_totp = client.login(code=wrong)
        self.assertEqual(bad_totp.status, 401)
        good = client.login()
        self.assertEqual(good.status, 302)
        self.assertEqual(good.header("Location"), "/")
        self.assertIn("meowgate_session", client.cookies)

    def test_lockout_and_recovery(self):
        gw = self.make_gateway()
        gw.cfg.security.max_failures = 2
        gw.app.auth.failures.max_failures = 2
        client = Client(gw)
        self.assertEqual(client.login(password="bad").status, 401)
        self.assertEqual(client.login(password="bad").status, 401)
        blocked = client.login()
        self.assertEqual(blocked.status, 429)
        self.assertIsNotNone(blocked.header("Retry-After"))
        gw.clock.advance(301)
        recovered = client.login()
        self.assertEqual(recovered.status, 302)

    def test_open_redirect_blocked(self):
        gw = self.make_gateway()
        client = Client(gw)
        response = client.login(next_value="//evil.test/takeover")
        self.assertEqual(response.status, 302)
        self.assertEqual(response.header("Location"), "/")

    def test_safe_next_allowed(self):
        gw = self.make_gateway()
        client = Client(gw)
        response = client.login(next_value="/__p/portainer/html")
        self.assertEqual(response.status, 302)
        self.assertEqual(response.header("Location"), "/__p/portainer/html")

    def test_logout(self):
        gw = self.make_gateway()
        client = Client(gw)
        self.assertEqual(client.login().status, 302)
        csrf = client.dashboard_csrf()
        response = client.request(
            "POST",
            "/__auth/logout",
            body=urllib.parse.urlencode({"csrf": csrf}),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(response.status, 303)
        self.assertNotIn("meowgate_session", client.cookies)
        after = client.request("GET", "/")
        self.assertEqual(after.status, 302)


class TestProxyIntegration(GatewayTestCase):
    def test_subdomain_route_and_header_handling(self):
        gw = self.make_gateway()
        client = Client(gw)
        self.assertTrue(client.login().status == 302)
        response = client.request(
            "GET",
            "/echo?x=1",
            host="portainer.gw.test",
            headers={"X-Forwarded-For": "203.0.113.9", "Cookie": "appcookie=1"},
        )
        self.assertEqual(response.status, 200)
        self.assertIn(b"path=/echo?x=1", response.body)
        record = gw.backend.records[-1]
        self.assertEqual(record["host"], f"127.0.0.1:{gw.backend.port}")
        self.assertEqual(record["xff"], "203.0.113.9")
        self.assertEqual(record["xreal"], "203.0.113.9")
        self.assertIn("appcookie=1", record["cookie"])
        self.assertNotIn("meowgate_session", record["cookie"])
        self.assertNotIn("meowgate_csrf", record["cookie"])

    def test_xreal_ip_fallback_from_trusted_proxy(self):
        gw = self.make_gateway()
        client = Client(gw)
        self.assertEqual(client.login().status, 302)
        response = client.request(
            "GET",
            "/echo",
            host="portainer.gw.test",
            headers={"X-Real-IP": "198.51.100.23"},
        )
        self.assertEqual(response.status, 200)
        record = gw.backend.records[-1]
        self.assertEqual(record["xff"], "198.51.100.23")
        self.assertEqual(record["xreal"], "198.51.100.23")

    def test_forged_xff_ignored_when_proxy_untrusted(self):
        gw = self.make_gateway(trusted_proxies=[])
        client = Client(gw)
        self.assertEqual(client.login().status, 302)
        response = client.request(
            "GET",
            "/echo",
            host="portainer.gw.test",
            headers={"X-Forwarded-For": "203.0.113.9"},
        )
        self.assertEqual(response.status, 200)
        record = gw.backend.records[-1]
        self.assertEqual(record["xff"], "127.0.0.1")
        self.assertEqual(record["xreal"], "127.0.0.1")

    def test_preserve_host(self):
        gw = self.make_gateway(target_overrides={"preserve_host": True})
        client = Client(gw)
        self.assertEqual(client.login().status, 302)
        response = client.request("GET", "/echo", host="portainer.gw.test")
        self.assertEqual(response.status, 200)
        self.assertEqual(gw.backend.records[-1]["host"], "portainer.gw.test")

    def test_path_mode_and_html_rewrite(self):
        gw = self.make_gateway()
        client = Client(gw)
        self.assertEqual(client.login().status, 302)
        response = client.request("GET", "/__p/portainer/html")
        self.assertEqual(response.status, 200)
        body = response.body.decode("utf-8")
        self.assertIn('href="/__p/portainer/assets/app.css"', body)
        self.assertIn('href="/__p/portainer/page?x=1&amp;y=2"', body)
        self.assertIn('src="/__p/portainer/logo.png"', body)
        self.assertIn('fetch("/__p/portainer/api/items")', body)
        self.assertIn("'/__p/portainer/js/app.js'", body)
        self.assertIn("url(/__p/portainer/img/bg.png)", body)
        self.assertEqual(gw.backend.records[-1]["path"], "/html")

        redirect = client.request("GET", "/__p/portainer/redirect")
        self.assertEqual(redirect.status, 302)
        self.assertEqual(redirect.header("Location"), "/__p/portainer/after?x=1")
        absolute = client.request("GET", "/__p/portainer/redirect-absolute")
        self.assertEqual(absolute.header("Location"), "/__p/portainer/after")

    def test_gzip_html_rewrite_and_binary_passthrough(self):
        gw = self.make_gateway()
        client = Client(gw)
        self.assertEqual(client.login().status, 302)
        gz = client.request("GET", "/__p/portainer/gzip-html")
        self.assertEqual(gz.status, 200)
        self.assertIsNone(gz.header("Content-Encoding"))
        self.assertIn(b"/__p/portainer/assets/app.css", gz.body)
        binary = client.request("GET", "/__p/portainer/binary")
        self.assertEqual(binary.status, 200)
        self.assertEqual(binary.body, GZIP_BINARY)
        self.assertEqual(binary.header("Content-Encoding"), "gzip")

    def test_set_cookie_path_rewrite(self):
        gw = self.make_gateway()
        client = Client(gw)
        self.assertEqual(client.login().status, 302)
        response = client.request("GET", "/__p/portainer/setcookie")
        self.assertEqual(response.status, 200)
        cookie = response.header("Set-Cookie")
        self.assertIn("Path=/__p/portainer/", cookie)

    def test_subdomain_does_not_rewrite_html_or_location(self):
        gw = self.make_gateway()
        client = Client(gw)
        self.assertEqual(client.login().status, 302)
        html = client.request("GET", "/html", host="portainer.gw.test")
        self.assertEqual(html.status, 200)
        self.assertIn(b'href="/assets/app.css"', html.body)
        self.assertNotIn(b"/__p/portainer/assets", html.body)
        redirect = client.request("GET", "/redirect", host="portainer.gw.test")
        self.assertEqual(redirect.header("Location"), "/after?x=1")
        absolute = client.request("GET", "/redirect-absolute", host="portainer.gw.test")
        self.assertEqual(absolute.header("Location"), "http://portainer.gw.test/after")

    def test_path_mode_disabled(self):
        gw = self.make_gateway(target_overrides={"path_mode": False, "rewrite_html": False})
        client = Client(gw)
        self.assertEqual(client.login().status, 302)
        disabled = client.request("GET", "/__p/portainer/html")
        self.assertEqual(disabled.status, 404)
        subdomain = client.request("GET", "/html", host="portainer.gw.test")
        self.assertEqual(subdomain.status, 200)

    def test_upstream_error_is_502(self):
        gw = self.make_gateway()
        client = Client(gw)
        self.assertEqual(client.login().status, 302)
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        free_port = probe.getsockname()[1]
        probe.close()
        target = gw.cfg.targets[0]
        target.port = free_port
        response = client.request("GET", "/__p/portainer/anything")
        self.assertEqual(response.status, 502)


class TestWebSocket(GatewayTestCase):
    def test_upgrade_tunnel_and_cookie_strip(self):
        gw = self.make_gateway()
        token, _ = gw.app.sessions.issue(ip="127.0.0.1")
        sock = socket.create_connection(("127.0.0.1", gw.port), timeout=5)
        try:
            request = (
                "GET /ws HTTP/1.1\r\n"
                "Host: portainer.gw.test\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                "Sec-WebSocket-Version: 13\r\n"
                f"Cookie: {gw.cfg.cookie_name}={token}; appcookie=1\r\n"
                "\r\n"
            )
            sock.sendall(request.encode("ascii"))
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
            self.assertIn(b"101 Switching Protocols", data)
            self.assertIn(b"Sec-WebSocket-Accept: test-accept", data)
            sock.sendall(b"ping-frame")
            echoed = b""
            while len(echoed) < len(b"ping-frame"):
                chunk = sock.recv(4096)
                if not chunk:
                    break
                echoed += chunk
            self.assertEqual(echoed, b"ping-frame")
            record = gw.backend.records[-1]
            self.assertEqual(record["upgrade"], "websocket")
            self.assertIn("appcookie=1", record["cookie"])
            self.assertNotIn("meowgate_session", record["cookie"])
        finally:
            sock.close()


class TestSSE(GatewayTestCase):
    def test_sse_stream_passes_through(self):
        gw = self.make_gateway()
        token, _ = gw.app.sessions.issue(ip="127.0.0.1")
        sock = socket.create_connection(("127.0.0.1", gw.port), timeout=5)
        try:
            request = (
                "GET /sse HTTP/1.1\r\nHost: portainer.gw.test\r\n"
                f"Cookie: {gw.cfg.cookie_name}={token}\r\nAccept: text/event-stream\r\n\r\n"
            )
            sock.sendall(request.encode("ascii"))
            started = time.time()
            data = b""
            while b"data: one" not in data:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
                if time.time() - started > 3:
                    break
            self.assertIn(b"data: one", data)
            self.assertLess(time.time() - started, 1.5, "SSE first event was buffered too long")
        finally:
            sock.close()


class TestCLI(unittest.TestCase):
    def test_help_and_version_run(self):
        import subprocess

        script = os.path.join(ROOT, "meowgate.py")
        version = subprocess.run(
            [sys.executable, script, "-version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        self.assertEqual(version.returncode, 0)
        self.assertIn(f"meowgate {m.VERSION}", version.stdout)
        scan = subprocess.run(
            [sys.executable, script, "scan"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=20,
        )
        self.assertEqual(scan.returncode, 0, scan.stderr)

    def test_init_and_load_config(self):
        import subprocess
        import tempfile

        with tempfile.TemporaryDirectory() as temp:
            path = os.path.join(temp, "meowgate.json")
            result = subprocess.run(
                [
                    sys.executable,
                    os.path.join(ROOT, "meowgate.py"),
                    "init",
                    "--config",
                    path,
                    "--password-stdin",
                    "--listen",
                    "127.0.0.1:18099",
                    "--public-url",
                    "https://example.com",
                    "--base-domain",
                    "example.com",
                    "--target",
                    "portainer:9000",
                ],
                input="a-very-long-password\n",
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(os.path.exists(path))
            cfg, warnings = m.load_config(path)
            self.assertEqual(cfg.base_domain, "example.com")
            self.assertEqual(cfg.targets[0].name, "portainer")
            self.assertEqual(cfg.trusted_proxies, ["127.0.0.1/32", "::1/128"])
            if os.name == "posix":
                self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
            again = subprocess.run(
                [
                    sys.executable,
                    os.path.join(ROOT, "meowgate.py"),
                    "init",
                    "--config",
                    path,
                    "--password-stdin",
                ],
                input="another-password\n",
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
            )
            self.assertNotEqual(again.returncode, 0)

            passwd = subprocess.run(
                [
                    sys.executable,
                    os.path.join(ROOT, "meowgate.py"),
                    "passwd",
                    "--config",
                    path,
                    "--password-stdin",
                ],
                input="a-brand-new-password\n",
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
            )
            self.assertEqual(passwd.returncode, 0, passwd.stderr)
            changed, _ = m.load_config(path)
            self.assertTrue(m.verify_password("a-brand-new-password", changed.auth.password_hash))
            self.assertFalse(m.verify_password("a-very-long-password", changed.auth.password_hash))

            old_secret = changed.auth.totp_secret
            totp = subprocess.run(
                [
                    sys.executable,
                    os.path.join(ROOT, "meowgate.py"),
                    "totp",
                    "--config",
                    path,
                    "--regenerate",
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=20,
            )
            self.assertEqual(totp.returncode, 0, totp.stderr)
            self.assertIn("otpauth://totp/", totp.stdout)
            regenerated, _ = m.load_config(path)
            self.assertNotEqual(regenerated.auth.totp_secret, old_secret)


class TestPendingLoginManager(unittest.TestCase):
    def test_issue_verify_claim_release_revoke(self):
        clock = FakeClock()
        manager = m.PendingLoginManager(
            b"p" * 32, ttl_seconds=180, username="admin", clock=clock
        )
        token, payload = manager.issue(ip="192.0.2.5")
        self.assertIsNotNone(manager.verify(token))
        self.assertTrue(manager.claim(payload))
        self.assertFalse(manager.claim(payload), "pending nonce must be single use")
        self.assertIsNone(manager.verify(token), "a used pending token must not verify")

        token, payload = manager.issue()
        self.assertTrue(manager.claim(payload))
        manager.release(payload)
        self.assertIsNotNone(manager.verify(token), "failed TOTP must keep the pending usable")

        token, _ = manager.issue()
        manager.revoke(token)
        self.assertIsNone(manager.verify(token), "revoked pending must not verify")

        token, payload = manager.issue()
        clock.advance(181)
        self.assertIsNone(manager.verify(token), "pending must expire after its TTL")
        self.assertFalse(manager.claim(payload))

        token, _ = manager.issue()
        self.assertIsNone(manager.verify(token[:-2] + "AA"))

        sessions = m.SessionManager(
            b"p" * 32, ttl_seconds=3600, username="admin", bind_ip=False, clock=clock
        )
        session_token, _ = sessions.issue()
        self.assertIsNone(manager.verify(session_token), "a session token is not pending")

    def test_ip_binding_when_configured(self):
        clock = FakeClock()
        manager = m.PendingLoginManager(
            b"q" * 32, ttl_seconds=180, username="admin", bind_ip=True, clock=clock
        )
        token, _ = manager.issue(ip="192.0.2.5")
        self.assertIsNone(manager.verify(token, ip="192.0.2.6"))
        self.assertIsNotNone(manager.verify(token, ip="192.0.2.5"))


class TestTwoStepLogin(GatewayTestCase):
    def test_first_page_only_asks_for_password(self):
        gw = self.make_gateway()
        client = Client(gw)
        page = client.request("GET", "/__auth/login")
        self.assertEqual(page.status, 200)
        self.assertIn(b'name="username"', page.body)
        self.assertIn(b'name="password"', page.body)
        self.assertNotIn(b'name="totp"', page.body)
        self.assertIn("第一步".encode("utf-8"), page.body)
        self.assertIn(b'name="viewport"', page.body)

        step_two = client.begin_login()
        self.assertEqual(step_two.status, 200)
        self.assertIn(b'name="totp"', step_two.body)
        self.assertIn("第二步".encode("utf-8"), step_two.body)
        self.assertIn(b'name="viewport"', step_two.body)
        pending_headers = [
            value
            for value in step_two.header_all("Set-Cookie")
            if value.startswith(m.PENDING_COOKIE_NAME + "=")
        ]
        self.assertEqual(len(pending_headers), 1)
        self.assertIn("Max-Age=180", pending_headers[0])
        self.assertIn("HttpOnly", pending_headers[0])
        self.assertIn(m.PENDING_COOKIE_NAME, client.cookies)
        self.assertNotIn("meowgate_session", client.cookies)

        done = client.submit_totp(m.totp_at(TOTP_SECRET, gw.clock.timestamp))
        self.assertEqual(done.status, 302)
        self.assertEqual(done.header("Location"), "/")
        self.assertIn("meowgate_session", client.cookies)
        self.assertNotIn(m.PENDING_COOKIE_NAME, client.cookies)
        response = client.request("GET", "/echo", host="portainer.gw.test")
        self.assertEqual(response.status, 200)

    def test_pending_cookie_is_never_a_session(self):
        gw = self.make_gateway()
        client = Client(gw)
        self.assertEqual(client.begin_login().status, 200)
        pending = client.cookies[m.PENDING_COOKIE_NAME]

        dashboard = client.request("GET", "/")
        self.assertEqual(dashboard.status, 302)
        self.assertIn("/__auth/login", dashboard.header("Location"))
        api = client.request(
            "GET", "/__p/portainer/", headers={"Accept": "application/json"}
        )
        self.assertEqual(api.status, 401)
        subdomain = client.request(
            "GET", "/echo", host="portainer.gw.test", headers={"Accept": "application/json"}
        )
        self.assertEqual(subdomain.status, 401)

        # Copying the pending value into the session cookie must not authenticate.
        forged = Client(gw)
        forged.cookies = {"meowgate_session": pending}
        self.assertEqual(forged.request("GET", "/").status, 302)
        self.assertEqual(
            forged.request(
                "GET", "/echo", host="portainer.gw.test", headers={"Accept": "application/json"}
            ).status,
            401,
        )

    def test_pending_expired_returns_to_first_step(self):
        gw = self.make_gateway()
        client = Client(gw)
        self.assertEqual(client.begin_login().status, 200)
        gw.clock.advance(181)
        response = client.request("GET", "/__auth/totp")
        self.assertEqual(response.status, 302)
        self.assertIn("/__auth/login", response.header("Location"))
        self.assertIn("expired=1", response.header("Location"))
        self.assertNotIn("meowgate_session", client.cookies)
        first_page = client.request("GET", "/__auth/login?expired=1")
        self.assertIn("验证超时，请重新登录".encode("utf-8"), first_page.body)

        # POST with an expired pending credential also bounces back.
        client2 = Client(gw)
        self.assertEqual(client2.begin_login().status, 200)
        csrf, _ = client2.totp_page_csrf()
        gw.clock.advance(181)
        posted = client2.submit_totp(
            m.totp_at(TOTP_SECRET, gw.clock.timestamp), csrf=csrf
        )
        self.assertEqual(posted.status, 303)
        self.assertIn("expired=1", posted.header("Location"))
        self.assertNotIn("meowgate_session", client2.cookies)

    def test_pending_tampered_and_unknown_nonce_rejected(self):
        gw = self.make_gateway()
        client = Client(gw)
        self.assertEqual(client.begin_login().status, 200)
        token = client.cookies[m.PENDING_COOKIE_NAME]
        tampered = token[:-1] + ("A" if token[-1] != "A" else "B")
        client.cookies[m.PENDING_COOKIE_NAME] = tampered
        self.assertEqual(client.request("GET", "/__auth/totp").status, 302)
        self.assertNotIn("meowgate_session", client.cookies)

        # Correctly signed, but the nonce was never issued by this server.
        now = int(gw.clock.timestamp)
        forged_payload = {
            "v": 1,
            "u": "admin",
            "nonce": "not-issued-by-this-server",
            "iat": now,
            "exp": now + 180,
            "purpose": "pending",
        }
        forged = gw.app.pending._encode(forged_payload)
        other = Client(gw)
        other.cookies = {m.PENDING_COOKIE_NAME: forged}
        self.assertEqual(other.request("GET", "/__auth/totp").status, 302)
        csrf, _ = Client(gw).fetch_login_csrf()
        posted = other.request(
            "POST",
            "/__auth/totp",
            body=urllib.parse.urlencode(
                {"totp": m.totp_at(TOTP_SECRET, gw.clock.timestamp), "csrf": csrf, "next": "/"}
            ),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(posted.status, 303)
        self.assertNotIn("meowgate_session", other.cookies)

    def test_pending_is_single_use(self):
        gw = self.make_gateway()
        setup = Client(gw)
        self.assertEqual(setup.begin_login().status, 200)
        pending = setup.cookies[m.PENDING_COOKIE_NAME]

        replay = Client(gw)
        replay.cookies = {m.PENDING_COOKIE_NAME: pending}
        replay_csrf, _ = replay.totp_page_csrf()

        csrf, _ = setup.totp_page_csrf()
        done = setup.submit_totp(m.totp_at(TOTP_SECRET, gw.clock.timestamp), csrf=csrf)
        self.assertEqual(done.status, 302)
        self.assertIn("meowgate_session", setup.cookies)

        replayed = replay.submit_totp(
            m.totp_at(TOTP_SECRET, gw.clock.timestamp), csrf=replay_csrf
        )
        self.assertEqual(replayed.status, 303)
        self.assertIn("expired=1", replayed.header("Location"))
        self.assertNotIn("meowgate_session", replay.cookies)
        page = replay.request("GET", "/__auth/totp")
        self.assertEqual(page.status, 302)

    def test_wrong_code_counts_toward_lockout(self):
        gw = self.make_gateway()
        gw.cfg.security.max_failures = 2
        gw.app.auth.failures.max_failures = 2
        client = Client(gw)
        self.assertEqual(client.begin_login().status, 200)
        wrong = wrong_totp(at=gw.clock.timestamp)
        self.assertEqual(client.submit_totp(wrong).status, 401)
        locked = client.submit_totp(wrong)
        self.assertEqual(locked.status, 429)
        self.assertIsNotNone(locked.header("Retry-After"))
        self.assertNotIn("meowgate_session", client.cookies)

        gw.clock.advance(301)
        # The lockout and the pending TTL both expired, so the flow restarts at
        # the password step; a fresh login must then succeed.
        self.assertEqual(client.begin_login().status, 200)
        recovered = client.submit_totp(m.totp_at(TOTP_SECRET, gw.clock.timestamp))
        self.assertEqual(recovered.status, 302)
        self.assertIn("meowgate_session", client.cookies)

    def test_totp_page_requires_valid_pending(self):
        gw = self.make_gateway()
        client = Client(gw)
        page = client.request("GET", "/__auth/totp")
        self.assertEqual(page.status, 302)
        self.assertIn("expired=1", page.header("Location"))
        posted = client.request(
            "POST",
            "/__auth/totp",
            body=urllib.parse.urlencode({"totp": "123456", "next": "/"}),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(posted.status, 303)
        self.assertIn("expired=1", posted.header("Location"))

    def test_totp_step_requires_csrf(self):
        gw = self.make_gateway()
        client = Client(gw)
        self.assertEqual(client.begin_login().status, 200)
        client.totp_page_csrf()  # sets the CSRF cookie
        code = m.totp_at(TOTP_SECRET, gw.clock.timestamp)
        missing = client.request(
            "POST",
            "/__auth/totp",
            body=urllib.parse.urlencode({"totp": code, "next": "/"}),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(missing.status, 403)
        wrong = client.request(
            "POST",
            "/__auth/totp",
            body=urllib.parse.urlencode({"totp": code, "csrf": "bogus", "next": "/"}),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(wrong.status, 403)
        self.assertNotIn("meowgate_session", client.cookies)

    def test_next_is_carried_and_stays_same_site(self):
        gw = self.make_gateway()
        client = Client(gw)
        step_two = client.begin_login(next_value="/__p/portainer/html")
        self.assertEqual(step_two.status, 200)
        self.assertIn(b'name="next" value="/__p/portainer/html"', step_two.body)
        done = client.submit_totp(
            m.totp_at(TOTP_SECRET, gw.clock.timestamp), next_value="/__p/portainer/html"
        )
        self.assertEqual(done.status, 302)
        self.assertEqual(done.header("Location"), "/__p/portainer/html")

        gw.clock.advance(31)
        evil = Client(gw)
        step_two = evil.begin_login(next_value="//evil.test/takeover")
        self.assertIn(b'name="next" value="/"', step_two.body)
        csrf, _ = evil.totp_page_csrf()
        posted = evil.request(
            "POST",
            "/__auth/totp",
            body=urllib.parse.urlencode(
                {
                    "totp": m.totp_at(TOTP_SECRET, gw.clock.timestamp),
                    "csrf": csrf,
                    "next": "//evil.test/takeover",
                }
            ),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(posted.status, 302)
        self.assertEqual(posted.header("Location"), "/")

    def test_back_to_step_one_revokes_pending(self):
        gw = self.make_gateway()
        client = Client(gw)
        self.assertEqual(client.begin_login().status, 200)
        pending = client.cookies[m.PENDING_COOKIE_NAME]
        page = client.request("GET", "/__auth/totp")
        self.assertEqual(page.status, 200)
        match = re.search(rb'href="(/__auth/login\?[^"]*reset=1[^"]*)"', page.body)
        self.assertIsNotNone(match, "step-2 page must link back to step one")
        back_path = match.group(1).decode("utf-8").replace("&amp;", "&")
        back = client.request("GET", back_path)
        self.assertEqual(back.status, 200)
        self.assertNotIn(m.PENDING_COOKIE_NAME, client.cookies)
        self.assertNotIn("meowgate_session", client.cookies)
        # The old pending token is revoked server side, not just dropped by the browser.
        replay = Client(gw)
        replay.cookies = {m.PENDING_COOKIE_NAME: pending}
        self.assertEqual(replay.request("GET", "/__auth/totp").status, 302)

    def test_pending_cookie_is_stripped_from_upstream(self):
        gw = self.make_gateway()
        client = Client(gw)
        self.assertEqual(client.begin_login().status, 200)
        pending = client.cookies[m.PENDING_COOKIE_NAME]
        session, _ = gw.app.sessions.issue(ip="127.0.0.1")
        client.cookies = {
            gw.cfg.cookie_name: session,
            m.PENDING_COOKIE_NAME: pending,
            "appcookie": "1",
        }
        response = client.request("GET", "/echo", host="portainer.gw.test")
        self.assertEqual(response.status, 200)
        cookie = gw.backend.records[-1]["cookie"]
        self.assertIn("appcookie=1", cookie)
        self.assertNotIn("meowgate_session", cookie)
        self.assertNotIn(m.PENDING_COOKIE_NAME, cookie)

    def test_two_step_disabled_falls_back_to_one_form(self):
        auth = m.AuthConfig(
            username="admin",
            password_hash=PASSWORD_HASH,
            totp_secret=TOTP_SECRET,
            totp_issuer="meowgate-test",
            totp_account="admin@gw.test",
            two_step_login=False,
        )
        gw = self.make_gateway(auth=auth)
        client = Client(gw)
        page = client.request("GET", "/__auth/login")
        self.assertEqual(page.status, 200)
        self.assertIn(b'name="totp"', page.body)
        self.assertNotIn("第一步".encode("utf-8"), page.body)
        response = client.login()
        self.assertEqual(response.status, 302)
        self.assertIn("meowgate_session", client.cookies)
        self.assertNotIn(m.PENDING_COOKIE_NAME, client.cookies)
        self.assertEqual(client.request("GET", "/__auth/totp").status, 302)


class TestTwoStepConfig(unittest.TestCase):
    def base_dict(self):
        return {
            "listen": "127.0.0.1:8099",
            "public_url": "http://gw.test",
            "base_domain": "gw.test",
            "cookie_domain": ".gw.test",
            "secure_cookie": False,
            "auth": {
                "username": "admin",
                "password_hash": PASSWORD_HASH,
                "totp_secret": TOTP_SECRET,
            },
            "targets": [],
        }

    def test_old_config_without_new_keys_still_loads(self):
        cfg = m.Config.from_dict(self.base_dict())
        m.validate_config(cfg)
        self.assertTrue(cfg.auth.two_step_login)
        self.assertEqual(cfg.auth.pending_ttl_seconds, 180)
        self.assertEqual(cfg.pid_file, "/run/meowgate.pid")
        dumped = cfg.to_dict()
        self.assertIs(dumped["auth"]["two_step_login"], True)
        self.assertEqual(dumped["auth"]["pending_ttl_seconds"], 180)
        self.assertEqual(dumped["pid_file"], "/run/meowgate.pid")

    def test_explicit_values_and_bad_values(self):
        data = self.base_dict()
        data["auth"] = dict(data["auth"], two_step_login=False, pending_ttl_seconds=60)
        data["pid_file"] = "./run/meowgate.pid"
        cfg = m.Config.from_dict(data)
        m.validate_config(cfg)
        self.assertFalse(cfg.auth.two_step_login)
        self.assertEqual(cfg.auth.pending_ttl_seconds, 60)
        self.assertEqual(cfg.pid_file, "./run/meowgate.pid")

        for bad in (10, 0, 5000, "180", True, 180.5):
            data = self.base_dict()
            data["auth"] = dict(data["auth"], pending_ttl_seconds=bad)
            with self.assertRaises(m.ConfigError):
                m.Config.from_dict(data)
        for bad in ("yes", 1, None):
            data = self.base_dict()
            data["auth"] = dict(data["auth"], two_step_login=bad)
            with self.assertRaises(m.ConfigError):
                m.Config.from_dict(data)

    def test_cookie_name_collision_rejected(self):
        cfg = make_config()
        cfg.cookie_name = m.PENDING_COOKIE_NAME
        with self.assertRaises(m.ConfigError):
            m.validate_config(cfg)

    def test_legacy_config_file_serves_two_step_login(self):
        """A config file written by 1.0 (no new keys) must just work."""
        backend = Backend()
        self.addCleanup(backend.close)
        with tempfile.TemporaryDirectory() as temp:
            path = os.path.join(temp, "meowgate.json")
            data = self.base_dict()
            data["targets"] = [{"name": "legacy", "port": backend.port}]
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(data, handle)
            cfg, warnings = m.load_config(path)
            self.assertIsInstance(warnings, list)
            self.assertTrue(cfg.auth.two_step_login)
            self.assertEqual(cfg.auth.pending_ttl_seconds, 180)
            clock = FakeClock()
            app = m.GatewayApp(cfg, clock=clock)
            server = m.GatewayHTTPServer(("127.0.0.1", 0), app)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                shim = types.SimpleNamespace(
                    port=int(server.server_address[1]), clock=clock, app=app, cfg=cfg
                )
                client = Client(shim)
                step_two = client.begin_login()
                self.assertEqual(step_two.status, 200)
                self.assertIn(b'name="totp"', step_two.body)
                done = client.submit_totp(m.totp_at(TOTP_SECRET, clock.timestamp))
                self.assertEqual(done.status, 302)
                self.assertIn("meowgate_session", client.cookies)
                echo = client.request("GET", "/", host="legacy.gw.test")
                self.assertEqual(echo.status, 200)
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2)


class ConfigFileCase(unittest.TestCase):
    """Shared helpers for the `targets` CLI tests."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.dir = self.temp.name
        self.config_path = os.path.join(self.dir, "meowgate.json")
        self.write_config([])

    def write_config(self, targets):
        cfg = make_config(targets=targets)
        m.validate_config(cfg)
        m.write_config_file(self.config_path, cfg, force=True)
        return cfg

    def raw_config(self):
        with open(self.config_path, "r", encoding="utf-8") as handle:
            return handle.read()

    def run_cli(self, *args):
        result = subprocess.run(
            [sys.executable, SCRIPT, *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
            env=cli_env(),
        )
        return result


class TestTargetsCLI(ConfigFileCase):
    def test_add_list_remove_roundtrip(self):
        result = self.run_cli("targets", "add", "18080", "-config", self.config_path)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("p18080", result.stdout)
        self.assertIn("http://p18080.gw.test/", result.stdout)
        cfg, _ = m.load_config(self.config_path)
        self.assertEqual([(t.name, t.port) for t in cfg.targets], [("p18080", 18080)])
        self.assertTrue(os.path.exists(self.config_path + ".bak"))
        backup, _ = m.load_config(self.config_path + ".bak")
        self.assertEqual(len(backup.targets), 0)
        self.assertEqual(cfg.targets[0].host, "127.0.0.1")
        self.assertTrue(cfg.targets[0].path_mode)

        result = self.run_cli("targets", "add", "portainer:9000", "-config", self.config_path)
        self.assertEqual(result.returncode, 0, result.stderr)
        result = self.run_cli(
            "targets",
            "add",
            "9001",
            "--name",
            "api",
            "--no-path-mode",
            "--notes",
            "api service",
            "-config",
            self.config_path,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        cfg, _ = m.load_config(self.config_path)
        self.assertEqual([t.name for t in cfg.targets], ["p18080", "portainer", "api"])
        api = cfg.targets[2]
        self.assertFalse(api.path_mode)
        self.assertEqual(api.notes, "api service")
        self.assertIn("http://api.gw.test/", result.stdout)

        listed = self.run_cli("targets", "list", "--no-probe", "-config", self.config_path)
        self.assertEqual(listed.returncode, 0, listed.stderr)
        for expected in ("NAME", "PORT", "p18080", "portainer", "api", "18080", "9001"):
            self.assertIn(expected, listed.stdout)

        removed = self.run_cli("targets", "remove", "api", "-config", self.config_path)
        self.assertEqual(removed.returncode, 0, removed.stderr)
        cfg, _ = m.load_config(self.config_path)
        self.assertEqual([t.name for t in cfg.targets], ["p18080", "portainer"])

        missing = self.run_cli("targets", "remove", "api", "-config", self.config_path)
        self.assertEqual(missing.returncode, 2)
        self.assertIn("找不到", missing.stderr)

    def test_add_rejects_bad_input_without_writing(self):
        before = self.raw_config()
        for spec in ("0", "70000", "notaport", "Bad_Name:18080", "__auth:18080", "8080:9000"):
            result = self.run_cli("targets", "add", spec, "-config", self.config_path)
            self.assertEqual(result.returncode, 2, f"spec {spec!r} should be rejected: {result.stdout}")
            self.assertIn("配置错误", result.stderr)
        bad_name = self.run_cli(
            "targets", "add", "9002", "--name", "8080", "-config", self.config_path
        )
        self.assertEqual(bad_name.returncode, 2)
        self.assertIn("目标名字不能是纯数字", bad_name.stderr)
        self.assertNotIn("--name.name", bad_name.stderr)
        self.assertEqual(self.raw_config(), before)
        self.assertFalse(os.path.exists(self.config_path + ".bak"))

        first = self.run_cli("targets", "add", "18080", "--name", "taken", "-config", self.config_path)
        self.assertEqual(first.returncode, 0, first.stderr)
        before = self.raw_config()
        duplicate = self.run_cli("targets", "add", "18081", "--name", "taken", "-config", self.config_path)
        self.assertEqual(duplicate.returncode, 2)
        self.assertIn("重名", duplicate.stderr)
        self.assertEqual(self.raw_config(), before)

    def test_add_duplicate_port_is_warned_and_rejected(self):
        first = self.run_cli("targets", "add", "18080", "-config", self.config_path)
        self.assertEqual(first.returncode, 0, first.stderr)
        before = self.raw_config()
        duplicate = self.run_cli(
            "targets", "add", "18080", "--name", "other", "-config", self.config_path
        )
        # The config validator requires unique local ports (see validate_config);
        # the CLI warns about the clash first, then refuses to write anything.
        self.assertEqual(duplicate.returncode, 2)
        self.assertIn("警告", duplicate.stderr)
        self.assertIn("端口", duplicate.stderr)
        self.assertEqual(self.raw_config(), before)

    def test_broken_config_is_never_rewritten(self):
        with open(self.config_path, "w", encoding="utf-8") as handle:
            handle.write("{ this is not json")
        result = self.run_cli("targets", "add", "18080", "-config", self.config_path)
        self.assertEqual(result.returncode, 2)
        self.assertIn("不是合法 JSON", result.stderr)
        self.assertEqual(self.raw_config(), "{ this is not json")
        self.assertFalse(os.path.exists(self.config_path + ".bak"))

        # Valid JSON but semantically invalid (duplicate port) must not be "fixed".
        data = {
            "listen": "127.0.0.1:8099",
            "public_url": "http://gw.test",
            "base_domain": "gw.test",
            "cookie_domain": ".gw.test",
            "secure_cookie": False,
            "auth": {
                "username": "admin",
                "password_hash": PASSWORD_HASH,
                "totp_secret": TOTP_SECRET,
            },
            "targets": [
                {"name": "a", "port": 9000},
                {"name": "b", "port": 9000},
            ],
        }
        with open(self.config_path, "w", encoding="utf-8") as handle:
            json.dump(data, handle)
        before = self.raw_config()
        result = self.run_cli("targets", "add", "18080", "-config", self.config_path)
        self.assertEqual(result.returncode, 2)
        self.assertIn("端口重复", result.stderr)
        self.assertEqual(self.raw_config(), before)
        self.assertFalse(os.path.exists(self.config_path + ".bak"))

    def test_atomic_write_single_backup_and_no_temp_files(self):
        first = self.run_cli("targets", "add", "18080", "-config", self.config_path)
        self.assertEqual(first.returncode, 0, first.stderr)
        before_second = self.raw_config()
        second = self.run_cli("targets", "add", "18081", "-config", self.config_path)
        self.assertEqual(second.returncode, 0, second.stderr)
        with open(self.config_path + ".bak", "r", encoding="utf-8") as handle:
            self.assertEqual(handle.read(), before_second)
        leftovers = [
            name
            for name in os.listdir(self.dir)
            if name.startswith(".meowgate-") or name.endswith(".tmp")
        ]
        self.assertEqual(leftovers, [])
        backups = [name for name in os.listdir(self.dir) if ".bak" in name]
        self.assertEqual(backups, ["meowgate.json.bak"])
        parsed = json.loads(self.raw_config())
        self.assertEqual([t["name"] for t in parsed["targets"]], ["p18080", "p18081"])


class TestPidFile(unittest.TestCase):
    def test_write_read_remove(self):
        with tempfile.TemporaryDirectory() as temp:
            path = os.path.join(temp, "meowgate.pid")
            self.assertTrue(m.write_pid_file(path))
            self.assertEqual(m._read_pid_file(path), os.getpid())
            m.remove_pid_file(path)
            self.assertFalse(os.path.exists(path))

            # A pid file owned by another process must be left alone.
            with open(path, "w", encoding="ascii") as handle:
                handle.write("999999\n")
            m.remove_pid_file(path)
            self.assertTrue(os.path.exists(path))

    def test_unwritable_pid_file_is_only_a_warning(self):
        with tempfile.TemporaryDirectory() as temp:
            missing_dir = os.path.join(temp, "no-such-dir")
            with self.assertLogs("meowgate", level="WARNING"):
                self.assertFalse(m.write_pid_file(os.path.join(missing_dir, "x.pid")))


class TestReloadCore(GatewayTestCase):
    def test_reload_swaps_targets_and_keeps_old_config_on_failure(self):
        backend2 = Backend()
        self.addCleanup(backend2.close)
        gw = self.make_gateway()
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        path = os.path.join(temp.name, "meowgate.json")

        old_session, _ = gw.app.sessions.issue(ip="127.0.0.1")

        targets = [
            m.Target(name="portainer", port=gw.backend.port),
            m.Target(name="smoke", port=backend2.port),
        ]
        cfg2 = make_config(targets)
        m.validate_config(cfg2)
        m.write_config_file(path, cfg2, force=True)
        with self.assertLogs("meowgate", level="INFO") as captured:
            self.assertTrue(m.reload_gateway_config(gw.app, path))
        self.assertTrue(any("config reload OK" in line and "targets=2" in line for line in captured.output))
        self.assertEqual(len(gw.app.cfg.targets), 2)
        self.assertIn("smoke", gw.app.targets_by_name)

        # The server keeps running: existing sessions and the new route work.
        client = Client(gw)
        client.cookies[gw.cfg.cookie_name] = old_session
        self.assertEqual(client.request("GET", "/echo", host="smoke.gw.test").status, 200)

        # Broken JSON: reload reports an error and the old config stays live.
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("{ broken")
        with self.assertLogs("meowgate", level="ERROR") as captured:
            self.assertFalse(m.reload_gateway_config(gw.app, path))
        self.assertTrue(any("config reload FAILED" in line for line in captured.output))
        self.assertEqual(len(gw.app.cfg.targets), 2)
        self.assertEqual(client.request("GET", "/echo", host="smoke.gw.test").status, 200)

        # Semantically invalid config (duplicate name) is refused too.
        bad = make_config(
            [
                m.Target(name="portainer", port=gw.backend.port),
                m.Target(name="portainer", port=backend2.port),
            ]
        )
        m.write_config_file(path, bad, force=True)
        self.assertFalse(m.reload_gateway_config(gw.app, path))
        self.assertEqual(len(gw.app.cfg.targets), 2)
        self.assertEqual(client.request("GET", "/echo", host="smoke.gw.test").status, 200)

        # Missing file is handled the same way.
        os.unlink(path)
        self.assertFalse(m.reload_gateway_config(gw.app, path))
        self.assertEqual(len(gw.app.cfg.targets), 2)

    def test_reload_audit_entry_contains_target_count(self):
        gw = self.make_gateway()
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        path = os.path.join(temp.name, "meowgate.json")
        cfg = make_config([m.Target(name="portainer", port=gw.backend.port)])
        m.write_config_file(path, cfg, force=True)
        with self.assertLogs(m.AUDIT_LOGGER_NAME, level="INFO") as captured:
            self.assertTrue(m.reload_gateway_config(gw.app, path))
        joined = "\n".join(captured.output)
        self.assertIn("event=config_reload", joined)
        self.assertIn("targets=1", joined)


@unittest.skipUnless(hasattr(signal, "SIGHUP"), "SIGHUP exists only on POSIX")
class TestServeSighupEndToEnd(unittest.TestCase):
    """Real `serve` process + real SIGHUP + real `targets add` / `reload` CLI."""

    def wait_for(self, predicate, timeout=10.0, interval=0.05):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if predicate():
                return True
            time.sleep(interval)
        return False

    def http_get(self, port, path, host="gw.test", cookie=None):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        headers = {"Host": host}
        if cookie:
            headers["Cookie"] = cookie
        conn.request("GET", path, headers=headers)
        response = conn.getresponse()
        body = response.read()
        result = (response.status, dict(response.getheaders()), body)
        conn.close()
        return result

    def test_sighup_reload_and_bad_config(self):
        backend = Backend()
        self.addCleanup(backend.close)
        backend2 = Backend()
        self.addCleanup(backend2.close)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        listen_port = free_port()
        path = os.path.join(temp.name, "meowgate.json")
        cfg = make_config([m.Target(name="portainer", port=backend.port)])
        cfg.listen = f"127.0.0.1:{listen_port}"
        cfg.pid_file = os.path.join(temp.name, "meowgate.pid")
        m.validate_config(cfg)
        m.write_config_file(path, cfg, force=True)
        process = subprocess.Popen(
            [sys.executable, SCRIPT, "serve", "-config", path],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        self.addCleanup(lambda: process.poll() is None and process.kill())
        self.addCleanup(process.wait)

        def healthy():
            try:
                return self.http_get(listen_port, "/__healthz")[0] == 200
            except OSError:
                return False

        self.assertTrue(self.wait_for(healthy), "serve did not start")
        self.assertEqual(self.http_get(listen_port, "/", host="smoke.gw.test")[0], 404)

        added = subprocess.run(
            [sys.executable, SCRIPT, "targets", "add", str(backend2.port),
             "--name", "smoke", "-config", path],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60,
            env=cli_env(),
        )
        self.assertEqual(added.returncode, 0, added.stderr)

        reload_result = subprocess.run(
            [sys.executable, SCRIPT, "reload", "-config", path],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60,
            env=cli_env(),
        )
        self.assertEqual(reload_result.returncode, 0, reload_result.stderr)
        self.assertIn("热重载完成", reload_result.stdout)
        self.assertTrue(
            self.wait_for(
                lambda: self.http_get(listen_port, "/", host="smoke.gw.test")[0] == 302
            ),
            "new target did not become routable without a restart",
        )
        self.assertIsNone(process.poll(), "serve must keep running after reload")

        # Break the config: reload must fail and the old routing must stay.
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("{ broken")
        bad_reload = subprocess.run(
            [sys.executable, SCRIPT, "reload", "-config", path],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60,
            env=cli_env(),
        )
        self.assertEqual(bad_reload.returncode, 2)
        self.assertIn("不是合法 JSON", bad_reload.stderr)
        self.assertIsNone(process.poll())
        self.assertEqual(self.http_get(listen_port, "/__healthz")[0], 200)
        self.assertEqual(self.http_get(listen_port, "/", host="smoke.gw.test")[0], 302)

        process.terminate()
        process.wait(timeout=10)
        self.assertFalse(
            os.path.exists(cfg.pid_file), "serve must remove its pid file on a clean shutdown"
        )


class WebAdminConfigCase(unittest.TestCase):
    def base_dict(self):
        return {
            "listen": "127.0.0.1:8099",
            "public_url": "http://gw.test",
            "base_domain": "gw.test",
            "cookie_domain": ".gw.test",
            "secure_cookie": False,
            "auth": {
                "username": "admin",
                "password_hash": PASSWORD_HASH,
                "totp_secret": TOTP_SECRET,
            },
            "targets": [],
        }

    def test_defaults_when_keys_are_missing(self):
        cfg = m.Config.from_dict(self.base_dict())
        m.validate_config(cfg)
        self.assertTrue(cfg.web_admin.enabled)
        self.assertEqual(cfg.web_admin.step_up_ttl_seconds, 300)
        self.assertTrue(cfg.web_admin.allow_delete)
        dumped = cfg.to_dict()
        self.assertEqual(
            dumped["web_admin"],
            {
                "enabled": True,
                "step_up_ttl_seconds": 300,
                "allow_delete": True,
            },
        )

    def test_legacy_pending_ttl_key_is_accepted_and_ignored(self):
        # A 1.2 config file carries web_admin.pending_ttl_seconds; 1.3 dropped
        # the pending-action ticket but must keep loading the old file.
        data = self.base_dict()
        data["web_admin"] = {
            "enabled": True,
            "step_up_ttl_seconds": 120,
            "pending_ttl_seconds": 300,
            "allow_delete": True,
        }
        cfg = m.Config.from_dict(data)
        m.validate_config(cfg)
        self.assertEqual(cfg.web_admin.step_up_ttl_seconds, 120)
        self.assertFalse(hasattr(cfg.web_admin, "pending_ttl_seconds"))
        self.assertNotIn("pending_ttl_seconds", cfg.to_dict()["web_admin"])

    def test_explicit_values(self):
        data = self.base_dict()
        data["web_admin"] = {
            "enabled": False,
            "step_up_ttl_seconds": 60,
            "allow_delete": False,
        }
        cfg = m.Config.from_dict(data)
        warnings = m.validate_config(cfg)
        self.assertFalse(cfg.web_admin.enabled)
        self.assertEqual(cfg.web_admin.step_up_ttl_seconds, 60)
        self.assertFalse(cfg.web_admin.allow_delete)
        self.assertTrue(any("web_admin.enabled=false" in warning for warning in warnings))

    def test_out_of_range_and_wrong_types_rejected(self):
        for key, bad in (
            ("step_up_ttl_seconds", 10),
            ("step_up_ttl_seconds", 29),
            ("step_up_ttl_seconds", 901),
            ("step_up_ttl_seconds", "300"),
            ("step_up_ttl_seconds", True),
            ("enabled", 1),
            ("allow_delete", "yes"),
        ):
            data = self.base_dict()
            data["web_admin"] = {key: bad}
            with self.assertRaises(m.ConfigError, msg=f"{key}={bad!r} should be rejected"):
                m.Config.from_dict(data)

    def test_unknown_field_rejected(self):
        data = self.base_dict()
        data["web_admin"] = {"enabeld": True}
        with self.assertRaises(m.ConfigError):
            m.Config.from_dict(data)

    def test_cookie_name_collision_rejected(self):
        cfg = make_config()
        cfg.cookie_name = m.STEPUP_COOKIE_NAME
        with self.assertRaises(m.ConfigError):
            m.validate_config(cfg)

    def test_admin_is_a_reserved_target_name(self):
        with self.assertRaises(m.ConfigError):
            m.validate_target_name("__admin")


class TestStepUpTokens(unittest.TestCase):
    def make_state(self, clock=None):
        clock = clock or FakeClock()
        state = m.WebAdminState(
            b"k" * 32,
            username="admin",
            step_up_ttl_seconds=120,
            clock=clock,
        )
        return state, clock

    def test_step_up_is_single_use_and_session_bound(self):
        state, _clock = self.make_state()
        token, payload = state.issue_step_up("sid-a")
        self.assertEqual(payload["scope"], m.STEP_UP_SCOPE_TARGETS_WRITE)
        self.assertEqual(payload["sid"], "sid-a")
        # A different session cannot use it.
        ok, reason = state.consume_step_up(token, session_id="sid-b")
        self.assertFalse(ok)
        self.assertEqual(reason, "step_up_invalid")
        # Tampering breaks the signature.
        tampered = token[:-1] + ("A" if token[-1] != "A" else "B")
        ok, reason = state.consume_step_up(tampered, session_id="sid-a")
        self.assertFalse(ok)
        self.assertEqual(reason, "step_up_invalid")
        # The right session can spend it exactly once.
        ok, reason = state.consume_step_up(token, session_id="sid-a")
        self.assertTrue(ok, reason)
        ok, reason = state.consume_step_up(token, session_id="sid-a")
        self.assertFalse(ok)
        self.assertEqual(reason, "step_up_replayed")

    def test_step_up_expiry_and_scope(self):
        state, clock = self.make_state()
        token, _payload = state.issue_step_up("sid-a")
        clock.advance(121)
        ok, _reason = state.consume_step_up(token, session_id="sid-a")
        self.assertFalse(ok, "expired step-up must be refused")
        other, _ = state.step_up.issue(session_id="sid-a", extra={"scope": "other:scope"})
        ok, reason = state.consume_step_up(other, session_id="sid-a")
        self.assertFalse(ok)
        self.assertEqual(reason, "step_up_scope")

    def test_inspect_reports_why_without_consuming(self):
        state, clock = self.make_state()
        token, _payload = state.issue_step_up("sid-a")
        payload, reason = state.inspect_step_up(token, session_id="sid-a")
        self.assertEqual(reason, "ok")
        self.assertTrue(state.step_up_is_live(payload))
        # Inspecting twice must not spend it.
        payload, reason = state.inspect_step_up(token, session_id="sid-a")
        self.assertEqual(reason, "ok")
        self.assertTrue(state.step_up_is_live(payload))
        _payload, reason = state.inspect_step_up(token, session_id="sid-b")
        self.assertEqual(reason, "session")
        _payload, reason = state.inspect_step_up(token + "x", session_id="sid-a")
        self.assertEqual(reason, "invalid")
        clock.advance(121)
        _payload, reason = state.inspect_step_up(token, session_id="sid-a")
        self.assertEqual(reason, "expired")
        # A correctly signed but already spent token is no longer "live".
        other, _ = state.issue_step_up("sid-a")
        self.assertTrue(state.consume_step_up(other, session_id="sid-a")[0])
        payload, reason = state.inspect_step_up(other, session_id="sid-a")
        self.assertEqual(reason, "ok")
        self.assertFalse(state.step_up_is_live(payload))
        self.assertTrue(state.step_up.was_used(payload))

    def test_step_up_survives_a_config_reload(self):
        state, _clock = self.make_state()
        token, _payload = state.issue_step_up("sid-a")
        state.reconfigure(
            username="admin",
            step_up_ttl_seconds=90,
            bind_ip=False,
        )
        ok, reason = state.consume_step_up(token, session_id="sid-a")
        self.assertTrue(ok, reason)
        ok, reason = state.consume_step_up(token, session_id="sid-a")
        self.assertFalse(ok)
        self.assertEqual(reason, "step_up_replayed")


class TestAdminNextWhitelist(unittest.TestCase):
    def test_safe_values_pass_through(self):
        for value in (
            "/__admin/targets/new",
            "/__admin/targets/delete?name=portainer",
            "/__admin/targets/delete?name=a-b9",
        ):
            self.assertEqual(m.safe_admin_next(value), value)

    def test_hostile_values_are_rejected(self):
        for value in (
            "//evil.com",
            "http://evil.com",
            "https://evil.com/__admin/targets/new",
            "/../etc/passwd",
            "/__admin/../etc/passwd",
            "/__admin/..%2f..%2fetc",
            "/__admin/%2f%2fevil.com",
            "/__admin//evil.com",
            " /__admin/targets/new",
            "/__admin/targets/new\nX: y",
            "/__admin/targets/new#frag",
            "/__auth/login",
            "",
            None,
        ):
            self.assertIsNone(m.safe_admin_next(value), f"{value!r} must be rejected")

    def test_describe_next(self):
        self.assertEqual(m.describe_admin_next("/__admin/targets/new"), "添加面板")
        self.assertEqual(
            m.describe_admin_next("/__admin/targets/delete?name=portainer"),
            "删除面板 portainer",
        )
        self.assertEqual(m.describe_admin_next("/__admin/targets/delete"), "删除面板")


class WebConsoleCase(GatewayTestCase):
    """One gateway with a writable config file next to it."""

    ADD_NEXT = "/__admin/targets/new"

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.dir = self.temp.name
        self.config_path = os.path.join(self.dir, "meowgate.json")
        self.gw = self.make_gateway(config_path=self.config_path)
        self.backend = self.gw.backend
        m.write_config_file(self.config_path, self.gw.cfg, force=True)
        self.login_client = self.make_client()

    def make_client(self, *, advance=0.0):
        if advance:
            self.gw.clock.advance(advance)
        client = Client(self.gw)
        response = client.login()
        self.assertEqual(response.status, 302, response.body[:200])
        self.assertIn("meowgate_session", client.cookies)
        return client

    def raw_config(self):
        with open(self.config_path, "rb") as handle:
            return handle.read()

    def csrf_from(self, client, path, *, status=200):
        response = client.request("GET", path)
        self.assertEqual(response.status, status, response.body[:300])
        match = re.search(rb'name="csrf" value="([^"]*)"', response.body)
        self.assertIsNotNone(match, f"csrf field missing on {path}")
        return match.group(1).decode("utf-8"), response

    def verify_path(self, next_value=None):
        return "/__admin/verify?next=" + urllib.parse.quote(
            next_value or self.ADD_NEXT, safe=""
        )

    def verify_csrf(self, client=None, next_value=None):
        client = client or self.login_client
        return self.csrf_from(client, self.verify_path(next_value))

    def submit_verify(self, code, *, client=None, next_value=None, csrf=None):
        client = client or self.login_client
        next_value = next_value or self.ADD_NEXT
        if csrf is None:
            csrf, _ = self.verify_csrf(client, next_value)
        body = urllib.parse.urlencode(
            {"csrf": csrf, "next": next_value, "totp": code}
        )
        return client.request("POST", "/__admin/verify", body=body)

    def pass_verify(self, *, client=None, next_value=None, advance=30.0):
        if advance:
            self.gw.clock.advance(advance)
        return self.submit_verify(
            m.totp_at(TOTP_SECRET, self.gw.clock.timestamp),
            client=client,
            next_value=next_value,
        )

    def add_form(self, client=None):
        client = client or self.login_client
        return self.csrf_from(client, "/__admin/targets/new")

    def submit_add(self, *, client=None, csrf=None, **fields):
        client = client or self.login_client
        if csrf is None:
            csrf, _ = self.add_form(client)
        data = {
            "csrf": csrf,
            "name": "smoke",
            "port": "18080",
            "notes": "",
            "host": "127.0.0.1",
            "path_mode": "1",
        }
        data.update({key: value for key, value in fields.items()})
        return client.request(
            "POST", "/__admin/targets/new", body=urllib.parse.urlencode(data)
        )

    def delete_confirm_csrf(self, name="portainer", client=None):
        client = client or self.login_client
        return self.csrf_from(
            client, "/__admin/targets/delete?name=" + urllib.parse.quote(name, safe="")
        )

    def submit_delete(self, name="portainer", *, client=None, csrf=None):
        client = client or self.login_client
        if csrf is None:
            csrf, _ = self.delete_confirm_csrf(name, client)
        body = urllib.parse.urlencode({"csrf": csrf, "name": name})
        return client.request(
            "POST",
            "/__admin/targets/delete?name=" + urllib.parse.quote(name, safe=""),
            body=body,
        )

    def session_id(self, client):
        payload = self.gw.app.sessions.verify(client.cookies["meowgate_session"], ip="127.0.0.1")
        self.assertIsNotNone(payload)
        return str(payload["sid"])


class TestWebConsolePages(WebConsoleCase):
    def test_dashboard_has_exactly_one_add_button_and_delete_links(self):
        response = self.login_client.request("GET", "/")
        self.assertEqual(response.status, 200)
        body = response.body.decode("utf-8")
        self.assertEqual(body.count("＋ 添加面板"), 1)
        self.assertIn(
            'href="/__admin/verify?next=%2F__admin%2Ftargets%2Fnew"', body
        )
        self.assertNotIn('href="/__admin/targets/new"', body)
        self.assertIn('href="/__admin/targets/delete?name=portainer"', body)
        self.assertIn(">删除</a>", body)
        self.assertNotIn('<button class="btn primary" type="button" disabled', body)

    def test_empty_dashboard_also_has_exactly_one_add_button(self):
        # A fresh install has no targets at all: the empty-state hint must not
        # repeat the button label, or the console would show it twice.
        cfg = make_config([])
        m.validate_config(cfg)
        with tempfile.TemporaryDirectory() as temp:
            path = os.path.join(temp, "meowgate.json")
            m.write_config_file(path, cfg, force=True)
            app = m.GatewayApp(cfg, clock=FakeClock(), config_path=path)
            body = m.render_dashboard(app, "csrf-token")
        self.assertEqual(body.count("＋ 添加面板"), 1, body)
        self.assertIn("尚未配置 targets", body)
        self.assertIn('href="/__admin/verify?next=%2F__admin%2Ftargets%2Fnew"', body)
        self.assertNotIn('<button class="btn primary" type="button" disabled', body)

    def test_1_2_web_endpoints_are_gone(self):
        # 1.2's two-step form flow must not survive as a second write path.
        for method, path in (
            ("POST", "/__admin/targets"),
            ("GET", "/__admin/targets/confirm"),
            ("POST", "/__admin/targets/confirm"),
        ):
            response = self.login_client.request(
                method,
                path,
                body=urllib.parse.urlencode({"name": "smoke", "port": "18080"})
                if method == "POST"
                else None,
            )
            self.assertEqual(response.status, 404, f"{method} {path}")
        self.assertEqual(len(json.loads(self.raw_config())["targets"]), 1)

    def test_add_button_goes_to_the_totp_page_not_the_form(self):
        response = self.login_client.request(
            "GET", "/__admin/verify?next=%2F__admin%2Ftargets%2Fnew"
        )
        self.assertEqual(response.status, 200)
        body = response.body.decode("utf-8")
        self.assertIn('name="totp"', body)
        self.assertIn("本次操作", body)
        self.assertIn("添加面板", body)
        self.assertNotIn('name="port"', body, "the TOTP page must not show the form")

    def test_direct_form_without_step_up_redirects_to_verify(self):
        response = self.login_client.request("GET", "/__admin/targets/new")
        self.assertEqual(response.status, 302)
        self.assertEqual(
            response.header("Location"),
            "/__admin/verify?next=%2F__admin%2Ftargets%2Fnew",
        )
        self.assertNotIn(b'name="name"', response.body)

    def test_verify_success_opens_the_form(self):
        response = self.pass_verify()
        self.assertEqual(response.status, 303, response.body[:300])
        self.assertEqual(response.header("Location"), "/__admin/targets/new")
        self.assertIn(m.STEPUP_COOKIE_NAME, self.login_client.cookies)
        form = self.login_client.request("GET", "/__admin/targets/new")
        self.assertEqual(form.status, 200)
        body = form.body.decode("utf-8")
        for expected in (
            'name="name"',
            'name="port"',
            'name="notes"',
            'name="host"',
            'name="path_mode"',
            'name="preserve_host"',
            "小写字母",
            "第 2 步",
        ):
            self.assertIn(expected, body)
        self.assertIn('pattern="[a-z0-9][a-z0-9-]*"', body)
        self.assertIn('value="127.0.0.1"', body)
        self.assertIn("readonly", body, "host must not be freely editable by default")

    def test_delete_link_goes_to_verify_then_confirmation(self):
        page = self.login_client.request(
            "GET", "/__admin/targets/delete?name=portainer"
        )
        self.assertEqual(page.status, 302)
        self.assertEqual(
            page.header("Location"),
            "/__admin/verify?next=%2F__admin%2Ftargets%2Fdelete%3Fname%3Dportainer",
        )
        verified = self.pass_verify(
            next_value="/__admin/targets/delete?name=portainer"
        )
        self.assertEqual(verified.status, 303)
        self.assertEqual(
            verified.header("Location"), "/__admin/targets/delete?name=portainer"
        )
        confirm = self.login_client.request(
            "GET", "/__admin/targets/delete?name=portainer"
        )
        self.assertEqual(confirm.status, 200)
        body = confirm.body.decode("utf-8")
        self.assertIn("删除面板：portainer", body)
        self.assertIn("确认删除", body)
        self.assertNotIn('name="totp"', body, "the confirmation page must not ask again")

    def test_admin_requires_login(self):
        anonymous = Client(self.gw)
        for method, path in (
            ("GET", self.verify_path()),
            ("GET", "/__admin/targets/new"),
            ("GET", "/__admin/targets/delete?name=portainer"),
            ("POST", "/__admin/targets/new"),
            ("POST", "/__admin/targets/delete?name=portainer"),
        ):
            response = anonymous.request(
                method,
                path,
                body=urllib.parse.urlencode({"name": "x"}) if method == "POST" else None,
            )
            self.assertEqual(response.status, 302, f"{method} {path}")
            self.assertIn("/__auth/login", response.header("Location"))

    def test_admin_disabled_returns_404(self):
        backend = Backend()
        with tempfile.TemporaryDirectory() as temp:
            path = os.path.join(temp, "meowgate.json")
            gateway = Gateway(backend, config_path=path, web_admin=m.WebAdminConfig(enabled=False))
            self.addCleanup(gateway.close)
            m.write_config_file(path, gateway.cfg, force=True)
            client = Client(gateway)
            self.assertEqual(client.login().status, 302)
            for path in (
                "/__admin/verify?next=%2F__admin%2Ftargets%2Fnew",
                "/__admin/targets/new",
                "/__admin/targets/delete?name=portainer",
            ):
                response = client.request("GET", path)
                self.assertEqual(response.status, 404, path)
            # The dashboard hides the button instead of failing.
            page = client.request("GET", "/")
            self.assertEqual(page.status, 200)
            self.assertIn("网页管理已关闭".encode("utf-8"), page.body)

    def test_admin_only_on_the_gateway_host(self):
        for path in (
            "/__admin/verify?next=%2F__admin%2Ftargets%2Fnew",
            "/__admin/targets/new",
            "/__admin/targets/delete?name=portainer",
        ):
            response = self.login_client.request("GET", path, host="portainer.gw.test")
            self.assertEqual(response.status, 404, path)

    def test_web_admin_cookies_are_stripped_from_upstream(self):
        sid = self.session_id(self.login_client)
        token, _ = self.gw.app.web_admin.issue_step_up(sid)
        self.login_client.cookies[m.PENDING_COOKIE_NAME] = "pending-value"
        self.login_client.cookies[m.STEPUP_COOKIE_NAME] = token
        self.login_client.cookies["appcookie"] = "1"
        response = self.login_client.request("GET", "/echo", host="portainer.gw.test")
        self.assertEqual(response.status, 200)
        cookie = self.gw.backend.records[-1]["cookie"]
        self.assertIn("appcookie=1", cookie)
        self.assertNotIn(m.PENDING_COOKIE_NAME, cookie)
        self.assertNotIn(m.STEPUP_COOKIE_NAME, cookie)
        self.assertNotIn("meowgate_session", cookie)


class TestWebConsoleVerify(WebConsoleCase):
    def test_next_whitelist_rejects_hostile_targets(self):
        for bad in (
            "//evil.com",
            "/../etc/passwd",
            "/__admin/..%2f..%2fetc",
            "http://evil.com/__admin/targets/new",
        ):
            response = self.login_client.request(
                "GET", "/__admin/verify?next=" + urllib.parse.quote(bad, safe="")
            )
            self.assertEqual(response.status, 302, bad)
            self.assertEqual(response.header("Location"), "/?verify_error=bad_next", bad)
            dashboard = self.login_client.request("GET", "/?verify_error=bad_next")
            self.assertIn("跳转地址不合法".encode("utf-8"), dashboard.body)

    def test_next_whitelist_applies_to_the_posted_form_too(self):
        csrf, _ = self.verify_csrf()
        body = urllib.parse.urlencode(
            {"csrf": csrf, "next": "//evil.com", "totp": "123456"}
        )
        response = self.login_client.request("POST", "/__admin/verify", body=body)
        self.assertEqual(response.status, 302)
        self.assertEqual(response.header("Location"), "/?verify_error=bad_next")

    def test_verify_requires_csrf(self):
        body = urllib.parse.urlencode(
            {"next": self.ADD_NEXT, "totp": m.totp_at(TOTP_SECRET, self.gw.clock.timestamp)}
        )
        response = self.login_client.request("POST", "/__admin/verify", body=body)
        self.assertEqual(response.status, 403)

    def test_totp_replay_is_flagged_but_not_counted(self):
        login_code = m.totp_at(TOTP_SECRET, self.gw.clock.timestamp)
        replayed = self.submit_verify(login_code)
        self.assertEqual(replayed.status, 401)
        body = replayed.body.decode("utf-8")
        self.assertIn("这个验证码刚用过", body)
        self.assertIn("30 秒", body)
        self.assertNotIn("动态验证码不正确", body)
        self.assertNotIn("127.0.0.1", self.gw.app.auth.failures._records)
        # The next 30s window works and only then is a credential issued.
        done = self.pass_verify()
        self.assertEqual(done.status, 303, done.body[:300])
        self.assertIn(m.STEPUP_COOKIE_NAME, self.login_client.cookies)

    def test_wrong_code_counts_and_locks_with_429(self):
        self.gw.app.auth.failures.max_failures = 2
        wrong = wrong_totp(at=self.gw.clock.timestamp)
        first = self.submit_verify(wrong)
        self.assertEqual(first.status, 401)
        self.assertIn("动态验证码不正确".encode("utf-8"), first.body)
        second = self.submit_verify(wrong)
        self.assertEqual(second.status, 429)
        self.assertIsNotNone(second.header("Retry-After"))
        self.assertIn("127.0.0.1", self.gw.app.auth.failures._records)
        self.assertNotIn(m.STEPUP_COOKIE_NAME, self.login_client.cookies)

    def test_verify_page_for_delete_describes_the_target(self):
        response = self.login_client.request(
            "GET", self.verify_path("/__admin/targets/delete?name=portainer")
        )
        self.assertEqual(response.status, 200)
        self.assertIn("删除面板 portainer".encode("utf-8"), response.body)


class TestWebConsoleAdd(WebConsoleCase):
    def test_add_flow_writes_backup_hot_reloads_and_consumes_credential(self):
        before = self.raw_config()
        self.assertEqual(self.pass_verify().status, 303)
        self.assertIn(m.STEPUP_COOKIE_NAME, self.login_client.cookies)
        token = self.login_client.cookies[m.STEPUP_COOKIE_NAME]
        csrf, form_page = self.add_form()
        self.assertEqual(form_page.status, 200)
        self.assertIn(b'name="port"', form_page.body)
        self.assertEqual(self.raw_config(), before, "form page must not touch the file")
        self.assertFalse(os.path.exists(self.config_path + ".bak"))

        done = self.submit_add()
        self.assertEqual(done.status, 302, done.body[:400])
        self.assertEqual(done.header("Location"), "/?added=smoke")

        with open(self.config_path + ".bak", "rb") as handle:
            self.assertEqual(handle.read(), before, ".bak must hold the previous config")
        stored = json.loads(self.raw_config().decode("utf-8"))
        self.assertEqual([item["name"] for item in stored["targets"]], ["portainer", "smoke"])
        self.assertEqual(stored["targets"][1]["port"], 18080)
        self.assertEqual(stored["targets"][1]["host"], "127.0.0.1")

        # Hot reload, in this very process: previously 404, now routed (502
        # because nothing listens on 18080).
        self.assertEqual(len(self.gw.app.cfg.targets), 2)
        self.assertIn("smoke", self.gw.app.targets_by_name)
        self.assertEqual(
            self.login_client.request("GET", "/", host="smoke.gw.test").status, 502
        )

        dashboard = self.login_client.request("GET", "/?added=smoke")
        self.assertEqual(dashboard.status, 200)
        self.assertIn("已添加面板 smoke".encode("utf-8"), dashboard.body)

        # The credential was spent and its cookie cleared.
        self.assertNotIn(m.STEPUP_COOKIE_NAME, self.login_client.cookies)
        csrf = self.login_client.request("GET", "/")
        match = re.search(rb'name="csrf" value="([^"]*)"', csrf.body)
        replay = self.login_client.request(
            "POST",
            "/__admin/targets/new",
            body=urllib.parse.urlencode(
                {"csrf": match.group(1).decode("utf-8"), "name": "smoke2", "port": "18081"}
            ),
            headers={"Cookie": f"{m.STEPUP_COOKIE_NAME}={token}"},
        )
        self.assertEqual(replay.status, 403)
        self.assertEqual(
            [item["name"] for item in json.loads(self.raw_config())["targets"]],
            ["portainer", "smoke"],
        )

    def test_post_without_credential_is_403_and_writes_nothing(self):
        before = self.raw_config()
        csrf, _ = self.csrf_from(self.login_client, "/")
        response = self.login_client.request(
            "POST",
            "/__admin/targets/new",
            body=urllib.parse.urlencode(
                {"csrf": csrf, "name": "smoke", "port": "18080"}
            ),
        )
        self.assertEqual(response.status, 403)
        self.assertEqual(self.raw_config(), before)
        self.assertFalse(os.path.exists(self.config_path + ".bak"))

    def test_credential_cannot_cross_sessions(self):
        self.assertEqual(self.pass_verify().status, 303)
        csrf, _ = self.add_form()
        other = self.make_client(advance=30)
        self.assertEqual(self.pass_verify(client=other, advance=30).status, 303)
        foreign = other.cookies[m.STEPUP_COOKIE_NAME]
        del self.login_client.cookies[m.STEPUP_COOKIE_NAME]
        response = self.login_client.request(
            "POST",
            "/__admin/targets/new",
            body=urllib.parse.urlencode(
                {"csrf": csrf, "name": "smoke", "port": "18080"}
            ),
            headers={"Cookie": f"{m.STEPUP_COOKIE_NAME}={foreign}"},
        )
        self.assertEqual(response.status, 403)
        self.assertEqual(json.loads(self.raw_config())["targets"][0]["name"], "portainer")

    def test_tampered_credential_is_403(self):
        self.assertEqual(self.pass_verify().status, 303)
        csrf, _ = self.add_form()
        token = self.login_client.cookies[m.STEPUP_COOKIE_NAME]
        self.login_client.cookies[m.STEPUP_COOKIE_NAME] = token[:-1] + (
            "A" if token[-1] != "A" else "B"
        )
        response = self.login_client.request(
            "POST",
            "/__admin/targets/new",
            body=urllib.parse.urlencode(
                {"csrf": csrf, "name": "smoke", "port": "18080"}
            ),
        )
        self.assertEqual(response.status, 403)

    def test_expired_credential_returns_to_verify_with_a_friendly_message(self):
        self.assertEqual(self.pass_verify().status, 303)
        token = self.login_client.cookies[m.STEPUP_COOKIE_NAME]
        csrf, _ = self.add_form()
        self.gw.clock.advance(self.gw.cfg.web_admin.step_up_ttl_seconds + 1)
        posted = self.login_client.request(
            "POST",
            "/__admin/targets/new",
            body=urllib.parse.urlencode(
                {"csrf": csrf, "name": "smoke", "port": "18080"}
            ),
            headers={"Cookie": f"{m.STEPUP_COOKIE_NAME}={token}"},
        )
        self.assertEqual(posted.status, 302, posted.body[:300])
        self.assertIn("expired=1", posted.header("Location"))
        self.assertEqual(len(json.loads(self.raw_config())["targets"]), 1)

        # The browser-side cookie was dropped by the redirect; a fresh GET of
        # the form still cannot render it.
        self.assertNotIn(m.STEPUP_COOKIE_NAME, self.login_client.cookies)
        page = self.login_client.request("GET", "/__admin/targets/new")
        self.assertEqual(page.status, 302)
        location = page.header("Location")
        self.assertTrue(location.startswith("/__admin/verify?next="), location)
        message_page = self.login_client.request(
            "GET", self.verify_path() + "&expired=1"
        )
        self.assertEqual(message_page.status, 200)
        self.assertIn("验证已超时（5 分钟）".encode("utf-8"), message_page.body)

    def test_invalid_form_values_keep_the_credential_alive(self):
        before = self.raw_config()
        self.assertEqual(self.pass_verify().status, 303)
        token = self.login_client.cookies[m.STEPUP_COOKIE_NAME]
        cases = [
            {"name": "Foo"},
            {"name": "中文名"},
            {"name": "../evil"},
            {"name": "-badstart"},
            {"name": "__auth"},
            {"name": "8080"},
            {"name": "portainer"},
            {"port": "0"},
            {"port": "70000"},
            {"port": "abc"},
            {"port": str(self.backend.port)},
            {"host": "1.2.3.4"},
            {"host": "evil.example.com"},
            {"host": "localhost"},
        ]
        for case in cases:
            response = self.submit_add(**case)
            self.assertEqual(response.status, 400, f"{case} -> {response.status}")
            self.assertEqual(self.raw_config(), before, f"file changed by {case}")
            self.assertEqual(
                self.login_client.cookies.get(m.STEPUP_COOKIE_NAME), token,
                f"credential was consumed by invalid input {case}",
            )
        self.assertFalse(os.path.exists(self.config_path + ".bak"))

        # Same credential, corrected input: no second TOTP code needed.
        fixed = self.submit_add()
        self.assertEqual(fixed.status, 302, fixed.body[:300])
        self.assertEqual(fixed.header("Location"), "/?added=smoke")

    def test_unwritable_config_gives_a_human_error_without_burning_the_credential(self):
        os.chmod(self.config_path, 0o444)
        self.addCleanup(os.chmod, self.config_path, 0o600)
        before = self.raw_config()
        dashboard = self.login_client.request("GET", "/")
        self.assertEqual(dashboard.status, 200)
        body = dashboard.body.decode("utf-8")
        self.assertIn("配置文件不可写", body)
        self.assertIn('<button class="btn primary" type="button" disabled', body)
        self.assertEqual(self.pass_verify().status, 303)
        self.assertIn(m.STEPUP_COOKIE_NAME, self.login_client.cookies)
        form = self.login_client.request("GET", "/__admin/targets/new")
        self.assertEqual(form.status, 200)
        self.assertIn("配置文件不可写".encode("utf-8"), form.body)
        response = self.submit_add()
        self.assertEqual(response.status, 409)
        self.assertIn("配置文件不可写".encode("utf-8"), response.body)
        self.assertIn(b"chown", response.body)
        self.assertEqual(self.raw_config(), before)
        self.assertIn(m.STEPUP_COOKIE_NAME, self.login_client.cookies)
        # Fix the permissions: the same credential can still complete the write.
        os.chmod(self.config_path, 0o600)
        retried = self.submit_add()
        self.assertEqual(retried.status, 302, retried.body[:300])

    def test_executor_refuses_without_a_valid_step_up(self):
        action = m.WebTargetAction(action="add", name="smoke", port=18080)
        before = self.raw_config()
        sid = self.session_id(self.login_client)
        ok, message, _url = self.gw.app.execute_web_target_action(
            action, step_up_token="bogus", session_id=sid
        )
        self.assertFalse(ok)
        self.assertEqual(message, "step_up_invalid")
        self.assertEqual(self.raw_config(), before)

    def test_reload_failure_consumes_the_credential_after_the_write(self):
        action = m.WebTargetAction(action="add", name="smoke", port=18080)
        sid = self.session_id(self.login_client)
        token, _payload = self.gw.app.web_admin.issue_step_up(sid)
        original = m.reload_gateway_config
        m.reload_gateway_config = lambda *_args, **_kwargs: False
        try:
            ok, message, _url = self.gw.app.execute_web_target_action(
                action, step_up_token=token, session_id=sid
            )
        finally:
            m.reload_gateway_config = original
        self.assertFalse(ok)
        self.assertIn("热加载失败", message)
        # The config file was replaced, so this credential must not authorise a
        # second write; it is spent even though the reload failed.
        ok, reason = self.gw.app.web_admin.consume_step_up(token, session_id=sid)
        self.assertFalse(ok)
        self.assertEqual(reason, "step_up_replayed")

    def test_csrf_required_for_add(self):
        before = self.raw_config()
        self.assertEqual(self.pass_verify().status, 303)
        missing = self.login_client.request(
            "POST",
            "/__admin/targets/new",
            body=urllib.parse.urlencode({"name": "smoke", "port": "18080"}),
        )
        self.assertEqual(missing.status, 403)
        self.add_form()
        bad = self.login_client.request(
            "POST",
            "/__admin/targets/new",
            body=urllib.parse.urlencode(
                {"name": "smoke", "port": "18080", "csrf": "bogus"}
            ),
        )
        self.assertEqual(bad.status, 403)
        self.assertEqual(self.raw_config(), before)
        self.assertFalse(os.path.exists(self.config_path + ".bak"))
        # The credential survived the CSRF failures.
        self.assertEqual(self.submit_add().status, 302)

    def test_non_loopback_literal_needs_the_config_flag(self):
        backend = Backend()
        with tempfile.TemporaryDirectory() as temp:
            path = os.path.join(temp, "meowgate.json")
            gateway = Gateway(backend, config_path=path)
            self.addCleanup(gateway.close)
            gateway.cfg.security.allow_non_loopback_targets = True
            m.write_config_file(path, gateway.cfg, force=True)
            client = Client(gateway)
            self.assertEqual(client.login().status, 302)
            gateway.clock.advance(30)
            csrf, _ = self.csrf_from(client, "/")
            body = urllib.parse.urlencode(
                {
                    "csrf": csrf,
                    "next": self.ADD_NEXT,
                    "totp": m.totp_at(TOTP_SECRET, gateway.clock.timestamp),
                }
            )
            verified = client.request("POST", "/__admin/verify", body=body)
            self.assertEqual(verified.status, 303, verified.body[:300])
            csrf, _ = self.csrf_from(client, "/__admin/targets/new")
            response = client.request(
                "POST",
                "/__admin/targets/new",
                body=urllib.parse.urlencode(
                    {"csrf": csrf, "name": "dnsrebind", "port": "18082", "host": "example.com"}
                ),
            )
            self.assertEqual(response.status, 400)
            self.assertIn("DNS rebinding".encode("utf-8"), response.body)
            csrf, _ = self.csrf_from(client, "/__admin/targets/new")
            accepted = client.request(
                "POST",
                "/__admin/targets/new",
                body=urllib.parse.urlencode(
                    {"csrf": csrf, "name": "literal", "port": "18083", "host": "10.0.0.5"}
                ),
            )
            self.assertEqual(accepted.status, 302, accepted.body[:300])

    def test_notes_are_html_escaped(self):
        evil = "<script>alert('xss')</script>"
        self.assertEqual(self.pass_verify().status, 303)
        done = self.submit_add(notes=evil)
        self.assertEqual(done.status, 302, done.body[:300])
        dashboard = self.login_client.request("GET", "/")
        self.assertNotIn(b"<script>alert", dashboard.body)
        self.assertIn(b"&lt;script&gt;alert", dashboard.body)


class TestWebConsoleDelete(WebConsoleCase):
    def test_delete_flow_removes_target_and_hot_reloads(self):
        before = self.raw_config()
        next_value = "/__admin/targets/delete?name=portainer"
        link = self.login_client.request("GET", next_value)
        self.assertEqual(link.status, 302)
        self.assertEqual(self.pass_verify(next_value=next_value).status, 303)
        page = self.login_client.request("GET", next_value)
        self.assertEqual(page.status, 200)
        token = self.login_client.cookies[m.STEPUP_COOKIE_NAME]

        done = self.submit_delete()
        self.assertEqual(done.status, 302, done.body[:300])
        self.assertEqual(done.header("Location"), "/?deleted=portainer")
        stored = json.loads(self.raw_config())
        self.assertEqual(stored["targets"], [])
        self.assertNotIn("portainer", self.gw.app.targets_by_name)
        self.assertEqual(
            self.login_client.request("GET", "/echo", host="portainer.gw.test").status, 404
        )
        with open(self.config_path + ".bak", "rb") as handle:
            self.assertEqual(handle.read(), before)
        self.assertNotIn(m.STEPUP_COOKIE_NAME, self.login_client.cookies)

        # One-time: replaying the spent credential is refused.
        csrf, _ = self.csrf_from(self.login_client, "/")
        replay = self.login_client.request(
            "POST", next_value,
            body=urllib.parse.urlencode({"csrf": csrf, "name": "portainer"}),
            headers={"Cookie": f"{m.STEPUP_COOKIE_NAME}={token}"},
        )
        self.assertEqual(replay.status, 403)

    def test_delete_disabled_is_rejected(self):
        backend = Backend()
        with tempfile.TemporaryDirectory() as temp:
            path = os.path.join(temp, "meowgate.json")
            gateway = Gateway(
                backend, config_path=path, web_admin=m.WebAdminConfig(allow_delete=False)
            )
            self.addCleanup(gateway.close)
            m.write_config_file(path, gateway.cfg, force=True)
            client = Client(gateway)
            self.assertEqual(client.login().status, 302)
            with open(path, "rb") as handle:
                before = handle.read()
            response = client.request("GET", "/__admin/targets/delete?name=portainer")
            self.assertEqual(response.status, 403)
            with open(path, "rb") as handle:
                self.assertEqual(handle.read(), before)
            self.assertIn("已禁用删除".encode("utf-8"), client.request("GET", "/").body)

    def test_unknown_target_delete_is_404_after_verification(self):
        next_value = "/__admin/targets/delete?name=nope"
        self.assertEqual(self.pass_verify(next_value=next_value).status, 303)
        response = self.login_client.request("GET", next_value)
        self.assertEqual(response.status, 404)
        # The credential was not spent by the 404.
        self.assertIn(m.STEPUP_COOKIE_NAME, self.login_client.cookies)

    def test_delete_requires_csrf(self):
        next_value = "/__admin/targets/delete?name=portainer"
        self.assertEqual(self.pass_verify(next_value=next_value).status, 303)
        response = self.login_client.request(
            "POST", next_value, body=urllib.parse.urlencode({"name": "portainer"})
        )
        self.assertEqual(response.status, 403)
        self.assertEqual(len(json.loads(self.raw_config())["targets"]), 1)


class TestTargetsCLINameMessage(ConfigFileCase):
    def test_numeric_name_message_is_human_readable(self):
        result = self.run_cli(
            "targets", "add", "8080", "--name", "9000", "-config", self.config_path
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("目标名字不能是纯数字", result.stderr)
        self.assertNotIn(".name", result.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
