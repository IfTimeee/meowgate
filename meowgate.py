#!/usr/bin/env python3
"""meowgate - a small authenticated reverse proxy gateway.

Only the Python standard library is used.  See README.md for deployment.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import dataclasses
import email.utils
import getpass
import gzip
import hashlib
import hmac
import html
import http.client
import http.cookies
import http.server
import ipaddress
import json
import logging
import os
import platform
import re
import secrets
import select
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import warnings
import zlib
from collections import OrderedDict, deque
from typing import Any, Callable, Iterable, Optional

VERSION = "1.3.0"
PBKDF2_ITERATIONS = 600000
PBKDF2_MIN_ITERATIONS = 100000
TOTP_PERIOD = 30
TOTP_DIGITS = 6
CSRF_COOKIE_NAME = "meowgate_csrf"
CSRF_TTL_SECONDS = 3600
# Short-lived credential handed out after the password step.  It is signed with
# its own key and is *never* accepted as a session.
PENDING_COOKIE_NAME = "meowgate_pending"
PENDING_TTL_DEFAULT_SECONDS = 180
PENDING_TTL_MIN_SECONDS = 30
PENDING_TTL_MAX_SECONDS = 1800
# Web console (1.3): the TOTP step comes *first*.  A successful check mints a
# one-time step-up credential that authorises exactly one target write; it is
# spent only after that write succeeded.
WEB_ADMIN_PATH_PREFIX = "/__admin"
STEPUP_COOKIE_NAME = "meowgate_stepup"
# 1.3 raises the default from 120s to 300s: the credential now has to cover
# reading the form, typing the fields and submitting it.
STEP_UP_TTL_DEFAULT_SECONDS = 300
STEP_UP_TTL_MIN_SECONDS = 30
STEP_UP_TTL_MAX_SECONDS = 900
STEP_UP_SCOPE_TARGETS_WRITE = "targets:write"
WEB_TARGET_NOTE_MAX_CHARS = 500
DEFAULT_PID_FILE = "/run/meowgate.pid"
FAILURE_TABLE_LIMIT = 10000
REPLAY_CACHE_LIMIT = 16

HOP_BY_HOP_HEADERS = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
}

RESERVED_TARGET_NAMES = {"__auth", "__healthz", "__p", "__admin"}

LOGGER_NAME = "meowgate"
AUDIT_LOGGER_NAME = "meowgate.audit"
ACCESS_LOGGER_NAME = "meowgate.access"


# ---------------------------------------------------------------------------
# Small utilities
# ---------------------------------------------------------------------------


class ConfigError(Exception):
    """Configuration is missing or invalid."""


class BadRequestError(Exception):
    """A client request cannot safely be forwarded."""

    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def b64url_decode(text: str) -> bytes:
    text = text.strip()
    text += "=" * (-len(text) % 4)
    return base64.b64decode(text.encode("ascii"), altchars=b"-_", validate=True)


def b64std_decode(text: str) -> bytes:
    text = text.strip()
    text += "=" * (-len(text) % 4)
    return base64.b64decode(text.encode("ascii"), validate=True)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _expect_dict(value: Any, name: str) -> dict:
    if not isinstance(value, dict):
        raise ConfigError(f"{name} 必须是 JSON 对象")
    return value


def _reject_unknown_fields(data: dict, allowed: Iterable[str], prefix: str) -> None:
    unknown = sorted(set(data) - set(allowed))
    if unknown:
        raise ConfigError(f"{prefix} 包含未知字段: {', '.join(unknown)}")


def _as_str(value: Any, name: str, *, allow_empty: bool = True) -> str:
    if not isinstance(value, str):
        raise ConfigError(f"{name} 必须是字符串")
    if not allow_empty and not value.strip():
        raise ConfigError(f"{name} 不能为空")
    return value


def _as_bool(value: Any, name: str) -> bool:
    if not isinstance(value, bool):
        raise ConfigError(f"{name} 必须是 true 或 false")
    return value


def _as_int(value: Any, name: str, minimum: int, maximum: int) -> int:
    if not _is_int(value):
        raise ConfigError(f"{name} 必须是整数")
    if value < minimum or value > maximum:
        raise ConfigError(f"{name} 必须在 {minimum}..{maximum} 之间（当前 {value}）")
    return value


def _as_str_list(value: Any, name: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
        raise ConfigError(f"{name} 必须是字符串数组")
    return list(value)


def normalize_ip(value: str) -> Optional[str]:
    try:
        return str(ipaddress.ip_address(value.strip().strip("[]").split("%")[0]))
    except ValueError:
        return None


def is_loopback_host(host: str) -> bool:
    host = host.strip().strip("[]").lower().rstrip(".")
    if host == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    if ip.is_loopback:
        return True
    mapped = getattr(ip, "ipv4_mapped", None)
    return bool(mapped and mapped.is_loopback)


_HOSTNAME_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_COOKIE_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_TARGET_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
_USERNAME_RE = re.compile(r"^[^\s:]{1,64}$")


def validate_domain_or_ip(value: str, name: str) -> str:
    host = value.strip().lower().rstrip(".")
    if not host:
        raise ConfigError(f"{name} 不能为空")
    if "://" in host or "/" in host or ":" in host or " " in host:
        raise ConfigError(f"{name} 必须是纯域名或 IP（不要带协议、端口、路径）")
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    labels = host.split(".")
    if len(host) > 253 or any(not _HOSTNAME_LABEL_RE.match(label) for label in labels):
        raise ConfigError(f"{name} 不是合法域名: {host}")
    return host


def validate_host_value(value: str, name: str) -> str:
    """Validate an upstream host. IPv6 literals may be bracketed."""
    host = value.strip()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if not host:
        raise ConfigError(f"{name} 不能为空")
    if any(c in host for c in "/\\@#? \t\r\n"):
        raise ConfigError(f"{name} 含非法字符")
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    return validate_domain_or_ip(host, name)


def normalize_host_header(value: str) -> str:
    """Return the lower-case host part of a Host header, dropping the port."""
    raw = value.strip()
    if not raw or any(c in raw for c in "\r\n\t /\\"):
        raise ValueError("invalid Host header")
    if raw.startswith("["):
        end = raw.find("]")
        if end < 0:
            raise ValueError("invalid IPv6 Host header")
        host = raw[1:end]
        rest = raw[end + 1 :]
        if rest and not re.match(r"^:\d{1,5}$", rest):
            raise ValueError("invalid Host port")
        port_text = rest[1:] if rest else ""
        if port_text and not (1 <= int(port_text) <= 65535):
            raise ValueError("invalid Host port")
        return host.lower().rstrip(".")
    if raw.count(":") > 1:
        raise ValueError("IPv6 Host header must use brackets")
    if ":" in raw:
        host, port_text = raw.rsplit(":", 1)
        if not re.match(r"^\d{1,5}$", port_text) or not (1 <= int(port_text) <= 65535):
            raise ValueError("invalid Host port")
    else:
        host = raw
    host = host.lower().rstrip(".")
    if not host:
        raise ValueError("empty Host")
    return host


def netloc_for(host: str, port: int) -> str:
    if ":" in host:
        return f"[{host}]:{port}"
    return f"{host}:{port}"


def host_header_is_safe(value: str) -> bool:
    return bool(value) and not any(c in value for c in "\r\n\t /\\")


def utc_http_date(timestamp: float) -> str:
    return email.utils.formatdate(timestamp, usegmt=True)


def safe_next_url(value: Optional[str], base_domain: str) -> str:
    """Allow only a local absolute path or an http(s) URL on base_domain."""
    if not value:
        return "/"
    value = value.strip()
    if not value or any(ord(c) < 0x20 for c in value) or "\\" in value:
        return "/"
    if value.startswith("/"):
        if value.startswith("//"):
            return "/"
        return value
    try:
        parsed = urllib.parse.urlsplit(value)
    except ValueError:
        return "/"
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return "/"
    if parsed.username or parsed.password:
        return "/"
    host = parsed.hostname.lower().rstrip(".")
    base = base_domain.lower().rstrip(".")
    if not (host == base or host.endswith("." + base)):
        return "/"
    return value


def safe_admin_next(value: Optional[str]) -> Optional[str]:
    """Whitelist a ``/__admin/verify`` continuation target.

    Only same-site paths under ``/__admin/`` are allowed.  The check is
    deliberately stricter than a general redirect filter because this value is
    echoed into a form and then into ``Location``:

    * it must be an origin-form path starting with ``/__admin/``;
    * no scheme, host, fragment, backslash, whitespace or control character;
    * no ``..`` segment, so it cannot walk out of ``/__admin/``;
    * no percent-encoding at all, which kills ``..%2f`` / ``%2F%2F`` bypasses
      (target names are ``[a-z0-9-]``, so nothing legitimate needs it).

    Returns the value when it is safe, ``None`` otherwise.
    """
    if not isinstance(value, str) or not value or len(value) > 512:
        return None
    if not value.startswith("/__admin/"):
        return None
    if any(c in value for c in ("\\", "%", "\r", "\n", "\t", " ")) or any(
        ord(c) < 0x20 or ord(c) == 0x7F for c in value
    ):
        return None
    if "//" in value or ".." in value or "://" in value:
        return None
    try:
        parsed = urllib.parse.urlsplit(value)
    except ValueError:
        return None
    if parsed.scheme or parsed.netloc or parsed.fragment:
        return None
    if not parsed.path.startswith("/__admin/"):
        return None
    return value


def describe_admin_next(value: str) -> str:
    """Human description of an already-whitelisted ``next`` target."""
    parsed = urllib.parse.urlsplit(value)
    if parsed.path == "/__admin/targets/new":
        return "添加面板"
    if parsed.path == "/__admin/targets/delete":
        params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        name = (params.get("name") or [""])[0].strip()
        return f"删除面板 {name}" if name else "删除面板"
    return "面板管理操作"


ADD_TARGET_NEXT = "/__admin/targets/new"


def delete_target_next(name: str) -> str:
    return "/__admin/targets/delete?name=" + urllib.parse.quote(name, safe="")


def admin_verify_url(next_value: str) -> str:
    return "/__admin/verify?next=" + urllib.parse.quote(next_value, safe="")


def constant_time_text_equal(a: str, b: str) -> bool:
    try:
        return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Passwords
# ---------------------------------------------------------------------------


def parse_password_hash(encoded: str) -> tuple[int, bytes, bytes]:
    if not isinstance(encoded, str):
        raise ValueError("password hash must be a string")
    parts = encoded.split("$")
    if len(parts) != 4 or parts[0] != "pbkdf2-sha256":
        raise ValueError("expected pbkdf2-sha256$<iterations>$<salt_b64>$<hash_b64>")
    try:
        iterations = int(parts[1])
    except ValueError as exc:
        raise ValueError("invalid PBKDF2 iteration count") from exc
    if iterations < PBKDF2_MIN_ITERATIONS or iterations > 10_000_000:
        raise ValueError("PBKDF2 iteration count outside the accepted range")
    try:
        salt = b64std_decode(parts[2])
        digest = b64std_decode(parts[3])
    except (ValueError, binascii.Error) as exc:
        raise ValueError("invalid base64 in password hash") from exc
    if len(salt) < 8 or len(digest) < 16:
        raise ValueError("salt or digest is too short")
    return iterations, salt, digest


def hash_password(
    password: str,
    *,
    iterations: int = PBKDF2_ITERATIONS,
    salt: Optional[bytes] = None,
) -> str:
    if not isinstance(password, str) or not password:
        raise ValueError("password must not be empty")
    if iterations < 1:
        raise ValueError("iterations must be positive")
    if salt is None:
        salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return "pbkdf2-sha256${}${}${}".format(
        iterations,
        base64.b64encode(salt).decode("ascii"),
        base64.b64encode(digest).decode("ascii"),
    )


def verify_password(password: str, encoded: str) -> bool:
    try:
        iterations, salt, expected = parse_password_hash(encoded)
    except (ValueError, TypeError):
        return False
    try:
        actual = hashlib.pbkdf2_hmac(
            "sha256",
            (password or "").encode("utf-8"),
            salt,
            iterations,
            dklen=len(expected),
        )
    except Exception:
        return False
    return hmac.compare_digest(actual, expected)


# ---------------------------------------------------------------------------
# TOTP / RFC 6238
# ---------------------------------------------------------------------------


def decode_totp_secret(secret: str) -> bytes:
    cleaned = re.sub(r"[\s-]", "", secret or "").upper()
    if not cleaned:
        raise ValueError("TOTP secret is empty")
    cleaned += "=" * (-len(cleaned) % 8)
    try:
        raw = base64.b32decode(cleaned, casefold=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("TOTP secret is not valid Base32") from exc
    if len(raw) < 10:
        raise ValueError("TOTP secret is too short")
    return raw


def generate_totp_secret(num_bytes: int = 20) -> str:
    return base64.b32encode(secrets.token_bytes(num_bytes)).decode("ascii").rstrip("=")


def hotp(secret: bytes, counter: int, digits: int = TOTP_DIGITS) -> str:
    if counter < 0:
        raise ValueError("counter must not be negative")
    mac = hmac.new(secret, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    binary = struct.unpack(">I", mac[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(binary % (10**digits)).zfill(digits)


def totp_at(
    secret: str | bytes,
    at: Optional[float] = None,
    *,
    digits: int = TOTP_DIGITS,
    period: int = TOTP_PERIOD,
) -> str:
    key = decode_totp_secret(secret) if isinstance(secret, str) else secret
    timestamp = time.time() if at is None else at
    return hotp(key, int(timestamp // period), digits)


def normalize_totp_code(code: str) -> Optional[str]:
    code = re.sub(r"\s", "", code or "")
    if not re.fullmatch(r"\d{6}", code):
        return None
    return code


class TotpVerifier:
    def __init__(
        self,
        secret: str,
        *,
        replay_protection: bool = True,
        window: int = 1,
        clock: Callable[[], float] = time.time,
    ):
        self.secret = decode_totp_secret(secret)
        self.replay_protection = replay_protection
        self.window = max(0, int(window))
        self.clock = clock
        self._used_steps: deque[int] = deque()
        self._used_set: set[int] = set()
        self._lock = threading.Lock()

    def code(self, at: Optional[float] = None) -> str:
        return totp_at(self.secret, self.clock() if at is None else at)

    def verify(self, code: str, at: Optional[float] = None) -> bool:
        return self.verify_with_reason(code, at)[0]

    def verify_with_reason(self, code: str, at: Optional[float] = None) -> tuple[bool, str]:
        """Verify a code and say *why* it failed.

        Reasons: ``ok``, ``malformed`` (not 6 digits), ``replay`` (the code
        matches a time step that was already used - normal when a user enters
        the same 30s code twice) and ``invalid`` (wrong code).
        """
        normalized = normalize_totp_code(code)
        if normalized is None:
            return False, "malformed"
        timestamp = self.clock() if at is None else at
        current_step = int(timestamp // TOTP_PERIOD)
        offsets = [0]
        for delta in range(1, self.window + 1):
            offsets.extend((-delta, delta))
        replay_hit = False
        with self._lock:
            for delta in offsets:
                step = current_step + delta
                if step < 0:
                    continue
                expected = hotp(self.secret, step)
                if not hmac.compare_digest(expected, normalized):
                    continue
                if self.replay_protection and step in self._used_set:
                    # Remember that the *code* was right but already spent, so
                    # callers can show "wait for the next 30s window" instead of
                    # "wrong code".
                    replay_hit = True
                    continue
                if self.replay_protection:
                    self._used_steps.append(step)
                    self._used_set.add(step)
                    while len(self._used_steps) > REPLAY_CACHE_LIMIT:
                        old = self._used_steps.popleft()
                        self._used_set.discard(old)
                return True, "ok"
        return False, ("replay" if replay_hit else "invalid")


def build_otpauth_uri(
    secret: str,
    *,
    issuer: str,
    account: str,
    digits: int = TOTP_DIGITS,
    period: int = TOTP_PERIOD,
) -> str:
    label = urllib.parse.quote(f"{issuer}:{account}", safe="")
    query = urllib.parse.urlencode(
        {
            "secret": secret.replace("=", ""),
            "issuer": issuer,
            "algorithm": "SHA1",
            "digits": str(digits),
            "period": str(period),
        }
    )
    return f"otpauth://totp/{label}?{query}"


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class AuthConfig:
    username: str = "admin"
    password_hash: str = ""
    totp_secret: str = ""
    totp_issuer: str = "meowgate"
    totp_account: str = "admin"
    # Two-step login: password first, then the 6-digit TOTP code.
    two_step_login: bool = True
    # Lifetime of the intermediate "password OK, TOTP pending" credential.
    pending_ttl_seconds: int = PENDING_TTL_DEFAULT_SECONDS


@dataclasses.dataclass
class SecurityConfig:
    max_failures: int = 5
    lockout_seconds: int = 300
    fail_window_seconds: int = 900
    bind_session_ip: bool = False
    totp_replay_protection: bool = True
    max_body_bytes: int = 0
    allow_non_loopback_targets: bool = False
    read_header_timeout_seconds: int = 10
    idle_timeout_seconds: int = 120
    max_header_bytes: int = 16384


@dataclasses.dataclass
class WebAdminConfig:
    """Web console write access (`/__admin/*`), added in 1.2.0.

    1.3.0 removed the intermediate "pending action" ticket: the TOTP check now
    happens *before* the form.  The old ``web_admin.pending_ttl_seconds`` key is
    still accepted (and ignored) so existing config files keep loading.
    """

    enabled: bool = True
    step_up_ttl_seconds: int = STEP_UP_TTL_DEFAULT_SECONDS
    allow_delete: bool = True


@dataclasses.dataclass
class Target:
    name: str
    port: int
    scheme: str = "http"
    host: str = "127.0.0.1"
    path_mode: bool = True
    rewrite_html: bool = True
    preserve_host: bool = False
    notes: str = ""
    tls_insecure_skip_verify: bool = False

    @property
    def netloc(self) -> str:
        return netloc_for(self.host, self.port)

    @property
    def upstream_origin(self) -> str:
        return f"{self.scheme}://{self.netloc}"


@dataclasses.dataclass
class WebTargetAction:
    """A target add/delete that a step-up credential authorises.

    Only the fields the web form exposes are kept; everything else uses the
    ``Target`` defaults, exactly like ``meowgate targets add``.
    """

    action: str  # "add" | "delete"
    name: str
    port: int = 0
    host: str = "127.0.0.1"
    scheme: str = "http"
    path_mode: bool = True
    preserve_host: bool = False
    notes: str = ""

    @property
    def label(self) -> str:
        return "添加面板" if self.action == "add" else "删除面板"


@dataclasses.dataclass
class Config:
    listen: str = "127.0.0.1:8099"
    public_url: str = ""
    base_domain: str = ""
    cookie_domain: str = ""
    cookie_name: str = "meowgate_session"
    session_ttl_hours: int = 12
    secure_cookie: bool = True
    pid_file: str = DEFAULT_PID_FILE
    trusted_proxies: list[str] = dataclasses.field(
        default_factory=lambda: ["127.0.0.1/32", "::1/128"]
    )
    sliding_renewal: bool = False
    session_secret: str = ""
    auth: AuthConfig = dataclasses.field(default_factory=AuthConfig)
    security: SecurityConfig = dataclasses.field(default_factory=SecurityConfig)
    web_admin: WebAdminConfig = dataclasses.field(default_factory=WebAdminConfig)
    targets: list[Target] = dataclasses.field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Any) -> "Config":
        data = _expect_dict(data, "配置文件")
        allowed = {
            "listen",
            "public_url",
            "base_domain",
            "cookie_domain",
            "cookie_name",
            "session_ttl_hours",
            "secure_cookie",
            "pid_file",
            "trusted_proxies",
            "sliding_renewal",
            "session_secret",
            "auth",
            "security",
            "web_admin",
            "targets",
        }
        _reject_unknown_fields(data, allowed, "配置")
        cfg = cls()
        if "listen" in data:
            cfg.listen = _as_str(data["listen"], "listen", allow_empty=False)
        if "public_url" in data:
            cfg.public_url = _as_str(data["public_url"], "public_url", allow_empty=False)
        if "base_domain" in data:
            cfg.base_domain = _as_str(data["base_domain"], "base_domain", allow_empty=False)
        if "cookie_domain" in data:
            cfg.cookie_domain = _as_str(data["cookie_domain"], "cookie_domain")
        if "cookie_name" in data:
            cfg.cookie_name = _as_str(data["cookie_name"], "cookie_name", allow_empty=False)
        if "session_ttl_hours" in data:
            cfg.session_ttl_hours = _as_int(
                data["session_ttl_hours"], "session_ttl_hours", 1, 24 * 30
            )
        if "secure_cookie" in data:
            cfg.secure_cookie = _as_bool(data["secure_cookie"], "secure_cookie")
        if "pid_file" in data:
            cfg.pid_file = _as_str(data["pid_file"], "pid_file", allow_empty=False)
        if "trusted_proxies" in data:
            cfg.trusted_proxies = _as_str_list(data["trusted_proxies"], "trusted_proxies")
        else:
            cfg.trusted_proxies = ["127.0.0.1/32", "::1/128"]
        if "sliding_renewal" in data:
            cfg.sliding_renewal = _as_bool(data["sliding_renewal"], "sliding_renewal")
        if "session_secret" in data:
            cfg.session_secret = _as_str(data["session_secret"], "session_secret")

        if "auth" in data:
            auth_data = _expect_dict(data["auth"], "auth")
            _reject_unknown_fields(
                auth_data,
                {
                    "username",
                    "password_hash",
                    "totp_secret",
                    "totp_issuer",
                    "totp_account",
                    "two_step_login",
                    "pending_ttl_seconds",
                },
                "auth",
            )
            cfg.auth = AuthConfig(
                username=_as_str(auth_data.get("username", "admin"), "auth.username", allow_empty=False),
                password_hash=_as_str(auth_data.get("password_hash", ""), "auth.password_hash"),
                totp_secret=_as_str(auth_data.get("totp_secret", ""), "auth.totp_secret"),
                totp_issuer=_as_str(auth_data.get("totp_issuer", "meowgate"), "auth.totp_issuer", allow_empty=False),
                totp_account=_as_str(auth_data.get("totp_account", "admin"), "auth.totp_account", allow_empty=False),
                two_step_login=_as_bool(
                    auth_data.get("two_step_login", True), "auth.two_step_login"
                ),
                pending_ttl_seconds=_as_int(
                    auth_data.get("pending_ttl_seconds", PENDING_TTL_DEFAULT_SECONDS),
                    "auth.pending_ttl_seconds",
                    PENDING_TTL_MIN_SECONDS,
                    PENDING_TTL_MAX_SECONDS,
                ),
            )

        if "security" in data:
            sec = _expect_dict(data["security"], "security")
            sec_allowed = {
                "max_failures",
                "lockout_seconds",
                "fail_window_seconds",
                "bind_session_ip",
                "totp_replay_protection",
                "max_body_bytes",
                "allow_non_loopback_targets",
                "read_header_timeout_seconds",
                "idle_timeout_seconds",
                "max_header_bytes",
            }
            _reject_unknown_fields(sec, sec_allowed, "security")
            cfg.security = SecurityConfig()
            if "max_failures" in sec:
                cfg.security.max_failures = _as_int(sec["max_failures"], "security.max_failures", 1, 1000)
            if "lockout_seconds" in sec:
                cfg.security.lockout_seconds = _as_int(
                    sec["lockout_seconds"], "security.lockout_seconds", 1, 86400 * 30
                )
            if "fail_window_seconds" in sec:
                cfg.security.fail_window_seconds = _as_int(
                    sec["fail_window_seconds"], "security.fail_window_seconds", 1, 86400 * 30
                )
            if "bind_session_ip" in sec:
                cfg.security.bind_session_ip = _as_bool(
                    sec["bind_session_ip"], "security.bind_session_ip"
                )
            if "totp_replay_protection" in sec:
                cfg.security.totp_replay_protection = _as_bool(
                    sec["totp_replay_protection"], "security.totp_replay_protection"
                )
            if "max_body_bytes" in sec:
                cfg.security.max_body_bytes = _as_int(
                    sec["max_body_bytes"], "security.max_body_bytes", 0, 10 * 1024**3
                )
            if "allow_non_loopback_targets" in sec:
                cfg.security.allow_non_loopback_targets = _as_bool(
                    sec["allow_non_loopback_targets"],
                    "security.allow_non_loopback_targets",
                )
            if "read_header_timeout_seconds" in sec:
                cfg.security.read_header_timeout_seconds = _as_int(
                    sec["read_header_timeout_seconds"],
                    "security.read_header_timeout_seconds",
                    1,
                    3600,
                )
            if "idle_timeout_seconds" in sec:
                cfg.security.idle_timeout_seconds = _as_int(
                    sec["idle_timeout_seconds"], "security.idle_timeout_seconds", 1, 86400
                )
            if "max_header_bytes" in sec:
                cfg.security.max_header_bytes = _as_int(
                    sec["max_header_bytes"], "security.max_header_bytes", 1024, 1024 * 1024
                )

        if "web_admin" in data:
            web = _expect_dict(data["web_admin"], "web_admin")
            _reject_unknown_fields(
                web,
                {
                    "enabled",
                    "step_up_ttl_seconds",
                    # Removed in 1.3.0 (the TOTP step now runs before the form);
                    # still accepted so 1.2 config files keep loading.
                    "pending_ttl_seconds",
                    "allow_delete",
                },
                "web_admin",
            )
            cfg.web_admin = WebAdminConfig(
                enabled=_as_bool(web.get("enabled", True), "web_admin.enabled"),
                step_up_ttl_seconds=_as_int(
                    web.get("step_up_ttl_seconds", STEP_UP_TTL_DEFAULT_SECONDS),
                    "web_admin.step_up_ttl_seconds",
                    STEP_UP_TTL_MIN_SECONDS,
                    STEP_UP_TTL_MAX_SECONDS,
                ),
                allow_delete=_as_bool(web.get("allow_delete", True), "web_admin.allow_delete"),
            )

        if "targets" in data:
            targets_data = data["targets"]
            if not isinstance(targets_data, list):
                raise ConfigError("targets 必须是数组")
            for index, item in enumerate(targets_data):
                item = _expect_dict(item, f"targets[{index}]")
                _reject_unknown_fields(
                    item,
                    {
                        "name",
                        "port",
                        "scheme",
                        "host",
                        "path_mode",
                        "rewrite_html",
                        "preserve_host",
                        "notes",
                        "tls_insecure_skip_verify",
                    },
                    f"targets[{index}]",
                )
                if "name" not in item:
                    raise ConfigError(f"targets[{index}].name 不能为空")
                if "port" not in item:
                    raise ConfigError(f"targets[{index}].port 不能为空")
                cfg.targets.append(
                    Target(
                        name=_as_str(item["name"], f"targets[{index}].name", allow_empty=False),
                        port=_as_int(item["port"], f"targets[{index}].port", 1, 65535),
                        scheme=_as_str(item.get("scheme", "http"), f"targets[{index}].scheme", allow_empty=False).lower(),
                        host=_as_str(item.get("host", "127.0.0.1"), f"targets[{index}].host", allow_empty=False),
                        path_mode=_as_bool(item.get("path_mode", True), f"targets[{index}].path_mode"),
                        rewrite_html=_as_bool(item.get("rewrite_html", True), f"targets[{index}].rewrite_html"),
                        preserve_host=_as_bool(item.get("preserve_host", False), f"targets[{index}].preserve_host"),
                        notes=_as_str(item.get("notes", ""), f"targets[{index}].notes"),
                        tls_insecure_skip_verify=_as_bool(
                            item.get("tls_insecure_skip_verify", False),
                            f"targets[{index}].tls_insecure_skip_verify",
                        ),
                    )
                )
        return cfg

    def to_dict(self) -> dict:
        return {
            "listen": self.listen,
            "public_url": self.public_url,
            "base_domain": self.base_domain,
            "cookie_domain": self.cookie_domain,
            "cookie_name": self.cookie_name,
            "session_ttl_hours": self.session_ttl_hours,
            "secure_cookie": self.secure_cookie,
            "pid_file": self.pid_file,
            "trusted_proxies": list(self.trusted_proxies),
            "sliding_renewal": self.sliding_renewal,
            "session_secret": self.session_secret,
            "auth": {
                "username": self.auth.username,
                "password_hash": self.auth.password_hash,
                "totp_secret": self.auth.totp_secret,
                "totp_issuer": self.auth.totp_issuer,
                "totp_account": self.auth.totp_account,
                "two_step_login": self.auth.two_step_login,
                "pending_ttl_seconds": self.auth.pending_ttl_seconds,
            },
            "security": {
                "max_failures": self.security.max_failures,
                "lockout_seconds": self.security.lockout_seconds,
                "fail_window_seconds": self.security.fail_window_seconds,
                "bind_session_ip": self.security.bind_session_ip,
                "totp_replay_protection": self.security.totp_replay_protection,
                "max_body_bytes": self.security.max_body_bytes,
                "allow_non_loopback_targets": self.security.allow_non_loopback_targets,
                "read_header_timeout_seconds": self.security.read_header_timeout_seconds,
                "idle_timeout_seconds": self.security.idle_timeout_seconds,
                "max_header_bytes": self.security.max_header_bytes,
            },
            "web_admin": {
                "enabled": self.web_admin.enabled,
                "step_up_ttl_seconds": self.web_admin.step_up_ttl_seconds,
                "allow_delete": self.web_admin.allow_delete,
            },
            "targets": [
                {
                    "name": target.name,
                    "port": target.port,
                    "scheme": target.scheme,
                    "host": target.host,
                    "path_mode": target.path_mode,
                    "rewrite_html": target.rewrite_html,
                    "preserve_host": target.preserve_host,
                    "notes": target.notes,
                    "tls_insecure_skip_verify": target.tls_insecure_skip_verify,
                }
                for target in self.targets
            ],
        }


def parse_listen_address(value: str) -> tuple[str, int]:
    value = value.strip()
    if not value:
        raise ConfigError("listen 不能为空")
    if value.startswith("["):
        match = re.match(r"^\[([^\]]+)\]:(\d{1,5})$", value)
        if not match:
            raise ConfigError("listen 的 IPv6 地址应写成 [::1]:8099")
        host, port_text = match.group(1), match.group(2)
    else:
        if value.count(":") != 1:
            raise ConfigError("listen 必须是 host:port（IPv6 请用 [::1]:8099）")
        host, port_text = value.rsplit(":", 1)
    if not host:
        host = "0.0.0.0"
    if not re.match(r"^\d{1,5}$", port_text):
        raise ConfigError("listen 端口必须是 1..65535 的整数")
    port = int(port_text)
    if not 1 <= port <= 65535:
        raise ConfigError("listen 端口必须在 1..65535 之间")
    return host, port


def validate_target_name(name: str, *, label: str = "target") -> str:
    """Validate a target name.  Also used by the `targets` CLI so both paths agree."""
    # Config validation keeps the exact path (`targets[0].name`) so users can
    # find the offending entry; CLI/form callers get a plain sentence instead
    # of the old "--name.name ..." concatenation.
    where = f"目标名字（{label}）" if label.startswith("targets[") else "目标名字"
    if not isinstance(name, str) or not _TARGET_NAME_RE.match(name):
        raise ConfigError(
            f"{where}只能是小写字母、数字和连字符，且以字母/数字开头（最多 63 字符）"
        )
    if name.startswith("__"):
        raise ConfigError(f"{where}不能以 __ 开头（保留前缀）")
    if name.isdigit():
        raise ConfigError(f"{where}不能是纯数字（会与按端口路由冲突）")
    if name in RESERVED_TARGET_NAMES:
        raise ConfigError(f"{where}使用了保留名称: {name}")
    return name


def validate_target_port(port: Any, *, label: str = "target") -> int:
    if not _is_int(port) or not 1 <= port <= 65535:
        raise ConfigError(f"{label}.port 必须是 1..65535 的整数（当前 {port!r}）")
    return int(port)


def validate_config(cfg: Config) -> list[str]:
    warnings: list[str] = []
    parse_listen_address(cfg.listen)

    if not cfg.public_url:
        raise ConfigError("public_url 不能为空（例如 https://gw.example.com）")
    parsed_public = urllib.parse.urlsplit(cfg.public_url)
    if parsed_public.scheme.lower() not in ("http", "https") or not parsed_public.hostname:
        raise ConfigError("public_url 必须是 http:// 或 https:// 开头的绝对 URL")
    if parsed_public.username or parsed_public.password or parsed_public.query or parsed_public.fragment:
        raise ConfigError("public_url 不能包含用户名、密码、查询参数或锚点")
    if parsed_public.path not in ("", "/"):
        raise ConfigError("public_url 目前只支持站点根路径（不要带 /subpath）")
    try:
        public_port = parsed_public.port
    except ValueError as exc:
        raise ConfigError("public_url 端口非法") from exc
    cfg.public_url = cfg.public_url.rstrip("/")

    if not cfg.base_domain:
        raise ConfigError("base_domain 不能为空（例如 gw.example.com）")
    cfg.base_domain = validate_domain_or_ip(cfg.base_domain, "base_domain")
    if (parsed_public.hostname or "").lower().rstrip(".") != cfg.base_domain:
        raise ConfigError(
            f"public_url 的主机名 ({(parsed_public.hostname or '').lower()}) "
            f"必须等于 base_domain ({cfg.base_domain})"
        )

    if not _COOKIE_NAME_RE.match(cfg.cookie_name):
        raise ConfigError("cookie_name 含非法字符")
    if cfg.cookie_name == CSRF_COOKIE_NAME:
        raise ConfigError("cookie_name 不能与内置的 CSRF cookie 名相同")
    if cfg.cookie_name == PENDING_COOKIE_NAME:
        raise ConfigError("cookie_name 不能与内置的待验证 cookie 名相同")
    if cfg.cookie_name in (STEPUP_COOKIE_NAME,):
        raise ConfigError("cookie_name 不能与内置的 web_admin cookie 名相同")

    if not isinstance(cfg.pid_file, str) or not cfg.pid_file.strip():
        raise ConfigError("pid_file 不能为空（例如 /run/meowgate.pid）")
    if any(c in cfg.pid_file for c in "\r\n\t"):
        raise ConfigError("pid_file 含非法字符")
    cfg.pid_file = cfg.pid_file.strip()

    if cfg.cookie_domain:
        domain = cfg.cookie_domain.strip().lower().lstrip(".").rstrip(".")
        if not domain:
            raise ConfigError("cookie_domain 不能只包含点")
        if not (
            cfg.base_domain == domain
            or cfg.base_domain.endswith("." + domain)
            or domain == cfg.base_domain
        ):
            raise ConfigError("cookie_domain 必须是 base_domain 本身或其父域")
        cfg.cookie_domain = "." + domain
        if domain == "localhost" or _is_ip_literal(domain):
            warnings.append("cookie_domain 对 localhost/IP 通常无效；本地测试建议留空")
    else:
        warnings.append("cookie_domain 为空：登录 cookie 只在当前主机有效，子域名无法共享登录")
    if not cfg.secure_cookie:
        warnings.append("secure_cookie=false：仅适合本地 HTTP 测试，生产环境必须启用 HTTPS 和 Secure cookie")
    if cfg.session_ttl_hours > 7 * 24:
        warnings.append("session_ttl_hours 超过 7 天，建议缩短")

    username = cfg.auth.username
    if not _USERNAME_RE.match(username):
        raise ConfigError("auth.username 不能为空、不能含空白或冒号，最多 64 字符")
    try:
        iterations, _, _ = parse_password_hash(cfg.auth.password_hash)
    except ValueError as exc:
        raise ConfigError(f"auth.password_hash 格式错误: {exc}") from exc
    if iterations != PBKDF2_ITERATIONS:
        warnings.append(
            f"auth.password_hash 使用了 {iterations} 次迭代（内置默认 {PBKDF2_ITERATIONS}）；"
            "仍可校验，但建议用 passwd 重新生成"
        )
    try:
        secret_bytes = decode_totp_secret(cfg.auth.totp_secret)
    except ValueError as exc:
        raise ConfigError(f"auth.totp_secret 无效: {exc}") from exc
    if len(secret_bytes) < 20:
        warnings.append("TOTP secret 小于 160 bit，建议用 totp --regenerate 重新生成")
    if not cfg.auth.totp_issuer.strip():
        raise ConfigError("auth.totp_issuer 不能为空")
    if not cfg.auth.totp_account.strip():
        raise ConfigError("auth.totp_account 不能为空")
    if not isinstance(cfg.auth.two_step_login, bool):
        raise ConfigError("auth.two_step_login 必须是 true 或 false")
    if not _is_int(cfg.auth.pending_ttl_seconds) or not (
        PENDING_TTL_MIN_SECONDS <= cfg.auth.pending_ttl_seconds <= PENDING_TTL_MAX_SECONDS
    ):
        raise ConfigError(
            f"auth.pending_ttl_seconds 必须在 {PENDING_TTL_MIN_SECONDS}.."
            f"{PENDING_TTL_MAX_SECONDS} 之间（当前 {cfg.auth.pending_ttl_seconds!r}）"
        )
    if not cfg.auth.two_step_login:
        warnings.append(
            "auth.two_step_login=false：回退到一步式登录（密码和动态验证码同表单提交）"
        )

    if cfg.session_secret:
        try:
            raw_secret = b64url_decode(cfg.session_secret)
        except (ValueError, binascii.Error) as exc:
            raise ConfigError("session_secret 不是合法的 base64url") from exc
        if len(raw_secret) < 16:
            raise ConfigError("session_secret 至少需要 16 字节随机数据")
    else:
        warnings.append(
            "未配置 session_secret：会从 TOTP secret + password_hash 派生；"
            "修改密码后所有会话会失效，建议 init 生成"
        )

    cfg.trusted_proxies = [item.strip() for item in cfg.trusted_proxies if item.strip()]
    for cidr in cfg.trusted_proxies:
        try:
            ipaddress.ip_network(cidr, strict=False)
        except ValueError as exc:
            raise ConfigError(f"trusted_proxies 中的 CIDR 非法: {cidr}") from exc

    sec = cfg.security
    if sec.bind_session_ip and not cfg.trusted_proxies:
        warnings.append("启用了 bind_session_ip 但没有 trusted_proxies：若前面有 nginx，所有用户会被当成同一 IP")

    web = cfg.web_admin
    if not isinstance(web.enabled, bool):
        raise ConfigError("web_admin.enabled 必须是 true 或 false")
    if not isinstance(web.allow_delete, bool):
        raise ConfigError("web_admin.allow_delete 必须是 true 或 false")
    if not _is_int(web.step_up_ttl_seconds) or not (
        STEP_UP_TTL_MIN_SECONDS <= web.step_up_ttl_seconds <= STEP_UP_TTL_MAX_SECONDS
    ):
        raise ConfigError(
            f"web_admin.step_up_ttl_seconds 必须在 {STEP_UP_TTL_MIN_SECONDS}.."
            f"{STEP_UP_TTL_MAX_SECONDS} 之间（当前 {web.step_up_ttl_seconds!r}）"
        )
    if not web.enabled:
        warnings.append("web_admin.enabled=false：/__admin/* 全部返回 404，网页端不能增删面板")

    names: set[str] = set()
    ports: set[int] = set()
    for index, target in enumerate(cfg.targets):
        prefix = f"targets[{index}]"
        validate_target_name(target.name, label=prefix)
        validate_target_port(target.port, label=prefix)
        if target.name in names:
            raise ConfigError(f"target 重名: {target.name}")
        names.add(target.name)
        if target.port in ports:
            raise ConfigError(
                f"target 端口重复: {target.port}（按端口路由会产生歧义；"
                "每个 target 需要唯一的本地端口）"
            )
        ports.add(target.port)
        if target.scheme not in ("http", "https"):
            raise ConfigError(f"{prefix}.scheme 只允许 http 或 https")
        target.host = validate_host_value(target.host, f"{prefix}.host")
        if not is_loopback_host(target.host) and not sec.allow_non_loopback_targets:
            raise ConfigError(
                f"{prefix} ({target.name}) 指向非 loopback 地址 {target.host}；"
                "如确有必要，请设置 security.allow_non_loopback_targets=true"
            )
        if target.rewrite_html and not target.path_mode:
            warnings.append(f"target {target.name}: rewrite_html=true 但 path_mode=false，重写不会生效")
        if target.tls_insecure_skip_verify and target.scheme != "https":
            warnings.append(f"target {target.name}: tls_insecure_skip_verify 仅对 https 有意义")
        if not is_loopback_host(target.host):
            warnings.append(
                f"target {target.name} 使用非 loopback 上游 {target.host}，请确认这是有意为之"
            )

    if not cfg.targets:
        warnings.append("尚未配置任何 targets；登录后首页会是空列表")
    return warnings


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def load_config(path: str) -> tuple[Config, list[str]]:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except FileNotFoundError as exc:
        raise ConfigError(f"找不到配置文件: {path}（可先运行 meowgate init）") from exc
    except OSError as exc:
        raise ConfigError(f"无法读取配置文件 {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ConfigError(
            f"配置文件不是合法 JSON: {path}:{exc.lineno}:{exc.colno}: {exc.msg}"
        ) from exc
    cfg = Config.from_dict(data)
    warnings = validate_config(cfg)
    try:
        st = os.stat(path)
        if os.name == "posix" and (st.st_mode & 0o077):
            warnings.append(f"配置文件 {path} 权限为 {oct(st.st_mode & 0o777)}，建议 chmod 600")
    except OSError:
        pass
    return cfg, warnings


def parse_trusted_networks(items: list[str]) -> list[ipaddress._BaseNetwork]:
    result = []
    for item in items:
        try:
            result.append(ipaddress.ip_network(item, strict=False))
        except ValueError as exc:
            raise ConfigError(f"trusted_proxies 中的 CIDR 非法: {item}") from exc
    return result


def derive_session_secret(cfg: Config) -> bytes:
    if cfg.session_secret:
        return b64url_decode(cfg.session_secret)
    material = (
        b"meowgate-session-v1\x00"
        + cfg.auth.totp_secret.encode("utf-8")
        + b"\x00"
        + cfg.auth.password_hash.encode("utf-8")
    )
    return hashlib.sha256(material).digest()


# ---------------------------------------------------------------------------
# Sessions, CSRF and brute-force protection
# ---------------------------------------------------------------------------


class SessionManager:
    def __init__(
        self,
        secret: bytes,
        *,
        ttl_seconds: int,
        username: str,
        bind_ip: bool,
        clock: Callable[[], float] = time.time,
    ):
        self.key = hmac.new(secret, b"meowgate-session-signing", hashlib.sha256).digest()
        self.ttl = ttl_seconds
        self.username = username
        self.bind_ip = bind_ip
        self.clock = clock

    def _sign(self, payload: bytes) -> str:
        return b64url_encode(hmac.new(self.key, payload, hashlib.sha256).digest())

    def issue(
        self,
        *,
        ip: Optional[str] = None,
        session_id: Optional[str] = None,
    ) -> tuple[str, dict]:
        now = int(self.clock())
        payload = {
            "v": 1,
            "u": self.username,
            "sid": session_id or b64url_encode(secrets.token_bytes(18)),
            "iat": now,
            "exp": now + self.ttl,
        }
        if self.bind_ip and ip:
            payload["ip"] = ip
        raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        return b64url_encode(raw) + "." + self._sign(raw), payload

    def verify(self, token: str, *, ip: Optional[str] = None) -> Optional[dict]:
        try:
            if not token or token.count(".") != 1:
                return None
            raw_text, sig = token.split(".", 1)
            raw = b64url_decode(raw_text)
            expected = self._sign(raw)
            if not hmac.compare_digest(expected, sig):
                return None
            payload = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError, binascii.Error):
            return None
        if not isinstance(payload, dict):
            return None
        if payload.get("v") != 1 or payload.get("u") != self.username:
            return None
        try:
            iat = int(payload["iat"])
            exp = int(payload["exp"])
            sid = str(payload["sid"])
        except (KeyError, TypeError, ValueError):
            return None
        now = self.clock()
        if now >= exp or iat > now + 300 or exp <= iat or not sid:
            return None
        if self.bind_ip and payload.get("ip") != ip:
            return None
        return payload

    def remaining(self, payload: dict) -> float:
        return float(payload.get("exp", 0)) - self.clock()

    def needs_renewal(self, payload: dict) -> bool:
        return self.remaining(payload) < max(60, self.ttl // 2)


class CSRFManager:
    def __init__(
        self,
        secret: bytes,
        *,
        ttl_seconds: int = CSRF_TTL_SECONDS,
        clock: Callable[[], float] = time.time,
    ):
        self.key = hmac.new(secret, b"meowgate-csrf-signing", hashlib.sha256).digest()
        self.ttl = ttl_seconds
        self.clock = clock
        self._used: OrderedDict[str, float] = OrderedDict()
        self._lock = threading.Lock()

    def _signature(self, nonce: str, timestamp: int) -> str:
        message = f"{nonce}.{timestamp}".encode("utf-8")
        return b64url_encode(hmac.new(self.key, message, hashlib.sha256).digest())

    def issue(self) -> str:
        nonce = secrets.token_urlsafe(24)
        timestamp = int(self.clock())
        return f"{nonce}.{timestamp}.{self._signature(nonce, timestamp)}"

    def validate(self, cookie_token: str, form_token: str, *, consume: bool = True) -> bool:
        if not cookie_token or not form_token:
            return False
        if not hmac.compare_digest(cookie_token.encode("utf-8"), form_token.encode("utf-8")):
            return False
        try:
            nonce, timestamp_text, signature = cookie_token.split(".", 2)
            timestamp = int(timestamp_text)
        except (ValueError, AttributeError):
            return False
        if not nonce or len(nonce) > 128 or not 0 <= timestamp <= 2**53:
            return False
        expected = self._signature(nonce, timestamp)
        if not hmac.compare_digest(expected, signature):
            return False
        now = self.clock()
        if timestamp > now + 300 or now - timestamp > self.ttl:
            return False
        with self._lock:
            if consume:
                if nonce in self._used:
                    return False
                self._used[nonce] = now
                while len(self._used) > FAILURE_TABLE_LIMIT:
                    self._used.popitem(last=False)
            return True


class PendingLoginManager:
    """Short-lived, single-use credential bridging the password and TOTP steps.

    Signed with a dedicated HMAC key (never the session key) so a pending token
    is useless when copied into the session cookie.  Nonces are also tracked
    server side: they are single use, revocable, and expire with the token.
    """

    def __init__(
        self,
        secret: bytes,
        *,
        ttl_seconds: int,
        username: str,
        bind_ip: bool = False,
        clock: Callable[[], float] = time.time,
        max_entries: int = FAILURE_TABLE_LIMIT,
    ):
        self.key = hmac.new(secret, b"meowgate-pending-login", hashlib.sha256).digest()
        self.ttl = max(1, int(ttl_seconds))
        self.username = username
        self.bind_ip = bind_ip
        self.clock = clock
        self.max_entries = max_entries
        self._outstanding: OrderedDict[str, float] = OrderedDict()
        self._lock = threading.Lock()

    def _sign(self, raw: bytes) -> str:
        return b64url_encode(hmac.new(self.key, raw, hashlib.sha256).digest())

    def _encode(self, payload: dict) -> str:
        raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        return b64url_encode(raw) + "." + self._sign(raw)

    def _decode(self, token: str) -> Optional[dict]:
        try:
            if not token or token.count(".") != 1:
                return None
            raw_text, signature = token.split(".", 1)
            raw = b64url_decode(raw_text)
            if not hmac.compare_digest(self._sign(raw), signature):
                return None
            payload = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError, binascii.Error):
            return None
        if not isinstance(payload, dict):
            return None
        if payload.get("v") != 1 or payload.get("purpose") != "pending":
            return None
        if payload.get("u") != self.username:
            return None
        try:
            issued = int(payload["iat"])
            expires = int(payload["exp"])
        except (KeyError, TypeError, ValueError):
            return None
        nonce = payload.get("nonce")
        if not isinstance(nonce, str) or not 1 <= len(nonce) <= 128:
            return None
        now = self.clock()
        if expires <= issued or now >= expires or issued > now + 300:
            return None
        return payload

    def _prune_locked(self, now: float) -> None:
        stale = [nonce for nonce, expires in self._outstanding.items() if expires <= now]
        for nonce in stale:
            self._outstanding.pop(nonce, None)

    def issue(self, *, ip: Optional[str] = None) -> tuple[str, dict]:
        now = int(self.clock())
        nonce = b64url_encode(secrets.token_bytes(18))
        payload = {
            "v": 1,
            "u": self.username,
            "nonce": nonce,
            "iat": now,
            "exp": now + self.ttl,
            "purpose": "pending",
        }
        if self.bind_ip and ip:
            payload["ip"] = ip
        with self._lock:
            self._prune_locked(now)
            self._outstanding[nonce] = now + self.ttl
            while len(self._outstanding) > self.max_entries:
                self._outstanding.popitem(last=False)
        return self._encode(payload), payload

    def verify(self, token: str, *, ip: Optional[str] = None) -> Optional[dict]:
        payload = self._decode(token)
        if payload is None:
            return None
        if self.bind_ip and payload.get("ip") != ip:
            return None
        now = self.clock()
        with self._lock:
            expiry = self._outstanding.get(payload["nonce"])
        if expiry is None or expiry <= now:
            return None
        return payload

    def claim(self, payload: dict) -> bool:
        """Atomically take the nonce.  False means it was already used."""
        now = self.clock()
        with self._lock:
            expiry = self._outstanding.pop(str(payload.get("nonce", "")), None)
        return expiry is not None and expiry > now

    def release(self, payload: dict) -> None:
        """Hand the nonce back after a failed TOTP attempt (still valid)."""
        nonce = str(payload.get("nonce", ""))
        try:
            expiry = float(payload.get("exp", 0))
        except (TypeError, ValueError):
            return
        if not nonce or expiry <= self.clock():
            return
        with self._lock:
            self._outstanding.setdefault(nonce, expiry)

    def revoke(self, token: str) -> None:
        payload = self._decode(token)
        if payload is None:
            return
        with self._lock:
            self._outstanding.pop(payload["nonce"], None)


class OneTimeTokenManager:
    """A signed, session-bound, single-use token with a server-side registry.

    In 1.3.0 this backs the *step-up credential* minted after the TOTP check on
    ``/__admin/verify``.  It is scoped to ``targets:write`` and consumed by
    exactly one successful target write (not by a failed validation).

    The token is signed with its own HMAC key (derived from the session secret
    but never the session key itself), carries the username, session id, a
    random nonce and an expiry, and is registered server side so it is truly
    one-shot: a copied token is useless after the original use, after expiry,
    or in another session.
    """

    def __init__(
        self,
        secret: bytes,
        *,
        purpose: str,
        username: str,
        ttl_seconds: int,
        bind_ip: bool = False,
        clock: Callable[[], float] = time.time,
        max_entries: int = FAILURE_TABLE_LIMIT,
    ):
        self.purpose = purpose
        self.key = hmac.new(secret, b"meowgate-onetime\x00" + purpose.encode("utf-8"), hashlib.sha256).digest()
        self.username = username
        self.ttl = max(1, int(ttl_seconds))
        self.bind_ip = bind_ip
        self.clock = clock
        self.max_entries = max_entries
        self._outstanding: OrderedDict[str, float] = OrderedDict()
        self._used: OrderedDict[str, float] = OrderedDict()
        self._lock = threading.Lock()

    def configure(
        self,
        *,
        username: Optional[str] = None,
        ttl_seconds: Optional[int] = None,
        bind_ip: Optional[bool] = None,
    ) -> None:
        """Apply a reloaded config without losing the outstanding/used tables."""
        with self._lock:
            if username is not None:
                self.username = username
            if ttl_seconds is not None:
                self.ttl = max(1, int(ttl_seconds))
            if bind_ip is not None:
                self.bind_ip = bind_ip

    def _sign(self, raw: bytes) -> str:
        return b64url_encode(hmac.new(self.key, raw, hashlib.sha256).digest())

    def _encode(self, payload: dict) -> str:
        raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        return b64url_encode(raw) + "." + self._sign(raw)

    def _decode_claims(self, token: str) -> Optional[dict]:
        """Signature/identity checks only; expiry is checked by the caller."""
        try:
            if not token or token.count(".") != 1:
                return None
            raw_text, signature = token.split(".", 1)
            raw = b64url_decode(raw_text)
            if not hmac.compare_digest(self._sign(raw), signature):
                return None
            payload = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError, binascii.Error):
            return None
        if not isinstance(payload, dict):
            return None
        if payload.get("v") != 1 or payload.get("p") != self.purpose:
            return None
        if payload.get("u") != self.username:
            return None
        try:
            issued = int(payload["iat"])
            expires = int(payload["exp"])
        except (KeyError, TypeError, ValueError):
            return None
        nonce = payload.get("nonce")
        sid = payload.get("sid")
        if not isinstance(nonce, str) or not 1 <= len(nonce) <= 128:
            return None
        if not isinstance(sid, str) or not 1 <= len(sid) <= 128:
            return None
        if expires <= issued or issued > self.clock() + 300:
            return None
        data = payload.get("data")
        if data is not None and not isinstance(data, dict):
            return None
        return payload

    def _decode(self, token: str) -> Optional[dict]:
        payload = self._decode_claims(token)
        if payload is None:
            return None
        if self.clock() >= int(payload["exp"]):
            return None
        return payload

    def _prune_locked(self, now: float) -> None:
        for nonce in [n for n, exp in self._outstanding.items() if exp <= now]:
            self._outstanding.pop(nonce, None)

    def issue(
        self,
        *,
        session_id: str,
        data: Optional[dict] = None,
        extra: Optional[dict] = None,
        ip: Optional[str] = None,
    ) -> tuple[str, dict]:
        now = int(self.clock())
        nonce = b64url_encode(secrets.token_bytes(18))
        payload: dict = {
            "v": 1,
            "p": self.purpose,
            "u": self.username,
            "sid": session_id,
            "nonce": nonce,
            "iat": now,
            "exp": now + self.ttl,
        }
        if data is not None:
            payload["data"] = data
        if extra:
            payload.update(extra)
        if self.bind_ip and ip:
            payload["ip"] = ip
        with self._lock:
            self._prune_locked(now)
            self._outstanding[nonce] = now + self.ttl
            while len(self._outstanding) > self.max_entries:
                self._outstanding.popitem(last=False)
        return self._encode(payload), payload

    def inspect(
        self,
        token: str,
        *,
        session_id: Optional[str] = None,
        ip: Optional[str] = None,
    ) -> Optional[dict]:
        """Signature/expiry/session checks only (ignores the nonce registry)."""
        payload = self._decode(token)
        if payload is None:
            return None
        if session_id is not None and payload.get("sid") != session_id:
            return None
        if self.bind_ip and ip is not None and payload.get("ip") != ip:
            return None
        return payload

    def inspect_with_reason(
        self,
        token: str,
        *,
        session_id: Optional[str] = None,
        ip: Optional[str] = None,
    ) -> tuple[Optional[dict], str]:
        """Like :meth:`inspect`, but says *why* a token was refused.

        ``reason`` is one of ``ok``, ``invalid`` (bad signature/purpose/format),
        ``session`` (bound to another session), ``ip`` or ``expired``.  Callers
        use ``expired`` to send the user back to the TOTP page with a friendly
        message instead of a bare 403.
        """
        payload = self._decode_claims(token)
        if payload is None:
            return None, "invalid"
        if session_id is not None and payload.get("sid") != session_id:
            return None, "session"
        if self.bind_ip and ip is not None and payload.get("ip") != ip:
            return None, "ip"
        if self.clock() >= int(payload["exp"]):
            return None, "expired"
        return payload, "ok"

    def is_outstanding(self, payload: dict) -> bool:
        """Is this payload's nonce still registered and unspent?"""
        now = self.clock()
        with self._lock:
            expiry = self._outstanding.get(str(payload.get("nonce", "")))
        return expiry is not None and expiry > now

    def verify(
        self,
        token: str,
        *,
        session_id: Optional[str] = None,
        ip: Optional[str] = None,
    ) -> Optional[dict]:
        payload = self.inspect(token, session_id=session_id, ip=ip)
        if payload is None:
            return None
        now = self.clock()
        with self._lock:
            expiry = self._outstanding.get(payload["nonce"])
        if expiry is None or expiry <= now:
            return None
        return payload

    def claim(self, payload: dict) -> bool:
        """Atomically take the nonce.  False means already used or expired."""
        now = self.clock()
        nonce = str(payload.get("nonce", ""))
        with self._lock:
            expiry = self._outstanding.pop(nonce, None)
            if expiry is not None:
                self._used[nonce] = now
                while len(self._used) > self.max_entries:
                    self._used.popitem(last=False)
        return expiry is not None and expiry > now

    def release(self, payload: dict) -> None:
        """Hand the nonce back after a failed attempt (still inside the TTL)."""
        nonce = str(payload.get("nonce", ""))
        try:
            expiry = float(payload.get("exp", 0))
        except (TypeError, ValueError):
            return
        if not nonce or expiry <= self.clock():
            return
        with self._lock:
            self._outstanding.setdefault(nonce, expiry)
            self._used.pop(nonce, None)

    def revoke(self, token: str) -> None:
        payload = self._decode(token)
        if payload is None:
            return
        with self._lock:
            self._outstanding.pop(payload["nonce"], None)

    def was_used(self, payload: dict) -> bool:
        with self._lock:
            return str(payload.get("nonce", "")) in self._used


class WebAdminState:
    """Server-side state for the web console write path.

    The step-up table deliberately survives a config reload (``apply_config``):
    writing a target then hot-reloading the config must not resurrect a consumed
    step-up credential.
    """

    def __init__(
        self,
        secret: bytes,
        *,
        username: str,
        step_up_ttl_seconds: int,
        bind_ip: bool = False,
        clock: Callable[[], float] = time.time,
    ):
        self.key = hmac.new(secret, b"meowgate-web-admin-v1", hashlib.sha256).digest()
        self.clock = clock
        self.step_up = OneTimeTokenManager(
            self.key,
            purpose="step-up",
            username=username,
            ttl_seconds=step_up_ttl_seconds,
            bind_ip=bind_ip,
            clock=clock,
        )

    def reconfigure(
        self,
        *,
        username: str,
        step_up_ttl_seconds: int,
        bind_ip: bool,
    ) -> None:
        self.step_up.configure(username=username, ttl_seconds=step_up_ttl_seconds, bind_ip=bind_ip)

    def issue_step_up(self, session_id: str, *, ip: Optional[str] = None) -> tuple[str, dict]:
        return self.step_up.issue(
            session_id=session_id,
            extra={"scope": STEP_UP_SCOPE_TARGETS_WRITE},
            ip=ip,
        )

    def inspect_step_up(
        self,
        token: str,
        *,
        session_id: str,
        scope: str = STEP_UP_SCOPE_TARGETS_WRITE,
        ip: Optional[str] = None,
    ) -> tuple[Optional[dict], str]:
        """Check a step-up credential without spending it.

        Reasons: ``ok``, ``invalid``, ``session``, ``ip``, ``expired`` or
        ``scope``.  A credential that was already spent still passes these
        signature checks; callers must also ask :meth:`step_up_is_live`.
        """
        payload, reason = self.step_up.inspect_with_reason(
            token, session_id=session_id, ip=ip
        )
        if payload is None:
            return None, reason
        if payload.get("scope") != scope:
            return None, "scope"
        return payload, "ok"

    def step_up_is_live(self, payload: dict) -> bool:
        """True when the credential is signed, unexpired and not yet spent."""
        return self.step_up.is_outstanding(payload)

    def consume_step_up(
        self,
        token: str,
        *,
        session_id: str,
        scope: str = STEP_UP_SCOPE_TARGETS_WRITE,
        ip: Optional[str] = None,
    ) -> tuple[bool, str]:
        """Verify *and* consume a step-up credential in one atomic step."""
        payload, reason = self.inspect_step_up(
            token, session_id=session_id, scope=scope, ip=ip
        )
        if payload is None:
            return False, "step_up_invalid" if reason != "scope" else "step_up_scope"
        if not self.step_up.claim(payload):
            if self.step_up.was_used(payload):
                return False, "step_up_replayed"
            return False, "step_up_invalid"
        return True, "ok"


class FailureTracker:
    def __init__(
        self,
        *,
        max_failures: int,
        lockout_seconds: int,
        fail_window_seconds: int,
        clock: Callable[[], float] = time.time,
        max_entries: int = FAILURE_TABLE_LIMIT,
    ):
        self.max_failures = max_failures
        self.lockout_seconds = lockout_seconds
        self.fail_window_seconds = fail_window_seconds
        self.clock = clock
        self.max_entries = max_entries
        self._records: OrderedDict[str, dict] = OrderedDict()
        self._lock = threading.Lock()

    def check(self, ip: str) -> tuple[bool, int]:
        now = self.clock()
        with self._lock:
            record = self._records.get(ip)
            if not record:
                return True, 0
            self._records.move_to_end(ip)
            locked_until = float(record.get("locked_until", 0))
            if locked_until > now:
                return False, max(1, int(locked_until - now + 0.999))
            if locked_until:
                self._records.pop(ip, None)
        return True, 0

    def record_failure(self, ip: str) -> int:
        now = self.clock()
        with self._lock:
            record = self._records.get(ip)
            if record is None:
                record = {"failures": deque(), "locked_until": 0.0}
                self._records[ip] = record
            self._records.move_to_end(ip)
            failures: deque = record["failures"]
            cutoff = now - self.fail_window_seconds
            while failures and failures[0] < cutoff:
                failures.popleft()
            failures.append(now)
            retry_after = 0
            if len(failures) >= self.max_failures:
                record["locked_until"] = now + self.lockout_seconds
                retry_after = self.lockout_seconds
            while len(self._records) > self.max_entries:
                self._records.popitem(last=False)
            return retry_after

    def reset(self, ip: str) -> None:
        with self._lock:
            self._records.pop(ip, None)


class AuthManager:
    def __init__(
        self,
        cfg: Config,
        *,
        clock: Callable[[], float] = time.time,
        logger: Optional[logging.Logger] = None,
    ):
        self.cfg = cfg
        self.clock = clock
        self.logger = logger or logging.getLogger(AUDIT_LOGGER_NAME)
        self.totp = TotpVerifier(
            cfg.auth.totp_secret,
            replay_protection=cfg.security.totp_replay_protection,
            clock=clock,
        )
        self.failures = FailureTracker(
            max_failures=cfg.security.max_failures,
            lockout_seconds=cfg.security.lockout_seconds,
            fail_window_seconds=cfg.security.fail_window_seconds,
            clock=clock,
        )

    def locked(self, ip: str) -> tuple[bool, int]:
        allowed, retry = self.failures.check(ip)
        return (not allowed), retry

    def verify_totp(self, code: str) -> bool:
        return self.totp.verify(code)

    def verify_totp_detailed(self, code: str) -> tuple[bool, str]:
        """Like verify_totp but distinguishes a replayed code from a wrong one."""
        return self.totp.verify_with_reason(code)

    def check_password(self, username: str, password: str, ip: str) -> tuple[bool, str, int]:
        """Step 1 of the two-step flow: username + password only."""
        locked, retry = self.locked(ip)
        if locked:
            return False, "locked", retry
        # Always run the PBKDF2 comparison so a wrong username costs the same
        # as a wrong password.
        password_ok = verify_password(password, self.cfg.auth.password_hash)
        username_ok = constant_time_text_equal(username, self.cfg.auth.username)
        if not (password_ok and username_ok):
            self.failures.record_failure(ip)
            return False, "invalid_credentials", 0
        return True, "ok", 0

    def record_failure(self, ip: str) -> int:
        """Count a TOTP failure against the same per-IP lockout counter."""
        return self.failures.record_failure(ip)

    def reset_failures(self, ip: str) -> None:
        self.failures.reset(ip)

    def authenticate(self, username: str, password: str, code: str, ip: str) -> tuple[bool, str, int]:
        locked, retry = self.locked(ip)
        if locked:
            return False, "locked", retry
        password_ok = verify_password(password, self.cfg.auth.password_hash)
        username_ok = constant_time_text_equal(username, self.cfg.auth.username)
        if not (password_ok and username_ok):
            self.failures.record_failure(ip)
            return False, "invalid_credentials", 0
        if not self.totp.verify(code):
            self.failures.record_failure(ip)
            return False, "invalid_totp", 0
        self.failures.reset(ip)
        return True, "ok", 0


# ---------------------------------------------------------------------------
# HTML rewriting (best effort)
# ---------------------------------------------------------------------------

_ATTR_ROOT_RE = re.compile(
    r'(?is)\b(href|src|action)(\s*=\s*)(["\'])(/(?!/)[^"\']*?)\3'
)
_JS_BLOCK_RE = re.compile(r"(?is)<(script|style)\b[^>]*>.*?</\1\s*>")
_JS_STRING_ROOT_RE = re.compile(r"""(?s)(["'])(/(?!/)[^"'<>\r\n\\]*)\1""")
_CSS_URL_RE = re.compile(r"""(?is)(url\(\s*)(["']?)(/(?!/)[^)"'\s]+)\2(\s*\))""")
_REFRESH_URL_RE = re.compile(r"""(?is)(\burl\s*=\s*)(["']?)(/(?!/)[^"';\s]+)\2""")
_GATEWAY_RESERVED_PATHS = ("/__p", "/__auth", "/__healthz", "/__admin")


def _should_prefix_path(path: str) -> bool:
    if not path.startswith("/") or path.startswith("//"):
        return False
    if any(path == reserved or path.startswith(reserved + "/") for reserved in _GATEWAY_RESERVED_PATHS):
        return False
    return True


def _prefix_for_target(target_name: str) -> str:
    return "/__p/" + target_name


def rewrite_html(text: str, target_name: str) -> str:
    prefix = _prefix_for_target(target_name)

    def prefixed(path: str) -> str:
        if not _should_prefix_path(path):
            return path
        return prefix + path

    def attr_replace(match: re.Match) -> str:
        return f"{match.group(1)}{match.group(2)}{match.group(3)}{prefixed(match.group(4))}{match.group(3)}"

    text = _ATTR_ROOT_RE.sub(attr_replace, text)

    def rewrite_blocks(match: re.Match) -> str:
        block = match.group(0)

        def string_replace(inner: re.Match) -> str:
            return f"{inner.group(1)}{prefixed(inner.group(2))}{inner.group(1)}"

        return _JS_STRING_ROOT_RE.sub(string_replace, block)

    text = _JS_BLOCK_RE.sub(rewrite_blocks, text)

    def css_replace(match: re.Match) -> str:
        return (
            f"{match.group(1)}{match.group(2)}{prefixed(match.group(3))}"
            f"{match.group(2)}{match.group(4)}"
        )

    text = _CSS_URL_RE.sub(css_replace, text)
    return text


def _same_upstream_origin(url: str, target: Target) -> bool:
    try:
        parsed = urllib.parse.urlsplit(url)
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError:
        return False
    if parsed.scheme not in ("http", "https"):
        return False
    host = (parsed.hostname or "").lower().rstrip(".")
    upstream_host = target.host.lower().rstrip(".")
    if port != target.port:
        return False
    if host == upstream_host:
        return True
    if is_loopback_host(upstream_host) and host in ("127.0.0.1", "localhost", "::1"):
        return True
    return False


def rewrite_location_url(
    value: str,
    *,
    target: Target,
    path_mode: bool,
    external_scheme: str,
    external_host: str,
) -> str:
    value = value.strip()
    if not value:
        return value
    if value.startswith("//"):
        return value
    if value.startswith("/"):
        if path_mode and _should_prefix_path(value):
            return _prefix_for_target(target.name) + value
        return value
    try:
        parsed = urllib.parse.urlsplit(value)
    except ValueError:
        return value
    if not parsed.scheme or not parsed.netloc:
        return value
    if not _same_upstream_origin(value, target):
        return value
    if path_mode:
        path = parsed.path or "/"
        if _should_prefix_path(path):
            path = _prefix_for_target(target.name) + path
        return urllib.parse.urlunsplit(("", "", path, parsed.query, parsed.fragment))
    return urllib.parse.urlunsplit(
        (external_scheme, external_host, parsed.path or "/", parsed.query, parsed.fragment)
    )


def rewrite_refresh_header(value: str, target: Target) -> str:
    def repl(match: re.Match) -> str:
        path = match.group(3)
        if not _should_prefix_path(path):
            return match.group(0)
        return f"{match.group(1)}{match.group(2)}{_prefix_for_target(target.name)}{path}{match.group(2)}"

    return _REFRESH_URL_RE.sub(repl, value)


def rewrite_set_cookie_header(value: str, target: Target, *, path_mode: bool) -> str:
    try:
        jar = http.cookies.SimpleCookie()
        jar.load(value)
    except http.cookies.CookieError:
        return value
    if not jar:
        return value
    morsels = list(jar.values())
    if len(morsels) != 1:
        return value
    morsel = morsels[0]
    if path_mode:
        cookie_path = morsel["path"]
        if not cookie_path or cookie_path == "/":
            morsel["path"] = _prefix_for_target(target.name) + "/"
        elif cookie_path.startswith("/") and _should_prefix_path(cookie_path):
            morsel["path"] = _prefix_for_target(target.name) + cookie_path
    if morsel["domain"]:
        del morsel["domain"]
    return morsel.OutputString()


# ---------------------------------------------------------------------------
# Gateway application
# ---------------------------------------------------------------------------


class GatewayApp:
    def __init__(
        self,
        cfg: Config,
        *,
        clock: Callable[[], float] = time.time,
        logger: Optional[logging.Logger] = None,
        config_path: str = "",
        write_lock: Optional[threading.Lock] = None,
    ):
        self.clock = clock
        self.logger = logger or logging.getLogger(LOGGER_NAME)
        self.audit_logger = logging.getLogger(AUDIT_LOGGER_NAME)
        self._state_lock = threading.RLock()
        self._status_lock = threading.Lock()
        self._status_cache: dict[str, tuple[float, bool]] = {}
        # Where the running config lives; needed by the web console to write it.
        # reload_gateway_config() refreshes it when serve reloads.
        self.config_path = config_path or ""
        # Serialises concurrent web writes (CLI writes cannot be serialised, but
        # the candidate is always re-read + re-validated right before writing).
        # Re-entrant: the console executor holds it while it calls
        # write_web_target_action(), which takes it again.
        self._write_lock = write_lock or threading.RLock()
        self.apply_config(cfg)

    def apply_config(self, cfg: Config) -> None:
        """Build a complete new routing/auth snapshot, then swap it in atomically.

        Everything a request can touch is constructed before the assignments, so
        a request either sees the old snapshot or the new one.  In-flight
        requests keep working with whatever they already read.
        """
        secret = derive_session_secret(cfg)
        sessions = SessionManager(
            secret,
            ttl_seconds=cfg.session_ttl_hours * 3600,
            username=cfg.auth.username,
            bind_ip=cfg.security.bind_session_ip,
            clock=self.clock,
        )
        csrf = CSRFManager(secret, clock=self.clock)
        auth = AuthManager(cfg, clock=self.clock, logger=self.audit_logger)
        pending = PendingLoginManager(
            secret,
            ttl_seconds=cfg.auth.pending_ttl_seconds,
            username=cfg.auth.username,
            bind_ip=cfg.security.bind_session_ip,
            clock=self.clock,
        )
        # Keep the web-admin tables alive across a reload when the signing key is
        # unchanged: the write path reloads the config itself, and a consumed
        # step-up credential must stay consumed afterwards.
        web_key = hmac.new(secret, b"meowgate-web-admin-v1", hashlib.sha256).digest()
        existing = getattr(self, "web_admin", None)
        if existing is not None and hmac.compare_digest(existing.key, web_key):
            existing.reconfigure(
                username=cfg.auth.username,
                step_up_ttl_seconds=cfg.web_admin.step_up_ttl_seconds,
                bind_ip=cfg.security.bind_session_ip,
            )
            web_admin = existing
        else:
            web_admin = WebAdminState(
                secret,
                username=cfg.auth.username,
                step_up_ttl_seconds=cfg.web_admin.step_up_ttl_seconds,
                bind_ip=cfg.security.bind_session_ip,
                clock=self.clock,
            )
        trusted_networks = parse_trusted_networks(cfg.trusted_proxies)
        targets_by_name: dict[str, Target] = {t.name: t for t in cfg.targets}
        targets_by_port: dict[str, Target] = {str(t.port): t for t in cfg.targets}
        parsed_public = urllib.parse.urlsplit(cfg.public_url)
        try:
            public_port = parsed_public.port
        except ValueError:
            public_port = None
        with self._state_lock:
            self.cfg = cfg
            self.sessions = sessions
            self.csrf = csrf
            self.auth = auth
            self.pending = pending
            self.web_admin = web_admin
            self.trusted_networks = trusted_networks
            self.targets_by_name = targets_by_name
            self.targets_by_port = targets_by_port
            self.public_scheme = parsed_public.scheme
            self.public_host = cfg.base_domain
            self.public_port = public_port
            with self._status_lock:
                self._status_cache.clear()

    def target_for_subdomain(self, host: str) -> Optional[Target]:
        if host == self.cfg.base_domain:
            return None
        suffix = "." + self.cfg.base_domain
        if not host.endswith(suffix):
            return None
        label = host[: -len(suffix)]
        if not label or "." in label:
            return None
        return self.targets_by_name.get(label) or self.targets_by_port.get(label)

    def host_scheme(self, peer_trusted: bool, forwarded_proto: str) -> str:
        if peer_trusted and forwarded_proto.lower() in ("http", "https"):
            return forwarded_proto.lower()
        return self.public_scheme

    def peer_ip(self, handler: http.server.BaseHTTPRequestHandler) -> str:
        peer = handler.client_address[0].split("%", 1)[0]
        return normalize_ip(peer) or peer

    def is_trusted_peer(self, peer: str) -> bool:
        try:
            ip = ipaddress.ip_address(peer)
        except ValueError:
            return False
        return any(ip in network for network in self.trusted_networks)

    def client_ip(
        self,
        handler: http.server.BaseHTTPRequestHandler,
        *,
        peer_trusted: Optional[bool] = None,
    ) -> str:
        peer = self.peer_ip(handler)
        if peer_trusted is None:
            peer_trusted = self.is_trusted_peer(peer)
        if not peer_trusted:
            return peer
        raw = handler.headers.get("X-Forwarded-For", "") if handler.headers else ""
        if raw.strip():
            tokens = [token.strip() for token in raw.split(",")]
            parsed: list[str] = []
            for token in tokens:
                ip = normalize_ip(token)
                if ip is None:
                    parsed = []
                    break
                parsed.append(ip)
            if parsed:
                for ip in reversed(parsed):
                    if self.is_trusted_peer(ip):
                        continue
                    return ip
                return parsed[0]
        # nginx conventionally sets both, but accept X-Real-IP as a fallback
        # when only one forwarded header is configured.
        real_ip = handler.headers.get("X-Real-IP", "") if handler.headers else ""
        normalized = normalize_ip(real_ip)
        if normalized:
            return normalized
        return peer

    def external_host(self, original_host: str) -> str:
        if original_host:
            return original_host
        if self.public_port and self.public_port not in (80, 443):
            return netloc_for(self.public_host, self.public_port)
        return self.public_host

    def target_status(self, target: Target) -> bool:
        now = self.clock()
        with self._status_lock:
            cached = self._status_cache.get(target.name)
            if cached and now - cached[0] < 3.0:
                return cached[1]
        online = False
        sock = None
        try:
            sock = socket.create_connection((target.host, target.port), timeout=0.25)
            online = True
        except OSError:
            online = False
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
        with self._status_lock:
            self._status_cache[target.name] = (now, online)
            if len(self._status_cache) > 256:
                self._status_cache.pop(next(iter(self._status_cache)))
        return online

    def audit(self, event: str, ip: str, **fields: Any) -> None:
        parts = [f"event={event}", f"ip={ip}"]
        for key, value in fields.items():
            if value is None:
                continue
            text = str(value).replace("\n", "\\n").replace("\r", "\\r")
            if len(text) > 200:
                text = text[:200] + "...(truncated)"
            parts.append(f"{key}={text}")
        self.audit_logger.info(" ".join(parts))

    # -- web console write path --------------------------------------------

    def web_write_status(self) -> tuple[bool, str]:
        """Whether the console may offer add/delete (fresh check, cheap)."""
        return config_write_status(self.config_path)

    def execute_web_target_action(
        self,
        action: WebTargetAction,
        *,
        step_up_token: str,
        session_id: str,
        ip: Optional[str] = None,
    ) -> tuple[bool, str, str]:
        """Write the target change, then spend the step-up credential.

        Consumption happens *after* a successful write, under the same write
        lock that serialises concurrent console writes.  A failed validation or
        a write error therefore leaves the credential intact: the user stays on
        the form, fixes one field and submits again without re-entering a TOTP
        code.
        """
        with self._write_lock:
            payload, reason = self.web_admin.inspect_step_up(
                step_up_token, session_id=session_id, ip=ip
            )
            if payload is None:
                return False, "step_up_invalid", ""
            if not self.web_admin.step_up_is_live(payload):
                if self.web_admin.step_up.was_used(payload):
                    return False, "step_up_replayed", ""
                return False, "step_up_invalid", ""
            ok, message, public_url = self.write_web_target_action(action)
            if not ok:
                # The config file *was* replaced but the hot reload failed: the
                # write happened, so the credential must not stay live (one
                # credential authorises one write).  Any earlier failure leaves
                # it unspent so the user can fix the form and retry.
                if message.startswith("配置已写入"):
                    self.web_admin.step_up.claim(payload)
                return False, message, ""
            # The write is on disk and live: spending the credential is the
            # last step, so a transient write error never burns the TOTP the
            # user just typed.
            self.web_admin.step_up.claim(payload)
            return True, "", public_url

    def write_web_target_action(self, action: WebTargetAction) -> tuple[bool, str, str]:
        """Validate, back up, atomically write and hot-reload the target change.

        Returns ``(ok, error_message, public_url_of_new_target)``.  The whole
        candidate config (not just the new entry) is validated with the same
        ``validate_config`` the CLI uses; on any error nothing is written.
        """
        path = self.config_path
        writable, reason = config_write_status(path)
        if not writable:
            return False, reason, ""
        with self._write_lock:
            try:
                data = load_config_data(path)
                current = Config.from_dict(data)
                validate_config(current)
            except ConfigError as exc:
                return False, f"当前配置文件无法编辑：{exc}", ""
            entries = list(data.get("targets") or [])
            if action.action == "add":
                if any(target.name == action.name for target in current.targets):
                    return False, f"target 重名: {action.name}（配置文件已变化，换一个名字）", ""
                clash = [t.name for t in current.targets if t.port == action.port]
                if clash:
                    return False, f"端口 {action.port} 已被 target {', '.join(clash)} 使用", ""
                entry: dict = {
                    "name": action.name,
                    "port": action.port,
                    "host": action.host,
                    "scheme": action.scheme,
                    "path_mode": action.path_mode,
                    "preserve_host": action.preserve_host,
                }
                if action.notes:
                    entry["notes"] = action.notes
                entries.append(entry)
            else:
                if action.name not in {target.name for target in current.targets}:
                    return False, f"找不到 target: {action.name}（可能已被删除）", ""
                entries = [item for item in entries if item.get("name") != action.name]
            candidate = dict(data)
            candidate["targets"] = entries
            try:
                candidate_cfg = Config.from_dict(candidate)
                validate_config(candidate_cfg)
            except ConfigError as exc:
                return False, f"配置校验未通过，未写入任何内容：{exc}", ""
            try:
                backup_config_file(path)
                write_config_data_atomic(path, candidate)
            except (OSError, ConfigError) as exc:
                parent = os.path.dirname(os.path.abspath(path)) or "."
                return (
                    False,
                    f"写入配置失败：{path}（{exc}）。请检查文件/目录权限，"
                    f"或在 systemd unit 里加 ReadWritePaths={parent} 后 daemon-reload + restart",
                    "",
                )
            if not reload_gateway_config(self, path):
                return (
                    False,
                    f"配置已写入 {path}，但热加载失败（详见服务日志）；"
                    f"请运行 sudo meowgate reload -config {path} 或重启服务",
                    "",
                )
            if action.action == "delete":
                return True, "", ""
            new_target = next(
                (target for target in candidate_cfg.targets if target.name == action.name), None
            )
            if new_target is None:
                return True, "", ""
            return True, "", target_public_url(candidate_cfg, new_target)


_AUTH_CARD_CSS = """
:root{color-scheme:light dark}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:16px;
background:#f4f5f7;color:#1f2937;font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
.card{width:min(92vw,380px);background:#fff;border:1px solid #e5e7eb;border-radius:14px;
box-shadow:0 10px 30px rgba(15,23,42,.08);padding:28px}
.cat{font-size:30px;line-height:1;margin-bottom:8px}
h1{font-size:22px;margin:0 0 4px} .sub{color:#6b7280;margin:0 0 20px;font-size:13px}
label{display:block;font-size:13px;font-weight:600;margin:14px 0 6px}
input{width:100%;padding:11px 12px;border:1px solid #d1d5db;border-radius:9px;font:inherit;font-size:16px;
background:#fff;color:#111827}
input:focus{outline:2px solid #93c5fd;border-color:#3b82f6}
input.code{letter-spacing:.45em;text-align:center;font-size:20px;padding-left:calc(12px + .45em)}
button{width:100%;margin-top:20px;padding:11px 14px;border:0;border-radius:9px;
background:#2563eb;color:#fff;font:inherit;font-weight:650;cursor:pointer}
button:disabled{opacity:.55;cursor:not-allowed}
.alert{background:#fef2f2;color:#991b1b;border:1px solid #fecaca;border-radius:9px;
padding:10px 12px;font-size:13px;margin-bottom:10px}
.hint{margin-top:16px;color:#6b7280;font-size:12px}
.hint a{color:#1d4ed8;text-decoration:none}
@media (prefers-color-scheme:dark){
body{background:#0f172a;color:#e5e7eb}.card{background:#111827;border-color:#334155}
input{background:#0b1220;border-color:#475569;color:#f8fafc}.sub,.hint{color:#94a3b8}
}
"""


def _auth_page(
    *,
    subtitle: str,
    inner: str,
    error: str = "",
    lock_html: str = "",
    hint: str = "",
) -> str:
    error_html = (
        f'<div class="alert" role="alert">{html.escape(error)}</div>' if error else ""
    )
    return f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>登录 · meowgate</title>
<style>{_AUTH_CARD_CSS}</style></head>
<body><main class="card">
<div class="cat" aria-hidden="true">🐱</div>
<h1>meowgate</h1><p class="sub">{subtitle}</p>
{error_html}{lock_html}
{inner}
{hint}
</main></body></html>"""


def _lock_banner(locked_until: int) -> str:
    if not locked_until:
        return ""
    return (
        f'<div class="alert" role="alert">尝试次数过多，请在 '
        f"{int(locked_until)} 秒后重试。</div>"
    )


def render_login_page(
    *,
    username: str,
    csrf: str,
    next_value: str,
    error: str = "",
    locked_until: int = 0,
    two_step: bool = True,
) -> str:
    disabled = " disabled" if locked_until else ""
    if two_step:
        subtitle = "🐾 第一步 / 共两步：先输入用户名和密码"
        hint = (
            '<p class="hint">密码正确后还需要输入 6 位动态验证码。'
            "仅限授权用户；登录后所有子域名共享本次会话。</p>"
        )
        totp_field = ""
    else:
        subtitle = "密码 + 动态验证码"
        hint = '<p class="hint">仅限授权用户。登录成功后，所有子域名共享本次会话。</p>'
        totp_field = f"""
<label for="totp">动态验证码（6 位）</label>
<input id="totp" name="totp" inputmode="numeric" pattern="[0-9]{{6}}" maxlength="6"
autocomplete="one-time-code" placeholder="000000" required{disabled}>"""
    inner = f"""<form method="post" action="/__auth/login" autocomplete="on">
<input type="hidden" name="csrf" value="{html.escape(csrf, quote=True)}">
<input type="hidden" name="next" value="{html.escape(next_value, quote=True)}">
<label for="username">用户名</label>
<input id="username" name="username" value="{html.escape(username, quote=True)}"
autocomplete="username" autocapitalize="none" spellcheck="false" required{disabled}>
<label for="password">密码</label>
<input id="password" name="password" type="password" autocomplete="current-password" required{disabled}>{totp_field}
<button type="submit"{disabled}>登录</button>
</form>"""
    return _auth_page(
        subtitle=subtitle,
        inner=inner,
        error=error,
        lock_html=_lock_banner(locked_until),
        hint=hint,
    )


def render_totp_page(
    *,
    username: str,
    csrf: str,
    next_value: str,
    error: str = "",
    locked_until: int = 0,
    pending_ttl_seconds: int = PENDING_TTL_DEFAULT_SECONDS,
) -> str:
    disabled = " disabled" if locked_until else ""
    back_url = "/__auth/login"
    query_parts = []
    if next_value and next_value != "/":
        query_parts.append("next=" + urllib.parse.quote(next_value, safe=""))
    query_parts.append("reset=1")
    back_url += "?" + "&".join(query_parts)
    hint = (
        f'<p class="hint">验证码每 30 秒变化一次；本页 {int(pending_ttl_seconds)} 秒内有效。'
        f'<br><a href="{html.escape(back_url, quote=True)}">← 返回上一步</a></p>'
    )
    inner = f"""<form method="post" action="/__auth/totp" autocomplete="off">
<input type="hidden" name="csrf" value="{html.escape(csrf, quote=True)}">
<input type="hidden" name="next" value="{html.escape(next_value, quote=True)}">
<label for="totp">动态验证码（6 位）</label>
<input id="totp" name="totp" class="code" inputmode="numeric" pattern="[0-9]{{6}}"
maxlength="6" autocomplete="one-time-code" placeholder="000000" autofocus required{disabled}>
<button type="submit"{disabled}>验证并登录</button>
</form>"""
    return _auth_page(
        subtitle=f"🐾 第二步 / 共两步：{html.escape(username)}，请输入动态验证码",
        inner=inner,
        error=error,
        lock_html=_lock_banner(locked_until),
        hint=hint,
    )


_CONSOLE_CSS = """
:root{color-scheme:light dark}
*{box-sizing:border-box}
body{margin:0;background:#f4f5f7;color:#111827;font:15px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif}
header{background:#111827;color:#f9fafb;padding:18px 24px;display:flex;justify-content:space-between;gap:16px;align-items:center}
header h1{font-size:19px;margin:0} header .meta{font-size:12px;color:#9ca3af}
main{max-width:1100px;margin:28px auto;padding:0 18px}
.panel{background:#fff;border:1px solid #e5e7eb;border-radius:14px;overflow:hidden;box-shadow:0 6px 24px rgba(15,23,42,.05)}
.panel .pad{padding:20px 22px}
table{width:100%;border-collapse:collapse} th,td{text-align:left;padding:14px 16px;border-bottom:1px solid #eef0f3;vertical-align:top}
th{font-size:12px;text-transform:uppercase;letter-spacing:.06em;color:#6b7280;background:#fafafa}
tr:last-child td{border-bottom:0} code{font-size:12px;background:#f3f4f6;padding:2px 6px;border-radius:5px}
.ok{color:#15803d;font-weight:650} .off{color:#b91c1c;font-weight:650} .muted{color:#9ca3af}
.notes{font-size:12px;color:#6b7280;margin-top:3px} a{color:#1d4ed8;text-decoration:none} a:hover{text-decoration:underline}
form{margin:0}
.logout{background:transparent;border:1px solid #4b5563;color:#e5e7eb;border-radius:8px;padding:7px 12px;font:inherit;font-size:13px;cursor:pointer}
.logout:hover{background:#1f2937}
.btn{display:inline-block;padding:9px 15px;border-radius:9px;border:1px solid transparent;font:inherit;font-size:13px;font-weight:650;cursor:pointer;line-height:1.2}
.btn.primary{background:#2563eb;color:#fff} .btn.ghost{background:transparent;border-color:#d1d5db;color:#374151}
.btn.danger{background:#fff;border-color:#fecaca;color:#b91c1c} .btn.small{padding:5px 11px;font-size:12px}
.btn:disabled,.btn[disabled]{opacity:.5;cursor:not-allowed}
.actions{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
.banner{margin:0 0 16px;padding:11px 14px;border-radius:10px;font-size:14px}
.banner.ok{background:#ecfdf5;color:#065f46;border:1px solid #a7f3d0}
.banner.err{background:#fef2f2;color:#991b1b;border:1px solid #fecaca}
.banner.warn{background:#fffbeb;color:#92400e;border:1px solid #fde68a}
label{display:block;font-size:13px;font-weight:650;margin:16px 0 6px}
input[type=text],input[type=number],input:not([type]){width:100%;padding:10px 12px;border:1px solid #d1d5db;border-radius:9px;
font:inherit;font-size:15px;background:#fff;color:#111827}
input:focus{outline:2px solid #93c5fd;border-color:#3b82f6}
input[readonly]{background:#f9fafb;color:#4b5563}
input.code{letter-spacing:.45em;text-align:center;font-size:20px;padding-left:calc(12px + .45em)}
.hint{color:#6b7280;font-size:12px;margin-top:6px}
.checkline{display:flex;gap:8px;align-items:center;margin-top:14px;font-size:13px}
.checkline input{width:auto}
.row2{display:grid;grid-template-columns:1fr 1fr;gap:16px}
.summary th{width:120px;background:transparent;text-transform:none;letter-spacing:0;color:#6b7280;font-size:13px}
.card{max-width:640px}
.back{font-size:13px;margin:0 0 12px}
h2{font-size:18px;margin:0 0 4px}
.foot{margin:14px 4px 0;font-size:12px;color:#6b7280}
@media (prefers-color-scheme:dark){
body{background:#0b1220;color:#e5e7eb}.panel{background:#111827;border-color:#334155}
th{background:#0f172a;color:#94a3b8} td,th{border-color:#1f2937} code{background:#1f2937}
a{color:#93c5fd} .foot,.meta,.hint{color:#94a3b8}
input[type=text],input[type=number],input:not([type]),input.code{background:#0b1220;border-color:#475569;color:#f8fafc}
input[readonly]{background:#0f172a}
.banner.ok{background:#052e21;color:#a7f3d0;border-color:#065f46}
.banner.err{background:#3f1d1d;color:#fecaca;border-color:#7f1d1d}
.banner.warn{background:#3a2c0a;color:#fde68a;border-color:#92400e}
}
@media (max-width:640px){.row2{grid-template-columns:1fr}th,td{padding:12px}}
"""


def _cookie_domain_note(app: GatewayApp) -> str:
    if app.cfg.cookie_domain:
        return f"cookie domain <code>{html.escape(app.cfg.cookie_domain)}</code>"
    return "未设置 cookie_domain（子域名不共享登录）"


def _console_shell(app: GatewayApp, csrf: str, *, title: str, body: str) -> str:
    return f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(title)} · meowgate</title>
<style>{_CONSOLE_CSS}</style></head>
<body>
<header><div><h1>meowgate 控制台</h1><div class="meta">以 <strong>{html.escape(app.cfg.auth.username)}</strong> 登录 · {_cookie_domain_note(app)}</div></div>
<form method="post" action="/__auth/logout">
<input type="hidden" name="csrf" value="{html.escape(csrf, quote=True)}">
<button class="logout" type="submit">退出登录</button>
</form></header>
<main>
{body}
</main></body></html>"""


def _banner(kind: str, message: str) -> str:
    if not message:
        return ""
    return f'<div class="banner {kind}" role="alert">{html.escape(message)}</div>'


def render_dashboard(
    app: GatewayApp,
    csrf: str,
    *,
    notice: str = "",
    error: str = "",
    write_status: tuple[bool, str] = (True, ""),
) -> str:
    writable, write_reason = write_status
    admin_enabled = app.cfg.web_admin.enabled
    allow_delete = app.cfg.web_admin.allow_delete
    rows = []
    for target in app.cfg.targets:
        online = app.target_status(target)
        status = '<span class="ok">在线</span>' if online else '<span class="off">离线</span>'
        subdomain_host = f"{target.name}.{app.cfg.base_domain}"
        if app.public_port and app.public_port not in (80, 443):
            subdomain_host = f"{subdomain_host}:{app.public_port}"
        subdomain_url = f"{app.public_scheme}://{subdomain_host}/"
        path_url = f"/__p/{target.name}/"
        links = f'<a href="{html.escape(subdomain_url, quote=True)}">子域名</a>'
        if target.path_mode:
            links += f' · <a href="{html.escape(path_url, quote=True)}">路径模式</a>'
        else:
            links += ' · <span class="muted">路径模式已关闭</span>'
        notes = f'<div class="notes">{html.escape(target.notes)}</div>' if target.notes else ""
        if not admin_enabled:
            action = '<span class="muted">网页管理已关闭</span>'
        elif not allow_delete:
            action = '<span class="muted">已禁用删除</span>'
        elif not writable:
            action = '<span class="muted">配置不可写</span>'
        else:
            delete_href = html.escape(delete_target_next(target.name), quote=True)
            action = (
                f'<a class="btn danger small" href="{delete_href}" '
                f'aria-label="删除 {html.escape(target.name, quote=True)}">删除</a>'
            )
        rows.append(
            f"<tr><td><strong>{html.escape(target.name)}</strong>{notes}</td>"
            f"<td><code>{html.escape(target.scheme)}://{html.escape(target.host)}:{target.port}</code></td>"
            f"<td>{status}</td><td>{links}</td><td>{action}</td></tr>"
        )
    if not rows:
        rows.append(
            '<tr><td colspan="5" class="muted">尚未配置 targets；点上方按钮即可添加（不需要重启）。</td></tr>'
        )
    if admin_enabled and writable:
        add_href = html.escape(admin_verify_url(ADD_TARGET_NEXT), quote=True)
        add_button = f'<a class="btn primary" href="{add_href}">＋ 添加面板</a>'
    else:
        add_button = (
            '<button class="btn primary" type="button" disabled '
            'title="当前不可通过网页添加面板">＋ 添加面板</button>'
        )
    blocked_note = ""
    if admin_enabled and not writable:
        blocked_note = _banner(
            "warn",
            write_reason or "配置文件不可写，网页端暂时不能增删面板。",
        )
    body = f"""{_banner("ok", notice)}{_banner("err", error)}{blocked_note}
<div class="actions" style="margin-bottom:14px">{add_button}</div>
<div class="panel"><table>
<thead><tr><th>应用</th><th>上游</th><th>状态</th><th>访问</th><th>操作</th></tr></thead>
<tbody>{chr(10).join(rows)}</tbody></table></div>
<p class="foot">子域名模式对上游应用兼容性最好；路径模式是 best-effort。状态为 250ms TCP 探测结果。
写操作（添加/删除面板）都是先过一次 6 位动态验证码，验证通过后再填表/确认；
写盘前会备份旧配置，成功后路由立即热生效，不需要重启服务。</p>"""
    return _console_shell(app, csrf, title="控制台", body=body)


def render_verify_page(
    app: GatewayApp,
    csrf: str,
    *,
    next_value: str,
    error: str = "",
    warning: str = "",
    locked_until: int = 0,
    expired: bool = False,
    ttl_seconds: int = STEP_UP_TTL_DEFAULT_SECONDS,
) -> str:
    """Step 1 of the console write flow: prove possession of the TOTP factor.

    The user has not typed any target field yet; ``next`` is already validated
    against the ``/__admin/`` whitelist and is only echoed back as a hidden
    field.
    """
    minutes = max(1, int(round(ttl_seconds / 60.0)))
    if expired and not error:
        error = f"验证已超时（{minutes} 分钟），请重新验证。"
    action_label = describe_admin_next(next_value)
    lock_html = (
        _banner("warn", f"尝试次数过多，请在 {int(locked_until)} 秒后重试。")
        if locked_until
        else ""
    )
    body = f"""<p class="back"><a href="/">← 取消并返回控制台</a></p>
{_banner("err", error)}{_banner("warn", warning)}
{lock_html}
<div class="panel card"><div class="pad">
<h2>🔐 二次验证（step-up）</h2>
<p class="hint" style="margin:0">第 1 步 / 共 2 步：先输入 6 位动态验证码；验证通过后才进入{html.escape(action_label)}的页面。</p>
<table class="summary"><tr><th>本次操作</th><td>{html.escape(action_label)}</td></tr></table>
<form method="post" action="/__admin/verify" autocomplete="off">
<input type="hidden" name="csrf" value="{html.escape(csrf, quote=True)}">
<input type="hidden" name="next" value="{html.escape(next_value, quote=True)}">
<label for="totp">动态验证码（6 位）</label>
<input id="totp" name="totp" class="code" inputmode="numeric" pattern="[0-9]{{6}}" maxlength="6"
 autocomplete="one-time-code" placeholder="000000" autofocus required>
<button class="btn primary" type="submit" style="margin-top:20px">验证并继续 →</button>
</form>
<p class="hint">验证码每 30 秒变化一次；通过后 {minutes} 分钟内完成填写/确认即可，超时需要重新验证。
验证凭据只对本次操作有效，写盘成功后立即作废。</p>
</div></div>"""
    return _console_shell(app, csrf, title="二次验证", body=body)


def render_add_target_page(
    app: GatewayApp,
    csrf: str,
    *,
    values: Optional[dict] = None,
    error: str = "",
    write_status: tuple[bool, str] = (True, ""),
    ttl_seconds: int = STEP_UP_TTL_DEFAULT_SECONDS,
) -> str:
    values = values or {}
    writable, write_reason = write_status
    name_value = html.escape(str(values.get("name", "")), quote=True)
    port_value = html.escape(str(values.get("port", "")), quote=True)
    notes_value = html.escape(str(values.get("notes", "")), quote=True)
    host_value = html.escape(str(values.get("host", "127.0.0.1")), quote=True)
    path_mode_checked = " checked" if values.get("path_mode", True) else ""
    preserve_host_checked = " checked" if values.get("preserve_host", False) else ""
    allow_non_loopback = app.cfg.security.allow_non_loopback_targets
    if allow_non_loopback:
        host_field = (
            f'<input id="host" name="host" type="text" value="{host_value}" '
            'inputmode="text" spellcheck="false">'
            '<p class="hint">高级项：只接受 IPv4/IPv6 字面量（不接受主机名，防 DNS rebinding）；'
            "当前配置已允许非 loopback 上游。</p>"
        )
    else:
        host_field = (
            f'<input id="host" name="host" type="text" value="{host_value}" readonly>'
            '<p class="hint">高级项：固定为 loopback（127.0.0.1）。网页表单不允许指向非 loopback 地址；'
            "如确需，请先用 CLI 在配置里设置 security.allow_non_loopback_targets=true。</p>"
        )
    blocked = ""
    submit_disabled = ""
    if not writable:
        blocked = _banner("warn", write_reason or "配置文件不可写，暂时不能添加面板。")
        submit_disabled = " disabled"
    minutes = max(1, int(round(ttl_seconds / 60.0)))
    body = f"""<p class="back"><a href="/">← 返回控制台</a></p>
{_banner("err", error)}{blocked}
<div class="panel card"><div class="pad">
<h2>＋ 添加面板</h2>
<p class="hint" style="margin:0">第 2 步 / 共 2 步：动态验证码已通过，请填写信息；提交后立即写盘并热生效。
本次验证 {minutes} 分钟内有效，填错可以直接改完重提，不需要重新验证。</p>
<form method="post" action="/__admin/targets/new" autocomplete="off">
<input type="hidden" name="csrf" value="{html.escape(csrf, quote=True)}">
<label for="name">名称（name，会作为子域名）</label>
<input id="name" name="name" type="text" value="{name_value}" required maxlength="63"
 pattern="[a-z0-9][a-z0-9-]*" title="只允许小写字母、数字和连字符，且以字母或数字开头"
 autocapitalize="none" spellcheck="false" placeholder="portainer">
<p class="hint">只允许小写字母、数字和连字符（不能以连字符开头/结尾，≤63 字符），例如 <code>portainer</code>；
对外地址是 <code>{html.escape(app.public_scheme)}://&lt;name&gt;.{html.escape(app.cfg.base_domain)}/</code>。</p>
<div class="row2">
<div><label for="port">本地端口（port）</label>
<input id="port" name="port" type="number" value="{port_value}" required min="1" max="65535"
 inputmode="numeric" placeholder="9000"></div>
</div>
<label for="notes">备注（notes，可选）</label>
<input id="notes" name="notes" type="text" value="{notes_value}" maxlength="{WEB_TARGET_NOTE_MAX_CHARS}"
 placeholder="容器管理">
{host_field}
<label class="checkline"><input type="checkbox" name="path_mode" value="1"{path_mode_checked}>
允许路径模式 <code>/__p/&lt;name&gt;/</code></label>
<label class="checkline"><input type="checkbox" name="preserve_host" value="1"{preserve_host_checked}>
保留原始 Host 头（preserve_host）</label>
<button class="btn primary" type="submit" style="margin-top:20px"{submit_disabled}>添加面板 →</button>
</form>
<p class="hint">写盘前会先备份旧配置为 <code>&lt;config&gt;.bak</code>；成功后路由立即热生效，不需要重启服务。</p>
</div></div>"""
    return _console_shell(app, csrf, title="添加面板", body=body)


def render_delete_confirm_page(
    app: GatewayApp,
    csrf: str,
    target: Target,
    *,
    error: str = "",
    ttl_seconds: int = STEP_UP_TTL_DEFAULT_SECONDS,
) -> str:
    """One-screen confirmation shown *after* the TOTP check."""
    upstream = f"{target.scheme}://{target.host}:{target.port}"
    public = target_public_url(app.cfg, target)
    notes = html.escape(target.notes) or '<span class="muted">（空）</span>'
    minutes = max(1, int(round(ttl_seconds / 60.0)))
    action_url = html.escape(delete_target_next(target.name), quote=True)
    body = f"""<p class="back"><a href="/">← 取消并返回控制台</a></p>
{_banner("err", error)}
<div class="panel card"><div class="pad">
<h2>删除面板：{html.escape(target.name)}</h2>
<p class="hint" style="margin:0">动态验证码已通过。确认后会立即从配置里删除并热生效，不需要重启服务。</p>
<table class="summary">
<tr><th>操作</th><td>删除面板</td></tr>
<tr><th>名称</th><td><code>{html.escape(target.name)}</code></td></tr>
<tr><th>上游</th><td><code>{html.escape(upstream)}</code></td></tr>
<tr><th>对外地址</th><td><code>{html.escape(public)}</code></td></tr>
<tr><th>备注</th><td>{notes}</td></tr>
</table>
<form method="post" action="{action_url}">
<input type="hidden" name="csrf" value="{html.escape(csrf, quote=True)}">
<input type="hidden" name="name" value="{html.escape(target.name, quote=True)}">
<div class="actions" style="margin-top:20px">
<button class="btn danger" type="submit">确认删除</button>
<a class="btn ghost" href="/">取消</a>
</div>
</form>
<p class="hint">这一屏不会再问验证码；验证凭据只能用一次，删除成功后立即作废（本页 {minutes} 分钟内有效）。
旧配置会备份为 <code>&lt;config&gt;.bak</code>。</p>
</div></div>"""
    return _console_shell(app, csrf, title="删除面板", body=body)


def render_not_found() -> str:
    return """<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>404 · meowgate</title>
<style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#f4f5f7;
color:#1f2937;font:15px system-ui,sans-serif}.box{text-align:center}h1{font-size:52px;margin:0;color:#9ca3af}
p{color:#6b7280}a{color:#1d4ed8}</style></head>
<body><div class="box"><h1>404</h1><p>没有匹配的网关路由。</p><p><a href="/">返回控制台</a></p></div></body></html>"""


def render_error_page(title: str, message: str) -> str:
    return f"""<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>{html.escape(title)} · meowgate</title>
<style>body{{margin:0;min-height:100vh;display:grid;place-items:center;background:#f4f5f7;
color:#1f2937;font:15px system-ui,sans-serif}}.box{{max-width:560px;text-align:center;padding:24px}}
h1{{font-size:24px}}p{{color:#6b7280}}a{{color:#1d4ed8}}</style></head>
<body><div class="box"><h1>{html.escape(title)}</h1><p>{html.escape(message)}</p>
<p><a href="/">返回控制台</a></p></div></body></html>"""


# ---------------------------------------------------------------------------
# Server and request handler
# ---------------------------------------------------------------------------


class HeaderTooLarge(Exception):
    pass


class _HeaderLimitReader:
    def __init__(self, raw: Any, limit: int):
        self.raw = raw
        self.limit = limit
        self.count = 0

    def readline(self, size: int = -1) -> bytes:
        data = self.raw.readline(size)
        self.count += len(data)
        if self.count > self.limit:
            raise HeaderTooLarge
        return data

    def __getattr__(self, name: str) -> Any:
        return getattr(self.raw, name)


class _ConnectionTokenMixin:
    def _connection_tokens(self) -> set[str]:
        value = self.headers.get("Connection", "") if getattr(self, "headers", None) else ""
        return {token.strip().lower() for token in value.split(",") if token.strip()}

    def _is_upgrade_request(self) -> bool:
        if not self.headers.get("Upgrade"):
            return False
        return "upgrade" in self._connection_tokens()


class GatewayHTTPServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address: tuple[str, int], app: GatewayApp):
        self.app = app
        if ":" in server_address[0]:
            self.address_family = socket.AF_INET6
        else:
            self.address_family = socket.AF_INET
        super().__init__(server_address, GatewayRequestHandler)
        self.request_queue_size = 128


class GatewayRequestHandler(_ConnectionTokenMixin, http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "meowgate"
    sys_version = ""
    rbufsize = 0
    wbufsize = 0

    def __init__(self, request: Any, client_address: Any, server: Any):
        self._requests_handled = 0
        self._pending_set_cookies: list[str] = []
        self._response_started = False
        self._upstream_conn: Optional[http.client.HTTPConnection] = None
        self._upstream_resp: Optional[http.client.HTTPResponse] = None
        super().__init__(request, client_address, server)

    @property
    def app(self) -> GatewayApp:
        return self.server.app

    def setup(self) -> None:
        super().setup()
        self.connection.settimeout(self.app.cfg.security.read_header_timeout_seconds)
        try:
            self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass

    # -- HTTP request loop -------------------------------------------------

    def handle_one_request(self) -> None:
        try:
            if self._requests_handled > 0:
                if not self._wait_for_next_request():
                    self.close_connection = True
                    return
            self.connection.settimeout(self.app.cfg.security.read_header_timeout_seconds)
            raw_rfile = self.rfile
            limit_reader = _HeaderLimitReader(raw_rfile, self.app.cfg.security.max_header_bytes)
            self.rfile = limit_reader
            try:
                self.raw_requestline = limit_reader.readline(65537)
                if len(self.raw_requestline) > 65536:
                    self.requestline = ""
                    self.request_version = ""
                    self.command = ""
                    self.close_connection = True
                    self.send_error(414, "Request URI Too Long")
                    return
                if not self.raw_requestline:
                    self.close_connection = True
                    return
                if not self.parse_request():
                    return
            except HeaderTooLarge:
                self.requestline = ""
                self.request_version = "HTTP/1.1"
                self.command = ""
                self.close_connection = True
                self.send_error(431, "Request Header Fields Too Large")
                return
            finally:
                self.rfile = raw_rfile
            self.connection.settimeout(self.app.cfg.security.idle_timeout_seconds)
            mname = "do_" + self.command
            if not hasattr(self, mname):
                self.send_error(501, "Unsupported method")
                return
            getattr(self, mname)()
            try:
                self.wfile.flush()
            except OSError:
                pass
        except TimeoutError:
            self.close_connection = True
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True
        except Exception:
            logging.getLogger(LOGGER_NAME).exception("unhandled request error")
            self.close_connection = True

    def _wait_for_next_request(self) -> bool:
        timeout = self.app.cfg.security.idle_timeout_seconds
        self.connection.settimeout(timeout)
        try:
            readable, _, exceptional = select.select([self.connection], [], [self.connection], timeout)
        except (OSError, ValueError):
            return False
        if exceptional:
            return False
        return bool(readable)

    def log_message(self, fmt: str, *args: Any) -> None:
        logging.getLogger(ACCESS_LOGGER_NAME).info(
            "%s - %s", self.address_string(), fmt % args
        )

    def log_request(self, code: Any = "-", size: Any = "-") -> None:
        # Do not put the raw query string in access logs: it can contain a
        # one-time logout token or a login "next" value.
        path = str(getattr(self, "path", "")).split("?", 1)[0]
        logging.getLogger(ACCESS_LOGGER_NAME).info(
            "%s %s %s -> %s %s",
            self.address_string(),
            getattr(self, "command", "?"),
            path,
            code,
            size,
        )

    def send_response(self, code: int, message: Optional[str] = None) -> None:
        self._response_started = True
        super().send_response(code, message)

    # -- methods -----------------------------------------------------------

    def do_GET(self) -> None:
        self._dispatch()

    def do_HEAD(self) -> None:
        self._dispatch()

    def do_POST(self) -> None:
        self._dispatch()

    def do_PUT(self) -> None:
        self._dispatch()

    def do_PATCH(self) -> None:
        self._dispatch()

    def do_DELETE(self) -> None:
        self._dispatch()

    def do_OPTIONS(self) -> None:
        self._dispatch()

    def do_CONNECT(self) -> None:
        self._send(405, b"method not allowed\n", "text/plain; charset=utf-8", extra_headers=[("Allow", "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS")])

    def do_TRACE(self) -> None:
        self._send(405, b"method not allowed\n", "text/plain; charset=utf-8", extra_headers=[("Allow", "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS")])

    # -- dispatch ----------------------------------------------------------

    def _dispatch(self) -> None:
        self._pending_set_cookies = []
        self._response_started = False
        try:
            if not self.path.startswith("/"):
                raise BadRequestError(400, "request target must be origin-form")
            if any(ord(c) < 0x20 for c in self.path):
                raise BadRequestError(400, "request target contains control characters")
            host_header = self.headers.get("Host", "")
            if not host_header or not host_header_is_safe(host_header):
                raise BadRequestError(400, "missing or invalid Host header")
            try:
                host = normalize_host_header(host_header)
            except ValueError as exc:
                raise BadRequestError(400, f"invalid Host header: {exc}") from exc

            path, _, query = self.path.partition("?")
            if path == "/__healthz":
                self._send(200, b"ok", "text/plain; charset=utf-8", extra_headers=[("Cache-Control", "no-store")])
                return
            if path == WEB_ADMIN_PATH_PREFIX or path.startswith(WEB_ADMIN_PATH_PREFIX + "/"):
                self._handle_web_admin(host, path, query)
                return
            if path == "/__auth/login":
                self._handle_login(host, query)
                return
            if path == "/__auth/totp":
                self._handle_totp(host, query)
                return
            if path == "/__auth/logout":
                self._handle_logout(host, query)
                return
            if path.startswith("/__p/"):
                self._handle_path_mode(host, path, query)
                return

            if host == self.app.cfg.base_domain:
                if path != "/":
                    self._send(404, render_not_found().encode("utf-8"), "text/html; charset=utf-8")
                    return
                self._handle_dashboard(query)
                return

            target = self.app.target_for_subdomain(host)
            if target is None:
                self._send(404, render_not_found().encode("utf-8"), "text/html; charset=utf-8")
                return
            self._handle_target(target, path, query, path_mode=False)
        except BadRequestError as exc:
            self._send(exc.status, (exc.message + "\n").encode("utf-8"), "text/plain; charset=utf-8", close=True)
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True
        except Exception:
            logging.getLogger(LOGGER_NAME).exception("dispatch error for %s", self.path)
            if not self._response_started:
                self._send(
                    500,
                    render_error_page("500", "网关内部错误").encode("utf-8"),
                    "text/html; charset=utf-8",
                    close=True,
                )
            else:
                self.close_connection = True

    # -- authentication helpers -------------------------------------------

    def _cookie_jar(self) -> http.cookies.SimpleCookie:
        jar = http.cookies.SimpleCookie()
        try:
            jar.load(self.headers.get("Cookie", ""))
        except http.cookies.CookieError:
            pass
        return jar

    def _cookie_value(self, name: str) -> str:
        morsel = self._cookie_jar().get(name)
        return morsel.value if morsel else ""

    def _cookie_header(
        self,
        name: str,
        value: str,
        *,
        max_age: int,
        http_only: bool = True,
        secure: Optional[bool] = None,
    ) -> str:
        parts = [f"{name}={value}", "Path=/", f"Max-Age={max_age}"]
        if max_age > 0:
            parts.append("Expires=" + utc_http_date(time.time() + max_age))
        else:
            parts.append("Expires=Thu, 01 Jan 1970 00:00:00 GMT")
        if self.app.cfg.cookie_domain:
            parts.append("Domain=" + self.app.cfg.cookie_domain)
        if self.app.cfg.secure_cookie if secure is None else secure:
            parts.append("Secure")
        if http_only:
            parts.append("HttpOnly")
        parts.append("SameSite=Lax")
        return "; ".join(parts)

    def _queue_session_cookie(self, token: str, max_age: int) -> None:
        self._pending_set_cookies.append(
            self._cookie_header(self.app.cfg.cookie_name, token, max_age=max_age)
        )

    def _queue_csrf_cookie(self, token: str) -> None:
        self._pending_set_cookies.append(
            self._cookie_header(CSRF_COOKIE_NAME, token, max_age=CSRF_TTL_SECONDS)
        )

    def _queue_pending_cookie(self, token: str, max_age: int) -> None:
        self._pending_set_cookies.append(
            self._cookie_header(PENDING_COOKIE_NAME, token, max_age=max_age)
        )

    def _queue_step_up_cookie(self, token: str, max_age: int) -> None:
        self._pending_set_cookies.append(
            self._cookie_header(STEPUP_COOKIE_NAME, token, max_age=max_age)
        )

    def _clear_gateway_cookies(self) -> None:
        self._pending_set_cookies.append(
            self._cookie_header(self.app.cfg.cookie_name, "", max_age=0)
        )
        self._pending_set_cookies.append(
            self._cookie_header(CSRF_COOKIE_NAME, "", max_age=0)
        )
        self._pending_set_cookies.append(
            self._cookie_header(PENDING_COOKIE_NAME, "", max_age=0)
        )
        self._pending_set_cookies.append(
            self._cookie_header(STEPUP_COOKIE_NAME, "", max_age=0)
        )

    def _client_ip(self, *, peer_trusted: Optional[bool] = None) -> str:
        return self.app.client_ip(self, peer_trusted=peer_trusted)

    def _external_scheme(self, peer_trusted: Optional[bool] = None) -> str:
        if peer_trusted is None:
            peer_trusted = self.app.is_trusted_peer(self.app.peer_ip(self))
        return self.app.host_scheme(peer_trusted, self.headers.get("X-Forwarded-Proto", ""))

    def _get_session(self) -> Optional[dict]:
        token = self._cookie_value(self.app.cfg.cookie_name)
        if not token:
            return None
        ip = self._client_ip()
        session = self.app.sessions.verify(token, ip=ip)
        if session is None:
            if token:
                self._queue_session_cookie("", 0)
            return None
        if self.app.cfg.sliding_renewal and self.app.sessions.needs_renewal(session):
            new_token, _ = self.app.sessions.issue(ip=ip, session_id=str(session.get("sid", "")))
            self._queue_session_cookie(new_token, self.app.cfg.session_ttl_hours * 3600)
        return session

    def _wants_json(self) -> bool:
        return "application/json" in self.headers.get("Accept", "").lower()

    def _login_url(self) -> str:
        return "/__auth/login?next=" + urllib.parse.quote(self.path, safe="")

    def _require_auth(self, *, redirect: bool = True, websocket: bool = False) -> Optional[dict]:
        session = self._get_session()
        if session is not None:
            return session
        if websocket:
            self._send_json(401, {"error": "authentication_required"})
        elif self._wants_json():
            self._send_json(
                401,
                {"error": "authentication_required", "login_url": self._login_url()},
            )
        elif redirect:
            self._send_redirect(self._login_url(), 302)
        else:
            self._send(401, b"authentication required\n", "text/plain; charset=utf-8")
        return None

    def _safe_next(self, value: Optional[str]) -> str:
        return safe_next_url(value, self.app.cfg.base_domain)

    # -- auth pages --------------------------------------------------------

    def _pending_payload(self) -> Optional[dict]:
        token = self._cookie_value(PENDING_COOKIE_NAME)
        if not token:
            return None
        return self.app.pending.verify(token, ip=self._client_ip())

    def _pending_expired_redirect(self, next_value: str) -> None:
        """Drop the pending credential and send the user back to step one."""
        self._queue_pending_cookie("", 0)
        location = "/__auth/login?expired=1"
        if next_value and next_value != "/":
            location += "&next=" + urllib.parse.quote(next_value, safe="")
        if self.command == "POST":
            # The POST body was not consumed: close so the connection cannot be
            # reused with a stray body still in the socket.
            self._send(
                303,
                b"",
                "text/plain; charset=utf-8",
                extra_headers=[("Location", location), ("Cache-Control", "no-store")],
                close=True,
            )
            return
        self._send_redirect(location, 302)

    def _handle_login(self, host: str, query: str) -> None:
        params = urllib.parse.parse_qs(query, keep_blank_values=True)
        next_value = self._safe_next((params.get("next") or [""])[0])
        expired = (params.get("expired") or [""])[0] == "1"
        reset = (params.get("reset") or [""])[0] == "1"
        two_step = self.app.cfg.auth.two_step_login
        ip = self._client_ip()
        if self.command == "GET":
            if self._get_session() is not None:
                self._send_redirect(next_value or "/", 302)
                return
            # "Back to step one" (reset=1) and expired flows revoke the pending
            # credential server side, not just in the browser.
            if expired or reset:
                stale = self._cookie_value(PENDING_COOKIE_NAME)
                if stale:
                    self.app.pending.revoke(stale)
                self._queue_pending_cookie("", 0)
            csrf = self.app.csrf.issue()
            self._queue_csrf_cookie(csrf)
            body = render_login_page(
                username=self.app.cfg.auth.username,
                csrf=csrf,
                next_value=next_value,
                error="验证超时，请重新登录。" if expired else "",
                two_step=two_step,
            ).encode("utf-8")
            self._send_security_page(200, body)
            return
        if self.command != "POST":
            self._send(405, b"method not allowed\n", "text/plain; charset=utf-8", extra_headers=[("Allow", "GET, POST")])
            return

        locked, retry = self.app.auth.locked(ip)
        if locked:
            self.app.audit("login_blocked", ip, username="")
            locked_csrf = self.app.csrf.issue()
            self._queue_csrf_cookie(locked_csrf)
            self._send(
                429,
                render_login_page(
                    username=self.app.cfg.auth.username,
                    csrf=locked_csrf,
                    next_value=next_value,
                    error="登录尝试被暂时锁定。",
                    locked_until=retry,
                    two_step=two_step,
                ).encode("utf-8"),
                "text/html; charset=utf-8",
                extra_headers=[("Retry-After", str(retry)), ("Cache-Control", "no-store")],
            )
            return
        try:
            body = self._read_request_body(max_limit=1024 * 1024)
        except BadRequestError as exc:
            self._send(exc.status, (exc.message + "\n").encode("utf-8"), "text/plain; charset=utf-8", close=True)
            return
        content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        if content_type != "application/x-www-form-urlencoded":
            self._send(415, b"expected application/x-www-form-urlencoded\n", "text/plain; charset=utf-8")
            return
        form = urllib.parse.parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True)
        csrf_cookie = self._cookie_value(CSRF_COOKIE_NAME)
        csrf_form = (form.get("csrf") or [""])[0]
        if not self.app.csrf.validate(csrf_cookie, csrf_form, consume=True):
            self.app.audit("login_csrf_rejected", ip)
            self._send(
                403,
                render_error_page("403", "登录表单已过期，请刷新后重试。").encode("utf-8"),
                "text/html; charset=utf-8",
                extra_headers=[("Cache-Control", "no-store")],
            )
            return
        username = (form.get("username") or [""])[0]
        password = (form.get("password") or [""])[0]
        code = (form.get("totp") or [""])[0]
        next_value = self._safe_next((form.get("next") or [""])[0])

        if two_step:
            self._handle_password_step(username, password, next_value, ip)
            return

        ok, reason, retry = self.app.auth.authenticate(username, password, code, ip)
        if not ok:
            if reason == "locked":
                self.app.audit("login_blocked", ip)
                locked_csrf = self.app.csrf.issue()
                self._queue_csrf_cookie(locked_csrf)
                self._send(
                    429,
                    render_login_page(
                        username=self.app.cfg.auth.username,
                        csrf=locked_csrf,
                        next_value=next_value,
                        error="登录尝试被暂时锁定。",
                        locked_until=retry,
                        two_step=False,
                    ).encode("utf-8"),
                    "text/html; charset=utf-8",
                    extra_headers=[("Retry-After", str(max(1, retry))), ("Cache-Control", "no-store")],
                )
                return
            self.app.audit("login_failed", ip, username=username, reason=reason)
            csrf = self.app.csrf.issue()
            self._queue_csrf_cookie(csrf)
            body = render_login_page(
                username=self.app.cfg.auth.username,
                csrf=csrf,
                next_value=next_value,
                error="用户名、密码或动态验证码错误。",
                two_step=False,
            ).encode("utf-8")
            self._send_security_page(401, body)
            return
        self._complete_login(username, next_value, ip, mode="one_step")

    def _handle_password_step(self, username: str, password: str, next_value: str, ip: str) -> None:
        """Two-step login, step 1: verify the password and issue a pending token."""
        self.app.audit("login_attempt", ip, step="password")
        ok, reason, retry = self.app.auth.check_password(username, password, ip)
        if not ok:
            if reason == "locked":
                self.app.audit("login_blocked", ip)
                locked_csrf = self.app.csrf.issue()
                self._queue_csrf_cookie(locked_csrf)
                self._send(
                    429,
                    render_login_page(
                        username=self.app.cfg.auth.username,
                        csrf=locked_csrf,
                        next_value=next_value,
                        error="登录尝试被暂时锁定。",
                        locked_until=retry,
                        two_step=True,
                    ).encode("utf-8"),
                    "text/html; charset=utf-8",
                    extra_headers=[("Retry-After", str(max(1, retry))), ("Cache-Control", "no-store")],
                )
                return
            self.app.audit("login_failed", ip, username=username, reason=reason)
            csrf = self.app.csrf.issue()
            self._queue_csrf_cookie(csrf)
            body = render_login_page(
                username=self.app.cfg.auth.username,
                csrf=csrf,
                next_value=next_value,
                error="用户名、密码或动态验证码错误。",
                two_step=True,
            ).encode("utf-8")
            self._send_security_page(401, body)
            return
        # Password is correct: hand out a short-lived, single-use pending token.
        stale = self._cookie_value(PENDING_COOKIE_NAME)
        if stale:
            self.app.pending.revoke(stale)
        token, payload = self.app.pending.issue(ip=ip)
        self._queue_pending_cookie(token, self.app.cfg.auth.pending_ttl_seconds)
        csrf = self.app.csrf.issue()
        self._queue_csrf_cookie(csrf)
        self.app.audit("login_password_ok", ip, username=username, nonce=payload.get("nonce"))
        self._send_security_page(
            200,
            render_totp_page(
                username=self.app.cfg.auth.username,
                csrf=csrf,
                next_value=next_value,
                pending_ttl_seconds=self.app.cfg.auth.pending_ttl_seconds,
            ).encode("utf-8"),
        )

    def _handle_totp(self, host: str, query: str) -> None:
        """Two-step login, step 2: verify the TOTP code bound to a pending token."""
        params = urllib.parse.parse_qs(query, keep_blank_values=True)
        next_value = self._safe_next((params.get("next") or [""])[0])
        ip = self._client_ip()
        if not self.app.cfg.auth.two_step_login:
            # One-step mode has no second page to show.
            self._send_redirect("/__auth/login", 303 if self.command == "POST" else 302)
            return
        pending = self._pending_payload()
        if pending is None:
            self.app.audit("login_pending_rejected", ip, reason="missing_or_invalid")
            self._pending_expired_redirect(next_value)
            return
        if self.command == "GET":
            csrf = self.app.csrf.issue()
            self._queue_csrf_cookie(csrf)
            self._send_security_page(
                200,
                render_totp_page(
                    username=self.app.cfg.auth.username,
                    csrf=csrf,
                    next_value=next_value,
                    pending_ttl_seconds=self.app.cfg.auth.pending_ttl_seconds,
                ).encode("utf-8"),
            )
            return
        if self.command != "POST":
            self._send(405, b"method not allowed\n", "text/plain; charset=utf-8", extra_headers=[("Allow", "GET, POST")])
            return
        locked, retry = self.app.auth.locked(ip)
        if locked:
            self.app.audit("login_blocked", ip, step="totp")
            locked_csrf = self.app.csrf.issue()
            self._queue_csrf_cookie(locked_csrf)
            self._send(
                429,
                render_totp_page(
                    username=self.app.cfg.auth.username,
                    csrf=locked_csrf,
                    next_value=next_value,
                    error="尝试次数过多。",
                    locked_until=retry,
                    pending_ttl_seconds=self.app.cfg.auth.pending_ttl_seconds,
                ).encode("utf-8"),
                "text/html; charset=utf-8",
                extra_headers=[("Retry-After", str(max(1, retry))), ("Cache-Control", "no-store")],
            )
            return
        try:
            body = self._read_request_body(max_limit=1024 * 1024)
        except BadRequestError as exc:
            self._send(exc.status, (exc.message + "\n").encode("utf-8"), "text/plain; charset=utf-8", close=True)
            return
        content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        if content_type != "application/x-www-form-urlencoded":
            self._send(415, b"expected application/x-www-form-urlencoded\n", "text/plain; charset=utf-8")
            return
        form = urllib.parse.parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True)
        if not self.app.csrf.validate(
            self._cookie_value(CSRF_COOKIE_NAME), (form.get("csrf") or [""])[0], consume=True
        ):
            self.app.audit("login_csrf_rejected", ip, step="totp")
            self._send(
                403,
                render_error_page("403", "动态验证码表单已过期，请刷新后重试。").encode("utf-8"),
                "text/html; charset=utf-8",
                extra_headers=[("Cache-Control", "no-store")],
            )
            return
        next_value = self._safe_next((form.get("next") or [""])[0])
        code = (form.get("totp") or [""])[0]
        # One-time from here on: the nonce is claimed atomically before the code
        # is even checked, so two concurrent POSTs cannot both get a session.
        # A wrong code releases it again (still inside the pending TTL).
        if not self.app.pending.claim(pending):
            self.app.audit("login_pending_rejected", ip, reason="replay")
            self._pending_expired_redirect(next_value)
            return
        if not self.app.auth.verify_totp(code):
            self.app.pending.release(pending)
            retry_after = self.app.auth.record_failure(ip)
            self.app.audit("login_totp_failed", ip)
            csrf = self.app.csrf.issue()
            self._queue_csrf_cookie(csrf)
            status = 429 if retry_after else 401
            extra = [("Cache-Control", "no-store")]
            if retry_after:
                extra.append(("Retry-After", str(max(1, retry_after))))
            self._send(
                status,
                render_totp_page(
                    username=self.app.cfg.auth.username,
                    csrf=csrf,
                    next_value=next_value,
                    error=(
                        "验证码错误次数过多，已暂时锁定。"
                        if retry_after
                        else "动态验证码不正确，请重试。"
                    ),
                    locked_until=retry_after,
                    pending_ttl_seconds=self.app.cfg.auth.pending_ttl_seconds,
                ).encode("utf-8"),
                "text/html; charset=utf-8",
                extra_headers=extra,
            )
            return
        self._complete_login(self.app.cfg.auth.username, next_value, ip, mode="two_step")

    def _complete_login(self, username: str, next_value: str, ip: str, *, mode: str) -> None:
        self.app.auth.reset_failures(ip)
        token, payload = self.app.sessions.issue(ip=ip)
        self._queue_session_cookie(token, self.app.cfg.session_ttl_hours * 3600)
        self._pending_set_cookies.append(
            self._cookie_header(CSRF_COOKIE_NAME, "", max_age=0)
        )
        self._queue_pending_cookie("", 0)
        self.app.audit(
            "login_success",
            ip,
            username=username,
            sid=payload.get("sid"),
            next=next_value,
            mode=mode,
        )
        self._send_redirect(next_value or "/", 302)

    def _handle_logout(self, host: str, query: str) -> None:
        if self.command not in ("POST", "GET"):
            self._send(405, b"method not allowed\n", "text/plain; charset=utf-8", extra_headers=[("Allow", "POST, GET")])
            return
        token = ""
        if self.command == "POST":
            try:
                body = self._read_request_body(max_limit=1024 * 1024)
            except BadRequestError as exc:
                self._send(exc.status, (exc.message + "\n").encode("utf-8"), "text/plain; charset=utf-8", close=True)
                return
            form = urllib.parse.parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True)
            token = (form.get("csrf") or [""])[0]
        else:
            params = urllib.parse.parse_qs(query, keep_blank_values=True)
            token = (params.get("token") or [""])[0]
        cookie_token = self._cookie_value(CSRF_COOKIE_NAME)
        if not self.app.csrf.validate(cookie_token, token, consume=True):
            self._send(
                403,
                render_error_page("403", "退出登录令牌无效或已过期，请返回控制台重试。").encode("utf-8"),
                "text/html; charset=utf-8",
                extra_headers=[("Cache-Control", "no-store")],
            )
            return
        self._clear_gateway_cookies()
        self.app.audit("logout", self._client_ip())
        self._send_redirect("/__auth/login", 303)

    def _handle_dashboard(self, query: str = "") -> None:
        session = self._require_auth()
        if session is None:
            return
        params = urllib.parse.parse_qs(query, keep_blank_values=True)
        added = (params.get("added") or [""])[0]
        deleted = (params.get("deleted") or [""])[0]
        notice = ""
        if added:
            notice = (
                f"已添加面板 {added}：{self.app.public_scheme}://{added}."
                f"{self.app.cfg.base_domain}/ （写入配置并已热生效，无需重启）"
            )
        elif deleted:
            notice = f"已删除面板 {deleted}（写入配置并已热生效，无需重启）"
        error = (params.get("error") or [""])[0]
        if (params.get("verify_error") or [""])[0] == "bad_next":
            error = "跳转地址不合法，这次操作已取消，请重新从控制台发起。"
        csrf = self.app.csrf.issue()
        self._queue_csrf_cookie(csrf)
        self._send_security_page(
            200,
            render_dashboard(
                self.app,
                csrf,
                notice=notice,
                error=error,
                write_status=self.app.web_write_status(),
            ).encode("utf-8"),
        )

    # -- web console: /__admin/* ------------------------------------------

    def _require_admin_session(self) -> Optional[dict]:
        """Session check for /__admin/*: disabled means 404, not 403."""
        if not self.app.cfg.web_admin.enabled:
            self._send(404, render_not_found().encode("utf-8"), "text/html; charset=utf-8")
            return None
        session = self._require_auth()
        if session is None:
            return None
        return session

    def _session_id(self, session: dict) -> str:
        return str(session.get("sid", ""))

    def _admin_error_page(self, status: int, title: str, message: str) -> None:
        self._send(
            status,
            render_error_page(title, message).encode("utf-8"),
            "text/html; charset=utf-8",
            extra_headers=[("Cache-Control", "no-store")],
        )

    def _form_body(self, form: dict) -> dict:
        return {key: values[0] for key, values in form.items() if values}

    def _handle_web_admin(self, host: str, path: str, query: str) -> None:
        # The console only exists on the gateway host itself; a subdomain never
        # exposes the write endpoints.
        if host != self.app.cfg.base_domain:
            self._send(404, render_not_found().encode("utf-8"), "text/html; charset=utf-8")
            return
        session = self._require_admin_session()
        if session is None:
            return
        routes = {
            "/__admin/verify": self._handle_web_verify,
            "/__admin/targets/new": self._handle_web_target_new,
            "/__admin/targets/delete": self._handle_web_target_delete,
        }
        handler = routes.get(path)
        if handler is None:
            self._send(404, render_not_found().encode("utf-8"), "text/html; charset=utf-8")
            return
        handler(path, query, session)

    def _read_admin_form(self, *, max_limit: int = 64 * 1024) -> Optional[dict]:
        """Read a urlencoded body; returns None after sending an error response."""
        try:
            body = self._read_request_body(max_limit=max_limit)
        except BadRequestError as exc:
            self._send(
                exc.status,
                (exc.message + "\n").encode("utf-8"),
                "text/plain; charset=utf-8",
                close=True,
            )
            return None
        content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        if content_type != "application/x-www-form-urlencoded":
            self._send(415, b"expected application/x-www-form-urlencoded\n", "text/plain; charset=utf-8")
            return None
        parsed = urllib.parse.parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True)
        return self._form_body(parsed)

    def _admin_form_csrf_ok(self, form: dict, event: str) -> bool:
        if self.app.csrf.validate(
            self._cookie_value(CSRF_COOKIE_NAME), (form.get("csrf") or ""), consume=True
        ):
            return True
        self.app.audit(event, self._client_ip(), reason="csrf")
        self._admin_error_page(403, "403", "表单令牌无效或已过期，请返回控制台刷新后重试。")
        return False

    # -- step-up credential helpers ---------------------------------------

    def _step_up_state(self, session: dict) -> tuple[str, Optional[dict], str]:
        """Return ``(cookie_value, payload, reason)`` for the step-up cookie."""
        token = self._cookie_value(STEPUP_COOKIE_NAME)
        if not token:
            return "", None, "missing"
        payload, reason = self.app.web_admin.inspect_step_up(
            token, session_id=self._session_id(session), ip=self._client_ip()
        )
        if payload is None:
            return token, None, reason
        if not self.app.web_admin.step_up_is_live(payload):
            # Correctly signed but already spent (or pruned from the registry).
            if self.app.web_admin.step_up.was_used(payload):
                return token, payload, "replayed"
            return token, payload, "expired"
        return token, payload, "ok"

    def _step_up_redirect(self, next_value: str, *, expired: bool = False) -> None:
        location = admin_verify_url(next_value)
        if expired:
            location += "&expired=1"
        self._queue_step_up_cookie("", 0)
        self._send_redirect(location, 302)

    def _require_step_up(
        self,
        session: dict,
        *,
        next_value: str,
        event: str,
        is_post: bool,
    ) -> Optional[dict]:
        """Gate a console page/write behind a live step-up credential.

        GET pages always bounce back to the TOTP page (with ``expired=1`` when
        the credential aged out).  POSTs answer 403, except an expired
        credential, which also goes back to the TOTP page with the friendly
        "验证已超时" message.
        """
        _token, payload, reason = self._step_up_state(session)
        if payload is not None and reason == "ok":
            return payload
        ip = self._client_ip()
        self.app.audit(event, ip, reason="step_up_" + reason)
        if not is_post or reason == "expired":
            self._step_up_redirect(next_value, expired=(reason == "expired"))
            return None
        self._admin_error_page(
            403,
            "403",
            "这次操作需要先通过动态验证码，且验证凭据只能使用一次；请从控制台重新发起。",
        )
        return None

    # -- /__admin/verify: TOTP first, form second -------------------------

    def _handle_web_verify(self, path: str, query: str, session: dict) -> None:
        if self.command not in ("GET", "HEAD", "POST"):
            self._send(
                405,
                b"method not allowed\n",
                "text/plain; charset=utf-8",
                extra_headers=[("Allow", "GET, POST")],
            )
            return
        ip = self._client_ip()
        params = urllib.parse.parse_qs(query, keep_blank_values=True)
        if self.command in ("GET", "HEAD"):
            raw_next = (params.get("next") or [""])[0]
            next_value = safe_admin_next(raw_next)
            if next_value is None:
                self.app.audit("web_verify_denied", ip, reason="bad_next", next=raw_next)
                self._send_redirect("/?verify_error=bad_next", 302)
                return
            expired = (params.get("expired") or [""])[0] == "1"
            csrf = self.app.csrf.issue()
            self._queue_csrf_cookie(csrf)
            self._send_security_page(
                200,
                render_verify_page(
                    self.app,
                    csrf,
                    next_value=next_value,
                    expired=expired,
                    ttl_seconds=self.app.cfg.web_admin.step_up_ttl_seconds,
                ).encode("utf-8"),
            )
            return
        form = self._read_admin_form()
        if form is None:
            return
        raw_next = form.get("next", "")
        next_value = safe_admin_next(raw_next)
        if next_value is None:
            self.app.audit("web_verify_denied", ip, reason="bad_next", next=raw_next)
            self._send_redirect("/?verify_error=bad_next", 302)
            return
        if not self._admin_form_csrf_ok(form, "web_verify_denied"):
            return
        locked, retry = self.app.auth.locked(ip)
        if locked:
            self.app.audit("web_verify_denied", ip, reason="locked", next=next_value)
            csrf = self.app.csrf.issue()
            self._queue_csrf_cookie(csrf)
            self._send(
                429,
                render_verify_page(
                    self.app,
                    csrf,
                    next_value=next_value,
                    locked_until=retry,
                    ttl_seconds=self.app.cfg.web_admin.step_up_ttl_seconds,
                ).encode("utf-8"),
                "text/html; charset=utf-8",
                extra_headers=[("Retry-After", str(max(1, retry))), ("Cache-Control", "no-store")],
            )
            return
        code = (form.get("totp") or "").strip()
        ok, reason = self.app.auth.verify_totp_detailed(code)
        if not ok:
            csrf = self.app.csrf.issue()
            self._queue_csrf_cookie(csrf)
            extra = [("Cache-Control", "no-store")]
            if reason == "replay":
                # The user typed the code they just used to log in.  This is not
                # a brute-force attempt: no failure is recorded.
                self.app.audit("web_verify_denied", ip, reason="totp_replay", next=next_value)
                message = (
                    "这个验证码刚用过（重放保护），请等验证器跳到下一个 30 秒周期，"
                    "再输入新的 6 位验证码。"
                )
                warning = "重放不算失败次数；等验证器刷新后再试即可。"
                status = 401
            else:
                retry_after = self.app.auth.record_failure(ip)
                self.app.audit("web_verify_denied", ip, reason="totp_invalid", next=next_value)
                message = (
                    "验证码错误次数过多，已暂时锁定。"
                    if retry_after
                    else "动态验证码不正确，请重试（注意验证码每 30 秒变化一次）。"
                )
                warning = ""
                status = 429 if retry_after else 401
                if retry_after:
                    extra.append(("Retry-After", str(max(1, retry_after))))
            self._send(
                status,
                render_verify_page(
                    self.app,
                    csrf,
                    next_value=next_value,
                    error=message,
                    warning=warning,
                    locked_until=retry_after if status == 429 else 0,
                    ttl_seconds=self.app.cfg.web_admin.step_up_ttl_seconds,
                ).encode("utf-8"),
                "text/html; charset=utf-8",
                extra_headers=extra,
            )
            return
        # TOTP is good: mint the one-time credential that authorises the write.
        session_id = self._session_id(session)
        stale = self._cookie_value(STEPUP_COOKIE_NAME)
        if stale:
            self.app.web_admin.step_up.revoke(stale)
        ttl = self.app.cfg.web_admin.step_up_ttl_seconds
        token, payload = self.app.web_admin.issue_step_up(session_id, ip=ip)
        self._queue_step_up_cookie(token, ttl)
        self.app.auth.reset_failures(ip)
        self.app.audit(
            "web_verify_ok",
            ip,
            next=next_value,
            scope=STEP_UP_SCOPE_TARGETS_WRITE,
            ttl=ttl,
            nonce=payload.get("nonce"),
        )
        self._send_redirect(next_value, 303)

    # -- /__admin/targets/new ---------------------------------------------

    def _handle_web_target_new(self, path: str, query: str, session: dict) -> None:
        if self.command in ("GET", "HEAD"):
            payload = self._require_step_up(
                session,
                next_value=ADD_TARGET_NEXT,
                event="web_target_add_denied",
                is_post=False,
            )
            if payload is None:
                return
            csrf = self.app.csrf.issue()
            self._queue_csrf_cookie(csrf)
            self._send_security_page(
                200,
                render_add_target_page(
                    self.app,
                    csrf,
                    write_status=self.app.web_write_status(),
                    ttl_seconds=self.app.cfg.web_admin.step_up_ttl_seconds,
                ).encode("utf-8"),
            )
            return
        if self.command != "POST":
            self._send(
                405,
                b"method not allowed\n",
                "text/plain; charset=utf-8",
                extra_headers=[("Allow", "GET, POST")],
            )
            return
        form = self._read_admin_form()
        if form is None:
            return
        if (
            self._require_step_up(
                session,
                next_value=ADD_TARGET_NEXT,
                event="web_target_add_denied",
                is_post=True,
            )
            is None
        ):
            return
        if not self._admin_form_csrf_ok(form, "web_target_add_denied"):
            return
        ip = self._client_ip()
        values = {
            "name": form.get("name", ""),
            "port": form.get("port", ""),
            "notes": form.get("notes", ""),
            "host": form.get("host", "127.0.0.1"),
            "path_mode": (form.get("path_mode") or "") in _WEB_FORM_TRUE,
            "preserve_host": (form.get("preserve_host") or "") in _WEB_FORM_TRUE,
        }
        try:
            action = parse_web_target_action(self.app.cfg, form)
        except ConfigError as exc:
            self.app.audit("web_target_add_denied", ip, reason="invalid", error=str(exc))
            self._send(
                400,
                render_add_target_page(
                    self.app,
                    self._fresh_admin_csrf(),
                    values=values,
                    error=str(exc),
                    write_status=self.app.web_write_status(),
                    ttl_seconds=self.app.cfg.web_admin.step_up_ttl_seconds,
                ).encode("utf-8"),
                "text/html; charset=utf-8",
                extra_headers=[("Cache-Control", "no-store")],
            )
            return
        writable, reason = self.app.web_write_status()
        if not writable:
            self.app.audit("web_target_add_denied", ip, reason="not_writable", error=reason)
            self._send(
                409,
                render_add_target_page(
                    self.app,
                    self._fresh_admin_csrf(),
                    values=values,
                    error=reason,
                    write_status=(writable, reason),
                    ttl_seconds=self.app.cfg.web_admin.step_up_ttl_seconds,
                ).encode("utf-8"),
                "text/html; charset=utf-8",
                extra_headers=[("Cache-Control", "no-store")],
            )
            return
        ok, message, _public_url = self.app.execute_web_target_action(
            action,
            step_up_token=self._cookie_value(STEPUP_COOKIE_NAME),
            session_id=self._session_id(session),
            ip=ip,
        )
        if not ok:
            self._report_write_failure("web_target_add_denied", ip, action, message)
            self._send(
                409,
                render_add_target_page(
                    self.app,
                    self._fresh_admin_csrf(),
                    values=values,
                    error=message or "写入失败",
                    write_status=self.app.web_write_status(),
                    ttl_seconds=self.app.cfg.web_admin.step_up_ttl_seconds,
                ).encode("utf-8"),
                "text/html; charset=utf-8",
                extra_headers=[("Cache-Control", "no-store")],
            )
            return
        self._queue_step_up_cookie("", 0)
        self.app.audit(
            "web_target_add",
            ip,
            name=action.name,
            port=action.port,
            targets=len(self.app.cfg.targets),
        )
        self._send_redirect("/?added=" + urllib.parse.quote(action.name, safe=""), 302)

    # -- /__admin/targets/delete ------------------------------------------

    @staticmethod
    def _valid_target_name(name: str) -> bool:
        return bool(name) and bool(re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", name))

    def _handle_web_target_delete(self, path: str, query: str, session: dict) -> None:
        ip = self._client_ip()
        params = urllib.parse.parse_qs(query, keep_blank_values=True)
        query_name = (params.get("name") or [""])[0].strip()
        if not self.app.cfg.web_admin.allow_delete:
            self.app.audit("web_target_delete_denied", ip, reason="delete_disabled", name=query_name)
            self._admin_error_page(403, "403", "网页端删除已关闭（web_admin.allow_delete=false）。")
            return
        if self.command in ("GET", "HEAD"):
            if not self._valid_target_name(query_name):
                self.app.audit("web_target_delete_denied", ip, reason="invalid_name", name=query_name)
                self._admin_error_page(400, "400", "删除链接里的面板名字不合法，请从控制台重新选择。")
                return
            next_value = delete_target_next(query_name)
            if (
                self._require_step_up(
                    session,
                    next_value=next_value,
                    event="web_target_delete_denied",
                    is_post=False,
                )
                is None
            ):
                return
            target = next(
                (item for item in self.app.cfg.targets if item.name == query_name), None
            )
            if target is None:
                self.app.audit("web_target_delete_denied", ip, reason="not_found", name=query_name)
                self._admin_error_page(404, "404", f"找不到 target: {query_name}")
                return
            csrf = self.app.csrf.issue()
            self._queue_csrf_cookie(csrf)
            self._send_security_page(
                200,
                render_delete_confirm_page(
                    self.app,
                    csrf,
                    target,
                    ttl_seconds=self.app.cfg.web_admin.step_up_ttl_seconds,
                ).encode("utf-8"),
            )
            return
        if self.command != "POST":
            self._send(
                405,
                b"method not allowed\n",
                "text/plain; charset=utf-8",
                extra_headers=[("Allow", "GET, POST")],
            )
            return
        form = self._read_admin_form()
        if form is None:
            return
        name = (form.get("name") or query_name or "").strip()
        next_value = (
            delete_target_next(name) if self._valid_target_name(name) else delete_target_next(query_name)
        )
        if (
            self._require_step_up(
                session,
                next_value=next_value,
                event="web_target_delete_denied",
                is_post=True,
            )
            is None
        ):
            return
        if not self._admin_form_csrf_ok(form, "web_target_delete_denied"):
            return
        target = next((item for item in self.app.cfg.targets if item.name == name), None)
        if target is None:
            self.app.audit("web_target_delete_denied", ip, reason="not_found", name=name)
            self._admin_error_page(404, "404", f"找不到 target: {name}")
            return
        action = WebTargetAction(action="delete", name=name)
        ok, message, _public_url = self.app.execute_web_target_action(
            action,
            step_up_token=self._cookie_value(STEPUP_COOKIE_NAME),
            session_id=self._session_id(session),
            ip=ip,
        )
        if not ok:
            self._report_write_failure("web_target_delete_denied", ip, action, message)
            self._send(
                409,
                render_delete_confirm_page(
                    self.app,
                    self._fresh_admin_csrf(),
                    target,
                    error=message or "删除失败",
                    ttl_seconds=self.app.cfg.web_admin.step_up_ttl_seconds,
                ).encode("utf-8"),
                "text/html; charset=utf-8",
                extra_headers=[("Cache-Control", "no-store")],
            )
            return
        self._queue_step_up_cookie("", 0)
        self.app.audit(
            "web_target_delete",
            ip,
            name=action.name,
            targets=len(self.app.cfg.targets),
        )
        self._send_redirect("/?deleted=" + urllib.parse.quote(action.name, safe=""), 302)

    # -- shared console helpers -------------------------------------------

    def _fresh_admin_csrf(self) -> str:
        csrf = self.app.csrf.issue()
        self._queue_csrf_cookie(csrf)
        return csrf

    def _report_write_failure(
        self, event: str, ip: str, action: WebTargetAction, message: str
    ) -> None:
        if message in ("step_up_invalid", "step_up_replayed", "step_up_scope"):
            reason = message
        else:
            reason = "write_failed"
        self.app.audit(
            event, ip, reason=reason, name=action.name, error=message or None
        )

    # -- routing / proxy ---------------------------------------------------

    def _handle_path_mode(self, host: str, path: str, query: str) -> None:
        rest = path[len("/__p/") :]
        name, sep, remainder = rest.partition("/")
        target = self.app.targets_by_name.get(name) or self.app.targets_by_port.get(name)
        if target is None:
            self._send(404, render_not_found().encode("utf-8"), "text/html; charset=utf-8")
            return
        if not target.path_mode:
            self._send(
                404,
                render_error_page("404", f"target {target.name} 未开启路径模式，请使用子域名访问。").encode("utf-8"),
                "text/html; charset=utf-8",
            )
            return
        if not sep:
            location = f"/__p/{target.name}/"
            if query:
                location += "?" + query
            self._send_redirect(location, 308)
            return
        upstream_path = "/" + remainder
        self._handle_target(target, upstream_path, query, path_mode=True)
        return

    def _handle_target(
        self,
        target: Target,
        path: str,
        query: str,
        *,
        path_mode: bool,
    ) -> None:
        upgrade = self._is_upgrade_request()
        session = self._require_auth(websocket=upgrade)
        if session is None:
            return
        if upgrade:
            self._proxy_upgrade(target, path, query, path_mode=path_mode)
        else:
            self._proxy_http(target, path, query, path_mode=path_mode)

    def _proxy_http(
        self,
        target: Target,
        path: str,
        query: str,
        *,
        path_mode: bool,
    ) -> None:
        try:
            body = self._read_request_body()
        except BadRequestError as exc:
            self._send(exc.status, (exc.message + "\n").encode("utf-8"), "text/plain; charset=utf-8", close=True)
            return
        request_target = path + (("?" + query) if query else "")
        if not request_target.startswith("/"):
            self._send(400, b"invalid upstream path\n", "text/plain; charset=utf-8", close=True)
            return
        headers = self._upstream_request_headers(target, body, path_mode=path_mode)
        conn: Optional[http.client.HTTPConnection] = None
        try:
            conn = self._make_upstream_connection(target)
            self._upstream_conn = conn
            conn.putrequest(self.command, request_target, skip_host=True, skip_accept_encoding=True)
            for name, value in headers:
                conn.putheader(name, value)
            conn.endheaders(body if body else None)
            response = conn.getresponse()
            self._upstream_resp = response
            self._relay_response(target, path, query, response, path_mode=path_mode)
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True
        except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
            self.app.logger.warning(
                "upstream error target=%s error=%s", target.name, exc.__class__.__name__
            )
            if not self._response_started:
                self._send_upstream_error(str(exc))
            else:
                self.close_connection = True
        finally:
            try:
                if self._upstream_resp is not None:
                    self._upstream_resp.close()
            except Exception:
                pass
            try:
                if conn is not None:
                    conn.close()
            except Exception:
                pass
            self._upstream_conn = None
            self._upstream_resp = None

    def _make_upstream_connection(self, target: Target) -> http.client.HTTPConnection:
        timeout = self.app.cfg.security.idle_timeout_seconds
        if target.scheme == "https":
            context = ssl.create_default_context()
            if target.tls_insecure_skip_verify:
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
            return http.client.HTTPSConnection(
                target.host, target.port, timeout=timeout, context=context
            )
        return http.client.HTTPConnection(target.host, target.port, timeout=timeout)

    def _upstream_request_headers(
        self,
        target: Target,
        body: bytes,
        *,
        path_mode: bool,
    ) -> list[tuple[str, str]]:
        connection_tokens = self._connection_tokens()
        excluded = set(HOP_BY_HOP_HEADERS) | connection_tokens | {
            "host",
            "content-length",
            "expect",
            "cookie",
            "x-forwarded-for",
            "x-forwarded-proto",
            "x-forwarded-host",
            "x-real-ip",
            "forwarded",
        }
        headers: list[tuple[str, str]] = []
        cookie_parts: list[str] = []
        for name, value in self.headers.raw_items():
            lower = name.lower()
            if lower == "cookie":
                cookie_parts.append(value)
                continue
            if lower in excluded:
                continue
            if "\r" in value or "\n" in value:
                continue
            headers.append((name, value))
        cookie = self._strip_gateway_cookies("; ".join(cookie_parts))
        if cookie:
            headers.append(("Cookie", cookie))
        peer_trusted = self.app.is_trusted_peer(self.app.peer_ip(self))
        client_ip = self._client_ip(peer_trusted=peer_trusted)
        original_host = self.headers.get("Host", "")
        external_host = self.app.external_host(original_host)
        forwarded_proto = self._external_scheme(peer_trusted)
        if target.preserve_host:
            host_value = original_host
        else:
            host_value = target.netloc
        headers.append(("Host", host_value))
        headers.append(("X-Forwarded-For", client_ip))
        headers.append(("X-Forwarded-Proto", forwarded_proto))
        headers.append(("X-Forwarded-Host", external_host))
        headers.append(("X-Real-IP", client_ip))
        if path_mode and target.rewrite_html:
            headers = [(k, v) for k, v in headers if k.lower() != "accept-encoding"]
            headers.append(("Accept-Encoding", "identity"))
        has_body = bool(body) or self.command.upper() in ("POST", "PUT", "PATCH")
        original_cl = self.headers.get("Content-Length")
        if has_body or original_cl is not None:
            headers.append(("Content-Length", str(len(body))))
        return headers

    def _strip_gateway_cookies(self, header: str) -> str:
        if not header:
            return ""
        private = (
            self.app.cfg.cookie_name,
            CSRF_COOKIE_NAME,
            PENDING_COOKIE_NAME,
            STEPUP_COOKIE_NAME,
        )
        jar = http.cookies.SimpleCookie()
        try:
            jar.load(header)
        except http.cookies.CookieError:
            jar = None
        if jar:
            for name in list(jar.keys()):
                if name in private:
                    del jar[name]
            return "; ".join(morsel.OutputString() for morsel in jar.values())
        kept = []
        for part in header.split(";"):
            name = part.split("=", 1)[0].strip()
            if name not in private:
                kept.append(part.strip())
        return "; ".join(kept)

    def _relay_response(
        self,
        target: Target,
        path: str,
        query: str,
        response: http.client.HTTPResponse,
        *,
        path_mode: bool,
    ) -> None:
        status = response.status
        content_type = response.headers.get("Content-Type", "")
        should_rewrite = (
            path_mode
            and target.rewrite_html
            and self.command != "HEAD"
            and status == 200
            and content_type.split(";", 1)[0].strip().lower() == "text/html"
        )
        headers = list(response.getheaders())
        if should_rewrite:
            raw = response.read()
            rewritten = self._rewrite_html_body(raw, headers, target, content_type)
            if rewritten is not None:
                body, headers = rewritten
                self._send_proxy_response(
                    target,
                    status,
                    headers,
                    body,
                    path_mode=path_mode,
                    close_after=False,
                )
                return
            # Decompression failed: fall back to byte-for-byte pass-through.
            self._send_proxy_response(
                target,
                status,
                headers,
                raw,
                path_mode=path_mode,
                close_after=False,
                already_read=True,
            )
            return

        has_length = response.headers.get("Content-Length") is not None
        if self.command == "HEAD" or status in (204, 304):
            bodies_allowed = False
        else:
            bodies_allowed = True
        close_after = bodies_allowed and not has_length
        self._send_proxy_response(
            target,
            status,
            headers,
            None,
            path_mode=path_mode,
            close_after=close_after,
            stream=response if bodies_allowed else None,
        )

    def _rewrite_html_body(
        self,
        raw: bytes,
        headers: list[tuple[str, str]],
        target: Target,
        content_type: str,
    ) -> Optional[tuple[bytes, list[tuple[str, str]]]]:
        encoding = ""
        for name, value in headers:
            if name.lower() == "content-encoding":
                encoding = value.strip().lower()
                break
        data = raw
        decoded_encoding = False
        try:
            if encoding in ("gzip", "x-gzip"):
                data = gzip.decompress(raw)
                decoded_encoding = True
            elif encoding == "deflate":
                try:
                    data = zlib.decompress(raw)
                except zlib.error:
                    data = zlib.decompress(raw, -zlib.MAX_WBITS)
                decoded_encoding = True
            elif encoding not in ("", "identity"):
                return None
        except (OSError, EOFError, zlib.error):
            return None
        charset_match = re.search(r"charset\s*=\s*[\"']?([^;\"'\s]+)", content_type, re.I)
        charset = charset_match.group(1) if charset_match else "utf-8"
        try:
            text = data.decode(charset, "surrogateescape")
        except LookupError:
            charset = "utf-8"
            text = data.decode(charset, "surrogateescape")
        rewritten_text = rewrite_html(text, target.name)
        try:
            body = rewritten_text.encode(charset, "surrogateescape")
        except (LookupError, UnicodeEncodeError):
            body = rewritten_text.encode("utf-8")
        new_headers: list[tuple[str, str]] = []
        for name, value in headers:
            lower = name.lower()
            if lower in ("content-length", "content-encoding", "etag", "content-md5", "accept-ranges", "content-range"):
                continue
            if lower == "location":
                value = rewrite_location_url(
                    value,
                    target=target,
                    path_mode=True,
                    external_scheme=self._external_scheme(),
                    external_host=self.app.external_host(self.headers.get("Host", "")),
                )
            elif lower == "refresh":
                value = rewrite_refresh_header(value, target)
            elif lower == "set-cookie":
                value = rewrite_set_cookie_header(value, target, path_mode=True)
            new_headers.append((name, value))
        new_headers.append(("Content-Length", str(len(body))))
        return body, new_headers

    def _send_proxy_response(
        self,
        target: Target,
        status: int,
        headers: list[tuple[str, str]],
        body: Optional[bytes],
        *,
        path_mode: bool,
        close_after: bool,
        stream: Optional[http.client.HTTPResponse] = None,
        already_read: bool = False,
    ) -> None:
        connection_tokens: set[str] = set()
        for name, value in headers:
            if name.lower() == "connection":
                connection_tokens |= {token.strip().lower() for token in value.split(",") if token.strip()}
        filtered: list[tuple[str, str]] = []
        length: Optional[int] = None
        for name, value in headers:
            lower = name.lower()
            if lower in HOP_BY_HOP_HEADERS or lower in connection_tokens:
                continue
            if "\r" in value or "\n" in value:
                continue
            if lower in ("server", "date"):
                continue
            if lower == "content-length":
                try:
                    length = int(value)
                except ValueError:
                    length = None
                continue
            if lower == "location":
                value = rewrite_location_url(
                    value,
                    target=target,
                    path_mode=path_mode,
                    external_scheme=self._external_scheme(),
                    external_host=self.app.external_host(self.headers.get("Host", "")),
                )
            elif lower == "refresh":
                value = rewrite_refresh_header(value, target) if path_mode else value
            elif lower == "set-cookie":
                value = rewrite_set_cookie_header(value, target, path_mode=path_mode)
            filtered.append((name, value))
        if body is not None:
            length = len(body)
        content_type = next((v for k, v in filtered if k.lower() == "content-type"), "")
        if content_type.split(";", 1)[0].strip().lower() == "text/event-stream":
            filtered.append(("X-Accel-Buffering", "no"))
            close_after = True
            length = None
        if length is None and stream is not None:
            close_after = True
        if close_after:
            self.close_connection = True
            filtered.append(("Connection", "close"))
        if length is not None:
            filtered.append(("Content-Length", str(max(0, length))))
        self.send_response(status, http.client.responses.get(status, "Upstream"))
        for name, value in filtered:
            self.send_header(name, value)
        for cookie in self._pending_set_cookies:
            self.send_header("Set-Cookie", cookie)
        self._pending_set_cookies = []
        self.end_headers()
        if body is not None:
            if self.command != "HEAD":
                self.wfile.write(body)
                self.wfile.flush()
            return
        if stream is None or self.command == "HEAD" or status in (204, 304):
            return
        try:
            while True:
                read1 = getattr(stream, "read1", None)
                chunk = read1(65536) if read1 is not None else stream.read(65536)
                if not chunk:
                    break
                self.wfile.write(chunk)
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True
            raise
        finally:
            try:
                stream.close()
            except Exception:
                pass

    def _proxy_upgrade(
        self,
        target: Target,
        path: str,
        query: str,
        *,
        path_mode: bool,
    ) -> None:
        request_target = path + (("?" + query) if query else "")
        headers = self._upstream_request_headers(target, b"", path_mode=path_mode)
        upgrade_value = self.headers.get("Upgrade", "websocket")
        headers = [
            (name, value)
            for name, value in headers
            if name.lower() not in ("content-length", "connection", "upgrade")
        ]
        headers.append(("Connection", "Upgrade"))
        headers.append(("Upgrade", upgrade_value))
        upstream = None
        try:
            timeout = self.app.cfg.security.idle_timeout_seconds
            upstream = socket.create_connection((target.host, target.port), timeout=timeout)
            if target.scheme == "https":
                context = ssl.create_default_context()
                if target.tls_insecure_skip_verify:
                    context.check_hostname = False
                    context.verify_mode = ssl.CERT_NONE
                upstream = context.wrap_socket(upstream, server_hostname=target.host)
            upstream.settimeout(timeout)
            try:
                upstream.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
            request_lines = [f"{self.command} {request_target} HTTP/1.1"]
            for name, value in headers:
                request_lines.append(f"{name}: {value}")
            request_lines.append("")
            request_lines.append("")
            upstream.sendall("\r\n".join(request_lines).encode("latin-1", "replace"))
            raw_response = self._read_raw_headers(upstream)
            if not raw_response:
                self._send_upstream_error("upstream closed during upgrade")
                return
            status, reason, response_headers = self._parse_raw_headers(raw_response)
            if status != 101:
                self.close_connection = True
                self.send_response(status, reason or "Upstream")
                for name, value in response_headers:
                    lower = name.lower()
                    if lower in HOP_BY_HOP_HEADERS or lower in ("server", "date", "content-length"):
                        continue
                    if "\r" in value or "\n" in value:
                        continue
                    self.send_header(name, value)
                for cookie in self._pending_set_cookies:
                    self.send_header("Set-Cookie", cookie)
                self._pending_set_cookies = []
                self.end_headers()
                self.wfile.flush()
                while True:
                    chunk = upstream.recv(65536)
                    if not chunk:
                        break
                    self.connection.sendall(chunk)
                return
            self.close_connection = True
            lines = ["HTTP/1.1 101 Switching Protocols"]
            saw_connection = False
            saw_upgrade = False
            for name, value in response_headers:
                lower = name.lower()
                if lower in ("content-length", "transfer-encoding", "keep-alive", "server", "date"):
                    continue
                if lower not in ("connection", "upgrade") and lower in HOP_BY_HOP_HEADERS:
                    continue
                if lower == "connection":
                    saw_connection = True
                    value = "Upgrade"
                if lower == "upgrade":
                    saw_upgrade = True
                if "\r" in value or "\n" in value:
                    continue
                lines.append(f"{name}: {value}")
            if not saw_connection:
                lines.append("Connection: Upgrade")
            if not saw_upgrade:
                lines.append("Upgrade: " + upgrade_value)
            for cookie in self._pending_set_cookies:
                lines.append("Set-Cookie: " + cookie)
            self._pending_set_cookies = []
            lines.append("")
            lines.append("")
            self.connection.sendall("\r\n".join(lines).encode("latin-1", "replace"))
            self._response_started = True
            self._relay_sockets(self.connection, upstream)
        except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
            self.app.logger.warning(
                "upgrade failed target=%s error=%s", target.name, exc.__class__.__name__
            )
            if not self._response_started:
                self._send_upstream_error("websocket upstream unavailable")
            self.close_connection = True
        finally:
            if upstream is not None:
                try:
                    upstream.close()
                except OSError:
                    pass

    def _read_raw_headers(self, sock: socket.socket, limit: int = 65536) -> bytes:
        data = bytearray()
        while True:
            chunk = sock.recv(1)
            if not chunk:
                return bytes(data)
            data.extend(chunk)
            if data.endswith(b"\r\n\r\n"):
                return bytes(data)
            if len(data) > limit:
                raise http.client.HTTPException("upstream headers too large")

    def _parse_raw_headers(self, raw: bytes) -> tuple[int, str, list[tuple[str, str]]]:
        text = raw.decode("latin-1", "replace")
        lines = text.split("\r\n")
        if not lines:
            raise http.client.HTTPException("empty upstream response")
        parts = lines[0].split(" ", 2)
        if len(parts) < 2 or not parts[1].isdigit():
            raise http.client.HTTPException("invalid upstream status line")
        status = int(parts[1])
        reason = parts[2] if len(parts) > 2 else ""
        headers: list[tuple[str, str]] = []
        for line in lines[1:]:
            if not line:
                continue
            if ":" not in line:
                continue
            name, value = line.split(":", 1)
            headers.append((name.strip(), value.strip()))
        return status, reason, headers

    def _relay_sockets(self, client: socket.socket, upstream: socket.socket) -> None:
        sockets = [client, upstream]
        try:
            while True:
                readable, _, exceptional = select.select(sockets, [], sockets, 1.0)
                if exceptional:
                    return
                if not readable:
                    continue
                for source in readable:
                    try:
                        data = source.recv(65536)
                    except (ConnectionResetError, OSError):
                        return
                    if not data:
                        return
                    destination = upstream if source is client else client
                    try:
                        destination.sendall(data)
                    except (BrokenPipeError, ConnectionResetError, OSError):
                        return
        finally:
            self.close_connection = True

    # -- request body ------------------------------------------------------

    def _read_request_body(self, max_limit: Optional[int] = None) -> bytes:
        limit = self.app.cfg.security.max_body_bytes
        if max_limit is not None:
            limit = max_limit if limit == 0 else min(limit, max_limit)
        te_values = self.headers.get_all("Transfer-Encoding", []) or []
        cl_values = self.headers.get_all("Content-Length", []) or []
        if te_values and cl_values:
            raise BadRequestError(400, "both Transfer-Encoding and Content-Length present")
        if len(te_values) > 1:
            raise BadRequestError(400, "multiple Transfer-Encoding headers")
        if te_values:
            if te_values[0].strip().lower() != "chunked":
                raise BadRequestError(501, "unsupported Transfer-Encoding")
            return self._read_chunked_body(limit)
        if not cl_values:
            return b""
        lengths = {value.strip() for value in cl_values}
        if len(lengths) != 1:
            raise BadRequestError(400, "conflicting Content-Length headers")
        try:
            length = int(lengths.pop())
        except ValueError as exc:
            raise BadRequestError(400, "invalid Content-Length") from exc
        if length < 0:
            raise BadRequestError(400, "negative Content-Length")
        if limit and length > limit:
            raise BadRequestError(413, "request body too large")
        self.connection.settimeout(self.app.cfg.security.idle_timeout_seconds)
        return self._read_exact(length)

    def _read_exact(self, count: int) -> bytes:
        chunks = bytearray()
        while len(chunks) < count:
            chunk = self.rfile.read(count - len(chunks))
            if not chunk:
                raise BadRequestError(400, "request body ended early")
            chunks.extend(chunk)
        return bytes(chunks)

    def _read_chunked_body(self, limit: int) -> bytes:
        self.connection.settimeout(self.app.cfg.security.idle_timeout_seconds)
        chunks = bytearray()
        while True:
            line = self.rfile.readline(8192)
            if not line:
                raise BadRequestError(400, "truncated chunked body")
            if len(line) > 8192 or not line.endswith(b"\r\n"):
                raise BadRequestError(400, "invalid chunk line")
            size_text = line[:-2].split(b";", 1)[0].strip()
            try:
                size = int(size_text, 16)
            except ValueError as exc:
                raise BadRequestError(400, "invalid chunk size") from exc
            if size < 0:
                raise BadRequestError(400, "invalid chunk size")
            if size == 0:
                while True:
                    trailer = self.rfile.readline(8192)
                    if not trailer:
                        raise BadRequestError(400, "truncated chunk trailers")
                    if trailer in (b"\r\n", b"\n"):
                        break
                    if len(trailer) > 8192:
                        raise BadRequestError(400, "trailer too long")
                return bytes(chunks)
            if limit and len(chunks) + size > limit:
                raise BadRequestError(413, "request body too large")
            chunks.extend(self._read_exact(size))
            ending = self._read_exact(2)
            if ending != b"\r\n":
                raise BadRequestError(400, "invalid chunk terminator")

    # -- response helpers --------------------------------------------------

    def _send_json(self, status: int, payload: dict) -> None:
        body = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
        self._send(
            status,
            body,
            "application/json; charset=utf-8",
            extra_headers=[("Cache-Control", "no-store")],
        )

    def _send_security_page(self, status: int, body: bytes) -> None:
        self._send(
            status,
            body,
            "text/html; charset=utf-8",
            extra_headers=[
                ("Cache-Control", "no-store"),
                ("X-Frame-Options", "DENY"),
                ("Referrer-Policy", "no-referrer"),
                (
                    "Content-Security-Policy",
                    "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
                    "base-uri 'none'; frame-ancestors 'none'",
                ),
            ],
        )

    def _send_redirect(self, location: str, status: int) -> None:
        body = b""
        self._send(
            status,
            body,
            "text/plain; charset=utf-8",
            extra_headers=[("Location", location), ("Cache-Control", "no-store")],
        )

    def _send_upstream_error(self, detail: str) -> None:
        if self._wants_json():
            self._send_json(502, {"error": "bad_gateway", "message": "上游应用不可用"})
        else:
            self._send(
                502,
                render_error_page("502", "上游应用不可用，请检查目标服务和端口。").encode("utf-8"),
                "text/html; charset=utf-8",
                close=True,
            )

    def _send(
        self,
        status: int,
        body: bytes,
        content_type: str,
        *,
        extra_headers: Optional[list[tuple[str, str]]] = None,
        close: bool = False,
    ) -> None:
        if self._response_started:
            self.close_connection = True
            return
        self.send_response(status, http.client.responses.get(status))
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        for name, value in extra_headers or []:
            self.send_header(name, value)
        for cookie in self._pending_set_cookies:
            self.send_header("Set-Cookie", cookie)
        self._pending_set_cookies = []
        if close:
            self.close_connection = True
            self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD" and body:
            self.wfile.write(body)
            self.wfile.flush()


# ---------------------------------------------------------------------------
# CLI helpers
# ---------------------------------------------------------------------------


def parse_public_url_for_init(public_url: str) -> tuple[str, Optional[int], str]:
    parsed = urllib.parse.urlsplit(public_url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ConfigError("public_url 必须是 http:// 或 https:// 开头的绝对 URL")
    host = parsed.hostname.lower().rstrip(".")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ConfigError("public_url 端口非法") from exc
    return parsed.scheme, port, host


def infer_cookie_domain(base_domain: str) -> str:
    if base_domain == "localhost" or _is_ip_literal(base_domain):
        return ""
    return "." + base_domain


def write_config_file(path: str, cfg: Config, *, force: bool = False) -> None:
    absolute = os.path.abspath(path)
    parent = os.path.dirname(absolute) or "."
    os.makedirs(parent, exist_ok=True)
    if os.path.exists(absolute) and not force:
        raise ConfigError(f"配置文件已存在: {path}（如要覆盖请加 --force）")
    payload = json.dumps(cfg.to_dict(), ensure_ascii=False, indent=2) + "\n"
    fd, temp_path = tempfile.mkstemp(prefix=".meowgate-", suffix=".tmp", dir=parent)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temp_path, 0o600)
        os.replace(temp_path, absolute)
        try:
            dir_fd = os.open(parent, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
    except Exception:
        try:
            os.unlink(temp_path)
        except OSError:
            pass
        raise


def load_config_data(path: str) -> dict:
    """Read the raw JSON object, without building a Config yet."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except FileNotFoundError as exc:
        raise ConfigError(f"找不到配置文件: {path}（可先运行 meowgate init）") from exc
    except OSError as exc:
        raise ConfigError(f"无法读取配置文件 {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ConfigError(
            f"配置文件不是合法 JSON: {path}:{exc.lineno}:{exc.colno}: {exc.msg}"
        ) from exc
    if not isinstance(data, dict):
        raise ConfigError("配置文件顶层必须是 JSON 对象")
    return data


def write_config_data_atomic(path: str, data: dict) -> None:
    """Write JSON atomically: temp file in the same directory + os.replace."""
    absolute = os.path.abspath(path)
    parent = os.path.dirname(absolute) or "."
    payload = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    fd, temp_path = tempfile.mkstemp(prefix=".meowgate-", suffix=".tmp", dir=parent)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.chmod(temp_path, 0o600)
        except OSError:
            pass
        os.replace(temp_path, absolute)
        try:
            dir_fd = os.open(parent, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
    except Exception:
        try:
            os.unlink(temp_path)
        except OSError:
            pass
        raise


def backup_config_file(path: str) -> Optional[str]:
    """Keep exactly one backup at `<config>.bak`, replaced atomically."""
    absolute = os.path.abspath(path)
    if not os.path.exists(absolute):
        return None
    backup = absolute + ".bak"
    parent = os.path.dirname(absolute) or "."
    try:
        with open(absolute, "rb") as source:
            raw = source.read()
    except OSError as exc:
        raise ConfigError(f"无法读取配置文件做备份 {path}: {exc}") from exc
    fd, temp_path = tempfile.mkstemp(prefix=".meowgate-bak-", suffix=".tmp", dir=parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            shutil.copymode(absolute, temp_path)
        except OSError:
            pass
        os.replace(temp_path, backup)
    except Exception:
        try:
            os.unlink(temp_path)
        except OSError:
            pass
        raise
    return backup


def _pad(text: str, width: int) -> str:
    display = sum(2 if ord(ch) > 0x2E80 else 1 for ch in text)
    return text + " " * max(0, width - display)


# ---------------------------------------------------------------------------
# Web console: target form parsing, SSRF rules and write access
# ---------------------------------------------------------------------------

_WEB_FORM_TRUE = {"1", "true", "on", "yes"}


def validate_web_target_host(cfg: Config, value: str) -> str:
    """Validate the `host` field submitted through the web form.

    The form is not the CLI: it is reachable by anyone holding a session, so it
    is stricter.  Only IPv4/IPv6 *literals* are accepted (no hostnames at all,
    which rules out DNS rebinding), and non-loopback addresses additionally need
    ``security.allow_non_loopback_targets = true`` in the config file.
    """
    raw = (value or "").strip() or "127.0.0.1"
    host = raw
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if not _is_ip_literal(host):
        raise ConfigError(
            f"host 只接受 IPv4/IPv6 字面量（{raw!r} 不是），网页表单不接受主机名（防止 DNS rebinding）"
        )
    host = validate_host_value(host, "target.host")
    if not is_loopback_host(host) and not cfg.security.allow_non_loopback_targets:
        raise ConfigError(
            f"网页表单不允许把 host 指向非 loopback 地址（{host}）；"
            "如确需，请先以 CLI 在配置里设置 security.allow_non_loopback_targets=true"
        )
    return host


def parse_web_target_action(cfg: Config, form: dict[str, str]) -> WebTargetAction:
    """Validate the add-target form once, before the step-up TOTP page."""
    name = (form.get("name") or "").strip()
    validate_target_name(name, label="target")
    if any(target.name == name for target in cfg.targets):
        raise ConfigError(f"target 重名: {name}（配置里已存在，换一个名字）")
    port_text = (form.get("port") or "").strip()
    if not port_text.isdigit():
        raise ConfigError(f"port 必须是 1..65535 的整数（当前 {port_text!r}）")
    port = validate_target_port(int(port_text))
    same_port = [target.name for target in cfg.targets if target.port == port]
    if same_port:
        raise ConfigError(
            f"端口 {port} 已被 target {', '.join(same_port)} 使用；"
            "每个 target 需要唯一的本地端口"
        )
    host = validate_web_target_host(cfg, (form.get("host") or "127.0.0.1"))
    notes = (form.get("notes") or "").strip()
    if len(notes) > WEB_TARGET_NOTE_MAX_CHARS:
        raise ConfigError(f"notes 最多 {WEB_TARGET_NOTE_MAX_CHARS} 个字符")
    return WebTargetAction(
        action="add",
        name=name,
        port=port,
        host=host,
        scheme="http",
        path_mode=(form.get("path_mode") or "").strip().lower() in _WEB_FORM_TRUE,
        preserve_host=(form.get("preserve_host") or "").strip().lower() in _WEB_FORM_TRUE,
        notes=notes,
    )


def config_write_status(path: str) -> tuple[bool, str]:
    """Can the running service actually rewrite the config file?

    Checked once at startup (the console greys out "添加面板" when it cannot) and
    again right before every write.  The message is deliberately human: the most
    common cause is systemd's ProtectSystem=strict or a root-owned file.
    """
    if not path:
        return False, "服务启动时没有拿到 -config 路径，无法写入配置文件；请用 meowgate serve -config ... 启动"
    absolute = os.path.abspath(path)
    parent = os.path.dirname(absolute) or "."
    user = getpass.getuser() or "?"
    if not os.path.exists(absolute):
        return False, f"找不到配置文件：{absolute}（请检查 -config 路径）"
    if not os.access(absolute, os.W_OK):
        return (
            False,
            f"配置文件不可写：{absolute}（服务用户 {user} 没有写权限）。"
            f"请执行 sudo chown {user} {absolute}，或在 systemd unit 里加 "
            f"ReadWritePaths={parent} 后 daemon-reload + restart；"
            "也可以继续用 CLI：sudo meowgate targets add ...",
        )
    if not os.access(parent, os.W_OK | os.X_OK):
        return (
            False,
            f"配置目录不可写：{parent}（服务用户 {user} 无法创建临时文件/备份）。"
            f"请执行 sudo chown {user} {parent}，或在 unit 里加 ReadWritePaths={parent}",
        )
    return True, ""


def target_public_url(cfg: Config, target: Target) -> str:
    parsed = urllib.parse.urlsplit(cfg.public_url)
    host = f"{target.name}.{cfg.base_domain}"
    try:
        public_port = parsed.port
    except ValueError:
        public_port = None
    if public_port and public_port not in (80, 443):
        host = netloc_for(host, public_port)
    return f"{parsed.scheme}://{host}/"


def target_path_mode_url(cfg: Config, target: Target) -> str:
    return f"{cfg.public_url.rstrip('/')}/__p/{target.name}/"


def probe_target_port(host: str, port: int, timeout: float = 0.2) -> bool:
    sock = None
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        return True
    except OSError:
        return False
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def parse_add_target_spec(spec: str) -> tuple[str, int]:
    """Accept `8080`, `name:8080`; `--name` overrides the parsed name later."""
    text = (spec or "").strip()
    if not text:
        raise ConfigError("target 不能为空（示例: 8080 或 portainer:9000）")
    if text.isdigit():
        port = validate_target_port(int(text))
        return f"p{port}", port
    name, sep, port_text = text.partition(":")
    if not sep or not name or not port_text:
        raise ConfigError("target 格式为 PORT 或 NAME:PORT（例如 8080 / portainer:9000）")
    if not port_text.isdigit():
        raise ConfigError(f"target 端口必须是 1..65535 的整数（当前 {port_text!r}）")
    validate_target_name(name)
    return name, validate_target_port(int(port_text))


def _load_config_for_edit(path: str) -> tuple[dict, Config]:
    data = load_config_data(path)
    cfg = Config.from_dict(data)
    # Never edit a config that is already broken: the CLI would not be able to
    # tell whether the file on disk is usable by a running server.
    validate_config(cfg)
    return data, cfg


def cmd_targets_list(args: argparse.Namespace) -> int:
    cfg, _ = load_config(args.config)
    if not cfg.targets:
        print("尚未配置任何 target。用 meowgate targets add 添加。")
        return 0
    probe = not getattr(args, "no_probe", False)
    print(
        " ".join(
            [
                _pad("NAME", 16),
                _pad("PORT", 7),
                _pad("SCHEME", 8),
                _pad("HOST", 16),
                _pad("PATH_MODE", 11),
                _pad("PRESERVE", 10),
                _pad("ONLINE", 8),
                "URL",
            ]
        )
    )
    for target in cfg.targets:
        if probe:
            online = "在线" if probe_target_port(target.host, target.port) else "离线"
        else:
            online = "-"
        print(
            " ".join(
                [
                    _pad(target.name, 16),
                    _pad(str(target.port), 7),
                    _pad(target.scheme, 8),
                    _pad(target.host, 16),
                    _pad("yes" if target.path_mode else "no", 11),
                    _pad("yes" if target.preserve_host else "no", 10),
                    _pad(online, 8),
                    target_public_url(cfg, target),
                ]
            )
        )
        if target.notes:
            print("    notes: " + target.notes)
    if not probe:
        print("（--no-probe：未做端口探测）", file=sys.stderr)
    return 0


def cmd_targets_add(args: argparse.Namespace) -> int:
    path = args.config
    data, cfg = _load_config_for_edit(path)
    name, port = parse_add_target_spec(args.spec)
    if args.name:
        name = args.name.strip()
        validate_target_name(name, label="--name")
    scheme = (args.scheme or "http").lower()
    if scheme not in ("http", "https"):
        raise ConfigError("--scheme 只允许 http 或 https")
    host = (args.host or "127.0.0.1").strip()
    validate_host_value(host, "target.host")
    if any(target.name == name for target in cfg.targets):
        raise ConfigError(f"target 重名: {name}（配置里已存在）")
    same_port = [target.name for target in cfg.targets if target.port == port]
    if same_port:
        print(
            f"警告: 端口 {port} 已被 target {', '.join(same_port)} 使用；"
            "meowgate 要求每个 target 使用唯一的本地端口（按端口路由不能有歧义）。",
            file=sys.stderr,
        )
    entry: dict = {"name": name, "port": port, "host": host, "scheme": scheme}
    if args.no_path_mode:
        entry["path_mode"] = False
    if args.preserve_host:
        entry["preserve_host"] = True
    if args.notes:
        entry["notes"] = args.notes
    candidate = dict(data)
    candidate["targets"] = list(data.get("targets") or []) + [entry]
    # Validate the whole candidate before touching the file.
    try:
        candidate_cfg = Config.from_dict(candidate)
        warnings = validate_config(candidate_cfg)
    except ConfigError as exc:
        if same_port and "端口重复" in str(exc):
            raise ConfigError(str(exc) + "；本次未写入任何内容") from exc
        raise
    backup = backup_config_file(path)
    write_config_data_atomic(path, candidate)
    new_target = next(t for t in candidate_cfg.targets if t.name == name)
    print(f"已添加 target: {name} -> {new_target.upstream_origin}")
    print(f"对外地址: {target_public_url(candidate_cfg, new_target)}")
    if new_target.path_mode:
        print(f"路径模式: {target_path_mode_url(candidate_cfg, new_target)}")
    if backup:
        print(f"已备份旧配置: {backup}")
    for warning in warnings:
        print("提示: " + warning, file=sys.stderr)
    print(f"下一步: meowgate reload -config {path}   # 让运行中的 serve 热加载，无需重启")
    return 0


def cmd_targets_remove(args: argparse.Namespace) -> int:
    path = args.config
    data, cfg = _load_config_for_edit(path)
    names = [target.name for target in cfg.targets]
    if args.name not in names:
        raise ConfigError(
            f"找不到 target: {args.name}（现有: {', '.join(names) if names else '无'}）"
        )
    candidate = dict(data)
    candidate["targets"] = [
        item for item in (data.get("targets") or []) if item.get("name") != args.name
    ]
    candidate_cfg = Config.from_dict(candidate)
    validate_config(candidate_cfg)
    backup = backup_config_file(path)
    write_config_data_atomic(path, candidate)
    print(f"已删除 target: {args.name}（剩余 {len(candidate_cfg.targets)} 个）")
    if backup:
        print(f"已备份旧配置: {backup}")
    print(f"下一步: meowgate reload -config {path}   # 让运行中的 serve 热加载，无需重启")
    return 0


def cmd_targets(args: argparse.Namespace) -> int:
    """Fallback when `targets` is called without a subcommand."""
    print(
        "用法: meowgate targets {list|add|remove} ...\n"
        "  meowgate targets list -config /etc/meowgate/meowgate.json\n"
        "  meowgate targets add 8080 -config /etc/meowgate/meowgate.json\n"
        "  meowgate targets remove p8080 -config /etc/meowgate/meowgate.json",
        file=sys.stderr,
    )
    return 2


# ---------------------------------------------------------------------------
# pid file, SIGHUP reload and the `reload` command
# ---------------------------------------------------------------------------


def _read_pid_file(path: str) -> Optional[int]:
    try:
        with open(path, "r", encoding="ascii", errors="replace") as handle:
            text = handle.read().strip().split()
    except OSError:
        return None
    if not text or not text[0].isdigit():
        return None
    pid = int(text[0])
    return pid if pid > 0 else None


def _pid_alive(pid: int) -> bool:
    if os.name != "posix" or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def write_pid_file(path: str) -> bool:
    """Write the pid file; a permission problem is a warning, never fatal."""
    absolute = os.path.abspath(path)
    parent = os.path.dirname(absolute) or "."
    try:
        fd, temp_path = tempfile.mkstemp(prefix=".meowgate-pid-", suffix=".tmp", dir=parent)
        try:
            with os.fdopen(fd, "w", encoding="ascii", newline="\n") as handle:
                handle.write(f"{os.getpid()}\n")
                handle.flush()
                os.fsync(handle.fileno())
            try:
                os.chmod(temp_path, 0o644)
            except OSError:
                pass
            os.replace(temp_path, absolute)
        except Exception:
            try:
                os.unlink(temp_path)
            except OSError:
                pass
            raise
        return True
    except OSError as exc:
        logging.getLogger(LOGGER_NAME).warning(
            "无法写入 pid_file %s: %s（服务继续运行，reload 会改用进程扫描）", path, exc
        )
        return False


def remove_pid_file(path: str) -> None:
    try:
        if _read_pid_file(path) == os.getpid():
            os.unlink(path)
    except OSError:
        pass


def touch_pid_file(path: str) -> bool:
    """Refresh the pid file mtime so `reload` can confirm the reload happened."""
    try:
        os.utime(path, None)
        return True
    except OSError:
        return False


def reload_gateway_config(
    app: GatewayApp,
    path: str,
    *,
    logger: Optional[logging.Logger] = None,
) -> bool:
    """Re-read `path` and swap it in.  A bad config keeps the old one running."""
    log = logger or logging.getLogger(LOGGER_NAME)
    old_targets = len(app.cfg.targets)
    app.config_path = path
    try:
        cfg, warnings = load_config(path)
        for warning in warnings:
            log.warning("config reload warning: %s", warning)
        if cfg.listen != app.cfg.listen:
            log.warning(
                "config reload: listen 变更 (%s -> %s) 需要重启进程才生效，已忽略",
                app.cfg.listen,
                cfg.listen,
            )
        if cfg.pid_file != app.cfg.pid_file:
            log.warning(
                "config reload: pid_file 变更 (%s -> %s) 需要重启进程才生效，已忽略",
                app.cfg.pid_file,
                cfg.pid_file,
            )
        # Apply the rest of the config, but keep the values the running process
        # cannot change without a restart.
        cfg.listen = app.cfg.listen
        cfg.pid_file = app.cfg.pid_file
        app.apply_config(cfg)
    except ConfigError as exc:
        log.error(
            "config reload FAILED path=%s targets=%d error=%s (keeping the previous config)",
            path,
            old_targets,
            exc,
        )
        app.audit("config_reload_failed", "-", path=path, targets=old_targets, error=str(exc))
        return False
    except Exception:
        log.exception(
            "config reload FAILED path=%s targets=%d (keeping the previous config)",
            path,
            old_targets,
        )
        app.audit("config_reload_failed", "-", path=path, targets=old_targets, error="unexpected")
        return False
    log.info(
        "config reload OK path=%s targets=%d (was %d)",
        path,
        len(cfg.targets),
        old_targets,
    )
    app.audit("config_reload", "-", path=path, targets=len(cfg.targets))
    return True


def _read_proc_cmdline(pid: int) -> Optional[list[str]]:
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as handle:
            raw = handle.read()
    except OSError:
        return None
    return [part.decode("utf-8", "replace") for part in raw.split(b"\x00") if part]


def find_serve_pids(cfg: Config, config_path: str) -> list[int]:
    """Locate running `serve` processes: pid file first, then /proc, then pgrep."""
    pid = _read_pid_file(cfg.pid_file)
    if pid is not None and _pid_alive(pid):
        return [pid]
    if os.name != "posix":
        return []
    wanted = os.path.abspath(config_path)
    matches: set[int] = set()
    try:
        entries = list(os.scandir("/proc"))
    except OSError:
        entries = []
    for entry in entries:
        if not entry.name.isdigit():
            continue
        candidate = int(entry.name)
        if candidate == os.getpid():
            continue
        args = _read_proc_cmdline(candidate)
        if not args or "serve" not in args:
            continue
        if not any("meowgate" in arg for arg in args):
            continue
        configs = [arg for arg in args if arg.endswith(".json")]
        if configs and wanted not in {os.path.abspath(arg) for arg in configs}:
            continue
        matches.add(candidate)
    if not matches and shutil.which("pgrep"):
        try:
            completed = subprocess.run(
                ["pgrep", "-f", "meowgate"],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=5,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            completed = None
        if completed is not None:
            for line in completed.stdout.split():
                if not line.isdigit():
                    continue
                candidate = int(line)
                if candidate == os.getpid():
                    continue
                args = _read_proc_cmdline(candidate) or []
                if "serve" not in args:
                    continue
                matches.add(candidate)
    return sorted(matches)


def cmd_reload(args: argparse.Namespace) -> int:
    # Validate first: a broken config is reported here instead of being pushed
    # into the running server.
    cfg, warnings = load_config(args.config)
    for warning in warnings:
        print("提示: " + warning, file=sys.stderr)
    if not hasattr(signal, "SIGHUP"):
        raise ConfigError(
            "当前平台不支持 SIGHUP（Windows 没有该信号）；"
            "请在 Linux 服务器上运行 meowgate reload，或用 systemctl restart meowgate"
        )
    pids = find_serve_pids(cfg, args.config)
    if not pids:
        raise ConfigError(
            f"找不到正在运行的 serve 进程（pid_file={cfg.pid_file}，配置={args.config}）；"
            "请确认服务已启动，或用 systemctl status meowgate 查看"
        )
    before_mtime: Optional[float] = None
    try:
        before_mtime = os.stat(cfg.pid_file).st_mtime_ns
    except OSError:
        before_mtime = None
    started = time.time()
    for pid in pids:
        try:
            os.kill(pid, signal.SIGHUP)
        except ProcessLookupError as exc:
            raise ConfigError(f"进程 {pid} 不存在（可能刚刚退出）") from exc
        except PermissionError as exc:
            raise ConfigError(f"没有权限向 PID {pid} 发送 SIGHUP（请用 root 执行）") from exc
        except OSError as exc:
            raise ConfigError(f"向 PID {pid} 发送 SIGHUP 失败: {exc}") from exc
    print(f"已向 PID {', '.join(str(pid) for pid in pids)} 发送 SIGHUP（配置校验通过，targets={len(cfg.targets)}）")
    deadline = started + 2.0
    confirmed = False
    while time.time() < deadline:
        time.sleep(0.05)
        if not all(_pid_alive(pid) for pid in pids):
            raise ConfigError("服务进程在重载后退出，请查看服务日志（旧配置本应被保留）")
        if before_mtime is not None:
            try:
                current = os.stat(cfg.pid_file).st_mtime_ns
            except OSError:
                current = None
            if current is not None and current != before_mtime:
                confirmed = True
                break
    elapsed = time.time() - started
    if confirmed:
        print(f"热重载完成: 用时 {elapsed:.2f}s，targets={len(cfg.targets)}（详见服务日志）")
        return 0
    print(
        "已发送 SIGHUP，但 2 秒内未观察到 pid_file 更新时间；"
        "请查看服务日志确认（journalctl -u meowgate -n 20）。",
        file=sys.stderr,
    )
    return 0


def prompt_value(label: str, default: str, *, stdin_tty: bool) -> str:
    if not stdin_tty:
        return default
    try:
        value = input(f"{label} [{default}]: ").strip()
    except EOFError:
        return default
    return value or default


def read_new_password(args: argparse.Namespace, *, confirm: bool = True) -> str:
    password_file = getattr(args, "password_file", None)
    if password_file:
        try:
            with open(password_file, "r", encoding="utf-8") as handle:
                password = handle.read().rstrip("\r\n")
        except OSError as exc:
            raise ConfigError(f"无法读取密码文件: {exc}") from exc
        if not password:
            raise ConfigError("密码文件为空")
        return password
    if getattr(args, "password_stdin", False):
        password = sys.stdin.readline().rstrip("\r\n")
        if not password:
            raise ConfigError("stdin 没有读到密码")
        return password
    if sys.stdin.isatty():
        try:
            with warnings.catch_warnings(record=True) as captured:
                warnings.simplefilter("always", getpass.GetPassWarning)
                password = getpass.getpass("设置密码: ")
            if any(issubclass(item.category, getpass.GetPassWarning) for item in captured):
                print(
                    "警告: 当前终端无法关闭回显，刚才输入的密码可能已显示；"
                    "建议改用 --password-stdin 或 --password-file。",
                    file=sys.stderr,
                )
            if confirm:
                with warnings.catch_warnings(record=True) as captured_again:
                    warnings.simplefilter("always", getpass.GetPassWarning)
                    again = getpass.getpass("再次输入密码: ")
                if any(issubclass(item.category, getpass.GetPassWarning) for item in captured_again):
                    print(
                        "警告: 当前终端无法关闭回显，刚才输入的密码可能已显示。",
                        file=sys.stderr,
                    )
                if not hmac.compare_digest(password, again):
                    raise ConfigError("两次输入的密码不一致")
        except EOFError as exc:
            raise ConfigError("读取密码失败（stdin 已结束）") from exc
        return password
    password = sys.stdin.readline().rstrip("\r\n")
    if not password:
        raise ConfigError(
            "非交互模式需要密码：请用 --password-stdin 或 --password-file 提供"
        )
    print("提示: 当前 stdin 不是 TTY，密码从 stdin 读取（无回显控制）。", file=sys.stderr)
    return password


def parse_target_arg(value: str) -> Target:
    text = value.strip()
    if not text:
        raise ConfigError("--target 不能为空")
    if "@" in text:
        name_port, host = text.split("@", 1)
    else:
        name_port, host = text, "127.0.0.1"
    name, sep, port_text = name_port.partition(":")
    if not sep or not name or not port_text.isdigit():
        raise ConfigError("--target 格式为 NAME:PORT[@HOST]（例如 portainer:9000@127.0.0.1）")
    port = int(port_text)
    return Target(name=name, port=port, host=host)


def cmd_init(args: argparse.Namespace) -> int:
    path = args.config
    if os.path.exists(path) and not args.force:
        raise ConfigError(f"配置文件已存在: {path}（如要覆盖请加 --force）")
    stdin_tty = sys.stdin.isatty()
    public_url = args.public_url
    if not public_url:
        public_url = prompt_value("公开访问地址（nginx 对外 URL）", "https://gw.example.com", stdin_tty=stdin_tty)
    scheme, public_port, base_domain = parse_public_url_for_init(public_url)
    if args.base_domain:
        base_domain = validate_domain_or_ip(args.base_domain, "--base-domain")
        if base_domain != urllib.parse.urlsplit(public_url).hostname:
            raise ConfigError("--base-domain 必须与 --public-url 的主机名一致")
    listen = args.listen or prompt_value("监听地址", "127.0.0.1:8099", stdin_tty=stdin_tty)
    parse_listen_address(listen)
    username = args.username or prompt_value("用户名", "admin", stdin_tty=stdin_tty)
    if args.cookie_domain is not None:
        cookie_domain = args.cookie_domain
    else:
        cookie_domain = infer_cookie_domain(base_domain)
    password = read_new_password(args, confirm=stdin_tty)
    if len(password) < 8:
        raise ConfigError("密码至少 8 个字符")
    if len(password) < 12:
        print("建议: 密码长度至少 12 个字符。", file=sys.stderr)
    targets = [parse_target_arg(value) for value in (args.target or [])]
    if stdin_tty and not targets:
        add_target = input("现在添加一个 target 吗？[y/N]: ").strip().lower()
        while add_target in ("y", "yes"):
            target_value = input("target（格式 NAME:PORT，例如 portainer:9000）: ").strip()
            if target_value:
                targets.append(parse_target_arg(target_value))
            add_target = input("继续添加？[y/N]: ").strip().lower()
    totp_secret = generate_totp_secret(20)
    cfg = Config(
        listen=listen,
        public_url=public_url.rstrip("/"),
        base_domain=base_domain,
        cookie_domain=cookie_domain,
        cookie_name="meowgate_session",
        session_ttl_hours=12,
        secure_cookie=(scheme == "https"),
        trusted_proxies=args.trusted_proxy or ["127.0.0.1/32", "::1/128"],
        sliding_renewal=False,
        session_secret=b64url_encode(secrets.token_bytes(32)),
        auth=AuthConfig(
            username=username,
            password_hash=hash_password(password),
            totp_secret=totp_secret,
            totp_issuer=args.totp_issuer,
            totp_account=args.totp_account or f"{username}@{base_domain}",
        ),
        security=SecurityConfig(),
        targets=targets,
    )
    warnings = validate_config(cfg)
    try:
        write_config_file(path, cfg, force=args.force)
    except OSError as exc:
        raise ConfigError(f"无法写入配置文件 {path}: {exc}") from exc
    print(f"已写入配置文件: {path}（权限 0600）")
    for warning in warnings:
        print("提示: " + warning, file=sys.stderr)
    print()
    print("TOTP Base32 secret:", totp_secret)
    print(
        "otpauth URI:",
        build_otpauth_uri(
            totp_secret,
            issuer=cfg.auth.totp_issuer,
            account=cfg.auth.totp_account,
        ),
    )
    print()
    print("下一步: 把 URI/secret 录入验证器，然后运行:")
    print(f"  meowgate serve -config {path}")
    if not targets:
        print(
            "注意: 还没有 targets；可用 "
            f"`meowgate targets add 8080 -config {path}` 添加（之后 reload 即可，无需重启）。"
        )
    return 0


def cmd_passwd(args: argparse.Namespace) -> int:
    cfg, _ = load_config(args.config)
    password = read_new_password(args, confirm=sys.stdin.isatty())
    if len(password) < 8:
        raise ConfigError("密码至少 8 个字符")
    cfg.auth.password_hash = hash_password(password)
    try:
        write_config_file(args.config, cfg, force=True)
    except OSError as exc:
        raise ConfigError(f"无法写入配置文件 {args.config}: {exc}") from exc
    print(f"密码已更新: {args.config}")
    print("提示: 若未配置独立 session_secret，旧会话会失效。")
    return 0


def cmd_totp(args: argparse.Namespace) -> int:
    cfg, _ = load_config(args.config)
    if args.regenerate:
        cfg.auth.totp_secret = generate_totp_secret(20)
        try:
            write_config_file(args.config, cfg, force=True)
        except OSError as exc:
            raise ConfigError(f"无法写入配置文件 {args.config}: {exc}") from exc
        print("已重新生成 TOTP secret 并写入配置（旧的验证器条目将失效）。")
    print("TOTP Base32 secret:", cfg.auth.totp_secret)
    print(
        "otpauth URI:",
        build_otpauth_uri(
            cfg.auth.totp_secret,
            issuer=cfg.auth.totp_issuer,
            account=cfg.auth.totp_account,
        ),
    )
    return 0


def _decode_proc_ipv4(hex_text: str) -> str:
    value = int(hex_text, 16)
    return socket.inet_ntoa(struct.pack("<I", value))


def _decode_proc_ipv6(hex_text: str) -> str:
    raw = bytes.fromhex(hex_text)
    if len(raw) != 16:
        return hex_text
    words = [raw[i : i + 4][::-1] for i in range(0, 16, 4)]
    return socket.inet_ntop(socket.AF_INET6, b"".join(words))


def _proc_listening_ports() -> list[dict]:
    results: list[dict] = []
    inode_names: dict[str, tuple[str, str]] = {}
    try:
        for pid_entry in os.scandir("/proc"):
            if not pid_entry.name.isdigit():
                continue
            pid = pid_entry.name
            comm = "?"
            try:
                with open(f"/proc/{pid}/comm", "r", encoding="utf-8", errors="replace") as handle:
                    comm = handle.read().strip() or "?"
            except OSError:
                pass
            try:
                for fd_entry in os.scandir(f"/proc/{pid}/fd"):
                    try:
                        link = os.readlink(fd_entry.path)
                    except OSError:
                        continue
                    if link.startswith("socket:["):
                        inode = link[8:-1]
                        inode_names[inode] = (pid, comm)
            except OSError:
                continue
    except OSError:
        pass
    for filename, family in (("/proc/net/tcp", 4), ("/proc/net/tcp6", 6)):
        try:
            with open(filename, "r", encoding="ascii", errors="replace") as handle:
                lines = handle.readlines()
        except OSError:
            continue
        for line in lines[1:]:
            fields = line.split()
            if len(fields) < 10 or fields[3] != "0A":
                continue
            local = fields[1]
            try:
                address_hex, port_hex = local.rsplit(":", 1)
                port = int(port_hex, 16)
                address = _decode_proc_ipv4(address_hex) if family == 4 else _decode_proc_ipv6(address_hex)
            except (ValueError, OSError):
                continue
            inode = fields[9]
            pid, process = inode_names.get(inode, ("?", "?"))
            results.append(
                {
                    "address": address,
                    "port": port,
                    "family": family,
                    "pid": pid,
                    "process": process,
                }
            )
    return _dedupe_scan(results)


def _dedupe_scan(entries: list[dict]) -> list[dict]:
    seen = set()
    output = []
    for entry in entries:
        key = (entry.get("address"), entry.get("port"), entry.get("pid"), entry.get("process"))
        if key in seen:
            continue
        seen.add(key)
        output.append(entry)
    output.sort(key=lambda item: (int(item.get("port", 0)), str(item.get("address", ""))))
    return output


def _run_scan_command(command: list[str]) -> str:
    try:
        completed = subprocess.run(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return completed.stdout if completed.returncode == 0 else ""


def _scan_with_ss() -> list[dict]:
    output = _run_scan_command(["ss", "-ltnp"])
    entries: list[dict] = []
    for line in output.splitlines()[1:]:
        match = re.search(r"LISTEN\s+\d+\s+\d+\s+(\S+)\s+", line)
        if not match:
            continue
        local = match.group(1)
        address, _, port_text = local.rpartition(":")
        if not port_text.isdigit():
            continue
        process = "?"
        pid = "?"
        users = re.search(r'users:\(\("([^"]+)",pid=(\d+)', line)
        if users:
            process, pid = users.group(1), users.group(2)
        entries.append(
            {
                "address": address.strip("[]") or "?",
                "port": int(port_text),
                "family": 6 if ":" in address else 4,
                "pid": pid,
                "process": process,
            }
        )
    return _dedupe_scan(entries)


def _scan_with_netstat() -> list[dict]:
    command = ["netstat", "-ano"] if platform.system() == "Windows" else ["netstat", "-ltnp"]
    output = _run_scan_command(command)
    entries: list[dict] = []
    pid_names: dict[str, str] = {}
    if platform.system() == "Windows":
        tasklist = _run_scan_command(["tasklist", "/FO", "CSV", "/NH"])
        for line in tasklist.splitlines():
            fields = [field.strip('"') for field in re.findall(r'(?:"[^"]*"|[^,]+)', line)]
            if len(fields) >= 2 and fields[1].isdigit():
                pid_names[fields[1]] = fields[0]
    for line in output.splitlines():
        fields = line.split()
        if not fields:
            continue
        if "LISTENING" not in line.upper() and "LISTEN" not in line.upper():
            continue
        local = None
        pid = "?"
        process = "?"
        if platform.system() == "Windows":
            if len(fields) >= 5 and fields[-1].isdigit():
                local = fields[1]
                pid = fields[-1]
                process = pid_names.get(pid, "?")
        else:
            if len(fields) >= 4 and ":" in fields[3]:
                local = fields[3]
                if len(fields) >= 7 and fields[-1].isdigit():
                    pid = fields[-1]
        if not local:
            continue
        address, _, port_text = local.rpartition(":")
        if not port_text.isdigit():
            continue
        entries.append(
            {
                "address": address.strip("[]") or "?",
                "port": int(port_text),
                "family": 6 if ":" in address else 4,
                "pid": pid,
                "process": process,
            }
        )
    return _dedupe_scan(entries)


def scan_listening_ports() -> list[dict]:
    if platform.system() == "Linux":
        entries = _proc_listening_ports()
        if entries:
            return entries
    entries = _scan_with_ss()
    if entries:
        return entries
    return _scan_with_netstat()


def cmd_scan(args: argparse.Namespace) -> int:
    entries = scan_listening_ports()
    if not entries:
        print("没有找到监听中的 TCP 端口（或缺少 /proc、ss、netstat 权限）。")
        return 0
    print(f"{'ADDRESS':<32} {'PORT':>6}  {'PID':>8}  PROCESS")
    for entry in entries:
        print(
            f"{str(entry['address']):<32} {int(entry['port']):>6}  "
            f"{str(entry['pid']):>8}  {entry['process']}"
        )
    return 0


def print_config_summary(cfg: Config) -> None:
    parsed = urllib.parse.urlsplit(cfg.public_url)
    print(f"meowgate {VERSION}  Python {platform.python_version()}")
    print(f"监听: {cfg.listen}")
    print(f"公开地址: {cfg.public_url}")
    print(f"base_domain: {cfg.base_domain}  cookie_domain: {cfg.cookie_domain or '(host-only)'}")
    print(
        f"会话: {cfg.session_ttl_hours}h  secure_cookie={cfg.secure_cookie}  "
        f"bind_ip={cfg.security.bind_session_ip}  sliding={cfg.sliding_renewal}"
    )
    print(
        f"认证: user={cfg.auth.username} password=已设置 totp=已设置 "
        f"issuer={cfg.auth.totp_issuer} "
        f"two_step={'on' if cfg.auth.two_step_login else 'off'} "
        f"pending_ttl={cfg.auth.pending_ttl_seconds}s"
    )
    print(f"pid_file: {cfg.pid_file}")
    print(
        f"防护: max_failures={cfg.security.max_failures} lockout={cfg.security.lockout_seconds}s "
        f"window={cfg.security.fail_window_seconds}s replay={cfg.security.totp_replay_protection}"
    )
    print(
        f"HTTP: read_header={cfg.security.read_header_timeout_seconds}s "
        f"idle={cfg.security.idle_timeout_seconds}s max_header={cfg.security.max_header_bytes} "
        f"max_body={cfg.security.max_body_bytes or 'unlimited'}"
    )
    print(f"trusted_proxies: {', '.join(cfg.trusted_proxies) or '(none)'}")
    print(f"targets ({len(cfg.targets)}):")
    for target in cfg.targets:
        print(
            f"  - {target.name}: {target.upstream_origin} "
            f"path_mode={target.path_mode} rewrite={target.rewrite_html} "
            f"preserve_host={target.preserve_host}"
        )
    print()


def cmd_serve(args: argparse.Namespace) -> int:
    cfg, warnings = load_config(args.config)
    for warning in warnings:
        print("警告: " + warning, file=sys.stderr)
    app = GatewayApp(cfg, config_path=args.config)
    host, port = parse_listen_address(cfg.listen)
    try:
        server = GatewayHTTPServer((host, port), app)
    except OSError as exc:
        raise ConfigError(f"无法监听 {cfg.listen}: {exc}") from exc
    pid_path = cfg.pid_file
    if write_pid_file(pid_path):
        logging.getLogger(LOGGER_NAME).info("wrote pid file %s", pid_path)
    writable, write_reason = app.web_write_status()
    if not writable and cfg.web_admin.enabled:
        logging.getLogger(LOGGER_NAME).warning(
            "web console add/delete disabled: %s", write_reason
        )
    print_config_summary(cfg)
    if cfg.web_admin.enabled:
        print(
            "网页管理: 已启用（/__admin/*）"
            + ("" if writable else f"；配置文件不可写：{write_reason}")
        )
    print(f"已启动。健康检查: http://{cfg.listen}/__healthz")
    sys.stdout.flush()

    stopping = threading.Event()
    reload_lock = threading.Lock()

    def stop(signum: int, frame: Any) -> None:
        if stopping.is_set():
            return
        stopping.set()
        logging.getLogger(LOGGER_NAME).info("received signal %s, shutting down", signum)
        threading.Thread(target=server.shutdown, daemon=True).start()

    def reload_worker() -> None:
        if not reload_lock.acquire(blocking=False):
            logging.getLogger(LOGGER_NAME).warning("config reload already in progress; ignoring SIGHUP")
            return
        try:
            ok = reload_gateway_config(app, args.config)
            if ok:
                touch_pid_file(app.cfg.pid_file)
        finally:
            reload_lock.release()

    def on_hup(signum: int, frame: Any) -> None:
        logging.getLogger(LOGGER_NAME).info("received SIGHUP, reloading config")
        threading.Thread(target=reload_worker, daemon=True).start()

    for signame in ("SIGTERM", "SIGINT"):
        sig = getattr(signal, signame, None)
        if sig is None:
            continue
        try:
            signal.signal(sig, stop)
        except (ValueError, OSError):
            pass
    sighup = getattr(signal, "SIGHUP", None)
    if sighup is not None:
        try:
            signal.signal(sighup, on_hup)
        except (ValueError, OSError):
            pass
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        remove_pid_file(pid_path)
        print("已停止。")
    return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


class _ArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        self.print_usage(sys.stderr)
        raise SystemExit(f"{self.prog}: 错误: {message}")


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "-config",
        "--config",
        default="./meowgate.json",
        help="配置文件路径（默认 ./meowgate.json）",
    )
    parser = _ArgumentParser(
        prog="meowgate",
        description="认证型反向代理网关（密码 + TOTP）",
    )
    parser.add_argument("-version", "--version", action="version", version=f"meowgate {VERSION}")
    sub = parser.add_subparsers(dest="command")

    serve = sub.add_parser("serve", parents=[common], help="启动网关")
    serve.set_defaults(func=cmd_serve)

    init = sub.add_parser("init", parents=[common], help="生成配置文件、密码哈希和 TOTP secret")
    init.add_argument("--force", action="store_true", help="覆盖已存在的配置文件")
    init.add_argument("--listen", help="监听地址，例如 127.0.0.1:8099")
    init.add_argument("--public-url", help="nginx 对外 URL，例如 https://gw.example.com")
    init.add_argument("--base-domain", help="基础域名（默认取 public-url 主机名）")
    init.add_argument("--cookie-domain", help="cookie 域，例如 .gw.example.com（默认自动推断）")
    init.add_argument("--username", help="登录用户名（默认 admin）")
    init.add_argument("--totp-issuer", default="meowgate", help="TOTP issuer（默认 meowgate）")
    init.add_argument("--totp-account", help="TOTP account（默认 username@base_domain）")
    init.add_argument("--trusted-proxy", action="append", help="可信代理 CIDR，可重复")
    init.add_argument("--target", action="append", help="初始 target，格式 NAME:PORT[@HOST]，可重复")
    init.add_argument("--password-stdin", action="store_true", help="从 stdin 读一行密码")
    init.add_argument("--password-file", help="从文件读取密码")
    init.set_defaults(func=cmd_init)

    passwd = sub.add_parser("passwd", parents=[common], help="修改登录密码")
    passwd.add_argument("--password-stdin", action="store_true", help="从 stdin 读一行密码")
    passwd.add_argument("--password-file", help="从文件读取密码")
    passwd.set_defaults(func=cmd_passwd)

    totp = sub.add_parser("totp", parents=[common], help="查看或重新生成 TOTP")
    totp.add_argument("--regenerate", action="store_true", help="生成新的 TOTP secret 并写入配置")
    totp.set_defaults(func=cmd_totp)

    scan = sub.add_parser("scan", parents=[common], help="列出本机监听中的 TCP 端口")
    scan.set_defaults(func=cmd_scan)

    targets = sub.add_parser(
        "targets", help="增删查 targets（写入配置后可用 reload 热加载，无需重启）"
    )
    targets.set_defaults(func=cmd_targets)
    targets_sub = targets.add_subparsers(dest="targets_command")

    targets_list = targets_sub.add_parser("list", parents=[common], help="列出 targets")
    targets_list.add_argument("--no-probe", action="store_true", help="不做端口在线探测")
    targets_list.set_defaults(func=cmd_targets_list)

    targets_add = targets_sub.add_parser("add", parents=[common], help="添加 target")
    targets_add.add_argument("spec", help="PORT 或 NAME:PORT（例如 8080 / portainer:9000）")
    targets_add.add_argument("--name", help="target 名（覆盖 spec 里的名字）")
    targets_add.add_argument("--host", default="127.0.0.1", help="上游主机（默认 127.0.0.1）")
    targets_add.add_argument("--scheme", default="http", choices=["http", "https"], help="上游协议")
    targets_add.add_argument("--preserve-host", action="store_true", help="保留原始 Host 头")
    targets_add.add_argument("--no-path-mode", action="store_true", help="关闭路径模式 /__p/<name>/")
    targets_add.add_argument("--notes", help="备注文字")
    targets_add.set_defaults(func=cmd_targets_add)

    targets_remove = targets_sub.add_parser("remove", parents=[common], help="删除 target")
    targets_remove.add_argument("name", help="要删除的 target 名")
    targets_remove.set_defaults(func=cmd_targets_remove)

    reload_parser = sub.add_parser(
        "reload", parents=[common], help="向运行中的 serve 发送 SIGHUP 热加载配置"
    )
    reload_parser.set_defaults(func=cmd_reload)
    return parser


def normalize_argv(argv: list[str]) -> list[str]:
    if not argv:
        return ["serve"]
    if argv[0] in ("-h", "--help", "-version", "--version"):
        return argv
    commands = {"serve", "init", "passwd", "totp", "scan", "targets", "reload"}
    if argv[0] not in commands:
        if argv[0].startswith("-"):
            return ["serve"] + argv
    return argv


def setup_logging() -> None:
    level_name = os.environ.get("MEOWGATE_LOG_LEVEL", "INFO").upper()
    level = getattr(logging, level_name, logging.INFO)
    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S%z",
    )


def main(argv: Optional[list[str]] = None) -> int:
    setup_logging()
    parser = build_parser()
    args = parser.parse_args(normalize_argv(list(sys.argv[1:] if argv is None else argv)))
    if not getattr(args, "command", None):
        args = parser.parse_args(["serve"])
    try:
        return int(args.func(args))
    except ConfigError as exc:
        print(f"配置错误: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
