"""API authentication, Host/Origin/Fetch-Metadata defenses, security headers, and rate limiting.

Browser session model (contract C2)
-----------------------------------
* The local API token (``settings.auth_token_path``) is the root credential. It is never
  returned to browser JavaScript.
* ``POST /auth/launch-ticket`` (API-token protected) mints a single-use, short-lived launch
  ticket. Tickets are stored only as SHA-256 digests in API-process memory
  (:class:`LaunchTicketStore`), bounded, and bound to the current API token.
* ``POST /auth/session`` exchanges a ticket, a still-valid session cookie (renewal, requires an
  allowed ``Origin``), or the API token for a fresh session: an ``HttpOnly; SameSite=Strict;
  Path=/`` cookie plus a CSRF token returned in JSON. Every issuance mints a new random session
  id (no session fixation). Renewal keeps the original ``issued_at`` so a session can never
  outlive ``settings.session_absolute_ttl_seconds``.
* ``GET /auth/session`` is a read-only status probe and never mints credentials.

API token rotation
------------------
:func:`load_api_token` caches the token in memory keyed by ``(path, st_mtime_ns, st_size)``.
Normal requests only ``stat`` the file. When the file changes (operator rotation: replace the
file contents with a new token), the next request observes a new key, reloads the token
through :func:`usb_analyzer.service.ensure_api_token` (which also re-tightens the file ACLs),
and the HMAC session key derived from it changes. Consequently every previously issued
session cookie/CSRF pair and every outstanding launch ticket becomes invalid immediately.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
import time
import urllib.parse
from collections import OrderedDict, defaultdict, deque
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fastapi import HTTPException, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse
from starlette.datastructures import Headers
from starlette.types import ASGIApp, Receive, Scope, Send
from starlette.websockets import WebSocketClose

from usb_analyzer.core.config import Settings
from usb_analyzer.service import ensure_api_token

SESSION_COOKIE_NAME = "usb_analyzer_session"
CSRF_HEADER_NAME = "X-CSRF-Token"
API_TOKEN_HEADER_NAME = "X-API-Token"  # noqa: S105 - HTTP header name, not a secret
LOOPBACK_ORIGIN_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
LOOPBACK_HOST_NAMES = frozenset({"127.0.0.1", "localhost", "[::1]"})
# Vite dev/preview server ports. Only honored when ``settings.allow_dev_origins`` is True.
DEV_ORIGIN_PORTS = frozenset({5173, 4173})
ALLOWED_DEV_ORIGIN_PORTS = DEV_ORIGIN_PORTS  # backward-compatible alias (no longer implicitly allowed)
ALLOWED_ORIGIN_HOSTS = LOOPBACK_ORIGIN_HOSTS
WS_AUTH_TIMEOUT_SECONDS = 5.0
WS_CLOSE_AUTH_FAILED = 4401
WS_CLOSE_AUTH_REQUIRED = WS_CLOSE_AUTH_FAILED
WS_CLOSE_POLICY_VIOLATION = 1008
LAUNCH_TICKET_MAX_OUTSTANDING = 32
SESSION_COOKIE_VERSION = "v2"
_SESSION_CLOCK_SKEW_SECONDS = 300
_MIN_SESSION_TTL_SECONDS = 60

_HOST_HEADER_RE = re.compile(
    r"^(?:\[(?P<v6>[0-9A-Fa-f:.]+)\]|(?P<name>[A-Za-z0-9.-]+))(?::(?P<port>[0-9]{1,5}))?$"
)
_INLINE_SCRIPT_RE = re.compile(r"<script(?P<attrs>[^>]*)>(?P<body>.*?)</script>", re.IGNORECASE | re.DOTALL)
_SRC_ATTR_RE = re.compile(r"\bsrc\s*=", re.IGNORECASE)


# ---------------------------------------------------------------------------
# API token loading (C3)
# ---------------------------------------------------------------------------

_token_cache_lock = threading.Lock()
_token_cache: dict[str, tuple[tuple[int, int, int], str]] = {}


def _token_file_key(path: Path) -> tuple[int, int, int] | None:
    try:
        st = os.stat(path)
    except OSError:
        return None
    # (mtime_ns, size) per contract C3, plus the file id so an os.replace() rotation that
    # happens within one timestamp tick is still detected.
    return (st.st_mtime_ns, st.st_size, st.st_ino)


def _read_token_file(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError:
        return None


def load_api_token(settings: Settings) -> str:
    """Return the active local API token from an in-memory cache.

    The cache is keyed by ``(path, st_mtime_ns, st_size)``; a request costs one ``stat``. On a
    miss (first use, file created, or file rotated) the token is loaded through
    :func:`ensure_api_token`, which bootstraps a missing token and applies restrictive ACLs, so
    ACL tightening/subprocess work happens only at creation/rotation, never per request.
    """
    path = Path(settings.auth_token_path)
    cache_key = str(path)
    current = _token_file_key(path)
    if current is not None:
        with _token_cache_lock:
            cached = _token_cache.get(cache_key)
        if cached is not None and cached[0] == current:
            return cached[1]

    token = ensure_api_token(path)
    observed = _token_file_key(path)
    # Only cache when the on-disk content still matches what was loaded (guards against a
    # rotation racing between ensure_api_token() and stat()).
    if observed is not None and _read_token_file(path) == token:
        with _token_cache_lock:
            _token_cache[cache_key] = (observed, token)
    return token


def clear_api_token_cache() -> None:
    """Drop cached API tokens (tests / explicit rotation helpers)."""
    with _token_cache_lock:
        _token_cache.clear()


def _token_fingerprint(token: str) -> str:
    return hashlib.sha256(f"usb-analyzer-token-binding-v1:{token}".encode()).hexdigest()


def api_token_fingerprint(settings: Settings) -> str:
    """Return a non-reversible fingerprint of the current API token (binds launch tickets)."""
    return _token_fingerprint(load_api_token(settings))


# ---------------------------------------------------------------------------
# Host / Origin / Fetch Metadata validation (NEW-10)
# ---------------------------------------------------------------------------


def _is_testserver_allowed(settings: Settings | None = None) -> bool:
    """Return True only when ``settings.allow_testserver_origin`` is explicitly enabled."""
    return bool(settings is not None and settings.allow_testserver_origin)


def allowed_service_ports(settings: Settings) -> frozenset[int]:
    """Ports a browser may legitimately address: the API port (+ Vite dev ports if opted in)."""
    ports = {int(settings.api_port)}
    if settings.allow_dev_origins:
        ports.update(DEV_ORIGIN_PORTS)
    return frozenset(ports)


def is_allowed_host(host_header: str | None, settings: Settings, *, scheme: str = "http") -> bool:
    """Exact ``Host`` header validation against the loopback allowlist (DNS-rebinding defense)."""
    if not host_header:
        return False
    match = _HOST_HEADER_RE.match(host_header.strip())
    if match is None:
        return False
    v6 = match.group("v6")
    name = f"[{v6.lower()}]" if v6 is not None else str(match.group("name")).lower()
    port_text = match.group("port")

    if name == "testserver":
        return port_text is None and _is_testserver_allowed(settings)
    if name not in LOOPBACK_HOST_NAMES:
        return False

    default_port = 443 if scheme.lower() in ("https", "wss") else 80
    port = int(port_text) if port_text is not None else default_port
    return port in allowed_service_ports(settings)


def is_allowed_origin(
    origin: str | None,
    *,
    settings: Settings | None = None,
    server_port: int | None = None,
    allow_testserver: bool | None = None,
    allow_dev_origins: bool | None = None,
) -> bool:
    """Return True only if ``origin`` is an allowed loopback Origin with an authorized port.

    With ``settings`` the allowed ports are exactly :func:`allowed_service_ports`. Without
    settings (unit helpers) the allowed port is ``server_port`` (default 8000). Dev ports
    5173/4173 are allowed only when ``allow_dev_origins`` (or ``settings.allow_dev_origins``).
    """
    if not origin:
        return False
    cleaned = origin.strip()
    if not cleaned or cleaned.lower() == "null":
        return False
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme.lower() not in ("http", "https"):
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment or parsed.params:
        return False
    host = (parsed.hostname or "").lower()
    testserver_ok = allow_testserver if allow_testserver is not None else _is_testserver_allowed(settings)
    try:
        origin_port = parsed.port
    except ValueError:
        return False
    if host == "testserver":
        return testserver_ok and origin_port is None
    if host not in LOOPBACK_ORIGIN_HOSTS:
        return False

    if settings is not None:
        allowed_ports = set(allowed_service_ports(settings))
        if allow_dev_origins:
            allowed_ports.update(DEV_ORIGIN_PORTS)
    else:
        allowed_ports = {int(server_port) if server_port is not None else 8000}
        if allow_dev_origins:
            allowed_ports.update(DEV_ORIGIN_PORTS)

    effective_port = (
        origin_port
        if origin_port is not None
        else (443 if parsed.scheme.lower() == "https" else 80)
    )
    return effective_port in allowed_ports


def validate_request_origin_and_fetch_metadata(
    request: Request,
    *,
    settings: Settings | None = None,
) -> str | None:
    """Return an error message if a request violates Origin or Fetch Metadata rules, else None."""
    origin = request.headers.get("origin")
    if origin is not None:
        server_port = None if settings is not None else request.url.port
        if not is_allowed_origin(origin, settings=settings, server_port=server_port):
            return f"Forbidden Origin header: {origin}"

    sec_fetch_site = request.headers.get("sec-fetch-site", "").strip().lower()
    sec_fetch_mode = request.headers.get("sec-fetch-mode", "").strip().lower()
    if sec_fetch_site == "cross-site":
        is_api = request.url.path.startswith("/api/")
        is_top_level_nav = request.method == "GET" and sec_fetch_mode == "navigate" and not is_api
        if not is_top_level_nav:
            return "Cross-site request blocked by Fetch Metadata policy"

    return None


def validate_websocket_origin(
    websocket: WebSocket,
    *,
    settings: Settings | None = None,
) -> bool:
    """Validate exact Host, strict loopback Origin, and Fetch Metadata before accepting a WebSocket."""
    if settings is not None:
        scheme = "wss" if websocket.url.scheme == "wss" else "ws"
        if not is_allowed_host(websocket.headers.get("host"), settings, scheme=scheme):
            return False
    origin = websocket.headers.get("origin")
    server_port = None if settings is not None else websocket.url.port
    if not is_allowed_origin(origin, settings=settings, server_port=server_port):
        return False
    sec_fetch_site = websocket.headers.get("sec-fetch-site", "").strip().lower()
    return sec_fetch_site != "cross-site"


class HostValidationMiddleware:
    """Pure ASGI middleware rejecting requests whose ``Host`` is not an allowed loopback host.

    HTTP requests receive ``421 Misdirected Request``; WebSocket handshakes are closed with
    1008 before acceptance. Runs for every route (API, dashboard, static assets).
    """

    def __init__(self, app: ASGIApp, *, settings_provider: Callable[[], Settings]) -> None:
        self.app = app
        self._settings_provider = settings_provider

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        scope_type = scope.get("type")
        if scope_type not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return
        settings = self._settings_provider()
        host = Headers(scope=scope).get("host")
        if is_allowed_host(host, settings, scheme=str(scope.get("scheme", "http"))):
            await self.app(scope, receive, send)
            return
        if scope_type == "http":
            response = JSONResponse(
                {"detail": "Misdirected Request: Host header is not an allowed local USB Analyzer address."},
                status_code=421,
            )
            attach_security_headers(response)
            await response(scope, receive, send)
            return
        await WebSocketClose(code=WS_CLOSE_POLICY_VIOLATION, reason="Host rejected")(scope, receive, send)


# ---------------------------------------------------------------------------
# Security headers / CSP
# ---------------------------------------------------------------------------


def compute_inline_script_hashes(html: str) -> list[str]:
    """Return base64 SHA-256 digests of inline ``<script>`` bodies (for CSP ``script-src``)."""
    import base64

    hashes: list[str] = []
    for match in _INLINE_SCRIPT_RE.finditer(html):
        if _SRC_ATTR_RE.search(match.group("attrs") or ""):
            continue
        body = match.group("body")
        if not body.strip():
            continue
        digest = hashlib.sha256(body.encode("utf-8")).digest()
        hashes.append(base64.b64encode(digest).decode("ascii"))
    return hashes


def build_content_security_policy(script_hashes: Iterable[str] = ()) -> str:
    """Strict CSP for the built same-origin SPA; inline scripts are allowed only by hash."""
    script_sources = ["'self'", *(f"'sha256-{h}'" for h in script_hashes)]
    directives = [
        "default-src 'self'",
        f"script-src {' '.join(script_sources)}",
        "style-src 'self' 'unsafe-inline'",
        "img-src 'self' data:",
        "font-src 'self' data:",
        "connect-src 'self' ws://127.0.0.1:* ws://localhost:* ws://[::1]:*",
        "object-src 'none'",
        "frame-ancestors 'none'",
        "base-uri 'none'",
        "form-action 'self'",
    ]
    return "; ".join(directives)


DEFAULT_CONTENT_SECURITY_POLICY = build_content_security_policy()


def attach_security_headers(response: Response, *, content_security_policy: str | None = None) -> Response:
    """Attach defensive HTTP security, CSP, cache-control, and Fetch-Metadata Vary headers."""
    response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    response.headers["Pragma"] = "no-cache"
    response.headers["Expires"] = "0"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Content-Security-Policy"] = content_security_policy or DEFAULT_CONTENT_SECURITY_POLICY

    required_vary = ("Sec-Fetch-Dest", "Sec-Fetch-Mode", "Sec-Fetch-Site")
    existing_vary = response.headers.get("Vary", "")
    existing_tokens = [tok.strip() for tok in existing_vary.split(",") if tok.strip()]
    existing_lower = {tok.lower() for tok in existing_tokens}
    for header_name in required_vary:
        if header_name.lower() not in existing_lower:
            existing_tokens.append(header_name)
            existing_lower.add(header_name.lower())
    response.headers["Vary"] = ", ".join(existing_tokens)
    return response


# ---------------------------------------------------------------------------
# Session cookies (C2)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SessionClaims:
    """Verified claims carried by a session cookie."""

    session_id: str
    issued_at: int
    expires_at: int
    absolute_expires_at: int
    payload: str


@dataclass(frozen=True)
class IssuedSession:
    """A freshly minted session: cookie value, bound CSRF token, and lifetimes."""

    cookie_value: str
    csrf_token: str
    session_id: str
    issued_at: int
    expires_at: int
    absolute_expires_at: int


def _session_ttl(settings: Settings) -> int:
    return max(_MIN_SESSION_TTL_SECONDS, int(getattr(settings, "session_token_ttl_seconds", 3600)))


def _session_absolute_ttl(settings: Settings) -> int:
    return max(_MIN_SESSION_TTL_SECONDS, int(getattr(settings, "session_absolute_ttl_seconds", 43200)))


def _derive_session_secret(settings: Settings) -> bytes:
    api_token = load_api_token(settings)
    return hashlib.sha256(f"usb-analyzer-session-v2:{api_token}".encode()).digest()


def _sign(secret: bytes, purpose: str, payload: str) -> str:
    return hmac.new(secret, f"{purpose}:{payload}".encode(), hashlib.sha256).hexdigest()


def issue_session(settings: Settings, *, issued_at: int | None = None) -> IssuedSession:
    """Mint a new session with a fresh random id.

    ``issued_at`` is preserved across renewals so ``absolute_expires_at`` never moves.
    """
    now = int(time.time())
    origin_time = int(issued_at) if issued_at is not None else now
    absolute_expires_at = origin_time + _session_absolute_ttl(settings)
    expires_at = min(now + _session_ttl(settings), absolute_expires_at)
    if expires_at <= now:
        raise ValueError("Session absolute lifetime exhausted")
    session_id = secrets.token_urlsafe(24)
    payload = f"{SESSION_COOKIE_VERSION}.{session_id}.{origin_time}.{expires_at}"
    secret = _derive_session_secret(settings)
    cookie_value = f"{payload}.{_sign(secret, 'sid', payload)}"
    csrf_token = _sign(secret, "csrf", payload)
    return IssuedSession(
        cookie_value=cookie_value,
        csrf_token=csrf_token,
        session_id=session_id,
        issued_at=origin_time,
        expires_at=expires_at,
        absolute_expires_at=absolute_expires_at,
    )


def create_session_tokens(settings: Settings) -> tuple[str, str]:
    """Mint a paired (HttpOnly cookie value, CSRF header token). Thin wrapper over :func:`issue_session`."""
    issued = issue_session(settings)
    return issued.cookie_value, issued.csrf_token


class SessionRevocationStore:
    """Thread-safe revocation registry for logged-out or rotated session ids.

    When ``db_path`` is supplied, revocations are persisted in SQLite so logged-out and
    rotated session cookies remain revoked across API restarts, bounded to ``max_entries``.
    """

    def __init__(self, db_path: Path | str | None = None, *, max_entries: int = 4096) -> None:
        self._db_path = Path(db_path) if db_path is not None else None
        self._max_entries = max(64, int(max_entries))
        self._revoked: dict[str, float] = {}
        self._lock = threading.Lock()
        if self._db_path is not None:
            self._init_and_load_db()

    def _connect(self) -> sqlite3.Connection:
        assert self._db_path is not None
        conn = sqlite3.connect(self._db_path, timeout=10.0)
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = NORMAL")
        return conn

    def _init_and_load_db(self) -> None:
        assert self._db_path is not None
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        now = time.time()
        with contextlib.closing(self._connect()) as conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS revoked_sessions "
                "(session_id TEXT PRIMARY KEY, expires_at REAL NOT NULL)"
            )
            conn.execute("DELETE FROM revoked_sessions WHERE expires_at <= ?", (now,))
            rows = conn.execute(
                "SELECT session_id, expires_at FROM revoked_sessions WHERE expires_at > ? "
                "ORDER BY expires_at DESC LIMIT ?",
                (now, self._max_entries),
            ).fetchall()
            conn.commit()
        with self._lock:
            self._revoked = {str(sid): float(exp) for sid, exp in rows}

    def _prune_locked(self, now: float) -> None:
        expired = [sid for sid, exp in self._revoked.items() if exp <= now]
        for sid in expired:
            self._revoked.pop(sid, None)
        if len(self._revoked) > self._max_entries:
            overflow = len(self._revoked) - self._max_entries
            for sid, _ in sorted(self._revoked.items(), key=lambda kv: kv[1])[:overflow]:
                self._revoked.pop(sid, None)

    def revoke(self, session_id: str, expires_at: float | int) -> None:
        """Record ``session_id`` as revoked until ``expires_at`` (epoch seconds)."""
        if not session_id:
            return
        now = time.time()
        exp = float(expires_at)
        with self._lock:
            self._prune_locked(now)
            if exp > now:
                self._revoked[session_id] = exp
                self._prune_locked(now)
        if self._db_path is not None and exp > now:
            try:
                with contextlib.closing(self._connect()) as conn:
                    conn.execute(
                        "INSERT OR REPLACE INTO revoked_sessions (session_id, expires_at) VALUES (?, ?)",
                        (session_id, exp),
                    )
                    conn.execute("DELETE FROM revoked_sessions WHERE expires_at <= ?", (now,))
                    conn.commit()
            except sqlite3.Error:
                pass

    def is_revoked(self, session_id: str) -> bool:
        """Return True if ``session_id`` has been revoked and has not yet expired."""
        if not session_id:
            return False
        now = time.time()
        with self._lock:
            self._prune_locked(now)
            if session_id in self._revoked:
                return True
        if self._db_path is not None:
            try:
                with contextlib.closing(self._connect()) as conn:
                    row = conn.execute(
                        "SELECT expires_at FROM revoked_sessions WHERE session_id = ? AND expires_at > ?",
                        (session_id, now),
                    ).fetchone()
                if row is not None:
                    with self._lock:
                        self._revoked[session_id] = float(row[0])
                        self._prune_locked(now)
                    return True
            except sqlite3.Error:
                pass
        return False

    def clear(self) -> None:
        """Clear all recorded revocations."""
        with self._lock:
            self._revoked.clear()
        if self._db_path is not None:
            with contextlib.suppress(sqlite3.Error):
                with contextlib.closing(self._connect()) as conn:
                    conn.execute("DELETE FROM revoked_sessions")
                    conn.commit()

    def __len__(self) -> int:
        now = time.time()
        with self._lock:
            self._prune_locked(now)
            return len(self._revoked)


def decode_session_cookie(
    cookie_value: str | None,
    settings: Settings,
    *,
    revocation_store: SessionRevocationStore | None = None,
) -> SessionClaims | None:
    """Verify signature, expiry, revocation, and absolute lifetime of a session cookie; return its claims."""
    if not cookie_value or len(cookie_value) > 512:
        return None
    parts = cookie_value.strip().split(".")
    if len(parts) != 5:
        return None
    version, session_id, iat_str, exp_str, presented_sig = parts
    if version != SESSION_COOKIE_VERSION or not session_id or not presented_sig:
        return None
    try:
        issued_at = int(iat_str)
        expires_at = int(exp_str)
    except ValueError:
        return None
    payload = f"{version}.{session_id}.{iat_str}.{exp_str}"
    secret = _derive_session_secret(settings)
    if not hmac.compare_digest(presented_sig, _sign(secret, "sid", payload)):
        return None
    now = int(time.time())
    absolute_expires_at = issued_at + _session_absolute_ttl(settings)
    if issued_at > now + _SESSION_CLOCK_SKEW_SECONDS:
        return None
    if now >= expires_at or now >= absolute_expires_at:
        return None
    if revocation_store is not None and revocation_store.is_revoked(session_id):
        return None
    return SessionClaims(
        session_id=session_id,
        issued_at=issued_at,
        expires_at=min(expires_at, absolute_expires_at),
        absolute_expires_at=absolute_expires_at,
        payload=payload,
    )


def renew_session(claims: SessionClaims, settings: Settings) -> IssuedSession | None:
    """Rotate a valid session: new id + CSRF token, same ``issued_at`` (absolute cap kept)."""
    try:
        return issue_session(settings, issued_at=claims.issued_at)
    except ValueError:
        return None


def verify_session_cookie(
    cookie_value: str | None,
    settings: Settings,
    *,
    revocation_store: SessionRevocationStore | None = None,
) -> bool:
    """Verify the signed HttpOnly session cookie (signature, expiry, revocation, absolute lifetime)."""
    return decode_session_cookie(cookie_value, settings, revocation_store=revocation_store) is not None


def verify_session_cookie_and_csrf(
    cookie_value: str | None,
    csrf_token: str | None,
    settings: Settings,
    *,
    revocation_store: SessionRevocationStore | None = None,
) -> bool:
    """Verify both the HttpOnly session cookie and its bound ``X-CSRF-Token`` header."""
    claims = decode_session_cookie(cookie_value, settings, revocation_store=revocation_store)
    if claims is None or not csrf_token:
        return False
    secret = _derive_session_secret(settings)
    return hmac.compare_digest(csrf_token.strip(), _sign(secret, "csrf", claims.payload))


def set_session_cookie(response: Response, issued: IssuedSession) -> None:
    """Set the session cookie: HttpOnly, SameSite=Strict, Path=/ (loopback HTTP, so not Secure)."""
    max_age = max(1, issued.expires_at - int(time.time()))
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=issued.cookie_value,
        httponly=True,
        samesite="strict",
        path="/",
        max_age=max_age,
        secure=False,
    )


# ---------------------------------------------------------------------------
# Launch tickets (C2)
# ---------------------------------------------------------------------------


class LaunchTicketStore:
    """Bounded in-memory store of single-use launch tickets, kept only as SHA-256 digests."""

    def __init__(self, *, max_outstanding: int = LAUNCH_TICKET_MAX_OUTSTANDING) -> None:
        if max_outstanding < 1:
            raise ValueError("max_outstanding must be at least 1")
        self.max_outstanding = max_outstanding
        self._tickets: OrderedDict[str, tuple[float, str]] = OrderedDict()
        self._lock = threading.Lock()

    @staticmethod
    def _digest(ticket: str) -> str:
        return hashlib.sha256(ticket.encode("utf-8")).hexdigest()

    def _prune_locked(self, now: float) -> None:
        expired = [digest for digest, (expires, _binding) in self._tickets.items() if expires <= now]
        for digest in expired:
            self._tickets.pop(digest, None)

    def issue(self, *, ttl_seconds: int, binding: str) -> tuple[str, int]:
        """Mint a random 32-byte ticket; return ``(ticket, expires_in_seconds)``."""
        ttl = max(1, int(ttl_seconds))
        ticket = secrets.token_urlsafe(32)
        now = time.time()
        with self._lock:
            self._prune_locked(now)
            while len(self._tickets) >= self.max_outstanding:
                self._tickets.popitem(last=False)  # evict the oldest outstanding ticket
            self._tickets[self._digest(ticket)] = (now + ttl, binding)
        return ticket, ttl

    def consume(self, ticket: str | None, *, binding: str) -> bool:
        """Atomically redeem a ticket. Unknown, reused, expired, or rebound tickets fail."""
        if not isinstance(ticket, str) or not (16 <= len(ticket) <= 256):
            return False
        digest = self._digest(ticket.strip())
        with self._lock:
            record = self._tickets.pop(digest, None)
        if record is None:
            return False
        expires_at, bound = record
        if time.time() >= expires_at:
            return False
        return hmac.compare_digest(bound, binding)

    def __len__(self) -> int:
        with self._lock:
            return len(self._tickets)

    def clear(self) -> None:
        with self._lock:
            self._tickets.clear()


# ---------------------------------------------------------------------------
# Request authentication
# ---------------------------------------------------------------------------


def verify_api_token(presented: str | None, settings: Settings) -> bool:
    """Constant-time validation against the persisted local API bearer token."""
    if not presented or not isinstance(presented, str):
        return False
    expected = load_api_token(settings)
    return hmac.compare_digest(presented.strip().encode("utf-8"), expected.encode("utf-8"))


def extract_bearer_or_api_token_from_headers(headers: Mapping[str, str]) -> str | None:
    """Extract token from ``X-API-Token`` or ``Authorization: Bearer <token>`` headers."""
    api_token = headers.get(API_TOKEN_HEADER_NAME)
    if api_token and api_token.strip():
        return api_token.strip()

    auth_header = headers.get("authorization")
    if auth_header:
        parts = auth_header.strip().split(None, 1)
        if len(parts) == 2 and parts[0].lower() == "bearer" and parts[1].strip():
            return parts[1].strip()
    return None


def extract_bearer_or_api_token(request: Request) -> str | None:
    """Extract token from ``X-API-Token`` or ``Authorization: Bearer <token>``."""
    return extract_bearer_or_api_token_from_headers(request.headers)


def request_has_valid_api_token(request: Request, settings: Settings) -> bool:
    presented = extract_bearer_or_api_token(request)
    return presented is not None and verify_api_token(presented, settings)


def authenticate_http_request(
    request: Request,
    settings: Settings,
    *,
    revocation_store: SessionRevocationStore | None = None,
) -> str:
    """Authenticate an HTTP request via API token or HttpOnly session cookie + CSRF header."""
    if not settings.auth_enabled:
        return "local-unauthenticated"

    if request_has_valid_api_token(request, settings):
        return "api-token"

    cookie_val = request.cookies.get(SESSION_COOKIE_NAME)
    csrf_val = request.headers.get(CSRF_HEADER_NAME)
    if verify_session_cookie_and_csrf(cookie_val, csrf_val, settings, revocation_store=revocation_store):
        return "dashboard-session"

    raise HTTPException(
        status_code=401,
        detail="Unauthorized: provide X-API-Token, Authorization Bearer token, or valid session cookie + X-CSRF-Token.",
        headers={"WWW-Authenticate": "Bearer"},
    )


@dataclass(frozen=True)
class WebSocketPrincipal:
    """Authenticated WebSocket identity; ``expires_at`` and ``session_id`` are set for cookie sessions."""

    method: str
    expires_at: int | None = None
    session_id: str | None = None


async def _close_quietly(websocket: WebSocket, code: int, reason: str) -> None:
    with contextlib.suppress(RuntimeError, OSError, WebSocketDisconnect):
        await websocket.close(code=code, reason=reason)


async def authenticate_websocket_connection(
    websocket: WebSocket,
    settings: Settings,
    *,
    auth_timeout_seconds: float = WS_AUTH_TIMEOUT_SECONDS,
    revocation_store: SessionRevocationStore | None = None,
) -> WebSocketPrincipal | None:
    """Authenticate an accepted WebSocket via ``X-API-Token`` header, cookie+CSRF handshake, or first-frame API token.

    Returns a principal on success. On failure the socket is closed with code 4401 and
    ``None`` is returned. Browser cookie connections MUST supply a first JSON frame
    ``{"type": "auth", "csrf_token": "<token>"}`` matching the cookie session. Never reads
    secrets from URL query parameters or ``Sec-WebSocket-Protocol``.
    """
    if not settings.auth_enabled:
        return WebSocketPrincipal(method="local-unauthenticated")

    header_token = extract_bearer_or_api_token_from_headers(websocket.headers)
    if header_token is not None:
        if await asyncio.to_thread(verify_api_token, header_token, settings):
            return WebSocketPrincipal(method="api-token")
        await _close_quietly(websocket, WS_CLOSE_AUTH_FAILED, "Invalid WebSocket credentials")
        return None

    cookie_value = websocket.cookies.get(SESSION_COOKIE_NAME)
    if cookie_value:
        claims = await asyncio.to_thread(
            decode_session_cookie,
            cookie_value,
            settings,
            revocation_store=revocation_store,
        )
        if claims is None:
            await _close_quietly(websocket, WS_CLOSE_AUTH_FAILED, "Session invalid or expired")
            return None
        try:
            csrf_payload: Any = await asyncio.wait_for(
                websocket.receive_json(),
                timeout=auth_timeout_seconds,
            )
        except (TimeoutError, WebSocketDisconnect, RuntimeError, ValueError, TypeError, KeyError):
            await _close_quietly(websocket, WS_CLOSE_AUTH_REQUIRED, "WebSocket CSRF verification failed")
            return None
        csrf_token = (
            csrf_payload.get("csrf_token")
            if isinstance(csrf_payload, dict) and csrf_payload.get("type") == "auth"
            else None
        )
        if not isinstance(csrf_token, str) or not await asyncio.to_thread(
            verify_session_cookie_and_csrf,
            cookie_value,
            csrf_token,
            settings,
            revocation_store=revocation_store,
        ):
            await _close_quietly(websocket, WS_CLOSE_AUTH_REQUIRED, "WebSocket CSRF verification failed")
            return None
        return WebSocketPrincipal(
            method="dashboard-session",
            expires_at=claims.expires_at,
            session_id=claims.session_id,
        )

    try:
        raw_frame = await asyncio.wait_for(websocket.receive_text(), timeout=auth_timeout_seconds)
    except (TimeoutError, WebSocketDisconnect, RuntimeError, KeyError):
        await _close_quietly(websocket, WS_CLOSE_AUTH_FAILED, "Authentication timeout")
        return None

    try:
        payload: Any = json.loads(raw_frame)
    except ValueError:
        await _close_quietly(websocket, WS_CLOSE_AUTH_FAILED, "Invalid authentication frame")
        return None

    if (
        isinstance(payload, dict)
        and payload.get("type") == "auth"
        and await asyncio.to_thread(verify_api_token, payload.get("token"), settings)
    ):
        return WebSocketPrincipal(method="api-token")

    await _close_quietly(websocket, WS_CLOSE_AUTH_FAILED, "Invalid WebSocket credentials")
    return None


async def close_websocket_at_session_expiry(websocket: WebSocket, expires_at: int) -> None:
    """Close a cookie-authenticated WebSocket with 4401 once its session expires."""
    delay = max(0.0, float(expires_at) - time.time())
    await asyncio.sleep(delay)
    await _close_quietly(websocket, WS_CLOSE_AUTH_FAILED, "Session expired")


class SlidingWindowRateLimiter:
    """Thread-safe bounded per-bucket sliding window rate limiter for destructive/scan/auth endpoints."""

    def __init__(self, *, max_requests: int = 60, window_seconds: float = 60.0, max_buckets: int = 2048) -> None:
        if max_requests < 1:
            raise ValueError("max_requests must be at least 1")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive")
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.max_buckets = max(64, int(max_buckets))
        self._buckets: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def _prune_buckets_locked(self, cutoff: float) -> None:
        stale = [
            bkey
            for bkey, q in self._buckets.items()
            if not q or q[-1] <= cutoff
        ]
        for bkey in stale:
            self._buckets.pop(bkey, None)
        if len(self._buckets) > self.max_buckets:
            overflow = len(self._buckets) - self.max_buckets
            for bkey, _ in sorted(self._buckets.items(), key=lambda kv: kv[1][-1] if kv[1] else 0.0)[:overflow]:
                self._buckets.pop(bkey, None)

    def check(self, bucket: str, client_key: str) -> None:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        key = (bucket, client_key)

        with self._lock:
            if len(self._buckets) >= self.max_buckets:
                self._prune_buckets_locked(cutoff)
            entries = self._buckets[key]
            while entries and entries[0] <= cutoff:
                entries.popleft()
            if len(entries) >= self.max_requests:
                retry_after = max(1, int((entries[0] + self.window_seconds) - now) + 1)
                raise HTTPException(
                    status_code=429,
                    detail=f"Rate limit exceeded for {bucket}; retry after {retry_after}s.",
                    headers={"Retry-After": str(retry_after)},
                )
            entries.append(now)

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()
