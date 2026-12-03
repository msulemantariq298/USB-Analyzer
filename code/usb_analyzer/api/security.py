"""API authentication, Origin/Fetch-Metadata CSRF defense, security headers, and rate limiting."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import hmac
import json
import secrets
import threading
import time
import urllib.parse
from collections import defaultdict, deque

from fastapi import HTTPException, Request, Response, WebSocket, WebSocketDisconnect

from usb_analyzer.core.config import Settings
from usb_analyzer.service import ensure_api_token

SESSION_COOKIE_NAME = "usb_analyzer_session"
CSRF_HEADER_NAME = "X-CSRF-Token"
API_TOKEN_HEADER_NAME = "X-API-Token"  # noqa: S105 - HTTP header name, not a secret
ALLOWED_ORIGIN_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "testserver"})
WS_AUTH_TIMEOUT_SECONDS = 5.0


def load_api_token(settings: Settings) -> str:
    """Return the active local API token, bootstrapping it at 0600 permissions if absent."""
    return ensure_api_token(settings.auth_token_path)


def is_allowed_origin(origin: str | None) -> bool:
    """Return True only if ``origin`` is a clean HTTP(S) loopback/testserver origin."""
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
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        return False
    host = (parsed.hostname or "").lower()
    return host in ALLOWED_ORIGIN_HOSTS


def validate_request_origin_and_fetch_metadata(request: Request) -> str | None:
    """Return an error message if a request violates Origin or Fetch Metadata rules, else None."""
    origin = request.headers.get("origin")
    if origin is not None and not is_allowed_origin(origin):
        return f"Forbidden Origin header: {origin}"

    sec_fetch_site = request.headers.get("sec-fetch-site", "").strip().lower()
    sec_fetch_mode = request.headers.get("sec-fetch-mode", "").strip().lower()
    if sec_fetch_site == "cross-site":
        is_api = request.url.path.startswith("/api/")
        is_top_level_nav = request.method == "GET" and sec_fetch_mode == "navigate" and not is_api
        if not is_top_level_nav:
            return "Cross-site request blocked by Fetch Metadata policy"

    return None


def validate_websocket_origin(websocket: WebSocket) -> bool:
    """Validate strict loopback Origin and Fetch Metadata before accepting a WebSocket."""
    origin = websocket.headers.get("origin")
    if not is_allowed_origin(origin):
        return False
    sec_fetch_site = websocket.headers.get("sec-fetch-site", "").strip().lower()
    return sec_fetch_site != "cross-site"


def attach_security_headers(response: Response) -> Response:
    """Attach defensive HTTP security, cache-control, and Fetch-Metadata Vary headers."""
    response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    response.headers["Pragma"] = "no-cache"
    response.headers["Expires"] = "0"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"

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


def _derive_session_secret(settings: Settings) -> bytes:
    api_token = load_api_token(settings)
    return hashlib.sha256(f"usb-analyzer-session-v1:{api_token}".encode()).digest()


def create_session_tokens(settings: Settings) -> tuple[str, str]:
    """Mint a paired (HttpOnly cookie value, CSRF header token) bound by HMAC."""
    session_id = secrets.token_urlsafe(24)
    secret = _derive_session_secret(settings)
    cookie_sig = hmac.new(secret, f"sid:{session_id}".encode(), hashlib.sha256).hexdigest()
    csrf_token = hmac.new(secret, f"csrf:{session_id}".encode(), hashlib.sha256).hexdigest()
    return f"{session_id}.{cookie_sig}", csrf_token


def _extract_verified_session_id(cookie_value: str | None, settings: Settings) -> str | None:
    if not cookie_value or "." not in cookie_value:
        return None
    session_id, presented_sig = cookie_value.strip().split(".", 1)
    if not session_id or not presented_sig:
        return None
    secret = _derive_session_secret(settings)
    expected_sig = hmac.new(secret, f"sid:{session_id}".encode(), hashlib.sha256).hexdigest()
    if not secrets.compare_digest(presented_sig, expected_sig):
        return None
    return session_id


def verify_session_cookie(cookie_value: str | None, settings: Settings) -> bool:
    """Verify the signed HttpOnly session cookie."""
    return _extract_verified_session_id(cookie_value, settings) is not None


def verify_session_cookie_and_csrf(
    cookie_value: str | None,
    csrf_token: str | None,
    settings: Settings,
) -> bool:
    """Verify both the HttpOnly session cookie and its bound ``X-CSRF-Token`` header."""
    session_id = _extract_verified_session_id(cookie_value, settings)
    if session_id is None or not csrf_token:
        return False
    secret = _derive_session_secret(settings)
    expected_csrf = hmac.new(secret, f"csrf:{session_id}".encode(), hashlib.sha256).hexdigest()
    return secrets.compare_digest(csrf_token.strip(), expected_csrf)


def verify_api_token(presented: str | None, settings: Settings) -> bool:
    """Constant-time validation against the persisted local API bearer token."""
    if not presented or not isinstance(presented, str):
        return False
    expected = load_api_token(settings)
    return secrets.compare_digest(presented.strip(), expected)


def extract_bearer_or_api_token(request: Request) -> str | None:
    """Extract token from ``X-API-Token`` or ``Authorization: Bearer <token>``."""
    api_token = request.headers.get(API_TOKEN_HEADER_NAME)
    if api_token and api_token.strip():
        return api_token.strip()

    auth_header = request.headers.get("authorization")
    if auth_header:
        parts = auth_header.strip().split(None, 1)
        if len(parts) == 2 and parts[0].lower() == "bearer" and parts[1].strip():
            return parts[1].strip()
    return None


def authenticate_http_request(request: Request, settings: Settings) -> str:
    """Authenticate an HTTP request via API token or HttpOnly session cookie + CSRF header."""
    if not settings.auth_enabled:
        return "local-unauthenticated"

    presented_token = extract_bearer_or_api_token(request)
    if presented_token is not None and verify_api_token(presented_token, settings):
        return "api-token"

    cookie_val = request.cookies.get(SESSION_COOKIE_NAME)
    csrf_val = request.headers.get(CSRF_HEADER_NAME)
    if verify_session_cookie_and_csrf(cookie_val, csrf_val, settings):
        return "dashboard-session"

    raise HTTPException(
        status_code=401,
        detail="Unauthorized: provide X-API-Token, Authorization Bearer token, or valid session cookie + X-CSRF-Token.",
        headers={"WWW-Authenticate": "Bearer"},
    )


async def authenticate_websocket_connection(
    websocket: WebSocket,
    settings: Settings,
    *,
    auth_timeout_seconds: float = WS_AUTH_TIMEOUT_SECONDS,
) -> bool:
    """Authenticate an accepted WebSocket via HttpOnly session cookie or first-frame JSON auth.

    Never reads secrets from URL query parameters or ``Sec-WebSocket-Protocol``.
    """
    if not settings.auth_enabled:
        return True

    if verify_session_cookie(websocket.cookies.get(SESSION_COOKIE_NAME), settings):
        return True

    try:
        raw_frame = await asyncio.wait_for(websocket.receive_text(), timeout=auth_timeout_seconds)
    except (TimeoutError, WebSocketDisconnect, RuntimeError):
        with contextlib.suppress(RuntimeError):
            await websocket.close(code=1008, reason="Authentication timeout")
        return False

    try:
        payload = json.loads(raw_frame)
    except ValueError:
        await websocket.close(code=1008, reason="Invalid authentication frame")
        return False

    if (
        isinstance(payload, dict)
        and payload.get("type") == "auth"
        and verify_api_token(payload.get("token"), settings)
    ):
        return True

    await websocket.close(code=1008, reason="Invalid WebSocket credentials")
    return False


class SlidingWindowRateLimiter:
    """Thread-safe per-bucket sliding window rate limiter for destructive/scan endpoints."""

    def __init__(self, *, max_requests: int = 60, window_seconds: float = 60.0) -> None:
        if max_requests < 1:
            raise ValueError("max_requests must be at least 1")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive")
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._buckets: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, bucket: str, client_key: str) -> None:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        key = (bucket, client_key)

        with self._lock:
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
