"""Behavioral security tests for browser session bootstrap (C2), Host/Origin policy, and tokens (C3)."""

from __future__ import annotations

import asyncio
import os
import secrets
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from usb_analyzer import service
from usb_analyzer.api import main as api_main
from usb_analyzer.api import security as sec
from usb_analyzer.api.security import (
    CSRF_HEADER_NAME,
    SESSION_COOKIE_NAME,
    LaunchTicketStore,
    compute_inline_script_hashes,
    load_api_token,
)
from usb_analyzer.core.config import Settings

API = "/api/v1"
TESTSERVER_ORIGIN = {"Origin": "http://testserver"}
CODE_DIR = Path(__file__).resolve().parents[1]


class _Clock:
    """Stand-in for the ``time`` module inside ``usb_analyzer.api.security`` with a settable offset."""

    def __init__(self) -> None:
        self.offset = 0.0

    def time(self) -> float:
        return time.time() + self.offset

    def monotonic(self) -> float:
        return time.monotonic()


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> _Clock:
    fake = _Clock()
    monkeypatch.setattr(sec, "time", fake)
    return fake


@pytest.fixture
def client() -> TestClient:
    return TestClient(api_main.app)


def _token() -> str:
    return load_api_token(api_main.settings)


def _api_headers() -> dict[str, str]:
    return {"X-API-Token": _token()}


def _mint_ticket(client: TestClient) -> str:
    resp = client.post(f"{API}/auth/launch-ticket", headers=_api_headers())
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["expires_in"] == api_main.settings.launch_ticket_ttl_seconds
    assert body["dashboard_url"].endswith(f"/#launch={body['ticket']}")
    return str(body["ticket"])


def _redeem(client: TestClient, ticket: str) -> Any:
    return client.post(f"{API}/auth/session", json={"launch_ticket": ticket}, headers=TESTSERVER_ORIGIN)


def _browser_session(client: TestClient) -> dict[str, Any]:
    resp = _redeem(client, _mint_ticket(client))
    assert resp.status_code == 200, resp.text
    return dict(resp.json())


def _session_id(cookie_value: str) -> str:
    return cookie_value.split(".")[1]


def _make_settings(tmp_path: Path, **overrides: Any) -> Settings:
    base = tmp_path / "isolated_runtime"
    return Settings(
        data_dir=base,
        database_path=base / "app.db",
        quarantine_dir=base / "quarantine",
        log_dir=base / "logs",
        spool_dir=base / "spool",
        auth_token_path=base / ".api_token",
        **overrides,
    )


@pytest.fixture
def app_factory(tmp_path: Path) -> Iterator[Any]:
    created: list[FastAPI] = []

    def _factory(**overrides: Any) -> FastAPI:
        sub = tmp_path / f"app{len(created)}"
        built = api_main.create_app(_make_settings(sub, **overrides), console_logging=False)
        created.append(built)
        return built

    yield _factory
    for built in created:
        built.state.runtime.close()


# ---------------------------------------------------------------------------
# NEW-01: session bootstrap
# ---------------------------------------------------------------------------


def test_anonymous_get_session_is_a_non_minting_probe(client: TestClient) -> None:
    resp = client.get(f"{API}/auth/session", headers=TESTSERVER_ORIGIN)
    assert resp.status_code == 200
    body = resp.json()
    assert body == {"authenticated": False, "auth_enabled": True, "expires_at": None, "absolute_expires_at": None}
    assert "csrf_token" not in body
    assert "set-cookie" not in resp.headers
    assert SESSION_COOKIE_NAME not in client.cookies


def test_anonymous_post_session_is_rejected(client: TestClient) -> None:
    for kwargs in ({}, {"json": {}}, {"json": {"launch_ticket": None}}):
        resp = client.post(f"{API}/auth/session", headers=TESTSERVER_ORIGIN, **kwargs)
        assert resp.status_code == 401
        assert "set-cookie" not in resp.headers
    assert client.get(f"{API}/events").status_code == 401


def test_invalid_ticket_is_rejected(client: TestClient) -> None:
    for bogus in ("x" * 43, secrets.token_urlsafe(32), "", "short"):
        resp = _redeem(client, bogus)
        assert resp.status_code == 401
        assert "set-cookie" not in resp.headers


def test_launch_ticket_requires_api_token(client: TestClient) -> None:
    assert client.post(f"{API}/auth/launch-ticket").status_code == 401
    assert client.post(f"{API}/auth/launch-ticket", headers={"X-API-Token": "wrong-token-value"}).status_code == 401
    assert (
        client.post(f"{API}/auth/launch-ticket", headers={"Authorization": "Bearer not-the-token"}).status_code
        == 401
    )
    # A browser session (cookie + CSRF) must not be able to mint tickets: only the API token can.
    csrf = _browser_session(client)["csrf_token"]
    assert client.post(f"{API}/auth/launch-ticket", headers={CSRF_HEADER_NAME: csrf}).status_code == 401
    bearer = client.post(f"{API}/auth/launch-ticket", headers={"Authorization": f"Bearer {_token()}"})
    assert bearer.status_code == 200


def test_ticket_from_launch_endpoint_works_exactly_once(client: TestClient) -> None:
    ticket = _mint_ticket(client)
    first_client = TestClient(api_main.app)
    first = _redeem(first_client, ticket)
    assert first.status_code == 200
    body = first.json()
    assert body["auth_enabled"] is True
    assert len(body["csrf_token"]) >= 32
    assert body["expires_at"] > int(time.time())
    assert body["absolute_expires_at"] >= body["expires_at"]
    set_cookie = first.headers["set-cookie"].lower()
    for attr in ("httponly", "samesite=strict", "path=/", "max-age="):
        assert attr in set_cookie
    assert _token() not in first.text

    # Session works for a sensitive endpoint
    assert first_client.get(f"{API}/audit", headers={CSRF_HEADER_NAME: body["csrf_token"]}).status_code == 200

    # Reuse fails: from a fresh client, and even from the client now holding a valid cookie
    assert _redeem(TestClient(api_main.app), ticket).status_code == 401
    assert _redeem(first_client, ticket).status_code == 401


def test_expired_ticket_is_rejected(client: TestClient, clock: _Clock) -> None:
    ticket = _mint_ticket(client)
    clock.offset = api_main.settings.launch_ticket_ttl_seconds + 1
    assert _redeem(client, ticket).status_code == 401


def test_ticket_invalidated_by_api_token_rotation(client: TestClient) -> None:
    ticket = _mint_ticket(client)
    _rotate_token(api_main.settings.auth_token_path)
    assert _redeem(client, ticket).status_code == 401


def test_launch_ticket_store_is_bounded_and_hashed() -> None:
    store = LaunchTicketStore(max_outstanding=32)
    tickets = [store.issue(ttl_seconds=60, binding="b")[0] for _ in range(40)]
    assert len(store) == 32
    # Raw tickets are never kept in memory, only digests
    assert not any(t in store._tickets for t in tickets)
    assert store.consume(tickets[0], binding="b") is False  # evicted (oldest)
    assert store.consume(tickets[-1], binding="other") is False  # wrong binding (and consumed)
    assert store.consume(tickets[-1], binding="b") is False  # single-use
    assert store.consume(tickets[-2], binding="b") is True


def test_api_token_session_path_and_token_never_returned(client: TestClient) -> None:
    resp = client.post(f"{API}/auth/session", headers=_api_headers())
    assert resp.status_code == 200
    assert _token() not in resp.text
    assert _token() not in resp.headers.get("set-cookie", "")
    ticket_resp = client.post(f"{API}/auth/launch-ticket", headers=_api_headers())
    assert _token() not in ticket_resp.text


def test_auth_endpoints_are_rate_limited(client: TestClient) -> None:
    statuses = [client.post(f"{API}/auth/session", headers=TESTSERVER_ORIGIN).status_code for _ in range(31)]
    assert statuses[:30] == [401] * 30
    assert statuses[30] == 429


def test_auth_disabled_keeps_dev_behavior(app_factory: Any) -> None:
    dev_client = TestClient(app_factory(auth_enabled=False))
    probe = dev_client.get(f"{API}/auth/session")
    assert probe.status_code == 200
    assert probe.json()["authenticated"] is True
    assert probe.json()["auth_enabled"] is False
    issued = dev_client.post(f"{API}/auth/session")
    assert issued.status_code == 200
    assert issued.json()["auth_enabled"] is False
    assert dev_client.get(f"{API}/events").status_code == 200


# ---------------------------------------------------------------------------
# Unauthorized access, CSRF
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        "/events",
        "/policy/whitelist",
        "/reports/events.csv",
        "/reports/events.json",
        "/reports/incident/pdf",
        "/audit",
        "/summary",
        "/quarantine",
    ],
)
def test_sensitive_get_endpoints_require_auth(client: TestClient, path: str) -> None:
    assert client.get(f"{API}{path}").status_code == 401
    assert client.get(f"{API}{path}", headers={CSRF_HEADER_NAME: "forged"}).status_code == 401


def test_csrf_missing_or_wrong_rejected_on_mutating_endpoint(client: TestClient) -> None:
    csrf = _browser_session(client)["csrf_token"]
    payload = {"mode": "balanced"}
    assert client.post(f"{API}/policy/mode", json=payload).status_code == 401
    assert client.post(f"{API}/policy/mode", json=payload, headers={CSRF_HEADER_NAME: "0" * 64}).status_code == 401
    ok = client.post(f"{API}/policy/mode", json=payload, headers={CSRF_HEADER_NAME: csrf})
    assert ok.status_code == 200, ok.text


def test_events_ingestion_rejects_browser_cookie_and_allows_api_token(client: TestClient) -> None:
    csrf = _browser_session(client)["csrf_token"]
    event = {"device_id": "USB\\VID_1111&PID_2222\\A", "source": "test", "event_type": "device.connected"}
    cookie_resp = client.post(f"{API}/events", json=event, headers={CSRF_HEADER_NAME: csrf})
    assert cookie_resp.status_code == 403
    token_resp = client.post(f"{API}/events", json=event, headers=_api_headers())
    assert token_resp.status_code == 201, token_resp.text


# ---------------------------------------------------------------------------
# Session renewal, rotation, expiry
# ---------------------------------------------------------------------------


def test_cookie_renewal_rotates_session_and_respects_absolute_lifetime(
    app_factory: Any, clock: _Clock
) -> None:
    app = app_factory(session_token_ttl_seconds=60, session_absolute_ttl_seconds=120)
    cfg = app.state.runtime.settings
    c = TestClient(app)
    token_hdr = {"X-API-Token": load_api_token(cfg)}
    ticket = c.post(f"{API}/auth/launch-ticket", headers=token_hdr).json()["ticket"]
    first = c.post(f"{API}/auth/session", json={"launch_ticket": ticket}, headers=TESTSERVER_ORIGIN)
    assert first.status_code == 200
    first_cookie = c.cookies[SESSION_COOKIE_NAME]
    t0_absolute = first.json()["absolute_expires_at"]

    # Renewal without an Origin header is refused
    clock.offset = 30
    assert c.post(f"{API}/auth/session").status_code == 401

    renewed = c.post(f"{API}/auth/session", headers=TESTSERVER_ORIGIN)
    assert renewed.status_code == 200
    second_cookie = c.cookies[SESSION_COOKIE_NAME]
    assert _session_id(second_cookie) != _session_id(first_cookie)  # session id rotated
    assert renewed.json()["absolute_expires_at"] == t0_absolute  # original issue time kept
    assert renewed.json()["csrf_token"] != first.json()["csrf_token"]
    # Old CSRF token is not valid with the new cookie
    assert c.get(f"{API}/audit", headers={CSRF_HEADER_NAME: first.json()["csrf_token"]}).status_code == 401
    assert c.get(f"{API}/audit", headers={CSRF_HEADER_NAME: renewed.json()["csrf_token"]}).status_code == 200

    # Renewal near the ceiling is capped at the absolute lifetime
    clock.offset = 80
    capped = c.post(f"{API}/auth/session", headers=TESTSERVER_ORIGIN)
    assert capped.status_code == 200
    assert capped.json()["expires_at"] == t0_absolute

    # Beyond the absolute lifetime nothing can renew it
    clock.offset = 121
    assert c.post(f"{API}/auth/session", headers=TESTSERVER_ORIGIN).status_code == 401
    assert c.get(f"{API}/audit", headers={CSRF_HEADER_NAME: capped.json()["csrf_token"]}).status_code == 401


def test_expired_cookie_rejected(client: TestClient, clock: _Clock) -> None:
    csrf = _browser_session(client)["csrf_token"]
    assert client.get(f"{API}/audit", headers={CSRF_HEADER_NAME: csrf}).status_code == 200
    assert client.get(f"{API}/auth/session").json()["authenticated"] is True
    clock.offset = api_main.settings.session_token_ttl_seconds + 1
    assert client.get(f"{API}/audit", headers={CSRF_HEADER_NAME: csrf}).status_code == 401
    assert client.get(f"{API}/auth/session").json()["authenticated"] is False
    assert client.post(f"{API}/auth/session", headers=TESTSERVER_ORIGIN).status_code == 401


def test_tampered_and_legacy_cookies_rejected(client: TestClient) -> None:
    csrf = _browser_session(client)["csrf_token"]
    good = client.cookies[SESSION_COOKIE_NAME]
    parts = good.split(".")
    tampered = ".".join([parts[0], parts[1], parts[2], str(int(parts[3]) + 3600), parts[4]])
    # cookies.set() would ADD a second same-name cookie (different jar domain) next to the
    # valid server-set one, and the valid one would still be sent; replace the jar instead.
    client.cookies.clear()
    client.cookies.set(SESSION_COOKIE_NAME, tampered)
    assert [c.value for c in client.cookies.jar] == [tampered]
    assert client.get(f"{API}/audit", headers={CSRF_HEADER_NAME: csrf}).status_code == 401
    legacy = f"abc.{int(time.time()) + 999}.deadbeef"  # v1 (pre-remediation) format
    client.cookies.clear()
    client.cookies.set(SESSION_COOKIE_NAME, legacy)
    assert client.get(f"{API}/audit", headers={CSRF_HEADER_NAME: csrf}).status_code == 401
    # Sanity: the untampered cookie still works, so the 401s above are due to tampering
    client.cookies.clear()
    client.cookies.set(SESSION_COOKIE_NAME, good)
    assert client.get(f"{API}/audit", headers={CSRF_HEADER_NAME: csrf}).status_code == 200


# ---------------------------------------------------------------------------
# NEW-10: Host / Origin / Fetch Metadata
# ---------------------------------------------------------------------------


def test_cross_site_and_foreign_origin_forbidden(client: TestClient) -> None:
    ticket = _mint_ticket(client)
    cross = client.post(
        f"{API}/auth/session",
        json={"launch_ticket": ticket},
        headers={"Sec-Fetch-Site": "cross-site", "Origin": "http://testserver"},
    )
    assert cross.status_code == 403
    foreign = client.post(f"{API}/auth/session", json={"launch_ticket": ticket}, headers={"Origin": "https://evil.example"})
    assert foreign.status_code == 403
    assert client.get(f"{API}/auth/session", headers={"Origin": "http://127.0.0.1.evil.com"}).status_code == 403
    assert (
        client.post(f"{API}/auth/launch-ticket", headers={**_api_headers(), "Sec-Fetch-Site": "cross-site"}).status_code
        == 403
    )
    # The rejected requests did not consume the ticket
    assert _redeem(client, ticket).status_code == 200


@pytest.mark.parametrize(
    "host",
    [
        "evil.example",
        "127.0.0.1.evil.com",
        "127.0.0.1.evil.com:8000",
        "127.0.0.1:9999",
        "localhost:31337",
        "127.0.0.1",  # implicit port 80 != api_port
        "attacker.localhost:8000",
        "[::2]:8000",
        "127.0.0.1:8000@evil.example",
        "",
    ],
)
def test_malicious_host_header_rejected_http(client: TestClient, host: str) -> None:
    for path in (f"{API}/health", "/", f"{API}/auth/session"):
        resp = client.get(path, headers={"Host": host})
        assert resp.status_code == 421, (host, path)
        assert resp.headers["X-Frame-Options"] == "DENY"
    assert client.post(f"{API}/auth/launch-ticket", headers={**_api_headers(), "Host": host}).status_code == 421


@pytest.mark.parametrize("host", ["127.0.0.1:8000", "localhost:8000", "[::1]:8000", "testserver"])
def test_loopback_host_header_accepted(client: TestClient, host: str) -> None:
    assert client.get(f"{API}/health", headers={"Host": host}).status_code == 200


def test_testserver_host_requires_explicit_opt_in(app_factory: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("USB_ANALYZER_ALLOW_TESTSERVER", raising=False)
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    strict = TestClient(app_factory(allow_testserver_origin=False))
    assert strict.get(f"{API}/health").status_code == 421  # Host: testserver
    assert strict.get(f"{API}/health", headers={"Host": "127.0.0.1:8000"}).status_code == 200
    assert (
        strict.get(f"{API}/health", headers={"Host": "127.0.0.1:8000", "Origin": "http://testserver"}).status_code
        == 403
    )
    # Neither PYTEST_CURRENT_TEST nor legacy USB_ANALYZER_ALLOW_TESTSERVER enables testserver (A10-10)
    monkeypatch.setenv("PYTEST_CURRENT_TEST", "fake::test")
    monkeypatch.setenv("USB_ANALYZER_ALLOW_TESTSERVER", "1")
    assert strict.get(f"{API}/health").status_code == 421
    assert (
        strict.get(f"{API}/health", headers={"Host": "127.0.0.1:8000", "Origin": "http://testserver"}).status_code
        == 403
    )


def test_malicious_host_rejected_for_websocket(client: TestClient) -> None:
    for host in ("evil.example", "127.0.0.1.evil.com:8000", "127.0.0.1:9999"):
        with pytest.raises(WebSocketDisconnect) as exc_info, client.websocket_connect(
            f"{API}/ws/telemetry",
            headers={"host": host, "origin": "http://testserver"},
        ):
            pass
        assert exc_info.value.code == 1008


def test_dev_origins_rejected_unless_opted_in(client: TestClient, app_factory: Any) -> None:
    for dev_origin in ("http://localhost:5173", "http://127.0.0.1:4173"):
        assert client.get(f"{API}/health", headers={"Origin": dev_origin}).status_code == 403
    assert client.get(f"{API}/health", headers={"Host": "localhost:5173"}).status_code == 421

    dev = TestClient(app_factory(allow_dev_origins=True))
    assert dev.get(f"{API}/health", headers={"Origin": "http://localhost:5173"}).status_code == 200
    assert dev.get(f"{API}/health", headers={"Host": "127.0.0.1:5173"}).status_code == 200
    assert dev.get(f"{API}/health", headers={"Origin": "http://localhost:5174"}).status_code == 403


def test_csp_header_allows_only_hashed_inline_script(client: TestClient) -> None:
    index = Path(api_main.__file__).parent / "static" / "dist" / "index.html"
    resp = client.get("/" if index.is_file() else f"{API}/health")
    csp = resp.headers["Content-Security-Policy"]
    for directive in (
        "default-src 'self'",
        "frame-ancestors 'none'",
        "base-uri 'none'",
        "object-src 'none'",
        "form-action 'self'",
    ):
        assert directive in csp
    script_src = next(d for d in csp.split(";") if d.strip().startswith("script-src"))
    assert "'unsafe-inline'" not in script_src
    assert "'unsafe-eval'" not in script_src
    if not index.is_file():
        pytest.skip("Built dashboard bundle not present; CSP hash check needs dist/index.html")
    for digest in compute_inline_script_hashes(index.read_text(encoding="utf-8")):
        assert f"'sha256-{digest}'" in script_src


# ---------------------------------------------------------------------------
# WebSocket authentication
# ---------------------------------------------------------------------------


def test_websocket_valid_cookie_requires_csrf_handshake(client: TestClient) -> None:
    csrf = _browser_session(client)["csrf_token"]

    # Cookie without valid CSRF handshake frame is rejected with 4401
    with client.websocket_connect(f"{API}/ws/telemetry", headers={"origin": "http://testserver"}) as ws_bad:
        ws_bad.send_json({"type": "auth", "csrf_token": "wrong-csrf"})
        with pytest.raises(WebSocketDisconnect) as exc_info:
            ws_bad.receive_text()
        assert exc_info.value.code == 4401

    # Cookie + matching CSRF handshake succeeds
    with client.websocket_connect(f"{API}/ws/telemetry", headers={"origin": "http://testserver"}) as ws:
        ws.send_json({"type": "auth", "csrf_token": csrf})
        assert ws.receive_json()["type"] == "connected"
        ws.send_text("ping")
        assert ws.receive_text() == "pong"


def test_websocket_header_api_token_accepted(client: TestClient) -> None:
    with client.websocket_connect(
        f"{API}/ws/telemetry",
        headers={"origin": "http://testserver", "X-API-Token": _token()},
    ) as ws:
        assert ws.receive_json()["type"] == "connected"
        ws.send_text("ping")
        assert ws.receive_text() == "pong"

    with client.websocket_connect(
        f"{API}/ws/telemetry",
        headers={"origin": "http://testserver", "X-API-Token": "wrong-token"},
    ) as ws_bad:
        with pytest.raises(WebSocketDisconnect) as exc_info:
            ws_bad.receive_text()
        assert exc_info.value.code == 4401


def test_cookie_renewal_revokes_old_session_cookie(client: TestClient) -> None:
    first = _browser_session(client)
    old_cookie = client.cookies[SESSION_COOKIE_NAME]
    old_csrf = first["csrf_token"]

    renewed = client.post(f"{API}/auth/session", headers=TESTSERVER_ORIGIN)
    assert renewed.status_code == 200
    assert client.cookies[SESSION_COOKIE_NAME] != old_cookie

    # Replaying the rotated-out old cookie is rejected everywhere
    replay = TestClient(api_main.app)
    replay.cookies.set(SESSION_COOKIE_NAME, old_cookie)
    assert replay.get(f"{API}/audit", headers={CSRF_HEADER_NAME: old_csrf}).status_code == 401
    assert replay.get(f"{API}/auth/session", headers=TESTSERVER_ORIGIN).json()["authenticated"] is False
    assert replay.post(f"{API}/auth/session", headers=TESTSERVER_ORIGIN).status_code == 401
    with replay.websocket_connect(f"{API}/ws/telemetry", headers={"origin": "http://testserver"}) as ws:
        with pytest.raises(WebSocketDisconnect) as exc_info:
            ws.receive_text()
        assert exc_info.value.code == 4401


def test_logout_revokes_session_clears_cookie_and_closes_websocket(client: TestClient) -> None:
    csrf = _browser_session(client)["csrf_token"]
    old_cookie = client.cookies[SESSION_COOKIE_NAME]

    # Logout enforces CSRF & Fetch Metadata
    assert client.post(f"{API}/auth/logout", headers=TESTSERVER_ORIGIN).status_code == 401
    assert (
        client.post(
            f"{API}/auth/logout",
            headers={**TESTSERVER_ORIGIN, CSRF_HEADER_NAME: csrf, "Sec-Fetch-Site": "cross-site"},
        ).status_code
        == 403
    )

    with client.websocket_connect(f"{API}/ws/telemetry", headers={"origin": "http://testserver"}) as ws:
        ws.send_json({"type": "auth", "csrf_token": csrf})
        assert ws.receive_json()["type"] == "connected"

        logout_resp = client.post(
            f"{API}/auth/logout",
            headers={**TESTSERVER_ORIGIN, CSRF_HEADER_NAME: csrf},
        )
        assert logout_resp.status_code == 200
        assert logout_resp.json() == {"status": "logged_out"}
        assert "max-age=0" in logout_resp.headers.get("set-cookie", "").lower()

        with pytest.raises(WebSocketDisconnect) as exc_info:
            ws.receive_text()
        assert exc_info.value.code == 4401

    # Old cookie cannot be reused on HTTP, GET /auth/session, renewal, or WS
    replay = TestClient(api_main.app)
    replay.cookies.set(SESSION_COOKIE_NAME, old_cookie)
    assert replay.get(f"{API}/audit", headers={CSRF_HEADER_NAME: csrf}).status_code == 401
    assert replay.get(f"{API}/auth/session", headers=TESTSERVER_ORIGIN).json()["authenticated"] is False
    assert replay.post(f"{API}/auth/session", headers=TESTSERVER_ORIGIN).status_code == 401
    with replay.websocket_connect(f"{API}/ws/telemetry", headers={"origin": "http://testserver"}) as ws_after:
        with pytest.raises(WebSocketDisconnect) as exc_info2:
            ws_after.receive_text()
        assert exc_info2.value.code == 4401


def test_websocket_expired_cookie_closed_4401(client: TestClient, clock: _Clock) -> None:
    _browser_session(client)
    clock.offset = api_main.settings.session_token_ttl_seconds + 5
    with client.websocket_connect(f"{API}/ws/telemetry", headers={"origin": "http://testserver"}) as ws:
        with pytest.raises(WebSocketDisconnect) as exc_info:
            ws.receive_text()
        assert exc_info.value.code == 4401


def test_websocket_without_cookie_closed_4401(client: TestClient) -> None:
    with client.websocket_connect(f"{API}/ws/telemetry", headers={"origin": "http://testserver"}) as ws:
        ws.send_text("not-json")
        with pytest.raises(WebSocketDisconnect) as exc_info:
            ws.receive_text()
        assert exc_info.value.code == 4401


def test_websocket_tampered_cookie_closed_4401(client: TestClient) -> None:
    client.cookies.set(SESSION_COOKIE_NAME, f"v2.abc.{int(time.time())}.{int(time.time()) + 600}.{'0' * 64}")
    with client.websocket_connect(f"{API}/ws/telemetry", headers={"origin": "http://testserver"}) as ws:
        with pytest.raises(WebSocketDisconnect) as exc_info:
            ws.receive_text()
        assert exc_info.value.code == 4401


def test_websocket_closed_4401_when_session_expires_mid_stream(client: TestClient, clock: _Clock) -> None:
    ttl = api_main.settings.session_token_ttl_seconds
    clock.offset = -(ttl - 1.5)  # cookie expires ~1.5 s from now in real time
    csrf = _browser_session(client)["csrf_token"]
    clock.offset = 0
    with client.websocket_connect(f"{API}/ws/telemetry", headers={"origin": "http://testserver"}) as ws:
        ws.send_json({"type": "auth", "csrf_token": csrf})
        assert ws.receive_json()["type"] == "connected"
        with pytest.raises(WebSocketDisconnect) as exc_info:
            ws.receive_text()
        assert exc_info.value.code == 4401


def test_websocket_missing_origin_closed_1008(client: TestClient) -> None:
    _browser_session(client)
    with pytest.raises(WebSocketDisconnect) as exc_info, client.websocket_connect(f"{API}/ws/telemetry"):
        pass
    assert exc_info.value.code == 1008


def test_broadcast_isolates_slow_and_broken_clients() -> None:
    class _Good:
        def __init__(self) -> None:
            self.received: list[dict[str, Any]] = []

        async def send_json(self, message: dict[str, Any]) -> None:
            self.received.append(message)

        async def close(self, code: int = 1000, reason: str | None = None) -> None:
            return None

    class _Slow(_Good):
        async def send_json(self, message: dict[str, Any]) -> None:
            await asyncio.sleep(30)

    class _Broken(_Good):
        async def send_json(self, message: dict[str, Any]) -> None:
            raise RuntimeError("socket gone")

    manager = api_main.ConnectionManager(send_timeout_seconds=0.2)
    good, slow, broken, good2 = _Good(), _Slow(), _Broken(), _Good()
    for ws in (slow, good, broken, good2):
        manager.register(ws)  # type: ignore[arg-type]

    async def _run() -> float:
        started = time.monotonic()
        await manager.broadcast({"type": "t"})
        elapsed = time.monotonic() - started
        await asyncio.sleep(0)  # let background closers run
        return elapsed

    elapsed = asyncio.run(_run())
    assert elapsed < 1.5
    assert good.received == [{"type": "t"}]
    assert good2.received == [{"type": "t"}]
    assert manager.active_connections == [good, good2]


# ---------------------------------------------------------------------------
# C3: token cache and ensure_api_token
# ---------------------------------------------------------------------------


def _rotate_token(path: Path) -> str:
    new_token = "rotated-" + secrets.token_urlsafe(40)
    tmp = path.with_name(path.name + ".rotate")
    tmp.write_text(new_token, encoding="utf-8")
    os.replace(tmp, path)
    return new_token


def test_token_cache_avoids_per_request_reload_and_reloads_after_rotation(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    sec.clear_api_token_cache()
    calls: list[Path] = []
    real_ensure = sec.ensure_api_token

    def _counting(path: Path | None = None) -> str:
        calls.append(Path(path) if path is not None else Path())
        return real_ensure(path)

    monkeypatch.setattr(sec, "ensure_api_token", _counting)
    old_token = _token()
    csrf = _browser_session(client)["csrf_token"]
    baseline = len(calls)
    assert baseline == 1

    for _ in range(15):
        assert client.get(f"{API}/audit", headers={"X-API-Token": old_token}).status_code == 200
        assert client.get(f"{API}/audit", headers={CSRF_HEADER_NAME: csrf}).status_code == 200
    assert len(calls) == baseline  # no reload / ACL work per request

    new_token = _rotate_token(api_main.settings.auth_token_path)
    assert client.get(f"{API}/audit", headers={"X-API-Token": old_token}).status_code == 401
    assert client.get(f"{API}/audit", headers={"X-API-Token": new_token}).status_code == 200
    # Sessions derived from the old token die on rotation
    assert client.get(f"{API}/audit", headers={CSRF_HEADER_NAME: csrf}).status_code == 401
    assert len(calls) == baseline + 1


def test_renewed_websocket_closes_and_revocations_persist_across_restart(
    app_factory: Any,
) -> None:
    client_app = app_factory()
    c = TestClient(client_app)
    token_hdr = {"X-API-Token": load_api_token(client_app.state.runtime.settings)}
    ticket = c.post(f"{API}/auth/launch-ticket", headers=token_hdr).json()["ticket"]
    s1 = c.post(f"{API}/auth/session", json={"launch_ticket": ticket}, headers=TESTSERVER_ORIGIN).json()
    s1_cookie = c.cookies[SESSION_COOKIE_NAME]

    with c.websocket_connect(f"{API}/ws/telemetry", headers={"origin": "http://testserver"}) as ws1:
        ws1.send_json({"type": "auth", "csrf_token": s1["csrf_token"]})
        assert ws1.receive_json()["type"] == "connected"
        # Renew S1 -> S2: pre-renewal S1 WebSocket must close with 4401 immediately
        renewed = c.post(f"{API}/auth/session", headers=TESTSERVER_ORIGIN)
        assert renewed.status_code == 200
        with pytest.raises(WebSocketDisconnect) as exc_info:
            ws1.receive_text()
        assert exc_info.value.code == 4401

    # Persisted revocation survives a fresh SessionRevocationStore pointing at the same data_dir
    db_file = client_app.state.runtime.settings.data_dir / ".session_revocations.db"
    reloaded = sec.SessionRevocationStore(db_path=db_file)
    assert reloaded.is_revoked(_session_id(s1_cookie)) is True


def test_unauthenticated_flood_does_not_rate_limit_valid_operator(client: TestClient) -> None:
    api_main.app.state.runtime.rate_limiter.max_requests = 3
    api_main.app.state.runtime.rate_limiter.reset()
    api_main.app.state.runtime.auth_rate_limiter.reset()
    # Unauthenticated flood hits auth.failed, never quarantine.create
    for _ in range(10):
        resp = client.post(f"{API}/quarantine", json={"source_path": "x", "device_id": "USB\\VID_1111&PID_2222\\1"})
        assert resp.status_code == 401
    # Valid operator is NOT locked out with 429
    valid_resp = client.post(
        f"{API}/quarantine",
        json={"source_path": "C:\\nonexistent_file.bin", "device_id": "USB\\VID_1111&PID_2222\\1"},
        headers=_api_headers(),
    )
    assert valid_resp.status_code != 429


def test_ensure_api_token_is_concurrency_safe(tmp_path: Path) -> None:
    target = tmp_path / "tok" / ".api_token"
    workers = 12
    barrier = threading.Barrier(workers)
    results: list[str] = []
    errors: list[BaseException] = []
    lock = threading.Lock()

    def _worker() -> None:
        try:
            barrier.wait()
            token = service.ensure_api_token(target)
            with lock:
                results.append(token)
        except BaseException as exc:  # noqa: BLE001 - surfaced via assertion below
            with lock:
                errors.append(exc)

    threads = [threading.Thread(target=_worker) for _ in range(workers)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)

    assert not errors
    assert len(results) == workers
    persisted = target.read_text(encoding="utf-8").strip()
    assert len(persisted) >= 16
    assert set(results) == {persisted}
    assert [p.name for p in target.parent.iterdir()] == [".api_token"]  # no temp files left


def test_ensure_api_token_never_leaves_empty_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / ".api_token"

    def _failing_write(fd: int, data: bytes) -> int:
        raise OSError("disk full")

    monkeypatch.setattr(service.os, "write", _failing_write)
    with pytest.raises(OSError, match="disk full"):
        service.ensure_api_token(target)
    assert not target.exists()
    assert list(tmp_path.iterdir()) == []
    monkeypatch.undo()

    # A corrupt/empty existing file is atomically replaced with a full token
    target.write_text("", encoding="utf-8")
    token = service.ensure_api_token(target)
    assert len(token) >= 16
    assert target.read_text(encoding="utf-8") == token
    assert service.ensure_api_token(target) == token


# ---------------------------------------------------------------------------
# Import-time side effects / app factory
# ---------------------------------------------------------------------------


def test_module_import_is_lazy_and_factory_works(tmp_path: Path) -> None:
    data_dir = tmp_path / "lazy_rt"
    env = os.environ.copy()
    env.update(
        {
            "USB_ANALYZER_DATA_DIR": str(data_dir),
            "USB_ANALYZER_DATABASE_PATH": str(data_dir / "app.db"),
            "USB_ANALYZER_AUTH_TOKEN_PATH": str(data_dir / ".api_token"),
            "USB_ANALYZER_LOG_DIR": str(data_dir / "logs"),
            "USB_ANALYZER_QUARANTINE_DIR": str(data_dir / "quarantine"),
            "USB_ANALYZER_SPOOL_DIR": str(data_dir / "spool"),
            "USB_ANALYZER_DISABLE_NOTIFICATIONS": "1",
            "PYTHONPATH": str(CODE_DIR),
        }
    )
    script = (
        "import pathlib, sys\n"
        "import usb_analyzer.api.main as m\n"
        "root = pathlib.Path(sys.argv[1])\n"
        "assert 'app' not in vars(m), 'default app built at import'\n"
        "assert not (root / 'app.db').exists() and not (root / '.api_token').exists()\n"
        "factory_app = m.create_app()\n"
        "assert factory_app is not None and 'app' not in vars(m)\n"
        "factory_app.state.runtime.close()\n"
        "default_app = m.app\n"
        "assert vars(m)['app'] is default_app and m.settings.database_path == root / 'app.db'\n"
        "default_app.state.runtime.close()\n"
        "print('ok')\n"
    )
    proc = subprocess.run(  # noqa: S603 - fixed interpreter and inline test script
        [sys.executable, "-c", script, str(data_dir.resolve())],
        env=env,
        cwd=str(CODE_DIR),
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip().endswith("ok")


def test_websocket_closed_4401_on_logout_and_api_token_rotation(
    client: TestClient, app_factory: Any
) -> None:
    csrf = _browser_session(client)["csrf_token"]
    with client.websocket_connect(f"{API}/ws/telemetry", headers={"origin": "http://testserver"}) as ws:
        ws.send_json({"type": "auth", "csrf_token": csrf})
        assert ws.receive_json()["type"] == "connected"
        logout_resp = client.post(
            f"{API}/auth/logout",
            headers={**TESTSERVER_ORIGIN, CSRF_HEADER_NAME: csrf},
        )
        assert logout_resp.status_code == 200
        with pytest.raises(WebSocketDisconnect) as exc_info:
            ws.receive_text()
        assert exc_info.value.code == 4401

    app = app_factory()
    token_cli = TestClient(app)
    token_path = app.state.runtime.settings.auth_token_path
    old_token = load_api_token(app.state.runtime.settings)
    with token_cli.websocket_connect(
        f"{API}/ws/telemetry",
        headers={"origin": "http://testserver", "X-API-Token": old_token},
    ) as ws_tok:
        assert ws_tok.receive_json()["type"] == "connected"
        token_path.write_text("rotated-secret-token-value-12345", encoding="utf-8")
        sec.clear_api_token_cache()
        ws_tok.send_text("ping")
        with pytest.raises(WebSocketDisconnect) as exc_tok:
            while True:
                ws_tok.receive_text()
        assert exc_tok.value.code == 4401


@pytest.mark.skipif(sys.platform != "win32", reason="System32 precedence check is Windows-only")
def test_resolve_system32_executable_ignores_hijacked_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from usb_analyzer.core.win32_ctypes import resolve_system32_executable

    fake_bin_dir = tmp_path / "hijack_path"
    fake_bin_dir.mkdir()
    spoofed = fake_bin_dir / "pnputil.exe"
    spoofed.write_bytes(b"MZ")
    monkeypatch.setenv("PATH", f"{fake_bin_dir};{os.environ.get('PATH', '')}")

    resolved = resolve_system32_executable("pnputil.exe")
    system_root = Path(os.environ.get("SYSTEMROOT", r"C:\Windows")).resolve()
    assert resolved is not None
    resolved_path = Path(resolved).resolve()
    assert resolved_path != spoofed.resolve()
    assert system_root in resolved_path.parents or resolved_path.parent == system_root / "System32"
