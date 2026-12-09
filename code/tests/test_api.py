from __future__ import annotations

import csv as _csv
import io as _io
import os
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from usb_analyzer.api import main as api_main
from usb_analyzer.api.security import SESSION_COOKIE_NAME, load_api_token
from usb_analyzer.core.config import Settings
from usb_analyzer.core.events import DeviceEvent, EventSeverity


def _auth_headers() -> dict[str, str]:
    return {"X-API-Token": load_api_token(api_main.settings)}


def _bootstrap_browser_session(client: TestClient) -> dict[str, Any]:
    """Contract C2: mint a launch ticket with the API token, then redeem it for a session."""
    ticket_resp = client.post("/api/v1/auth/launch-ticket", headers=_auth_headers())
    assert ticket_resp.status_code == 200
    ticket = ticket_resp.json()["ticket"]
    sess_resp = client.post(
        "/api/v1/auth/session",
        json={"launch_ticket": ticket},
        headers={"Origin": "http://testserver"},
    )
    assert sess_resp.status_code == 200
    return {"response": sess_resp, "data": sess_resp.json()}


def test_health_security_headers_and_favicon() -> None:
    client = TestClient(api_main.app)

    response = client.get("/api/v1/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"
    assert data["schema_version"] >= 2
    assert data["database_ok"] is True
    assert data["integrity"] == "ok"

    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"
    assert response.headers["Cross-Origin-Resource-Policy"] == "same-origin"
    vary = response.headers["Vary"]
    for tok in ("Sec-Fetch-Dest", "Sec-Fetch-Mode", "Sec-Fetch-Site"):
        assert tok in vary

    fav = client.get("/favicon.ico")
    assert fav.status_code == 200
    assert "image/svg+xml" in fav.headers["content-type"]
    assert "#1D422E" in fav.text
    assert "#1D4ED8" not in fav.text


def test_legacy_open_and_heartbeat_routes_removed() -> None:
    client = TestClient(api_main.app)
    assert client.get("/open").status_code == 404
    assert client.post("/api/v1/dashboard/heartbeat?client_id=x").status_code == 404


def test_origin_and_fetch_metadata_validation() -> None:
    client = TestClient(api_main.app)
    headers = _auth_headers()

    for bad_origin in ("https://evil.example", "http://127.0.0.1.evil.com", "null", "javascript:alert(1)"):
        resp = client.get("/api/v1/health", headers={"Origin": bad_origin})
        assert resp.status_code == 403
        assert resp.headers["X-Frame-Options"] == "DENY"

    assert (
        client.get(
            "/api/v1/auth/session",
            headers={"Origin": "https://attacker.invalid"},
        ).status_code
        == 403
    )
    assert (
        client.get(
            "/api/v1/auth/session",
            headers={"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/v1/devices/block",
            json={"device_id": "USB\\VID_1234&PID_5678\\1"},
            headers={**headers, "Sec-Fetch-Site": "cross-site"},
        ).status_code
        == 403
    )

    for good_origin in ("http://127.0.0.1:8000", "http://testserver"):
        ok_resp = client.get("/api/v1/health", headers={"Origin": good_origin})
        assert ok_resp.status_code == 200

    # Vite dev origins are no longer implicitly trusted (only with allow_dev_origins=True)
    assert client.get("/api/v1/health", headers={"Origin": "http://localhost:5173"}).status_code == 403


def test_authentication_enforced_across_mutating_and_sensitive_routes() -> None:
    client = TestClient(api_main.app)

    unauth_calls = [
        client.get("/api/v1/summary"),
        client.get("/api/v1/capabilities"),
        client.get("/api/v1/events"),
        client.get("/api/v1/events/integrity"),
        client.get("/api/v1/devices/connected"),
        client.get("/api/v1/scanner/rules"),
        client.get("/api/v1/storage/results"),
        client.get("/api/v1/policy/whitelist"),
        client.get("/api/v1/policy/status"),
        client.get("/api/v1/reports/incident/pdf"),
        client.get("/api/v1/reports/events.csv"),
        client.get("/api/v1/reports/events.json"),
        client.get("/api/v1/analytics/activity"),
        client.get("/api/v1/database/backups"),
        client.post(
            "/api/v1/events",
            json={"device_id": "USB\\VID_1111&PID_2222\\A", "source": "test", "event_type": "device.connected"},
        ),
        client.delete("/api/v1/events?confirm=true"),
        client.post("/api/v1/devices/block", json={"device_id": "USB\\VID_1111&PID_2222\\A"}),
        client.post("/api/v1/devices/allow", json={"device_id": "USB\\VID_1111&PID_2222\\A"}),
        client.post("/api/v1/devices/scan"),
        client.post("/api/v1/storage/scan"),
        client.post("/api/v1/policy/mode", json={"mode": "enforce"}),
        client.post("/api/v1/policy/whitelist", json={"name": "Test", "serial_number": "123"}),
        client.delete("/api/v1/policy/whitelist/00000000-0000-0000-0000-000000000000"),
        client.get("/api/v1/quarantine"),
        client.post(
            "/api/v1/quarantine",
            json={"source_path": "x", "device_id": "USB\\VID_1111&PID_2222\\A"},
        ),
        client.post("/api/v1/quarantine/rec-1/restore"),
        client.delete("/api/v1/quarantine/rec-1"),
        client.get("/api/v1/audit"),
        client.post("/api/v1/database/backup"),
        client.post("/api/v1/database/restore", json={"filename": "b.db"}),
        client.post("/api/v1/system/retention/purge", json={"days": 30}),
    ]
    for resp in unauth_calls:
        assert resp.status_code == 401

    # Anonymous GET /auth/session is a read-only probe: no cookie, no CSRF token (NEW-01)
    probe = client.get("/api/v1/auth/session", headers={"Origin": "http://testserver"})
    assert probe.status_code == 200
    assert probe.json()["authenticated"] is False
    assert "csrf_token" not in probe.json()
    assert "set-cookie" not in probe.headers
    assert client.post("/api/v1/auth/session", headers={"Origin": "http://testserver"}).status_code == 401

    # Launch-ticket bootstrap sets HttpOnly SameSite=Strict cookie + returns CSRF token
    boot = _bootstrap_browser_session(client)
    sess_resp = boot["response"]
    sess_data = boot["data"]
    assert sess_data["auth_enabled"] is True
    csrf_token = sess_data["csrf_token"]
    assert len(csrf_token) >= 32
    assert SESSION_COOKIE_NAME in sess_resp.cookies
    set_cookie_header = sess_resp.headers["set-cookie"].lower()
    assert "httponly" in set_cookie_header
    assert "samesite=strict" in set_cookie_header
    assert "path=/" in set_cookie_header
    assert "max-age=" in set_cookie_header

    # Cookie alone without X-CSRF-Token is rejected
    assert client.get("/api/v1/audit").status_code == 401
    assert client.get("/api/v1/audit", headers={"X-CSRF-Token": "wrong"}).status_code == 401

    # Cookie + matching X-CSRF-Token passes
    assert client.get("/api/v1/audit", headers={"X-CSRF-Token": csrf_token}).status_code == 200

    # Authorization: Bearer <token> passes
    token = load_api_token(api_main.settings)
    assert client.get("/api/v1/audit", headers={"Authorization": f"Bearer {token}"}).status_code == 200


def test_clear_events_requires_confirm_and_logs_audit() -> None:
    client = TestClient(api_main.app)
    headers = _auth_headers()

    assert client.delete("/api/v1/events", headers=headers).status_code == 400

    response = client.delete("/api/v1/events?confirm=true", headers=headers)
    assert response.status_code == 200
    assert isinstance(response.json()["deleted"], int)

    audit_resp = client.get("/api/v1/audit", headers=headers)
    assert audit_resp.status_code == 200
    assert any(item["action"] == "events.clear" for item in audit_resp.json())


def test_export_events_csv_and_json_endpoints() -> None:
    api_main.event_store.add(
        DeviceEvent(
            device_id="USB\\VID_058F&PID_6387\\27DB4F8B",
            source="storage-scanner",
            severity=EventSeverity.CRITICAL,
            event_type="scan.completed",
            details={
                "name": "Flash Disk",
                "volume_path": "F:\\",
                "files_scanned": 2,
                "flagged_count": 2,
                "max_risk_score": 90,
                "file_analyses": [
                    {
                        "path": "invoice_scan.pdf",
                        "file_type": "PE32 Executable",
                        "entropy": 7.88,
                        "risk_score": 90,
                        "sha256": "aa" * 32,
                        "md5": "bb" * 16,
                        "flags": ["extension_signature_mismatch"],
                        "metadata": {"extension": ".pdf", "extension_mismatch": True},
                    }
                ],
            },
        )
    )
    api_main.event_store.add(
        DeviceEvent(
            device_id="=MALICIOUS_DEV",
            source="policy-engine",
            severity=EventSeverity.WARNING,
            event_type="policy.violation",
            details={"reason": "+cmd|'/C calc'!A0"},
        )
    )

    client = TestClient(api_main.app)
    headers = _auth_headers()
    response = client.get("/api/v1/reports/events.csv", headers=headers)
    assert response.status_code == 200
    assert "text/csv" in response.headers["content-type"]
    text = response.content.decode("utf-8-sig")
    rows = list(_csv.DictReader(_io.StringIO(text)))
    file_rows = [r for r in rows if r["Record Type"] == "FILE"]
    assert file_rows
    matched = file_rows[0]
    assert matched["Vendor ID"] == "0x058F"
    assert matched["Product ID"] == "0x6387"
    assert matched["Serial Number"] == "27DB4F8B"
    assert matched["SHA-256"] == "aa" * 32
    assert matched["MD5"] == "bb" * 16
    assert matched["Risk Score"] == "90/100"
    assert matched["Volume / File Path"] == "F:\\invoice_scan.pdf"

    inj_rows = [r for r in rows if "=MALICIOUS_DEV" in r["Device ID"]]
    assert inj_rows
    assert inj_rows[0]["Device ID"].startswith("'=")
    assert inj_rows[0]["Reason / Risk"].startswith("'+")

    json_resp = client.get("/api/v1/reports/events.json", headers=headers)
    assert json_resp.status_code == 200
    assert "application/json" in json_resp.headers["content-type"]
    assert isinstance(json_resp.json(), list)


def test_manual_block_and_allow_validation_and_audit() -> None:
    client = TestClient(api_main.app)
    headers = _auth_headers()

    for bad_id in (
        r"PCI\VEN_10DE&DEV_2684\4&1234",
        r"C:\Windows\System32",
        r"USB\ROOT_HUB30\4&24F1D31E&6&0",
        r"USB\VID_1234\..\EVIL",
    ):
        assert client.post("/api/v1/devices/block", json={"device_id": bad_id}, headers=headers).status_code == 400
        assert client.post("/api/v1/devices/allow", json={"device_id": bad_id}, headers=headers).status_code == 400

    block_resp = client.post(
        "/api/v1/devices/block",
        json={"device_id": "USB\\VID_9999&PID_8888\\TEST_MANUAL", "reason": "Untrusted accessory"},
        headers=headers,
    )
    assert block_resp.status_code == 200
    bdata = block_resp.json()
    assert bdata["status"] == "blocked"
    assert bdata["device_id"] == "USB\\VID_9999&PID_8888\\TEST_MANUAL"
    # Tests run with enforcement_dry_run: the port is NOT disabled, so the API must not claim isolation.
    assert bdata["enforcement_status"] == "unverified"
    assert bdata["blocked"] is False
    assert "isolated" not in bdata["summary"].lower()

    allow_id = "USB\\VID_9999&PID_8888\\TEST_ALLOW"
    allow_resp = client.post(
        "/api/v1/devices/allow",
        json={"device_id": allow_id, "reason": "User clicked Let It Run"},
        headers=headers,
    )
    assert allow_resp.status_code == 200
    adata = allow_resp.json()
    assert adata["status"] == "allowed"
    assert adata["device_id"] == allow_id
    assert "permitted" in adata["summary"].lower()

    events_resp = client.get("/api/v1/events", headers=headers)
    assert events_resp.status_code == 200
    matching = [
        ev for ev in events_resp.json()
        if ev["device_id"] == allow_id and ev["event_type"] == "device.allowed"
    ]
    assert len(matching) >= 1
    assert matching[0]["details"]["decision"] == "let_run"
    assert matching[0]["details"]["action"] == "allowed_by_user"

    audit_items = client.get("/api/v1/audit", headers=headers).json()
    actions = {item["action"] for item in audit_items}
    assert "device.block" in actions
    assert "device.allow" in actions


def test_websocket_telemetry_security_and_streaming() -> None:
    client = TestClient(api_main.app)
    token = load_api_token(api_main.settings)

    # 1. Foreign Origin rejected before accept()
    with pytest.raises(WebSocketDisconnect) as foreign_exc, client.websocket_connect(
        "/api/v1/ws/telemetry",
        headers={"origin": "https://evil.example"},
    ):
        pass
    assert foreign_exc.value.code == 1008

    # 2. Missing Origin rejected before accept()
    with pytest.raises(WebSocketDisconnect) as missing_exc, client.websocket_connect("/api/v1/ws/telemetry"):
        pass
    assert missing_exc.value.code == 1008

    # 3. Query string token or Sec-WebSocket-Protocol token NEVER accepted without cookie/first-frame auth
    with client.websocket_connect(
        f"/api/v1/ws/telemetry?token={token}",
        headers={"origin": "http://testserver", "sec-websocket-protocol": token},
    ) as ws:
        ws.send_json({"type": "auth", "token": "wrong-token"})
        with pytest.raises(WebSocketDisconnect) as exc_info:
            ws.receive_text()
        assert exc_info.value.code == 4401

    # 4. First-frame JSON auth succeeds
    with client.websocket_connect(
        "/api/v1/ws/telemetry",
        headers={"origin": "http://testserver"},
    ) as ws:
        ws.send_json({"type": "auth", "token": token})
        init_msg = ws.receive_json()
        assert init_msg["type"] == "connected"
        assert "USB Analyzer" in init_msg["message"]
        ws.send_text("ping")
        assert ws.receive_text() == "pong"

    # 5. Session cookie from the launch-ticket bootstrap requires CSRF handshake on WebSocket
    boot = _bootstrap_browser_session(client)
    csrf_token = boot["data"]["csrf_token"]
    with client.websocket_connect(
        "/api/v1/ws/telemetry",
        headers={"origin": "http://testserver"},
    ) as ws_cookie_bad:
        ws_cookie_bad.send_json({"type": "auth", "csrf_token": "bad-csrf"})
        with pytest.raises(WebSocketDisconnect) as exc_info:
            ws_cookie_bad.receive_text()
        assert exc_info.value.code == 4401

    with client.websocket_connect(
        "/api/v1/ws/telemetry",
        headers={"origin": "http://testserver"},
    ) as ws_cookie:
        ws_cookie.send_json({"type": "auth", "csrf_token": csrf_token})
        init_msg = ws_cookie.receive_json()
        assert init_msg["type"] == "connected"
        ws_cookie.send_text("ping")
        assert ws_cookie.receive_text() == "pong"


def test_capabilities_endpoint_truthfulness(monkeypatch: pytest.MonkeyPatch) -> None:
    client = TestClient(api_main.app)
    headers = _auth_headers()

    res = client.get("/api/v1/capabilities", headers=headers)
    assert res.status_code == 200
    caps = res.json()
    assert caps["os_platform"] in ("windows", "linux", "darwin")
    assert caps["storage_scanner"]["yara_x_active"] is True
    assert caps["storage_scanner"]["rule_count"] >= 10
    assert caps["storage_scanner"]["hash_ioc_count"] >= 1
    assert caps["storage_scanner"]["rule_set_version"]
    assert caps["hid_monitoring"]["status"] != "ACTIVE"
    assert caps["antivirus_integration"]["integrated_in_scan_pipeline"] is False
    assert caps["database_health"]["schema_version"] >= 2
    assert caps["database_health"]["integrity_ok"] is True
    assert caps["quarantine"]["status"] == "ACTIVE"

    # Verify both non-admin and admin enforcement capability states deterministically
    from usb_analyzer.core import capabilities as caps_mod

    monkeypatch.setattr(caps_mod, "is_process_admin", lambda: False)
    non_admin_caps = client.get("/api/v1/capabilities", headers=headers).json()
    assert non_admin_caps["is_admin"] is False
    assert non_admin_caps["enforcement"]["can_block_ports"] is False
    assert non_admin_caps["enforcement"]["status"] in ("DEGRADED", "UNAVAILABLE", "INACTIVE")

    monkeypatch.setattr(caps_mod, "is_process_admin", lambda: True)
    admin_caps = client.get("/api/v1/capabilities", headers=headers).json()
    assert admin_caps["is_admin"] is True
    assert admin_caps["enforcement"]["status"] in ("ACTIVE", "DEGRADED", "UNAVAILABLE", "INACTIVE")

    # Switching to audit_only sets quarantine & enforcement to INACTIVE
    assert client.post("/api/v1/policy/mode", json={"mode": "audit_only"}, headers=headers).status_code == 200
    audit_caps = client.get("/api/v1/capabilities", headers=headers).json()
    assert audit_caps["policy_mode"] == "audit_only"
    assert audit_caps["quarantine"]["status"] == "INACTIVE"
    assert audit_caps["enforcement"]["status"] == "INACTIVE"
    assert audit_caps["enforcement"]["can_block_ports"] is False


def test_collect_system_capabilities_cross_platform_branches(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from usb_analyzer.core import capabilities as caps_mod
    from usb_analyzer.core.events import DeviceEvent
    from usb_analyzer.core.spool import OfflineEventSpool

    custom_settings = Settings(
        data_dir=tmp_path / "cap_data",
        database_path=tmp_path / "cap_data" / "db.sqlite",
        quarantine_dir=tmp_path / "cap_data" / "quarantine",
        log_dir=tmp_path / "cap_data" / "logs",
        spool_dir=tmp_path / "cap_data" / "spool",
        auth_token_path=tmp_path / "cap_data" / ".api_token",
        enforcement_dry_run=False,
    )

    # Spool one offline event -> event_queue_health becomes DEGRADED with spooled_events == 1
    spool = OfflineEventSpool(custom_settings.spool_dir)
    spool.enqueue(DeviceEvent(device_id="USB\\VID_1234&PID_5678\\1", source="monitor", event_type="device.connected"))

    # Simulate Linux host with sysfs present, no pyudev/evdev, non-root
    fake_sysfs = tmp_path / "sysfs_usb"
    fake_sysfs.mkdir()
    fake_input = tmp_path / "dev_input"
    fake_input.mkdir()
    monkeypatch.setattr(caps_mod, "LINUX_USB_SYSFS_ROOT", fake_sysfs)
    monkeypatch.setattr(caps_mod, "LINUX_INPUT_DEV_DIR", fake_input)
    monkeypatch.setattr(caps_mod, "detect_os_platform", lambda: "linux")
    monkeypatch.setattr(caps_mod, "is_process_admin", lambda: False)
    monkeypatch.setattr(
        caps_mod.importlib.util,
        "find_spec",
        lambda name: None if name in ("pyudev", "evdev") else object(),
    )

    linux_caps = caps_mod.collect_system_capabilities(
        settings=custom_settings,
        policy_mode="enforce",
        monitor_active=False,
    )
    assert linux_caps.os_platform == "linux"
    assert linux_caps.is_admin is False
    assert linux_caps.device_monitoring.status == caps_mod.CapabilityState.DEGRADED
    assert linux_caps.enforcement.backend == "linux_sysfs"
    assert linux_caps.enforcement.status == caps_mod.CapabilityState.DEGRADED
    assert linux_caps.enforcement.can_block_ports is False
    assert "root" in linux_caps.enforcement.detail.lower()
    assert linux_caps.hid_monitoring.status == caps_mod.CapabilityState.UNAVAILABLE
    assert linux_caps.hid_monitoring.per_device_attribution is False
    assert linux_caps.event_queue_health.spooled_events == 1
    assert linux_caps.event_queue_health.status == caps_mod.CapabilityState.DEGRADED

    # Simulate Linux host as root with pyudev + readable evdev + active monitor
    ev_node = fake_input / "event0"
    ev_node.write_text("", encoding="utf-8")
    monkeypatch.setattr(caps_mod, "is_process_admin", lambda: True)
    monkeypatch.setattr(caps_mod.importlib.util, "find_spec", lambda _name: object())
    monkeypatch.setattr(caps_mod.os, "access", lambda _p, _m: True)
    root_caps = caps_mod.collect_system_capabilities(
        settings=custom_settings,
        policy_mode="enforce",
        monitor_active=True,
    )
    assert root_caps.device_monitoring.status == caps_mod.CapabilityState.ACTIVE
    assert root_caps.enforcement.status == caps_mod.CapabilityState.ACTIVE
    assert root_caps.enforcement.can_block_ports is True
    # Even with monitor_active=True, out-of-process HID hook is never faked as ACTIVE
    assert root_caps.hid_monitoring.status == caps_mod.CapabilityState.DEGRADED


def test_summary_and_events_pagination_and_integrity() -> None:
    for i in range(230):
        sev = EventSeverity.CRITICAL if i % 50 == 0 else (EventSeverity.WARNING if i % 10 == 0 else EventSeverity.INFO)
        api_main.event_store.add(
            DeviceEvent(
                device_id=f"USB\\VID_0951&PID_1666\\DEV_{i % 5}",
                source="device-monitor",
                severity=sev,
                event_type="device.connected" if sev == EventSeverity.INFO else "policy.violation",
                details={"name": f"Drive {i % 5}", "seq": i},
            )
        )

    client = TestClient(api_main.app)
    headers = _auth_headers()

    # /summary aggregates ALL events beyond 200-event cap
    sum_resp = client.get("/api/v1/summary", headers=headers)
    assert sum_resp.status_code == 200
    sdata = sum_resp.json()
    assert sdata["total_events"] == 230
    assert sdata["recent_events_truncated"] is False
    assert sdata["critical_alerts"] == 5
    assert sdata["warning_alerts"] == 18

    # /events pagination + filtering + X-Total-Count header
    ev_resp = client.get("/api/v1/events?limit=10&offset=5&severity=warning", headers=headers)
    assert ev_resp.status_code == 200
    assert ev_resp.headers["X-Total-Count"] == "18"
    assert len(ev_resp.json()) == 10
    assert all(e["severity"] == "warning" for e in ev_resp.json())

    # /events/integrity verifies SHA-256 hash chain and exposes full verification metadata
    int_resp = client.get("/api/v1/events/integrity", headers=headers)
    assert int_resp.status_code == 200
    idata = int_resp.json()
    assert idata["valid"] is True
    assert idata["checked_count"] == 230
    assert idata["broken_ids"] == []
    assert idata["anchored_gaps"] == 0
    assert idata["errors"] == []
    assert idata["first_broken_id"] is None

    # POST /system/retention/purge returns 422 event_chain_invalid if the chain is tampered
    with api_main.event_store._lock:
        import sqlite3

        with sqlite3.connect(api_main.event_store.database_path) as conn:
            conn.execute("UPDATE events SET event_type = 'tampered' WHERE rowid = (SELECT MIN(rowid) FROM events)")
            conn.commit()
    purge_resp = client.post("/api/v1/system/retention/purge", json={"days": 30}, headers=headers)
    assert purge_resp.status_code == 422
    assert purge_resp.json()["detail"]["code"] == "event_chain_invalid"
    broken_int = client.get("/api/v1/events/integrity", headers=headers).json()
    assert broken_int["valid"] is False
    assert broken_int["first_broken_id"] is not None
    assert len(broken_int["errors"]) >= 1


def test_activity_analytics_endpoint() -> None:
    client = TestClient(api_main.app)
    headers = _auth_headers()
    client.delete("/api/v1/events?confirm=true", headers=headers)
    res = client.get("/api/v1/analytics/activity?range=1h", headers=headers)
    assert res.status_code == 200
    data = res.json()
    assert data["range"] == "1h"
    assert len(data["labels"]) == len(data["data"])
    assert data["total_events"] == 0
    assert data["suspicious_events"] == 0


def test_create_event_notification_honesty_and_suppression(monkeypatch: pytest.MonkeyPatch) -> None:
    sent: list[tuple[str, str, str]] = []

    def fake_notify(title: str, message: str, *, severity: str = "info", **_kwargs: Any) -> None:
        sent.append((title, message, severity))

    monkeypatch.setattr(api_main, "send_desktop_notification", fake_notify)
    client = TestClient(api_main.app)
    headers = _auth_headers()

    resp1 = client.post(
        "/api/v1/events",
        json={
            "device_id": "USB\\VID_1111&PID_2222\\SUPPRESS",
            "source": "device-monitor",
            "severity": "critical",
            "event_type": "device.spoofed_identity",
            "details": {"suppress_toast": True, "summary": "Spoofed"},
        },
        headers=headers,
    )
    assert resp1.status_code == 201
    assert len(sent) == 0

    resp2 = client.post(
        "/api/v1/events",
        json={
            "device_id": "USB\\VID_1111&PID_2222\\FAIL_BLK",
            "source": "policy-engine",
            "severity": "critical",
            "event_type": "device.blocked",
            "details": {"blocked": False, "summary": "Threat detected"},
        },
        headers=headers,
    )
    assert resp2.status_code == 201
    assert len(sent) == 1
    assert "Elevation Required" in sent[0][0]
    assert "Action taken: Port disabled" not in sent[0][1]


def test_connected_devices_and_scan_endpoints() -> None:
    client = TestClient(api_main.app)
    headers = _auth_headers()
    res = client.get("/api/v1/devices/connected", headers=headers)
    assert res.status_code == 200
    assert isinstance(res.json(), list)

    scan_res = client.post("/api/v1/devices/scan", headers=headers)
    assert scan_res.status_code == 200
    assert "status" in scan_res.json()


def test_storage_scan_rejects_host_paths_and_persists_usb_results(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = TestClient(api_main.app)
    headers = _auth_headers()

    rules_resp = client.get("/api/v1/scanner/rules", headers=headers)
    assert rules_resp.status_code == 200
    rules_data = rules_resp.json()
    assert rules_data["yara_x_active"] is True
    assert len(rules_data["rules"]) >= 10
    assert rules_data["hash_ioc_count"] >= 1

    usb_vol = tmp_path / "usb_drive"
    usb_vol.mkdir()
    host_dir = tmp_path / "host_system"
    host_dir.mkdir()

    # Non-USB host paths (including system drive if Windows and arbitrary tmp dirs) rejected with 403
    monkeypatch.setattr(api_main, "get_mounted_usb_volumes", lambda: [("USBSTOR\\DISK\\TEST_VOL", usb_vol)])
    assert client.post("/api/v1/storage/scan", json={"volume_path": str(host_dir)}, headers=headers).status_code == 403
    if os.name == "nt":
        sys_drive = os.environ.get("SYSTEMDRIVE", "C:") + "\\"
        assert client.post("/api/v1/storage/scan", json={"volume_path": sys_drive}, headers=headers).status_code == 403

    (usb_vol / "notes.txt").write_text("Clean engineering notes", encoding="utf-8")
    first_scan = client.post("/api/v1/storage/scan", json={"volume_path": str(usb_vol)}, headers=headers)
    assert first_scan.status_code == 200
    d1 = first_scan.json()
    assert d1["volumes_scanned"] == 1
    assert d1["files_scanned"] == 1
    assert d1["max_risk_score"] < 20

    (usb_vol / "packed.dat").write_bytes(bytes(range(256)) * 12)
    second_scan = client.post("/api/v1/storage/scan", json={"volume_path": str(usb_vol)}, headers=headers)
    assert second_scan.status_code == 200
    d2 = second_scan.json()
    assert d2["files_scanned"] == 2
    assert d2["new_files_count"] == 1
    assert d2["max_risk_score"] >= 25
    by_name = {f["path"]: f for f in d2["results"][0]["file_analyses"]}
    assert by_name["packed.dat"]["change_status"] == "new"
    assert by_name["notes.txt"]["change_status"] == "existing"

    # Relational storage results endpoint reflects persisted scans and file_analyses
    res_resp = client.get("/api/v1/storage/results", headers=headers)
    assert res_resp.status_code == 200
    rdata = res_resp.json()
    assert len(rdata["scans"]) >= 2
    assert any(fa["path"] == "packed.dat" for fa in rdata["file_analyses"])


def test_quarantine_endpoints_lifecycle(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    client = TestClient(api_main.app)
    headers = _auth_headers()
    usb_vol = tmp_path / "usb_q"
    usb_vol.mkdir()
    alt_vol = tmp_path / "usb_q_alt"
    alt_vol.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("host file", encoding="utf-8")

    dev_id = "USBSTOR\\DISK&VEN_TEST\\QVOL_01"
    monkeypatch.setattr(
        api_main,
        "get_mounted_usb_volumes",
        lambda: [(dev_id, usb_vol), ("USBSTOR\\DISK&VEN_TEST\\QVOL_ALT", alt_vol)],
    )

    suspect = usb_vol / "payload.ps1"
    suspect.write_text("Invoke-Expression test", encoding="utf-8")

    # Reject outside removable root
    assert (
        client.post(
            "/api/v1/quarantine",
            json={"source_path": str(outside), "device_id": dev_id},
            headers=headers,
        ).status_code
        == 403
    )

    # Isolate inside removable root
    q_resp = client.post(
        "/api/v1/quarantine",
        json={"source_path": str(suspect), "device_id": dev_id, "reason": "Suspicious script"},
        headers=headers,
    )
    assert q_resp.status_code == 201
    rec = q_resp.json()
    assert not suspect.exists()
    assert rec["status"] == "quarantined"

    # List quarantine
    list_resp = client.get("/api/v1/quarantine", headers=headers)
    assert list_resp.status_code == 200
    assert any(item["id"] == rec["id"] for item in list_resp.json())

    # Restore to alternate USB removable root (cross-drive restore)
    alt_resp = client.post(
        f"/api/v1/quarantine/{rec['id']}/restore",
        json={"target_dir": str(alt_vol)},
        headers=headers,
    )
    assert alt_resp.status_code == 200
    assert alt_resp.json()["status"] == "restored"
    assert (alt_vol / "payload.ps1").is_file()

    # Cross-device quarantine using dev_id on alt_vol (owned by QVOL_ALT) must be refused (403)
    cross_resp = client.post(
        "/api/v1/quarantine",
        json={"source_path": str(alt_vol / "payload.ps1"), "device_id": dev_id, "reason": "Wrong owner"},
        headers=headers,
    )
    assert cross_resp.status_code == 403

    # Re-isolate under alt_vol's actual owner & delete
    q_resp2 = client.post(
        "/api/v1/quarantine",
        json={
            "source_path": str(alt_vol / "payload.ps1"),
            "device_id": "USBSTOR\\DISK&VEN_TEST\\QVOL_ALT",
            "reason": "Confirmed threat",
        },
        headers=headers,
    )
    assert q_resp2.status_code == 201
    rec2_id = q_resp2.json()["id"]

    del_resp = client.delete(f"/api/v1/quarantine/{rec2_id}", headers=headers)
    assert del_resp.status_code == 200
    assert del_resp.json()["status"] == "deleted"


def test_database_backup_and_rate_limiter(tmp_path: Path) -> None:
    client = TestClient(api_main.app)
    headers = _auth_headers()

    assert client.post("/api/v1/database/backup", json={"filename": "../evil.db"}, headers=headers).status_code == 400

    b_resp = client.post("/api/v1/database/backup", json={}, headers=headers)
    assert b_resp.status_code == 200
    bdata = b_resp.json()
    assert bdata["status"] == "ok"
    assert bdata["integrity"] == "ok"
    assert Path(bdata["backup_path"]).is_file()

    # Rate limiter returns 429 above threshold
    api_main.app.state.runtime.rate_limiter.max_requests = 2
    api_main.app.state.runtime.rate_limiter.reset()
    dev = "USB\\VID_1234&PID_5678\\RL_TEST"
    assert client.post("/api/v1/devices/block", json={"device_id": dev}, headers=headers).status_code == 200
    assert client.post("/api/v1/devices/block", json={"device_id": dev}, headers=headers).status_code == 200
    rl_resp = client.post("/api/v1/devices/block", json={"device_id": dev}, headers=headers)
    assert rl_resp.status_code == 429
    assert "Retry-After" in rl_resp.headers


def test_lifespan_and_create_app_clean_shutdown(tmp_path: Path) -> None:
    custom_settings = Settings(
        data_dir=tmp_path / "isolated_app",
        database_path=tmp_path / "isolated_app" / "app.db",
        quarantine_dir=tmp_path / "isolated_app" / "quarantine",
        log_dir=tmp_path / "isolated_app" / "logs",
        spool_dir=tmp_path / "isolated_app" / "spool",
        auth_token_path=tmp_path / "isolated_app" / ".api_token",
    )
    isolated_app = api_main.create_app(custom_settings)
    with TestClient(isolated_app) as client:
        res = client.get("/api/v1/health")
        assert res.status_code == 200
        assert res.json()["database_ok"] is True
        assert (tmp_path / "isolated_app" / "logs" / "usb-analyzer-api.log").is_file()
    assert isolated_app.state.runtime.storage_scan_service._closed is True
    assert isolated_app.state.runtime.inventory_service is None


def test_origin_port_gating_testserver_production_flag_and_session_expiry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from usb_analyzer.api.security import create_session_tokens, is_allowed_origin, verify_session_cookie_and_csrf

    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    monkeypatch.setenv("USB_ANALYZER_ALLOW_TESTSERVER", "1")
    strict_settings = Settings(
        data_dir=api_main.settings.data_dir,
        database_path=api_main.settings.database_path,
        quarantine_dir=api_main.settings.quarantine_dir,
        log_dir=api_main.settings.log_dir,
        spool_dir=api_main.settings.spool_dir,
        auth_token_path=api_main.settings.auth_token_path,
        allow_testserver_origin=False,
    )
    assert is_allowed_origin("http://testserver", settings=strict_settings) is False
    assert is_allowed_origin("http://testserver", allow_testserver=False) is False
    assert is_allowed_origin("http://testserver", allow_testserver=True) is True
    assert is_allowed_origin("http://127.0.0.1:8000", server_port=8000) is True
    assert is_allowed_origin("http://127.0.0.1", server_port=8000) is False
    assert is_allowed_origin("https://localhost", server_port=8000) is False
    assert is_allowed_origin("http://127.0.0.1:31337", server_port=8000) is False
    assert is_allowed_origin("http://localhost:5173", server_port=8000) is False
    assert is_allowed_origin("http://localhost:5173", server_port=8000, allow_dev_origins=True) is True

    short_settings = Settings(
        data_dir=api_main.settings.data_dir,
        database_path=api_main.settings.database_path,
        quarantine_dir=api_main.settings.quarantine_dir,
        log_dir=api_main.settings.log_dir,
        spool_dir=api_main.settings.spool_dir,
        auth_token_path=api_main.settings.auth_token_path,
        session_token_ttl_seconds=60,
    )
    cookie_val, csrf_token = create_session_tokens(short_settings)
    assert verify_session_cookie_and_csrf(cookie_val, csrf_token, short_settings) is True

    # Simulate expiry beyond TTL
    import usb_analyzer.api.security as sec_mod

    now_val = sec_mod.time.time()
    monkeypatch.setattr(sec_mod.time, "time", lambda: now_val + 120.0)
    assert verify_session_cookie_and_csrf(cookie_val, csrf_token, short_settings) is False


def test_database_backup_list_restore_and_retention_purge() -> None:
    from datetime import UTC, datetime, timedelta

    client = TestClient(api_main.app)
    headers = _auth_headers()
    api_main.event_store.clear()

    ev_keep = DeviceEvent(device_id=r"USB\VID_1234&PID_5678\KEEP", source="test", event_type="device.connected")
    ev_old = DeviceEvent(
        device_id=r"USB\VID_1234&PID_5678\OLD",
        source="test",
        event_type="device.connected",
        time=datetime.now(UTC) - timedelta(days=120),
    )
    api_main.event_store.add(ev_keep)
    api_main.event_store.add(ev_old)

    b_resp = client.post("/api/v1/database/backup", json={"filename": "pre_purge.db"}, headers=headers)
    assert b_resp.status_code == 200

    list_resp = client.get("/api/v1/database/backups", headers=headers)
    assert list_resp.status_code == 200
    backups = list_resp.json()
    assert any(b["filename"] == "pre_purge.db" and b["integrity"] == "ok" for b in backups)

    purge_resp = client.post("/api/v1/system/retention/purge", json={"days": 30}, headers=headers)
    assert purge_resp.status_code == 200
    assert purge_resp.json()["deleted_events"] == 1
    assert api_main.event_store.count() == 1
    assert api_main.event_store.verify_chain()["valid"] is True

    restore_resp = client.post("/api/v1/database/restore", json={"filename": "pre_purge.db"}, headers=headers)
    assert restore_resp.status_code == 200
    rdata = restore_resp.json()
    assert rdata["status"] == "ok"
    assert rdata["integrity"] == "ok"
    assert rdata["event_count"] == 2
    assert rdata["chain_valid"] is True
    assert rdata["broken_event_ids"] == []
    assert rdata["anchored_gaps"] == 0


def test_block_console_hid_requires_confirmation_and_preserves_warning(monkeypatch: pytest.MonkeyPatch) -> None:
    client = TestClient(api_main.app)
    headers = _auth_headers()
    kbd_id = r"USB\VID_046D&PID_C31C\CONSOLE_KBD_API"
    api_main.policy_engine.enroll_console_hid(
        kbd_id,
        vendor_id="046D",
        product_id="C31C",
        serial_number="CONSOLE_KBD_API",
        device_type="Keyboard",
        name="Console Keyboard",
    )

    block_calls: list[str] = []
    real_block_threat = api_main.policy_engine.block_threat

    def _spy_block_threat(*args: Any, **kwargs: Any) -> Any:
        block_calls.append(str(kwargs.get("device_id") or (args[0] if args else "")))
        return real_block_threat(*args, **kwargs)

    monkeypatch.setattr(api_main.policy_engine, "block_threat", _spy_block_threat)

    denied = client.post(
        "/api/v1/devices/block",
        json={"device_id": kbd_id, "reason": "Test console guard"},
        headers=headers,
    )
    assert denied.status_code == 409
    detail = denied.json()["detail"]
    assert detail["error_code"] == "console_hid_confirmation_required"
    assert detail["console_hid_protected"] is True
    assert detail["device_id"] == kbd_id
    assert block_calls == []

    confirmed = client.post(
        "/api/v1/devices/block",
        json={"device_id": kbd_id, "reason": "Confirmed operator block", "confirm_console_hid": True},
        headers=headers,
    )
    assert confirmed.status_code == 200, confirmed.text
    cdata = confirmed.json()
    assert cdata["console_hid_protected"] is True
    assert "WARNING:" in cdata["summary"]
    assert cdata.get("warning")
    assert block_calls == [kbd_id]


def test_summary_includes_enforcement_status_and_avoids_quarantine_list_scan(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = TestClient(api_main.app)
    headers = _auth_headers()
    api_main.event_store.clear()
    dev = r"USB\VID_0951&PID_1666\SUMMARY_ENF"
    api_main.event_store.add(
        DeviceEvent(
            device_id=dev,
            source="policy-engine",
            severity=EventSeverity.CRITICAL,
            event_type="device.blocked",
            details={"name": "Flash Drive", "enforcement_status": "blocked_active_port", "blocked": True},
        )
    )

    def _forbid_list_records(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("get_summary must use SQL COUNT(*) instead of list_records(limit=10000)")

    monkeypatch.setattr(api_main.quarantine_vault, "list_records", _forbid_list_records)
    resp = client.get("/api/v1/summary", headers=headers)
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["quarantined_count"] == 0
    matched = [d for d in data["devices"] if d["device_id"] == dev]
    assert len(matched) == 1
    assert matched[0]["enforcement_status"] == "blocked_active_port"


@pytest.mark.parametrize(
    "bad_name",
    [
        "NUL",
        "NUL.db",
        "nul.DB",
        "CON.db",
        "PRN.db",
        "AUX.db",
        "COM1.db",
        "LPT9.db",
        "backup.",
        "backup.db.",
        "backup.db ",
        " backup.db",
        "C:evil.db",
        "snap.db:$DATA",
        "../evil.db",
        "sub/snap.db",
        "sub\\snap.db",
        "missing_extension",
        ".db",
        "",
        "   ",
    ],
)
def test_backup_and_restore_reject_reserved_and_malformed_filenames(bad_name: str) -> None:
    client = TestClient(api_main.app)
    headers = _auth_headers()
    assert (
        client.post("/api/v1/database/backup", json={"filename": bad_name}, headers=headers).status_code == 400
    ), bad_name
    assert (
        client.post("/api/v1/database/restore", json={"filename": bad_name}, headers=headers).status_code == 400
    ), bad_name


def test_allow_disconnected_unblocked_device_returns_detection_only(monkeypatch: pytest.MonkeyPatch) -> None:
    from usb_analyzer.core.contracts import EnforcementResult, EnforcementStatus

    class _DisconnectedBlocker:
        def disable_device_result(self, device_id: str) -> EnforcementResult:
            return EnforcementResult(EnforcementStatus.BLOCKED_ACTIVE_PORT, f"Disabled {device_id}", device_id)

        def enable_device_result(self, device_id: str) -> EnforcementResult:
            return EnforcementResult(
                EnforcementStatus.UNBLOCK_FAILED,
                f"Device {device_id} is currently disconnected or unavailable (disconnected)",
                device_id,
            )

    monkeypatch.setattr(api_main.policy_engine, "blocker", _DisconnectedBlocker())
    client = TestClient(api_main.app)
    headers = _auth_headers()
    unblocked_dev = r"USB\VID_046D&PID_C077\6&5346CD6&0&1"

    # Never blocked by USB Analyzer + currently disconnected -> calm policy allow, not unblock_failed error
    res = client.post(
        "/api/v1/devices/allow",
        json={"device_id": unblocked_dev, "reason": "User clicked Allow"},
        headers=headers,
    )
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "allowed"
    assert body["enforcement_status"] == "detection_only"
    assert body["port_enabled"] is False

    # Previously blocked device + still disconnected -> preserves unblock_failed until replug
    blocked_dev = r"USB\VID_046D&PID_C077\WAS_BLOCKED"
    api_main.policy_engine.block_threat(blocked_dev, "Blocked earlier", threat_type="policy_violation")
    res_blocked = client.post(
        "/api/v1/devices/allow",
        json={"device_id": blocked_dev, "reason": "User clicked Allow"},
        headers=headers,
    )
    assert res_blocked.status_code == 200
    assert res_blocked.json()["enforcement_status"] == "unblock_failed"
