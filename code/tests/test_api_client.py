import secrets
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from usb_analyzer.api import main as api_main
from usb_analyzer.core.api_client import ApiEventClient, ResilientEventSink
from usb_analyzer.core.database import EventStore
from usb_analyzer.core.events import DeviceEvent
from usb_analyzer.core.spool import OfflineEventSpool


def test_api_event_client_delivers_event_to_api(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    event_store = EventStore(tmp_path / "events.db")
    monkeypatch.setattr(api_main, "event_store", event_store)
    api_test_client = TestClient(api_main.app)
    forwarded_tokens: list[str | None] = []

    def send_to_test_api(request: httpx.Request) -> httpx.Response:
        headers = {"content-type": request.headers["content-type"]}
        if "x-api-token" in request.headers:
            headers["x-api-token"] = request.headers["x-api-token"]
        if "authorization" in request.headers:
            headers["authorization"] = request.headers["authorization"]
        forwarded_tokens.append(headers.get("x-api-token"))
        response = api_test_client.post(
            request.url.path,
            content=request.content,
            headers=headers,
        )
        return httpx.Response(
            status_code=response.status_code,
            json=response.json(),
        )

    event = DeviceEvent(
        device_id=r"USB\VID_1234&PID_ABCD\SERIAL",
        source="device-monitor",
        event_type="device.connected",
        details={"name": "Demo USB device"},
    )

    with ApiEventClient(
        "http://usb-analyzer.test",
        "/api/v1",
        transport=httpx.MockTransport(send_to_test_api),
    ) as event_client:
        accepted_event = event_client.add(event)

    assert forwarded_tokens and forwarded_tokens[0]
    assert accepted_event == event
    assert event_store.list() == [event]


def test_api_event_client_rejects_unauthenticated_post() -> None:
    api_test_client = TestClient(api_main.app)
    event = DeviceEvent(
        device_id=r"USB\VID_1234&PID_ABCD\NOAUTH",
        source="device-monitor",
        event_type="device.connected",
    )
    resp = api_test_client.post("/api/v1/events", json=event.model_dump(mode="json"))
    assert resp.status_code == 401


def test_api_event_client_raises_for_api_failure() -> None:
    transport = httpx.MockTransport(
        lambda request: httpx.Response(status_code=503, request=request)
    )
    event = DeviceEvent(
        device_id="usb:test",
        source="device-monitor",
        event_type="device.connected",
    )

    with (
        ApiEventClient(
            "http://usb-analyzer.test",
            "/api/v1",
            transport=transport,
        ) as event_client,
        pytest.raises(httpx.HTTPStatusError, match="503") as exc_info,
    ):
        event_client.add(event)
    assert exc_info.value.response.status_code == 503


def test_api_event_client_attaches_x_api_token_from_explicit_or_file(tmp_path: Path) -> None:
    seen_tokens: list[str | None] = []
    explicit_val = secrets.token_hex(12)
    file_val = secrets.token_hex(12)

    def handler(request: httpx.Request) -> httpx.Response:
        seen_tokens.append(request.headers.get("X-API-Token"))
        return httpx.Response(status_code=201, content=request.content, request=request)

    event = DeviceEvent(device_id="usb:auth", source="monitor", event_type="device.connected")

    with ApiEventClient(
        "http://usb-analyzer.test",
        "/api/v1",
        transport=httpx.MockTransport(handler),
        api_token=explicit_val,
    ) as client_explicit:
        client_explicit.add(event)

    token_file = tmp_path / ".api_token"
    token_file.write_text(f"{file_val}\n", encoding="utf-8")
    with ApiEventClient(
        "http://usb-analyzer.test",
        "/api/v1",
        transport=httpx.MockTransport(handler),
        api_token_path=token_file,
    ) as client_file:
        client_file.add(event)

    assert seen_tokens == [explicit_val, file_val]


def test_offline_event_spool_bounds_and_atomic_pop_ack(tmp_path: Path) -> None:
    spool = OfflineEventSpool(tmp_path / "spool", max_events=3, max_bytes=100_000)
    events = [
        DeviceEvent(device_id=f"usb:dev{i}", source="monitor", event_type="device.connected")
        for i in range(5)
    ]

    for ev in events:
        assert spool.enqueue(ev) is True

    assert spool.enqueue(events[-1]) is False
    assert spool.count() == 3
    peeked = spool.peek(limit=10)
    assert [e.device_id for e in peeked] == ["usb:dev2", "usb:dev3", "usb:dev4"]

    popped = spool.pop(limit=1)
    assert [e.device_id for e in popped] == ["usb:dev2"]
    assert spool.count() == 2

    removed = spool.ack([events[3].id])
    assert removed == 1
    assert [e.device_id for e in spool.peek()] == ["usb:dev4"]

    byte_bounded = OfflineEventSpool(tmp_path / "spool_bytes", max_events=100, max_bytes=450)
    for ev in events[:3]:
        byte_bounded.enqueue(ev)
    assert byte_bounded.size_bytes() <= 450
    assert byte_bounded.count() >= 1


def test_resilient_event_sink_spools_during_outage_and_flushes_on_recovery(tmp_path: Path) -> None:
    state: dict[str, Any] = {"online": False, "attempts": 0}
    delivered_ids: list[str] = []
    sleep_delays: list[float] = []
    session_tok = secrets.token_hex(8)

    def handler(request: httpx.Request) -> httpx.Response:
        state["attempts"] += 1
        if not state["online"]:
            raise httpx.ConnectError("API offline", request=request)
        payload = request.read()
        ev = DeviceEvent.model_validate_json(payload)
        delivered_ids.append(ev.device_id)
        return httpx.Response(status_code=201, content=payload, request=request)

    spool = OfflineEventSpool(tmp_path / "spool")
    client = ApiEventClient(
        "http://usb-analyzer.test",
        "/api/v1",
        transport=httpx.MockTransport(handler),
        api_token=session_tok,
    )
    with ResilientEventSink(
        client,
        spool=spool,
        max_attempts=3,
        base_backoff_seconds=0.1,
        max_backoff_seconds=0.5,
        sleep_fn=sleep_delays.append,
    ) as sink:
        e1 = DeviceEvent(device_id="usb:offline1", source="monitor", event_type="device.connected")
        e2 = DeviceEvent(device_id="usb:offline2", source="monitor", event_type="device.connected")
        e3 = DeviceEvent(device_id="usb:online3", source="monitor", event_type="device.connected")

        assert sink.add(e1) == e1
        assert sleep_delays == [0.1, 0.2]
        assert sink.spooled_count() == 1

        assert sink.add(e2) == e2
        assert sink.spooled_count() == 2

        state["online"] = True
        assert sink.add(e3) == e3
        assert sink.spooled_count() == 0
        assert delivered_ids == ["usb:offline1", "usb:offline2", "usb:online3"]
