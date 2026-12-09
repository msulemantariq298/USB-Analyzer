from fastapi.testclient import TestClient

from usb_analyzer.api import main as api_main
from usb_analyzer.api.security import load_api_token
from usb_analyzer.core.events import DeviceEvent, EventSeverity
from usb_analyzer.policy.models import WhitelistEntry
from usb_analyzer.reports.incident_pdf import (
    C_BG_APP,
    C_DANGER,
    C_LODEN_HERO,
    C_SURFACE,
    SimplePdfWriter,
    generate_incident_pdf,
)


def test_simple_pdf_writer() -> None:
    writer = SimplePdfWriter()
    writer.start_page()
    writer.add_text("USB Analyzer Test Page", 50, 700, font="F2", size=14)
    writer.add_line(50, 690, 550, 690)
    writer.add_rect(50, 600, 200, 50)
    pdf_bytes = writer.build()

    assert pdf_bytes.startswith(b"%PDF-1.4")
    assert b"%%EOF" in pdf_bytes
    assert b"/Encoding /WinAnsiEncoding" in pdf_bytes


def test_generate_incident_pdf_palette_and_sections() -> None:
    events = [
        DeviceEvent(
            device_id="USB\\VID_0951&PID_1666\\SN12345678",
            source="device-monitor",
            event_type="device.connected",
            severity=EventSeverity.INFO,
            details={"name": "Kingston Drive"},
        ),
        DeviceEvent(
            device_id="USB\\VID_16C0&PID_05DF\\BADUSB_001",
            source="hid-detector",
            event_type="hid.injection_detected",
            severity=EventSeverity.CRITICAL,
            details={"threat": "BadUSB keystroke injection", "typing_speed_cps": 85.0},
        ),
        DeviceEvent(
            device_id="USB\\VID_16C0&PID_05DF\\BADUSB_001",
            source="policy-engine",
            event_type="device.blocked",
            severity=EventSeverity.CRITICAL,
            details={"action": "block", "reason": "BadUSB keystroke injection detected"},
        ),
        DeviceEvent(
            device_id="USBSTOR\\DISK&VEN_DEMO\\SN12345678",
            source="storage-scanner",
            event_type="scan.completed",
            severity=EventSeverity.WARNING,
            details={
                "volume_path": "F:\\",
                "file_analyses": [
                    {
                        "path": "payload.bin",
                        "file_type": "Binary Data",
                        "entropy": 7.98,
                        "risk_score": 45,
                        "sha256": "deadbeef" * 8,
                        "flags": ["high_entropy_packed"],
                    }
                ],
            },
        ),
    ]

    whitelist = [
        WhitelistEntry(
            name="Approved Admin Drive",
            serial_number="SN12345678",
            vendor_id="0951",
            product_id="1666",
        )
    ]

    pdf = generate_incident_pdf(events, whitelist, policy_mode="enforce")
    assert isinstance(pdf, bytes)
    assert pdf.startswith(b"%PDF-1.4")
    assert b"%%EOF" in pdf
    assert len(pdf) > 1500
    assert b"Activity & Health" in pdf
    assert b"File Analysis" in pdf
    assert b"deadbeef" in pdf
    assert b"Page 1 of " in pdf

    # Verify Horchata Cream / Loden Green / Pachino Red palette tokens (no legacy #1D4ED8 blue)
    assert f"{C_BG_APP[0]:.3f} {C_BG_APP[1]:.3f} {C_BG_APP[2]:.3f} rg".encode() in pdf
    assert f"{C_SURFACE[0]:.3f} {C_SURFACE[1]:.3f} {C_SURFACE[2]:.3f} rg".encode() in pdf
    assert f"{C_LODEN_HERO[0]:.3f} {C_LODEN_HERO[1]:.3f} {C_LODEN_HERO[2]:.3f} rg".encode() in pdf
    assert f"{C_DANGER[0]:.3f} {C_DANGER[1]:.3f} {C_DANGER[2]:.3f} rg".encode() in pdf
    assert b"0.114 0.306 0.847" not in pdf


def test_generate_incident_pdf_unicode_and_truncation_notes() -> None:
    many_events = [
        DeviceEvent(
            device_id=f"USB\\VID_0951&PID_1666\\SN_UNICODE_{i:02d}",
            source="device-monitor",
            event_type="device.connected",
            severity=EventSeverity.INFO,
            details={
                "name": f"Krak\u00f3w \u0141\u00f3d\u017a Drive \u2014 \u20ac{i}",
                "reason": "Checked file \u202einvoice_exe.pdf \u010d\u0161\u017e \U0001f512",
            },
        )
        for i in range(6)
    ]
    many_files = [
        {
            "path": f"docs/\u202eartifact_{i:02d}_\u010d\u0161.pdf",
            "file_type": "Binary Data",
            "entropy": 7.5,
            "risk_score": 55,
            "sha256": f"{i:02x}" * 32,
            "flags": ["rtlo_filename_spoof"],
        }
        for i in range(5)
    ]
    many_events.append(
        DeviceEvent(
            device_id="USBSTOR\\DISK&VEN_DEMO\\TRUNC_TEST",
            source="storage-scanner",
            event_type="scan.completed",
            severity=EventSeverity.CRITICAL,
            details={"volume_path": "F:\\", "file_analyses": many_files},
        )
    )
    many_wl = [
        WhitelistEntry(name=f"Trusted \u0141\u00f3d\u017a #{i}", serial_number=f"SN{i:03d}")
        for i in range(4)
    ]

    pdf = generate_incident_pdf(
        many_events,
        many_wl,
        policy_mode="enforce",
        total_event_count=99,
        max_device_rows=2,
        max_file_rows=2,
        max_whitelist_rows=2,
        max_event_rows=3,
    )
    assert pdf.startswith(b"%PDF-1.4")
    assert b"[RTLO]" in pdf
    assert b"Krak" in pdf
    assert b"EUR" in pdf
    assert b"Showing 2 of 7 devices" in pdf
    assert b"Showing 2 of 5 inspected files" in pdf
    assert b"Showing 2 of 4 trusted rules" in pdf
    assert b"Showing 3 of 99 recorded events" in pdf


def test_generate_incident_pdf_multipage_pagination() -> None:
    many_files = [
        {
            "path": f"folder/nested_artifact_{i:02d}_payload.bin",
            "file_type": "PE32+ Executable" if i % 2 == 0 else "Binary Data",
            "entropy": 7.92 if i < 6 else 4.15,
            "risk_score": 85 if i < 4 else (35 if i < 10 else 0),
            "sha256": f"{i:02x}" * 32,
            "md5": f"{i:02x}" * 16,
            "size_bytes": 4096 + i * 128,
            "flags": ["yara:Suspicious_Dropper", "high_entropy_packed"] if i < 6 else [],
            "metadata": {"extension": ".bin", "extension_mismatch": i == 0},
        }
        for i in range(18)
    ]
    events = [
        DeviceEvent(
            device_id="USBSTOR\\DISK&VEN_GENERIC&PROD_FLASH_DISK\\27DB4F8B&0",
            source="storage-scanner",
            event_type="scan.completed",
            severity=EventSeverity.CRITICAL,
            details={
                "name": "Generic Flash Disk",
                "volume_path": "F:\\",
                "files_scanned": len(many_files),
                "flagged_count": 10,
                "max_risk_score": 85,
                "file_analyses": many_files,
            },
        )
    ]
    pdf = generate_incident_pdf(events, whitelist=[], policy_mode="audit_only")
    assert pdf.startswith(b"%PDF-1.4")
    assert b"Page 1 of 2" in pdf or b"Page 1 of 3" in pdf
    assert b"Page 2 of " in pdf
    assert b"POLICY: AUDIT ONLY" in pdf


def test_api_export_incident_report_pdf_reflects_live_policy_mode() -> None:
    client = TestClient(api_main.app)
    token = load_api_token(api_main.settings)
    headers = {"X-API-Token": token}

    assert client.get("/api/v1/reports/incident/pdf").status_code == 401

    mode_resp = client.post(
        "/api/v1/policy/mode",
        json={"mode": "audit_only"},
        headers=headers,
    )
    assert mode_resp.status_code == 200

    response = client.get("/api/v1/reports/incident/pdf", headers=headers)
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/pdf"
    assert "usb_analyzer_incident_report.pdf" in response.headers["content-disposition"]
    assert response.content.startswith(b"%PDF-1.4")
    assert b"POLICY: AUDIT ONLY" in response.content


def test_format_scan_file_csv_row_sanitizes_and_formats() -> None:
    from usb_analyzer.reports.common import format_scan_file_csv_row

    row = format_scan_file_csv_row(
        event_id="ev-1",
        timestamp_iso="2026-12-04T10:00:00+00:00",
        dev_name="Flash Disk",
        device_id="USB\\VID_1234&PID_5678\\SN1",
        vid="0x1234",
        pid="0x5678",
        serial="SN1",
        vol_or_path="E:\\",
        item={
            "path": "=payload.exe",
            "file_type": "PE32 Executable",
            "entropy": 7.9,
            "risk_score": 85,
            "sha256": "aa" * 32,
            "md5": "bb" * 16,
            "flags": ["=cmd|calc"],
            "metadata": {"extension": ".pdf", "extension_mismatch": True},
        },
    )
    assert len(row) == 22
    assert row[1] == "FILE"
    assert row[3] == "CRITICAL"
    assert row[4] == "CRITICAL"
    assert row[12].startswith("E:\\=payload.exe") or row[12].startswith("'")
    assert "Mismatch: .pdf" in row[13]
    assert row[18].startswith("'=")
    assert row[19].startswith("'=")
    assert row[20] == "FLAGGED"


def test_generate_incident_pdf_truthful_block_kpi_and_window_disclosure() -> None:
    unverified_only = [
        DeviceEvent(
            device_id="USB\\VID_16C0&PID_05DF\\UNVERIFIED_1",
            source="policy-engine",
            event_type="device.blocked",
            severity=EventSeverity.CRITICAL,
            details={
                "enforcement_status": "block_requires_elevation",
                "blocked": False,
                "reason": "Elevation required",
            },
        ),
    ]
    pdf_unverified = generate_incident_pdf(
        unverified_only,
        whitelist=[],
        policy_mode="enforce",
        total_event_count=1250,
    )
    assert b"Ports isolated" not in pdf_unverified
    assert b"BLOCK REQUESTS" in pdf_unverified
    assert b"0 confirmed / 1 unverified" in pdf_unverified
    assert b"Block Requests" in pdf_unverified
    assert b"UNVERIFIED" in pdf_unverified
    assert b"(BLOCKED)" not in pdf_unverified
    assert b"EVENTS \\(RECENT WINDOW\\)" in pdf_unverified or b"EVENTS (RECENT WINDOW)" in pdf_unverified
    assert b"1 / 1250" in pdf_unverified
    assert b"1-event window" in pdf_unverified
    assert b"1 Window / 1250 DB" in pdf_unverified

    detection_only = [
        DeviceEvent(
            device_id="USB\\VID_16C0&PID_05DF\\DETECT_1",
            source="policy-engine",
            event_type="device.blocked",
            severity=EventSeverity.CRITICAL,
            details={
                "enforcement_status": "detection_only",
                "blocked": False,
                "reason": "Audit only threat",
            },
        ),
    ]
    pdf_detect = generate_incident_pdf(detection_only, whitelist=[], policy_mode="audit_only")
    assert b"Detection Only" in pdf_detect
    assert b"DETECT ONLY" in pdf_detect
    assert b"(BLOCKED)" not in pdf_detect

    mixed_events = [
        *unverified_only,
        DeviceEvent(
            device_id="USB\\VID_16C0&PID_05DF\\CONFIRMED_1",
            source="policy-engine",
            event_type="device.blocked",
            severity=EventSeverity.CRITICAL,
            details={
                "enforcement_status": "blocked_active_port",
                "blocked": True,
                "reason": "Confirmed port disable",
            },
        ),
    ]
    pdf_mixed = generate_incident_pdf(mixed_events, whitelist=[], policy_mode="enforce")
    assert b"Ports isolated" not in pdf_mixed
    assert b"BLOCK REQUESTS" in pdf_mixed
    assert b"Block Requests" in pdf_mixed
    assert b"1 confirmed / 2 total" in pdf_mixed
    assert b"EVENTS & SCANS" in pdf_mixed

    confirmed_only = [mixed_events[1]]
    pdf_confirmed = generate_incident_pdf(confirmed_only, whitelist=[], policy_mode="enforce")
    assert b"Ports isolated \\(confirmed\\)" in pdf_confirmed or b"Ports isolated (confirmed)" in pdf_confirmed
    assert b"(BLOCKED)" in pdf_confirmed
