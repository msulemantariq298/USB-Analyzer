"""Regressions for orchestrator-level integration fixes.

Covers three defects found while reconciling the agents' contracts:

1. ``normalize_scan_classification`` mapped the live graded-suspicion vocabulary
   (``high_suspicious`` and friends) to ERROR, a false error state.
2. The report builder hard-coded "Isolated & Disabled" and "Block Failed
   (Elevate)", so a live port was reported as contained and a privilege problem
   was guessed as the cause of every failure.
3. ``csv_safe_cell`` inspected only ``text[0]``, so any formula payload with
   leading whitespace reached the spreadsheet un-neutralized.
"""

from datetime import UTC, datetime, timedelta

import pytest

from usb_analyzer.core.contracts import (
    ScanClassification,
    normalize_scan_classification,
    worst_scan_classification,
)
from usb_analyzer.core.events import DeviceEvent, EventSeverity
from usb_analyzer.reports.common import (
    _BLOCK_ACTION_BY_STATUS,
    _summarize_single_device,
    classify_event_verdict,
    csv_safe_cell,
)

# --------------------------------------------------------------------------- #
# 1. Scan classification vocabulary
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    ("legacy", "expected"),
    [
        ("informational", ScanClassification.CLEAN),
        ("benign", ScanClassification.CLEAN),
        ("low_suspicious", ScanClassification.SUSPICIOUS),
        ("medium_suspicious", ScanClassification.SUSPICIOUS),
        ("high_suspicious", ScanClassification.SUSPICIOUS),
        ("malicious", ScanClassification.CONFIRMED_MALICIOUS),
        ("unscannable", ScanClassification.UNABLE_TO_SCAN),
        ("partial", ScanClassification.PARTIALLY_SCANNED),
    ],
)
def test_live_classification_vocabulary_does_not_degrade_to_error(legacy, expected) -> None:
    """high_suspicious is still a live default; mapping it to ERROR was a false error state."""
    assert normalize_scan_classification(legacy) is expected


@pytest.mark.parametrize("unknown", ["", None, "nonsense", "totally-made-up", "CLEAN-ish", 0])
def test_unknown_classification_is_error_never_clean(unknown) -> None:
    """The guard that matters: an unrecognised verdict must never read as clean."""
    assert normalize_scan_classification(unknown) is ScanClassification.ERROR


def test_incomplete_coverage_still_outranks_clean() -> None:
    """Adding informational->CLEAN must not let an incomplete scan roll up clean."""
    assert worst_scan_classification(["informational", "partially_scanned"]) is (
        ScanClassification.PARTIALLY_SCANNED
    )
    assert worst_scan_classification(["informational", "unable_to_scan"]) is (
        ScanClassification.UNABLE_TO_SCAN
    )
    assert worst_scan_classification(["benign", "nonsense"]) is ScanClassification.ERROR
    # And a real hit still wins over anything benign.
    assert worst_scan_classification(["informational", "high_suspicious"]) is (
        ScanClassification.SUSPICIOUS
    )
    assert worst_scan_classification(["high_suspicious", "malicious"]) is (
        ScanClassification.CONFIRMED_MALICIOUS
    )


# --------------------------------------------------------------------------- #
# 2. Report must not overstate containment
# --------------------------------------------------------------------------- #


def _blocked_events(details: dict) -> list[DeviceEvent]:
    now = datetime.now(UTC)
    return [
        DeviceEvent(
            device_id="USB\\VID_1234&PID_5678\\RPT1",
            source="test",
            severity=EventSeverity.INFO,
            event_type="device.connected",
            time=now - timedelta(seconds=10),
            details={"name": "Test Device", "vendor_id": "1234"},
        ),
        DeviceEvent(
            device_id="USB\\VID_1234&PID_5678\\RPT1",
            source="test",
            severity=EventSeverity.CRITICAL,
            event_type="device.blocked",
            time=now,
            details=details,
        ),
    ]


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        ("blocked_active_port", "Isolated"),
        ("block_requires_elevation", "Block Failed (Elevation Required)"),
        ("block_requires_reboot", "Block Pending Reboot"),
        ("unavailable", "Enforcement Unavailable"),
        ("unverified", "Containment Unverified"),
        ("block_failed", "Block Failed"),
    ],
)
def test_report_action_follows_enforcement_status(status, expected) -> None:
    state = _summarize_single_device(
        "USB\\VID_1234&PID_5678\\RPT1",
        _blocked_events({"enforcement_status": status, "blocked": status == "blocked_active_port"}),
    )
    assert state.action == expected


def test_report_never_claims_isolation_without_evidence() -> None:
    """A block event with no status and no blocked flag must not read as contained."""
    state = _summarize_single_device(
        "USB\\VID_1234&PID_5678\\RPT1", _blocked_events({"reason": "threat"})
    )
    assert state.action == "Containment Unverified"
    assert "isolated" not in state.action.lower()
    assert "disabled" not in state.action.lower()


def test_report_does_not_guess_privileges_as_the_cause() -> None:
    """The old fallback blamed elevation for every failure, including dry runs."""
    state = _summarize_single_device(
        "USB\\VID_1234&PID_5678\\RPT1",
        _blocked_events({"enforcement_status": "unverified", "blocked": False}),
    )
    assert "elevat" not in state.action.lower()
    assert "administrator" not in state.action.lower()
    assert "privilege" not in state.action.lower()


def test_explicit_action_taken_is_still_preferred() -> None:
    """The status map is only a fallback; an explicit action_taken wins."""
    state = _summarize_single_device(
        "USB\\VID_1234&PID_5678\\RPT1",
        _blocked_events(
            {"enforcement_status": "unverified", "action_taken": "Detected, Not Blocked"}
        ),
    )
    assert state.action == "Detected, Not Blocked"


@pytest.mark.parametrize(("status", "expected"), sorted(_BLOCK_ACTION_BY_STATUS.items()))
def test_classify_event_verdict_derives_action_from_enforcement_status(status, expected) -> None:
    ev = DeviceEvent(
        device_id="USB\\VID_1234&PID_5678\\CSV1",
        source="policy-engine",
        event_type="device.blocked",
        severity=EventSeverity.CRITICAL,
        details={"enforcement_status": status, "blocked": status == "blocked_active_port"},
    )
    verdict, _, action = classify_event_verdict(ev)
    assert verdict == "BLOCKED"
    assert action == expected


def test_classify_event_verdict_never_overclaims_when_blocked_omitted_or_contained() -> None:
    blocked_omitted = DeviceEvent(
        device_id="USB\\VID_1234&PID_5678\\CSV2",
        source="policy-engine",
        event_type="device.blocked",
        severity=EventSeverity.CRITICAL,
        details={"reason": "threat"},
    )
    v_b, _, a_b = classify_event_verdict(blocked_omitted)
    assert v_b == "BLOCKED"
    assert a_b == "Containment Unverified"
    assert "isolated" not in a_b.lower()

    contained = DeviceEvent(
        device_id="USB\\VID_1234&PID_5678\\CSV3",
        source="policy-engine",
        event_type="policy.violation",
        severity=EventSeverity.WARNING,
        details={"reason": "policy check"},
    )
    v_c, _, a_c = classify_event_verdict(contained)
    assert v_c == "CONTAINED"
    assert a_c == "Held for Review"
    assert "contained / review" not in a_c.lower()


def test_summarize_single_device_standard_reason_is_neutral() -> None:
    ev = DeviceEvent(
        device_id="USB\\VID_1234&PID_5678\\STD1",
        source="device-monitor",
        event_type="device.connected",
        severity=EventSeverity.INFO,
        details={"name": "Standard Mouse"},
    )
    state = _summarize_single_device("USB\\VID_1234&PID_5678\\STD1", [ev])
    assert state.verdict == "SAFE"
    assert state.reason == "Standard peripheral telemetry observed"
    assert "verified" not in state.reason.lower()


# --------------------------------------------------------------------------- #
# 3. CSV formula injection
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "payload",
    [
        "=cmd|'/c calc'!A0",
        " =cmd|'/c calc'!A0",
        "\t=cmd|'/c calc'!A0",
        '  \t  =HYPERLINK("http://evil.example")',
        "+1+1",
        " +1+1",
        "@SUM(A1:A9)",
        "  @SUM(A1:A9)",
        "-2+3+cmd|'/c calc'!A0",
        " -2+3+cmd|'/c calc'!A0",
        "\n=1+1",
    ],
)
def test_formula_payloads_are_neutralized_despite_leading_whitespace(payload) -> None:
    """Spreadsheets strip leading whitespace before evaluating, so text[0] was not enough."""
    out = csv_safe_cell(payload)
    assert out.startswith("'"), f"not neutralized: {payload!r} -> {out!r}"
    assert out == f"'{payload}", "the original value must be preserved, not rewritten"


def test_embedded_newline_cannot_split_a_csv_record() -> None:
    out = csv_safe_cell("Device Name\n=1+1,injected")
    assert out.startswith("'")


@pytest.mark.parametrize(
    "benign",
    [
        "USB\\VID_1234&PID_5678\\ABC",
        "Kingston DataTraveler",
        "-42",
        "-3.14",
        "0.95",
        "  indented but harmless",
        "a=b",
    ],
)
def test_benign_values_are_not_quoted(benign) -> None:
    out = csv_safe_cell(benign)
    assert not out.startswith("'"), f"false positive on {benign!r}"
    assert out == benign


def test_none_and_whitespace_only_are_handled() -> None:
    assert csv_safe_cell(None) == ""
    assert csv_safe_cell("") == ""
    assert csv_safe_cell("   ") == "   "
