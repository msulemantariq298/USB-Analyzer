import threading
from pathlib import Path
from threading import Event

from usb_analyzer.core.events import DeviceEvent
from usb_analyzer.device_monitor.fingerprint import (
    DeviceFingerprint,
    detect_spoofed_identity,
    extract_fingerprint,
    extract_serial_number,
    infer_device_category,
    infer_friendly_name,
    is_standard_peripheral,
    is_synthesized_serial,
)
from usb_analyzer.device_monitor.monitor import DeviceMonitor, UsbDevice
from usb_analyzer.policy.enforcement import MockDeviceBlocker
from usb_analyzer.policy.engine import PolicyEngine
from usb_analyzer.policy.models import PolicyMode, WhitelistEntry
from usb_analyzer.policy.store import WhitelistStore


def test_extract_serial_number():
    assert extract_serial_number("USB\\VID_0951&PID_1666\\0014D12345678") == "0014D12345678"
    assert extract_serial_number("USBSTOR\\DISK&VEN_SANDISK&PROD_CRUZER\\4C531001460307111241&0") == "4C531001460307111241"
    assert extract_serial_number("USB\\VID_046D&PID_C52B\\6&1234567&0") == "6&1234567&0"
    assert extract_serial_number("USB/1-1/VID_0951&PID_1666/SN_LINUX_01") == "SN_LINUX_01"
    assert extract_serial_number("USB/1-1/VID_0951&PID_1666") is None
    assert extract_serial_number("INVALID_ID") is None


def test_extract_fingerprint_and_synthesized_serial_provenance():
    fp = extract_fingerprint(
        device_id="USB\\VID_046D&PID_C31C\\12345",
        hardware_ids=("USB\\VID_046D&PID_C31C&REV_0100", "USB\\VID_046D&PID_C31C&MI_00"),
        pnp_class="Keyboard",
    )

    assert fp.vendor_id == "046D"
    assert fp.product_id == "C31C"
    assert fp.revision == "0100"
    assert fp.serial_number == "12345"
    assert fp.device_class == "Human Interface Device (HID)"
    assert "Interface_00" in fp.interfaces
    assert fp.is_composite is True
    assert fp.serial_is_synthesized is False
    assert fp.confidence == 1.0
    assert fp.provenance["serial_source"] == "pnp_instance_serial"
    assert fp.provenance["vid_pid_source"] == "device_id"

    synth_fp = extract_fingerprint(
        device_id="USB\\VID_046D&PID_C52B\\6&1234567&0&1",
        pnp_class="Keyboard",
        name="Logitech USB Keyboard",
    )
    assert synth_fp.serial_number == "6&1234567&0&1"
    assert synth_fp.serial_is_synthesized is True
    assert is_synthesized_serial(synth_fp.serial_number) is True
    assert synth_fp.confidence < 1.0
    assert synth_fp.provenance["serial_source"] == "windows_location_synthesized"


def test_detect_spoofed_identity_and_ignores_synthesized_instance_ids():
    trusted_entry = WhitelistEntry(
        name="Official Company YubiKey",
        vendor_id="1050",
        product_id="0407",
        serial_number="LEGIT_SERIAL_1234",
    )

    legit_fp = DeviceFingerprint(
        vendor_id="1050",
        product_id="0407",
        serial_number="LEGIT_SERIAL_1234",
    )
    is_spoofed, _, _ = detect_spoofed_identity(legit_fp, [trusted_entry])
    assert is_spoofed is False

    # Attacker device claims same VID/PID but different factory serial
    attacker_fp = DeviceFingerprint(
        vendor_id="1050",
        product_id="0407",
        serial_number="ATTACKER_FAKE_9999",
    )
    is_spoofed, reason, details = detect_spoofed_identity(attacker_fp, [trusted_entry])
    assert is_spoofed is True
    assert reason is not None and "Identity spoofing detected" in reason
    assert details["claimed_vid"] == "1050"
    assert details["expected_serial"] == "LEGIT_SERIAL_1234"
    assert details["observed_serial"] == "ATTACKER_FAKE_9999"

    # A serial-less device with a Windows location-synthesized instance ID must NOT trigger spoof alert
    synth_fp = extract_fingerprint(
        device_id="USB\\VID_1050&PID_0407\\6&1234567&0&1",
        pnp_class="HIDClass",
    )
    is_spoofed_synth, _, _ = detect_spoofed_identity(synth_fp, [trusted_entry])
    assert is_spoofed_synth is False


class FakeProvider:
    def __init__(self, devices_sequence):
        self.devices_sequence = list(devices_sequence)
        self.call_count = 0

    def list_devices(self):
        if self.call_count < len(self.devices_sequence):
            res = self.devices_sequence[self.call_count]
            self.call_count += 1
            return res
        return self.devices_sequence[-1]


class FakeSink:
    def __init__(self):
        self.events: list[DeviceEvent] = []

    def add(self, event: DeviceEvent) -> DeviceEvent:
        self.events.append(event)
        return event


def _run_one_cycle(monitor: DeviceMonitor) -> None:
    stop_event = Event()
    timer = threading.Timer(0.35, stop_event.set)
    timer.start()
    try:
        monitor.run(stop_event)
    finally:
        timer.cancel()


def test_monitor_spoofed_identity_scenario(tmp_path: Path):
    store = WhitelistStore(tmp_path / "test.db")
    blocker = MockDeviceBlocker()
    engine = PolicyEngine(store=store, blocker=blocker, mode=PolicyMode.ENFORCE)

    store.add(
        WhitelistEntry(
            name="Secure Token",
            vendor_id="1050",
            product_id="0407",
            serial_number="LEGIT_SERIAL_1234",
        )
    )

    spoofed_device = UsbDevice(
        device_id="USB\\VID_1050&PID_0407\\SPOOFED_SERIAL_5555",
        name="Security Key",
    )

    provider = FakeProvider([
        {},
        {spoofed_device.device_id: spoofed_device},
    ])
    sink = FakeSink()

    monitor = DeviceMonitor(
        provider=provider,
        event_sink=sink,
        interval_seconds=0.01,
        policy_engine=engine,
    )
    _run_one_cycle(monitor)

    event_types = [e.event_type for e in sink.events]
    assert "device.connected" in event_types
    assert "device.spoofed_identity" in event_types
    assert "device.blocked" in event_types
    assert spoofed_device.device_id in blocker.blocked_devices


def test_card_reader_and_usb_hub_classified_as_standard_peripherals() -> None:
    cr_cat = infer_device_category(
        device_id=r"USB\VID_0BDA&PID_0129\20100201396000000",
        name="Realtek USB 2.0 Card Reader",
        pnp_class="USB",
        service="RTSUER",
    )
    assert cr_cat == "Card Reader"
    assert is_standard_peripheral(cr_cat) is True

    hub_cat = infer_device_category(
        device_id=r"USB\VID_1A86&PID_8098\5&E5AA38C&0&2",
        name="Generic USB Hub",
        pnp_class="USB",
        service="USBHUB3",
    )
    assert hub_cat == "USB Hub"
    assert is_standard_peripheral(hub_cat) is True
    assert infer_friendly_name(
        device_id=r"USB\VID_1A86&PID_8098\5&E5AA38C&0&2",
        name="Generic USB Hub",
        device_category=hub_cat,
    ) == "USB Hub"


def test_monitor_allows_whitelisted_device_with_policy_allowed_event(tmp_path: Path) -> None:
    store = WhitelistStore(tmp_path / "wl.db")
    blocker = MockDeviceBlocker()
    engine = PolicyEngine(store=store, blocker=blocker, mode=PolicyMode.ENFORCE)

    store.add(
        WhitelistEntry(
            name="Trusted Lab Drive",
            vendor_id="0951",
            product_id="1666",
            serial_number="SN_WHITELIST_OK",
        )
    )
    dev = UsbDevice(
        device_id=r"USB\VID_0951&PID_1666\SN_WHITELIST_OK",
        name="Kingston DataTraveler",
        device_type="USB Storage Drive",
    )
    provider = FakeProvider([{}, {dev.device_id: dev}])
    sink = FakeSink()

    _run_one_cycle(
        DeviceMonitor(
            provider=provider,
            event_sink=sink,
            interval_seconds=0.01,
            policy_engine=engine,
        )
    )

    event_types = [e.event_type for e in sink.events]
    assert "device.connected" in event_types
    assert "policy.allowed" in event_types
    assert dev.device_id not in blocker.blocked_devices


def test_monitor_zero_trust_enforce_blocks_unwhitelisted_standard_peripherals(tmp_path: Path) -> None:
    store = WhitelistStore(tmp_path / "zt.db")
    blocker = MockDeviceBlocker()
    engine = PolicyEngine(store=store, blocker=blocker, mode=PolicyMode.ENFORCE)

    drive = UsbDevice(
        device_id=r"USB\VID_0951&PID_1666\UNLISTED_DRIVE",
        name="Kingston DataTraveler",
        device_type="USB Storage Drive",
    )
    kbd = UsbDevice(
        device_id=r"USB\VID_046D&PID_C31C\UNLISTED_KBD",
        name="Logitech USB Keyboard",
        device_type="Keyboard",
    )
    hub = UsbDevice(
        device_id=r"USB\VID_1A86&PID_8098\UNLISTED_HUB",
        name="USB Hub",
        device_type="USB Hub",
    )

    provider = FakeProvider([{}, {drive.device_id: drive, kbd.device_id: kbd, hub.device_id: hub}])
    sink = FakeSink()
    monitor = DeviceMonitor(
        provider=provider,
        event_sink=sink,
        interval_seconds=0.01,
        policy_engine=engine,
    )
    _run_one_cycle(monitor)

    assert drive.device_id in blocker.blocked_devices
    assert kbd.device_id in blocker.blocked_devices
    assert hub.device_id in blocker.blocked_devices
    assert drive.device_id in monitor.blocked_device_ids


def test_monitor_balanced_and_audit_only_modes(tmp_path: Path) -> None:
    # Balanced mode permits standard desktop keyboard & storage, blocks unknown/unrecognized gadget
    bal_store = WhitelistStore(tmp_path / "bal.db")
    bal_blocker = MockDeviceBlocker()
    bal_engine = PolicyEngine(store=bal_store, blocker=bal_blocker, mode=PolicyMode.BALANCED)

    kbd = UsbDevice(
        device_id=r"USB\VID_046D&PID_C31C\KBD_BAL",
        name="Logitech USB Keyboard",
        device_type="Keyboard",
    )
    unrec = UsbDevice(
        device_id=r"USB\VID_DEAD&PID_BEEF\UNKNOWN_01",
        name="Unknown Custom Endpoint",
        device_type="Unrecognized USB Peripheral",
    )
    sink = FakeSink()
    _run_one_cycle(
        DeviceMonitor(
            provider=FakeProvider([{}, {kbd.device_id: kbd, unrec.device_id: unrec}]),
            event_sink=sink,
            interval_seconds=0.01,
            policy_engine=bal_engine,
        )
    )
    assert kbd.device_id not in bal_blocker.blocked_devices
    assert unrec.device_id in bal_blocker.blocked_devices

    # Audit-only mode NEVER disables ports, even for known attacker hardware
    audit_store = WhitelistStore(tmp_path / "audit.db")
    audit_blocker = MockDeviceBlocker()
    audit_engine = PolicyEngine(store=audit_store, blocker=audit_blocker, mode=PolicyMode.AUDIT_ONLY)
    ducky = UsbDevice(
        device_id=r"USB\VID_03EB&PID_2042\DUCKY_01",
        name="HID Keyboard",
        device_type="Keyboard",
    )
    audit_sink = FakeSink()
    _run_one_cycle(
        DeviceMonitor(
            provider=FakeProvider([{}, {ducky.device_id: ducky}]),
            event_sink=audit_sink,
            interval_seconds=0.01,
            policy_engine=audit_engine,
        )
    )
    assert audit_blocker.blocked_devices == []
    assert any(e.event_type == "policy.violation" for e in audit_sink.events)


def test_detect_spoofed_identity_allows_whitelisted_twins_and_flags_placeholder_serial() -> None:
    twin_a = WhitelistEntry(
        name="Lab Kingston Drive #1",
        vendor_id="0951",
        product_id="1666",
        serial_number="TWINSERIAL_001",
    )
    twin_b = WhitelistEntry(
        name="Lab Kingston Drive #2",
        vendor_id="0951",
        product_id="1666",
        serial_number="TWINSERIAL_002",
    )
    fp_twin_b = DeviceFingerprint(
        vendor_id="0951",
        product_id="1666",
        serial_number="TWINSERIAL_002",
    )
    is_spoofed_twin, _, _ = detect_spoofed_identity(fp_twin_b, [twin_a, twin_b])
    assert is_spoofed_twin is False

    # Model-level rule (no serial) authorizes all units of the model cleanly
    model_rule = WhitelistEntry(name="Lab Logitech Model", vendor_id="046D", product_id="C31C")
    model_unit = DeviceFingerprint(vendor_id="046D", product_id="C31C", serial_number="UNIT_ABC")
    assert detect_spoofed_identity(model_unit, [model_rule])[0] is False

    # Blank / placeholder zero serial on non-synthesized device claiming serial-bound VID:PID flags spoof
    stripped_fp = DeviceFingerprint(
        vendor_id="0951",
        product_id="1666",
        serial_number="00000000",
        serial_is_synthesized=False,
    )
    is_spoofed_blank, _, details = detect_spoofed_identity(stripped_fp, [twin_a, twin_b])
    assert is_spoofed_blank is True
    assert details["serial_omitted_or_placeholder"] is True


def test_enforce_startup_protects_existing_console_hid_without_allowing_new_or_attackers(tmp_path: Path) -> None:
    from usb_analyzer.core.config import Settings

    assert Settings().policy_mode == "balanced"
    assert PolicyEngine(store=WhitelistStore(tmp_path / "def.db"), blocker=MockDeviceBlocker()).mode == PolicyMode.BALANCED

    store = WhitelistStore(tmp_path / "boot_enforce.db")
    blocker = MockDeviceBlocker()
    engine = PolicyEngine(store=store, blocker=blocker, mode=PolicyMode.ENFORCE)

    existing_kbd = UsbDevice(
        device_id=r"USB\VID_046D&PID_C31C\EXISTING_KBD",
        name="Primary Console Keyboard",
        device_type="Keyboard",
    )
    unlisted_late_kbd = UsbDevice(
        device_id=r"USB\VID_046D&PID_C31C\NEW_UNTRUSTED_KBD",
        name="Late Plugged Keyboard",
        device_type="Keyboard",
    )
    provider = FakeProvider([
        {existing_kbd.device_id: existing_kbd},
        {existing_kbd.device_id: existing_kbd, unlisted_late_kbd.device_id: unlisted_late_kbd},
    ])
    sink = FakeSink()
    monitor = DeviceMonitor(provider=provider, event_sink=sink, interval_seconds=0.01, policy_engine=engine)
    stop_event = Event()
    timer = threading.Timer(1.0, stop_event.set)
    timer.start()
    try:
        monitor.run(stop_event, populate_initial=True)
    finally:
        timer.cancel()

    assert existing_kbd.device_id not in blocker.blocked_devices
    assert unlisted_late_kbd.device_id in blocker.blocked_devices


def test_spoof_detection_no_false_positive_for_twin_units() -> None:
    twin_a = WhitelistEntry(name="Lab Drive #1", vendor_id="0951", product_id="1666", serial_number="TWIN 001")
    twin_b = WhitelistEntry(name="Lab Drive #2", vendor_id="0951", product_id="1666", serial_number="TWIN_002")

    # Same physical unit seen through different nodes / sources: normalization (case, space vs '_',
    # USBSTOR "&0" LUN suffix) must not turn it into a spoof.
    for observed in ("twin_001", "TWIN 001", "TWIN_002&0", " twin_002 "):
        fp = DeviceFingerprint(vendor_id="0951", product_id="1666", serial_number=observed)
        assert detect_spoofed_identity(fp, [twin_a, twin_b])[0] is False, observed

    # Twin units without a factory serial (Windows synthesizes the instance ID) are never accused.
    for instance in (r"USB\VID_0951&PID_1666\6&AAA&0&1", r"USB\VID_0951&PID_1666\6&BBB&0&2"):
        fp = extract_fingerprint(device_id=instance, pnp_class="USB")
        assert fp.provenance["serial_quality"] == "synthesized"
        assert detect_spoofed_identity(fp, [twin_a, twin_b])[0] is False

    # A whitelist entry with a placeholder serial cannot distinguish units: it is a model-level rule.
    cheap_rule = WhitelistEntry(name="Cheap drive", vendor_id="ABCD", product_id="1234", serial_number="00000000")
    cheap_twin = DeviceFingerprint(vendor_id="ABCD", product_id="1234", serial_number="00000000")
    assert detect_spoofed_identity(cheap_twin, [cheap_rule])[0] is False

    # VID/PID alone is never enough: no serial-bound entry for this VID/PID means no verdict.
    other_model = DeviceFingerprint(vendor_id="0951", product_id="1667", serial_number="ANY")
    assert detect_spoofed_identity(other_model, [twin_a, twin_b])[0] is False


def test_spoof_detection_still_flags_unregistered_serial_with_evidence() -> None:
    entry = WhitelistEntry(name="Token", vendor_id="1050", product_id="0407", serial_number="LEGIT_1")
    fp = DeviceFingerprint(vendor_id="1050", product_id="0407", serial_number="FAKE_9")
    is_spoofed, _, details = detect_spoofed_identity(fp, [entry])
    assert is_spoofed is True
    assert details["evidence"] == ["vid_pid_matches_serial_bound_entry", "serial_not_registered_for_vid_pid"]


def test_placeholder_serial_quality_lowers_confidence() -> None:
    fp = extract_fingerprint(device_id=r"USB\VID_0951&PID_1666\000000000000", pnp_class="DiskDrive")
    assert fp.provenance["serial_quality"] == "placeholder"
    assert fp.confidence < 1.0
    real = extract_fingerprint(device_id=r"USB\VID_0951&PID_1666\0014D12345678", pnp_class="DiskDrive")
    assert real.provenance["serial_quality"] == "factory"
    assert real.confidence == 1.0


def test_spoof_detection_rejects_fake_synthesized_prefixes_and_arbitrary_ampersands() -> None:
    trusted = WhitelistEntry(
        name="Company YubiKey",
        vendor_id="1050",
        product_id="0407",
        serial_number="LEGIT_SERIAL_1234",
    )
    for forged_serial in ("port:1-2", "bus:usb1", "synthesized:9999", "FAKE&1&2", "SPOOF&A&B&C"):
        assert is_synthesized_serial(forged_serial) is False
        fp = extract_fingerprint(device_id=f"USB\\VID_1050&PID_0407\\{forged_serial}", pnp_class="HIDClass")
        assert fp.serial_is_synthesized is False
        is_spoofed, _, _ = detect_spoofed_identity(fp, [trusted])
        assert is_spoofed is True, f"Expected spoof detection for {forged_serial!r}"

        # Even if serial_is_synthesized=True was set alongside a non-PnP fallback string, do not bypass
        forged_fp = DeviceFingerprint(
            vendor_id="1050",
            product_id="0407",
            serial_number=forged_serial,
            serial_is_synthesized=True,
        )
        assert detect_spoofed_identity(forged_fp, [trusted])[0] is True

    # Real Windows PnP location-synthesized fallback IDs still pass cleanly (twin support)
    for real_synth in ("6&1234567&0", "6&1234567&0&1", "5&E5AA38C&0&2"):
        assert is_synthesized_serial(real_synth) is True
        fp_synth = extract_fingerprint(device_id=f"USB\\VID_1050&PID_0407\\{real_synth}", pnp_class="HIDClass")
        assert fp_synth.serial_is_synthesized is True
        assert detect_spoofed_identity(fp_synth, [trusted])[0] is False

    # Crafted <digits>&<hex>&<hex> serial when OS flag serial_is_synthesized=False must NOT bypass spoof detection
    crafted_fp = DeviceFingerprint(
        vendor_id="1050",
        product_id="0407",
        serial_number="1&deadbeef&0",
        serial_is_synthesized=False,
    )
    is_spoofed, _, details = detect_spoofed_identity(crafted_fp, [trusted])
    assert is_spoofed is True
    assert details["evidence"] == ["vid_pid_matches_serial_bound_entry", "serial_not_registered_for_vid_pid"]


def test_crafted_iserial_and_linux_nosn_and_balanced_twin_safety(tmp_path: Path) -> None:
    trusted = WhitelistEntry(
        name="Trusted Kingston",
        vendor_id="0951",
        product_id="1666",
        serial_number="SN_REAL_001",
    )

    # Crafted Linux iSerial matching Windows PnP pattern must NOT be marked synthesized or bypass spoof check.
    crafted_linux_fp = extract_fingerprint(
        device_id="USB/1-1/VID_0951&PID_1666/6&1234567&0",
        pnp_class="Mass Storage",
    )
    assert crafted_linux_fp.serial_is_synthesized is False
    assert crafted_linux_fp.provenance["serial_source"] == "linux_sysfs_serial"
    assert detect_spoofed_identity(crafted_linux_fp, [trusted])[0] is True

    crafted_explicit_fp = extract_fingerprint(
        device_id=r"USB\VID_0951&PID_1666",
        explicit_serial="6&1234567&0",
    )
    assert crafted_explicit_fp.serial_is_synthesized is False
    assert detect_spoofed_identity(crafted_explicit_fp, [trusted])[0] is True

    # Linux 3-part serial-less device must not trigger false spoof alerts.
    linux_nosn_fp = extract_fingerprint(device_id="USB/1-1/VID_0951&PID_1666", pnp_class="Mass Storage")
    assert linux_nosn_fp.serial_number is None
    assert linux_nosn_fp.provenance["serial_source"] == "linux_no_serial"
    assert detect_spoofed_identity(linux_nosn_fp, [trusted])[0] is False

    # WhitelistEntry.matches handles space/underscore equivalence across OS sources without stripping USB serials.
    spaced_entry = WhitelistEntry(name="Spaced", vendor_id="0951", product_id="1666", serial_number="ABC 123")
    assert spaced_entry.matches(
        vendor_id="0951",
        product_id="1666",
        serial_number="ABC_123",
        device_id=r"USB\VID_0951&PID_1666\ABC_123",
    )
    amp_entry = WhitelistEntry(name="AmpSerial", vendor_id="0951", product_id="1666", serial_number="AB")
    assert not amp_entry.matches(
        vendor_id="0951",
        product_id="1666",
        serial_number="AB&1",
        device_id=r"USB\VID_0951&PID_1666\AB&1",
    )

    # In BALANCED mode, an unwhitelisted twin peripheral must NOT trigger a CRITICAL spoof block.
    store = WhitelistStore(tmp_path / "bal_twin.db")
    store.add(trusted)
    blocker = MockDeviceBlocker()
    engine = PolicyEngine(store=store, blocker=blocker, mode=PolicyMode.BALANCED)
    twin_dev = UsbDevice(
        device_id=r"USB\VID_0951&PID_1666\SN_TWIN_002",
        name="Kingston DataTraveler",
        device_type="USB Storage Drive",
    )
    sink = FakeSink()
    _run_one_cycle(
        DeviceMonitor(
            FakeProvider([{}, {twin_dev.device_id: twin_dev}]),
            sink,
            interval_seconds=0.01,
            policy_engine=engine,
        )
    )
    assert twin_dev.device_id not in blocker.blocked_devices
    assert all(e.event_type != "device.spoofed_identity" for e in sink.events)
    assert any(e.event_type == "policy.allowed" for e in sink.events)
