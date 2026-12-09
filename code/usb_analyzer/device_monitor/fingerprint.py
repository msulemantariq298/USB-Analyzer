import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from usb_analyzer.policy.models import WhitelistEntry

_USB_ID_PATTERN = re.compile(r"\b(VID|PID)_([0-9A-F]{4})\b", re.IGNORECASE)
_REV_PATTERN = re.compile(r"\bREV_([0-9A-F]{4})\b", re.IGNORECASE)
_MI_PATTERN = re.compile(r"\bMI_([0-9A-F]{2})\b", re.IGNORECASE)
# Genuine Windows PnP location-synthesized instance IDs: <digits>&<hex>&<hex/digits>[&...]
_WIN_SYNTH_INSTANCE_RE = re.compile(r"^[0-9]+&[0-9A-Fa-f]+&[0-9A-Fa-f]+(?:&[0-9A-Fa-f]+)*$")

# Standard USB device class codes and names
USB_DEVICE_CLASSES = {
    "01": "Audio",
    "02": "Communications and CDC Control",
    "03": "Human Interface Device (HID)",
    "05": "Physical Interface Device (PID)",
    "06": "Image",
    "07": "Printer",
    "08": "Mass Storage (Storage)",
    "09": "Hub",
    "0A": "CDC-Data",
    "0B": "Smart Card",
    "0D": "Content Security",
    "0E": "Video",
    "0F": "Personal Healthcare",
    "E0": "Wireless Controller (Bluetooth)",
    "EF": "Miscellaneous",
    "FE": "Application Specific",
    "FF": "Vendor Specific",
}


@dataclass(frozen=True)
class DeviceFingerprint:
    """Normalized hardware fingerprint extracted from USB device descriptors."""

    vendor_id: str | None = None
    product_id: str | None = None
    serial_number: str | None = None
    revision: str | None = None
    device_class: str | None = None
    device_type: str = "Unrecognized USB Peripheral"
    friendly_name: str | None = None
    interfaces: tuple[str, ...] = ()
    is_composite: bool = False
    serial_is_synthesized: bool = False
    confidence: float = 1.0
    provenance: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "vendor_id": self.vendor_id,
            "product_id": self.product_id,
            "serial_number": self.serial_number,
            "revision": self.revision,
            "device_class": self.device_class,
            "device_type": self.device_type,
            "friendly_name": self.friendly_name,
            "interfaces": list(self.interfaces),
            "is_composite": self.is_composite,
            "serial_is_synthesized": self.serial_is_synthesized,
            "confidence": self.confidence,
            "provenance": dict(self.provenance),
        }


def is_synthesized_serial(value: str | None) -> bool:
    """Return True only when a serial string matches a Windows location-synthesized PnP instance ID."""
    if not value:
        return False
    cleaned = value.strip()
    if not cleaned:
        return False
    return bool(_WIN_SYNTH_INSTANCE_RE.fullmatch(cleaned))


def analyze_serial_number(
    device_id: str,
    explicit_serial: str | None = None,
) -> tuple[str | None, bool, str]:
    """Extract serial number, synthesized flag, and provenance source from a device ID.

    Handles:
      USB\\VID_0951&PID_1666\\0014D12345678 -> ('0014D12345678', False, 'pnp_instance_serial')
      USBSTOR\\DISK&VEN_...\\0014D12345678&0 -> ('0014D12345678', False, 'usbstor_lun_serial')
      USB\\VID_046D&PID_C52B\\6&1234567&0 -> ('6&1234567&0', True, 'windows_location_synthesized')
      USB/1-1/VID_0951&PID_1666/SN0951 -> ('SN0951', False, 'linux_sysfs_serial')
    """
    cleaned_id = device_id.strip()
    if cleaned_id.upper().startswith("USB/"):
        linux_parts = cleaned_id.split("/")
        if len(linux_parts) >= 4 and linux_parts[3].strip():
            # Linux sysfs `serial` is the hardware iSerial descriptor, never OS-synthesized.
            return linux_parts[3].strip(), False, "linux_sysfs_serial"
        if explicit_serial and explicit_serial.strip():
            return explicit_serial.strip(), False, "explicit_serial"
        return None, False, "linux_no_serial"

    parts = cleaned_id.split("\\")
    if len(parts) >= 3:
        raw_serial = parts[2].strip()
        if not raw_serial:
            return None, False, "none"
        if "&" in raw_serial:
            amp_parts = raw_serial.split("&")
            # USBSTOR LUN suffix like SERIAL&0
            if len(amp_parts) == 2 and amp_parts[1].isdigit():
                return amp_parts[0], False, "usbstor_lun_serial"
            if is_synthesized_serial(raw_serial):
                if (
                    explicit_serial
                    and explicit_serial.strip()
                    and not is_synthesized_serial(explicit_serial)
                    and not is_placeholder_serial(explicit_serial)
                ):
                    return explicit_serial.strip(), False, "explicit_parent_serial"
                return raw_serial, True, "windows_location_synthesized"
            return raw_serial, False, "pnp_instance_serial"
        return raw_serial, False, "pnp_instance_serial"

    if explicit_serial and explicit_serial.strip():
        return explicit_serial.strip(), False, "explicit_serial"

    return None, False, "none"


def extract_serial_number(device_id: str) -> str | None:
    """Extract serial number from USB / USBSTOR / Linux sysfs device instance ID."""
    serial, _, _ = analyze_serial_number(device_id)
    return serial


def infer_device_category(
    device_id: str = "",
    name: str | None = None,
    pnp_class: str | None = None,
    service: str | None = None,
    hardware_ids: tuple[str, ...] = (),
    sub_names: Iterable[str] = (),
    sub_classes: Iterable[str] = (),
) -> str:
    """Infer human-readable USB device category (Keyboard, Mouse, Storage, etc.)."""
    pool = [
        device_id,
        name or "",
        pnp_class or "",
        service or "",
        *hardware_ids,
        *sub_names,
        *sub_classes,
    ]
    text = " ".join(pool).lower()

    has_kbd = "keyboard" in text or "kbd" in text
    has_mouse = "mouse" in text or "mouhid" in text or "touchpad" in text
    if has_kbd and has_mouse:
        return "Keyboard & Mouse"
    if has_kbd:
        return "Keyboard"
    if has_mouse:
        return "Mouse"

    if any(k in text for k in ("card reader", "cardreader", "sd reader", "microsd", "rtsuer")):
        return "Card Reader"
    if any(k in text for k in ("disk", "storage", "usbstor", "flash", "thumbdrive", "cruzer", "datatraveler")):
        return "USB Storage Drive"
    if any(k in text for k in ("audio", "sound", "headset", "speaker", "microphone", "usbaudio")):
        return "Audio Device"
    if any(k in text for k in ("camera", "webcam", "video", "usbvideo", "uvc")):
        return "Webcam"
    if any(k in text for k in ("bluetooth", "bthusb")):
        return "Bluetooth Adapter"
    if any(k in text for k in ("yubikey", "smartcard", "smart card", "token", "nitrokey")):
        return "Security Token"
    if any(k in text for k in ("wireless", "wifi", "802.11", "ethernet", "lan")):
        return "Network Adapter"
    if any(k in text for k in ("usb hub", "usbhub", "generic hub", "root hub", "usbhub3")):
        return "USB Hub"
    if "hid" in text or "human interface" in text:
        return "Human Interface Device (HID)"

    return "Unrecognized USB Peripheral"


def infer_friendly_name(
    device_id: str,
    name: str | None = None,
    manufacturer: str | None = None,
    device_category: str = "Unrecognized USB Peripheral",
    sub_names: Iterable[str] = (),
) -> str:
    """Generate a clean human-readable name for a USB device."""
    generic_names = {
        "usb composite device",
        "usb input device",
        "generic usb hub",
        "usb root hub",
        "usb device",
        "composite device",
        "app mode",
        "hid-compliant vendor-defined device",
        "hid-compliant system controller",
        "hid-compliant consumer control device",
        "unnamed device",
    }

    candidates = [name, *sub_names]
    meaningful = [
        c.strip()
        for c in candidates
        if c and c.strip().lower() not in generic_names and not c.strip().lower().startswith("hid-compliant")
    ]

    for cand in meaningful:
        if not cand.lower().startswith("hid keyboard") and not cand.lower().startswith("hid-compliant"):
            return cand

    mfg = (manufacturer or "").strip()
    if (
        mfg
        and not mfg.startswith("(")
        and mfg.lower() not in ("generic", "microsoft", "standard", "standard usb host controller")
    ):
        return f"{mfg} {device_category}"

    if meaningful:
        return meaningful[0]

    if device_category != "Unrecognized USB Peripheral":
        if device_category.upper().startswith("USB"):
            return device_category
        return f"USB {device_category}"

    return "Unrecognized USB Peripheral"


def extract_fingerprint(
    device_id: str,
    hardware_ids: tuple[str, ...] = (),
    pnp_class: str | None = None,
    service: str | None = None,
    name: str | None = None,
    manufacturer: str | None = None,
    sub_names: Iterable[str] = (),
    sub_classes: Iterable[str] = (),
    explicit_serial: str | None = None,
) -> DeviceFingerprint:
    """Extract complete USB fingerprint including VID, PID, serial, class, provenance, and confidence."""
    identifiers: dict[str, str] = {}
    interfaces: list[str] = []
    is_composite = False
    vid_pid_source = "missing"

    for idx, value in enumerate([device_id, *hardware_ids]):
        for match in _USB_ID_PATTERN.finditer(value):
            key = match.group(1).lower()
            if key not in identifiers:
                identifiers[key] = match.group(2).upper()
                if vid_pid_source == "missing":
                    vid_pid_source = "device_id" if idx == 0 else "hardware_ids"
        rev_match = _REV_PATTERN.search(value)
        if rev_match:
            identifiers.setdefault("rev", rev_match.group(1).upper())
        for mi_match in _MI_PATTERN.finditer(value):
            if f"Interface_{mi_match.group(1)}" not in interfaces:
                interfaces.append(f"Interface_{mi_match.group(1)}")
                is_composite = True

    serial, serial_is_synthesized, serial_source = analyze_serial_number(
        device_id,
        explicit_serial=explicit_serial,
    )

    normalized_class = None
    category_source = "fallback"
    if pnp_class:
        category_source = "pnp_class"
        if pnp_class.upper() in ("DISKDRIVE", "STORAGE"):
            normalized_class = "Mass Storage"
        elif pnp_class.upper() in ("KEYBOARD", "MOUSE", "HIDCLASS"):
            normalized_class = "Human Interface Device (HID)"
        elif pnp_class.upper() in ("NET", "NETTRANS"):
            normalized_class = "Network Adapter"
        else:
            normalized_class = pnp_class
    elif service:
        category_source = "service"
        if "USBSTOR" in service.upper() or "DISK" in service.upper():
            normalized_class = "Mass Storage"
        elif "KBD" in service.upper() or "HID" in service.upper():
            normalized_class = "Human Interface Device (HID)"
        else:
            normalized_class = service
    elif name or hardware_ids:
        category_source = "heuristic"

    category = infer_device_category(
        device_id=device_id,
        name=name,
        pnp_class=pnp_class,
        service=service,
        hardware_ids=hardware_ids,
        sub_names=sub_names,
        sub_classes=sub_classes,
    )
    friendly = infer_friendly_name(
        device_id=device_id,
        name=name,
        manufacturer=manufacturer,
        device_category=category,
        sub_names=sub_names,
    )

    provenance: dict[str, str] = {
        "vid_pid_source": vid_pid_source,
        "serial_source": serial_source,
        "category_source": category_source,
    }
    if device_id.strip().upper().startswith("USB/"):
        linux_parts = device_id.strip().split("/")
        if len(linux_parts) >= 2 and linux_parts[1].strip():
            provenance["port_location"] = linux_parts[1].strip()

    if serial_is_synthesized:
        serial_quality = "synthesized"
    elif not serial:
        serial_quality = "missing"
    elif _is_placeholder_serial(serial):
        serial_quality = "placeholder"
    else:
        serial_quality = "factory"
    provenance["serial_quality"] = serial_quality

    confidence = 1.0
    if not identifiers.get("vid") or not identifiers.get("pid"):
        confidence -= 0.35
    if serial_is_synthesized:
        confidence -= 0.25
    elif serial_quality in ("missing", "placeholder"):
        confidence -= 0.20
    if category == "Unrecognized USB Peripheral":
        confidence -= 0.15
    confidence = round(max(0.1, min(1.0, confidence)), 2)

    return DeviceFingerprint(
        vendor_id=identifiers.get("vid"),
        product_id=identifiers.get("pid"),
        serial_number=serial,
        revision=identifiers.get("rev"),
        device_class=normalized_class,
        device_type=category,
        friendly_name=friendly,
        interfaces=tuple(sorted(interfaces)),
        is_composite=is_composite,
        serial_is_synthesized=serial_is_synthesized,
        confidence=confidence,
        provenance=provenance,
    )


def is_placeholder_serial(serial: str | None) -> bool:
    """Return True for empty, whitespace-only, or trivial zero/placeholder serial strings."""
    if not serial:
        return True
    cleaned = serial.strip()
    if not cleaned:
        return True
    stripped_zeros = cleaned.replace("0", "").replace("-", "").replace("_", "").replace("&", "")
    if not stripped_zeros:
        return True
    return cleaned.upper() in {"NONE", "NULL", "N/A", "NA", "UNKNOWN", "DEFAULT", "FFFFFFFF", "12345678"}


_is_placeholder_serial = is_placeholder_serial


def normalize_serial_for_comparison(serial: str | None) -> str:
    """Normalize a serial for identity comparison across Windows/Linux sources.

    Strips whitespace, a USBSTOR ``&<lun>`` suffix, casefolds, and treats spaces and
    underscores as equivalent (Windows instance IDs replace spaces with ``_``).
    """
    if not serial:
        return ""
    cleaned = serial.strip()
    amp_parts = cleaned.split("&")
    if len(amp_parts) == 2 and amp_parts[1].isdigit():
        cleaned = amp_parts[0]
    return re.sub(r"[\s_]+", "_", cleaned).casefold()


def _entry_vid_pid(entry: WhitelistEntry) -> tuple[str, str]:
    vid = (entry.vendor_id or "").strip().upper()
    pid = (entry.product_id or "").strip().upper()
    return vid, pid


def detect_spoofed_identity(
    fingerprint: DeviceFingerprint,
    trusted_entries: Iterable[WhitelistEntry],
) -> tuple[bool, str | None, dict[str, Any]]:
    """Detect VID/PID identity spoofing without flagging legitimate twin hardware.

    VID/PID alone never proves spoofing; a verdict requires a serial-bound trust entry for
    that VID:PID *and* a serial that contradicts every bound serial. Rules:

    1. Devices without VID/PID, or with Windows port-synthesized instance IDs
       (e.g. ``6&1234567&0``, no factory serial), are never accused.
    2. Twin units sharing a VID:PID are trusted when the presented serial matches ANY
       entry (comparison normalizes case, whitespace/underscore and USBSTOR ``&0``).
    3. A VID:PID entry without a serial (or with a synthesized/placeholder serial, which
       cannot tell units apart) authorizes the model as a class: no spoof verdict.
    4. Otherwise a blank/placeholder serial or an unregistered serial claiming a
       serial-bound trusted identity is reported (``details["evidence"]`` says which).
    """
    if not fingerprint.vendor_id or not fingerprint.product_id:
        return False, None, {}

    observed_serial = (fingerprint.serial_number or "").strip()
    serial_source = (fingerprint.provenance or {}).get("serial_source")
    # Only skip spoofing checks for genuine Windows location-synthesized instance IDs
    # or genuine serial-less Linux sysfs nodes (3-part USB/<port>/VID&PID without iSerial).
    # Never treat hardware iSerial descriptors (even crafted "6&1234567&0") as OS-synthesized.
    os_synthesized_provenance = serial_source in (None, "", "windows_location_synthesized")
    is_genuine_synthesized = (
        fingerprint.serial_is_synthesized
        and os_synthesized_provenance
        and (not observed_serial or is_synthesized_serial(observed_serial))
    )
    is_genuine_linux_no_serial = serial_source == "linux_no_serial" and not observed_serial
    if is_genuine_synthesized or is_genuine_linux_no_serial:
        return False, None, {}

    vid_upper = fingerprint.vendor_id.upper()
    pid_upper = fingerprint.product_id.upper()

    matching_vid_pid = [entry for entry in trusted_entries if _entry_vid_pid(entry) == (vid_upper, pid_upper)]
    if not matching_vid_pid:
        return False, None, {}

    observed_is_blank = _is_placeholder_serial(observed_serial)
    observed_norm = normalize_serial_for_comparison(observed_serial)

    serial_bearing_entries: list[WhitelistEntry] = []
    for entry in matching_vid_pid:
        entry_serial = (entry.serial_number or "").strip()
        # Model-level whitelist: no serial, synthesized, or a placeholder that cannot distinguish units
        if not entry_serial or is_synthesized_serial(entry_serial) or _is_placeholder_serial(entry_serial):
            return False, None, {}
        serial_bearing_entries.append(entry)
        if not observed_is_blank and observed_norm == normalize_serial_for_comparison(entry_serial):
            return False, None, {}

    reference = serial_bearing_entries[0]
    expected_serials = [str(e.serial_number).strip() for e in serial_bearing_entries if e.serial_number]
    observed_display = observed_serial if not observed_is_blank else "<missing/placeholder serial>"
    evidence = ["vid_pid_matches_serial_bound_entry"]
    evidence.append("serial_missing_or_placeholder" if observed_is_blank else "serial_not_registered_for_vid_pid")
    reason = (
        f"Identity spoofing detected: device claims trusted VID {fingerprint.vendor_id}:"
        f"PID {fingerprint.product_id} ({reference.name}), but presents unauthorized serial "
        f"'{observed_display}' instead of registered serial '{reference.serial_number}'."
    )
    details = {
        "trusted_entry_id": str(reference.id),
        "trusted_name": reference.name,
        "claimed_vid": fingerprint.vendor_id,
        "claimed_pid": fingerprint.product_id,
        "expected_serial": reference.serial_number,
        "expected_serials": expected_serials,
        "observed_serial": observed_display,
        "serial_omitted_or_placeholder": observed_is_blank,
        "evidence": evidence,
    }
    return True, reason, details


KNOWN_ATTACKER_SIGNATURES: dict[tuple[str, str], str] = {
    ("03EB", "2042"): "Hak5 USB Rubber Ducky (LUFA HID keystroke injector)",
    ("16C0", "0486"): "MalDuino / Teensy HID injection hardware",
    ("16C0", "05DF"): "Digispark ATTiny85 BadUSB board",
    ("0525", "A4A2"): "Hak5 Bash Bunny multi-vector attack hardware",
    ("1D50", "6089"): "GreatFET / FaceDancer USB attack framework",
}

STANDARD_PERIPHERAL_CATEGORIES = frozenset({
    "Keyboard",
    "Mouse",
    "Keyboard & Mouse",
    "Human Interface Device (HID)",
    "USB Storage Drive",
    "Card Reader",
    "USB Hub",
    "Audio Device",
    "Webcam",
    "Bluetooth Adapter",
    "Security Token",
    "Network Adapter",
})


def is_known_attacker_hardware(fingerprint: DeviceFingerprint) -> tuple[bool, str | None]:
    """Check if the device matches known physical penetration testing / BadUSB hardware signatures."""
    if not fingerprint.vendor_id or not fingerprint.product_id:
        return False, None
    key = (fingerprint.vendor_id.upper(), fingerprint.product_id.upper())
    desc = KNOWN_ATTACKER_SIGNATURES.get(key)
    if desc:
        return True, f"Known attack hardware signature matched: {desc} (VID_{key[0]}&PID_{key[1]})"
    return False, None


def is_standard_peripheral(category: str) -> bool:
    """Return True if the category represents a standard, legitimate everyday peripheral."""
    return category in STANDARD_PERIPHERAL_CATEGORIES
