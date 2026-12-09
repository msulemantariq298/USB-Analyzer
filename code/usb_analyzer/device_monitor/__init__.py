"""Platform-specific USB device monitoring."""

from usb_analyzer.device_monitor.fingerprint import (
    DeviceFingerprint,
    analyze_serial_number,
    detect_spoofed_identity,
    extract_fingerprint,
    extract_serial_number,
    is_known_attacker_hardware,
    is_standard_peripheral,
    is_synthesized_serial,
)
from usb_analyzer.device_monitor.monitor import (
    DeviceMonitor,
    DeviceProvider,
    UsbDevice,
    diff_devices,
    is_usb_device_id,
    run_monitor,
)

__all__ = [
    "DeviceFingerprint",
    "DeviceMonitor",
    "DeviceProvider",
    "UsbDevice",
    "analyze_serial_number",
    "detect_spoofed_identity",
    "diff_devices",
    "extract_fingerprint",
    "extract_serial_number",
    "is_known_attacker_hardware",
    "is_standard_peripheral",
    "is_synthesized_serial",
    "is_usb_device_id",
    "run_monitor",
]
