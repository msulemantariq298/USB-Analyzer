import logging
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Protocol

logger = logging.getLogger(__name__)

_WINDOWS_FORBIDDEN_CHARS = re.compile(r'[\x00-\x1f/|;><"`$\']')
_LINUX_USB_PORT_RE = re.compile(r"^[0-9]+-[0-9]+(?:\.[0-9]+)*$")
_PNPUTIL_STATUS_RE = re.compile(r"^\s*Status:\s*(.+)$", re.MULTILINE | re.IGNORECASE)


def is_valid_windows_usb_device_id(device_id: str) -> bool:
    """Return True only if device_id is a genuine, non-root-hub Windows USB/USBSTOR PnP ID."""
    if not isinstance(device_id, str):
        return False
    cleaned = device_id.strip()
    if not cleaned or ".." in cleaned or _WINDOWS_FORBIDDEN_CHARS.search(cleaned):
        return False
    upper = cleaned.upper()
    if not upper.startswith(("USB\\", "USBSTOR\\")):
        return False
    if upper.startswith("USB\\ROOT_HUB"):
        return False
    parts = cleaned.split("\\")
    return len(parts) >= 3 and all(bool(part.strip()) for part in parts)


def extract_linux_usb_port(device_id: str) -> str | None:
    """Extract a validated Linux sysfs USB bus-port (e.g. '1-1' or '1-1.2') or return None."""
    if not isinstance(device_id, str):
        return None
    cleaned = device_id.strip()
    if not cleaned or "\x00" in cleaned or ".." in cleaned or "\\" in cleaned:
        return None
    if any(ord(ch) < 32 for ch in cleaned):
        return None
    if cleaned.upper().startswith("USB/"):
        parts = cleaned.split("/")
        if len(parts) >= 3:
            candidate = parts[1].strip()
            if _LINUX_USB_PORT_RE.fullmatch(candidate):
                return candidate
        return None
    if _LINUX_USB_PORT_RE.fullmatch(cleaned):
        return cleaned
    return None


def is_enforceable_usb_device_id(device_id: str) -> bool:
    """Return True only if device_id is a safe USB device identifier on Windows or Linux."""
    return is_valid_windows_usb_device_id(device_id) or extract_linux_usb_port(device_id) is not None


class DeviceBlocker(Protocol):
    def disable_device(self, device_id: str) -> tuple[bool, str]:
        """Disable/block the device. Returns (success, status_message)."""

    def enable_device(self, device_id: str) -> tuple[bool, str]:
        """Re-enable/unblock the device. Returns (success, status_message)."""


class WindowsPnpUtilBlocker:
    """Disables and enables a validated Windows USB PnP device using pnputil."""

    def __init__(self, dry_run: bool = False) -> None:
        self.dry_run = dry_run

    def _pnputil_executable(self) -> str:
        return shutil.which("pnputil") or "pnputil"

    def _verify_device_state(self, device_id: str, *, expect_disabled: bool) -> tuple[bool, str | None]:
        """Run a non-destructive pnputil status query to confirm post-command device state."""
        cmd = [self._pnputil_executable(), "/enum-devices", "/instanceid", device_id]
        try:
            check = subprocess.run(  # noqa: S603 - device_id strictly validated by is_valid_windows_usb_device_id
                cmd,
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            logger.debug("Post-enforcement status verification skipped for %s: %s", device_id, exc)
            return True, None

        output = (check.stdout + "\n" + check.stderr).strip()
        match = _PNPUTIL_STATUS_RE.search(output)
        if not match:
            return True, None

        status_val = match.group(1).strip().lower()
        if expect_disabled and status_val in {"started", "ok"}:
            return False, f"Post-check verification failed: device still reports Status: {match.group(1).strip()}"
        if not expect_disabled and status_val == "disabled":
            return False, f"Post-check verification failed: device still reports Status: {match.group(1).strip()}"
        return True, match.group(1).strip()

    def _run_pnputil(self, action_flag: str, device_id: str, *, expect_disabled: bool) -> tuple[bool, str]:
        if not is_valid_windows_usb_device_id(device_id):
            msg = f"Refused: non-USB or protected device ID '{device_id}'"
            logger.warning(msg)
            return False, msg

        verb = "disable" if expect_disabled else "enable"
        if self.dry_run:
            msg = f'[DryRun] Would execute: pnputil {action_flag} "{device_id}"'
            logger.info(msg)
            return True, msg

        cmd = [self._pnputil_executable(), action_flag, device_id]
        logger.info("Executing device %s command: %s", verb, " ".join(cmd))
        try:
            result = subprocess.run(  # noqa: S603 - device_id strictly validated by is_valid_windows_usb_device_id
                cmd,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            output = (result.stdout + " " + result.stderr).strip()
            output_lower = output.lower()
            has_failure = (
                result.returncode != 0
                or "failed to " in output_lower
                or "access is denied" in output_lower
                or "no matching devices" in output_lower
                or "unable to " in output_lower
            )
            if has_failure:
                logger.warning(
                    "pnputil %s failed (code %d) for %s: %s",
                    verb,
                    result.returncode,
                    device_id,
                    output,
                )
                return False, f"pnputil error ({result.returncode}): {output}"

            verified, verified_msg = self._verify_device_state(device_id, expect_disabled=expect_disabled)
            if not verified:
                logger.warning("pnputil %s verification failed for %s: %s", verb, device_id, verified_msg)
                return False, verified_msg or f"pnputil {verb} verification failed"

            label = "Disabled" if expect_disabled else "Enabled"
            suffix = f" [Verified Status: {verified_msg}]" if verified_msg else ""
            logger.info("Successfully %s device %s: %s%s", label.lower(), device_id, output, suffix)
            return True, f"{label} device: {output}{suffix}".strip()
        except (OSError, subprocess.SubprocessError) as error:
            logger.exception("Failed to %s device %s", verb, device_id)
            return False, f"Execution error: {error}"

    def disable_device(self, device_id: str) -> tuple[bool, str]:
        return self._run_pnputil("/disable-device", device_id, expect_disabled=True)

    def enable_device(self, device_id: str) -> tuple[bool, str]:
        return self._run_pnputil("/enable-device", device_id, expect_disabled=False)


class LinuxSysfsBlocker:
    """De-authorizes and re-authorizes a validated USB device on Linux via sysfs."""

    def __init__(self, sysfs_root: str = "/sys/bus/usb/devices", dry_run: bool = False) -> None:
        self.sysfs_root = sysfs_root
        self.dry_run = dry_run

    def _set_authorized(self, device_id: str, value: str) -> tuple[bool, str]:
        port = extract_linux_usb_port(device_id)
        if port is None:
            msg = f"Refused: non-USB or invalid sysfs port ID '{device_id}'"
            logger.warning(msg)
            return False, msg

        if self.dry_run:
            msg = f"[DryRun] Would write {value} to sysfs authorized for port {port} ({device_id})"
            logger.info(msg)
            return True, msg

        port_dir = Path(self.sysfs_root) / port
        authorized_path = port_dir / "authorized"
        try:
            if not port_dir.exists() or not authorized_path.exists():
                return False, f"Sysfs path not found for {device_id} (expected {authorized_path})"

            authorized_path.write_text(f"{value}\n", encoding="utf-8")
            observed = authorized_path.read_text(encoding="utf-8", errors="replace").strip()
            if observed != value:
                return (
                    False,
                    f"Sysfs verification failed at {authorized_path}: expected '{value}', observed '{observed}'",
                )
            action_word = "De-authorized" if value == "0" else "Authorized"
            logger.info("%s Linux USB device at %s", action_word, authorized_path)
            return True, f"Written {value} to {authorized_path}"
        except OSError as error:
            logger.exception("Failed to set sysfs authorized=%s for %s", value, device_id)
            return False, f"Sysfs write error: {error}"

    def disable_device(self, device_id: str) -> tuple[bool, str]:
        return self._set_authorized(device_id, "0")

    def enable_device(self, device_id: str) -> tuple[bool, str]:
        return self._set_authorized(device_id, "1")


class MockDeviceBlocker:
    """Test-double blocker for unit tests only. Never instantiate in production paths."""

    def __init__(self, should_succeed: bool = True) -> None:
        self.should_succeed = should_succeed
        self.blocked_devices: list[str] = []

    def disable_device(self, device_id: str) -> tuple[bool, str]:
        if not is_enforceable_usb_device_id(device_id):
            return False, f"Refused: non-USB or invalid device ID '{device_id}'"
        if self.should_succeed:
            if device_id not in self.blocked_devices:
                self.blocked_devices.append(device_id)
            return True, f"Mock-blocked device {device_id}"
        return False, f"Mock failure to block {device_id}"

    def enable_device(self, device_id: str) -> tuple[bool, str]:
        if not is_enforceable_usb_device_id(device_id):
            return False, f"Refused: non-USB or invalid device ID '{device_id}'"
        if self.should_succeed:
            if device_id in self.blocked_devices:
                self.blocked_devices.remove(device_id)
            return True, f"Mock-enabled device {device_id}"
        return False, f"Mock failure to enable {device_id}"


def get_platform_blocker(dry_run: bool = False) -> DeviceBlocker:
    """Return appropriate OS blocker for current platform."""
    if os.name == "nt":
        return WindowsPnpUtilBlocker(dry_run=dry_run)
    return LinuxSysfsBlocker(dry_run=dry_run)
