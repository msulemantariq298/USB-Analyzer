import ctypes
import logging
import os
import re
import shutil
import subprocess
from collections.abc import Callable, Mapping
from ctypes import wintypes
from pathlib import Path
from typing import Any, Protocol

from usb_analyzer.core.contracts import EnforcementResult, EnforcementStatus, enforcement_result_from_legacy

logger = logging.getLogger(__name__)

_WINDOWS_FORBIDDEN_CHARS = re.compile(r'[\x00-\x1f/|;><"`$\'%^*?:,\s]')
_WINDOWS_ID_ALLOWED_RE = re.compile(r"[A-Za-z0-9_&.\\#{}\-+@~()\[\]=!]+")
_USB_VIDPID_SEGMENT_RE = re.compile(r"VID_[0-9A-F]{4}&PID_[0-9A-F]{4}", re.IGNORECASE)
_MAX_WINDOWS_DEVICE_ID_LEN = 200  # cfgmgr32 MAX_DEVICE_ID_LEN
_MAX_LINUX_DEVICE_ID_LEN = 512
_ERROR_FILE_NOT_FOUND = 2
_ERROR_ACCESS_DENIED = 5
_ERROR_NO_MORE_ITEMS = 259
_ERROR_NOT_FOUND = 1168
_ERROR_SUCCESS_REBOOT_REQUIRED = 3010
_ERROR_SUCCESS_REBOOT_INITIATED = 1641
_LINUX_USB_PORT_RE = re.compile(r"^[0-9]+-[0-9]+(?:\.[0-9]+)*$")
_PNPUTIL_STATUS_RE = re.compile(r"^\s*Status:\s*(.+)$", re.MULTILINE | re.IGNORECASE)
_ACCESS_DENIED_TOKENS = (
    "access is denied",
    "access denied",
    "0x80070005",
    "-2147024891",
    "zugriff verweigert",
    "acces refuse",
    "accès refusé",
    "acceso denegado",
    "accesso negato",
    "acesso negado",
    "odmowa dostępu",
    "отказано в доступе",
    "アクセスが拒否",
    "拒绝访问",
    "액세스가 거부",
    "requires administrator",
    "elevat",
)
_REBOOT_TOKENS = (
    "reboot",
    "restart the system",
    "system restart",
    "neustart",
    "redémarrer",
    "reiniciar",
    "riavvia",
)
_FAILURE_TOKENS = (
    "failed to ",
    "no matching devices",
    "unable to ",
    "error:",
    "fehler:",
    "échec",
    "erreur :",
    "fallo",
    "errore:",
    "keine übereinstimmenden",
    "aucun périphérique",
)

_CR_SUCCESS = 0x00000000
_CR_NO_SUCH_DEVNODE = 0x0000000D
_CM_LOCATE_DEVNODE_NORMAL = 0x00000000
_CM_LOCATE_DEVNODE_PHANTOM = 0x00000001
_DN_STARTED = 0x00000008
_DN_NEED_RESTART = 0x00000080
_DN_HAS_PROBLEM = 0x00000400
_CM_PROB_NEED_RESTART = 0x0000000E
_CM_PROB_DISABLED = 0x00000016
_CFGMGR32_LOCK_CACHE: Any | None = None


def _get_cfgmgr32() -> Any | None:
    """Return ctypes binding to cfgmgr32.dll with explicit x64 signatures, or None."""
    global _CFGMGR32_LOCK_CACHE
    if os.name != "nt" or not hasattr(ctypes, "WinDLL"):
        return None
    if _CFGMGR32_LOCK_CACHE is not None:
        return _CFGMGR32_LOCK_CACHE
    try:
        dll = ctypes.WinDLL("cfgmgr32")
        dll.CM_Locate_DevNodeW.argtypes = [ctypes.POINTER(ctypes.c_uint32), wintypes.LPCWSTR, wintypes.ULONG]
        dll.CM_Locate_DevNodeW.restype = wintypes.ULONG
        dll.CM_Get_DevNode_Status.argtypes = [
            ctypes.POINTER(wintypes.ULONG),
            ctypes.POINTER(wintypes.ULONG),
            ctypes.c_uint32,
            wintypes.ULONG,
        ]
        dll.CM_Get_DevNode_Status.restype = wintypes.ULONG
        dll.CM_Get_Parent.argtypes = [ctypes.POINTER(ctypes.c_uint32), ctypes.c_uint32, wintypes.ULONG]
        dll.CM_Get_Parent.restype = wintypes.ULONG
        dll.CM_Get_Device_IDW.argtypes = [ctypes.c_uint32, wintypes.LPWSTR, wintypes.ULONG, wintypes.ULONG]
        dll.CM_Get_Device_IDW.restype = wintypes.ULONG
    except (OSError, AttributeError):
        return None
    _CFGMGR32_LOCK_CACHE = dll
    return dll


def _probe_cfgmgr32_status(device_id: str) -> str | None:
    """Probe locale-independent Win32 PnP node status via cfgmgr32."""
    if os.name != "nt":
        return None
    cfgmgr32 = _get_cfgmgr32()
    if cfgmgr32 is None:
        return None

    devinst = ctypes.c_uint32(0)
    cr = cfgmgr32.CM_Locate_DevNodeW(ctypes.byref(devinst), device_id, _CM_LOCATE_DEVNODE_NORMAL)
    if cr == _CR_NO_SUCH_DEVNODE:
        cr = cfgmgr32.CM_Locate_DevNodeW(ctypes.byref(devinst), device_id, _CM_LOCATE_DEVNODE_PHANTOM)
        return "disconnected" if cr == _CR_SUCCESS else "missing"
    if cr != _CR_SUCCESS:
        return None

    status = wintypes.ULONG(0)
    problem = wintypes.ULONG(0)
    cr = cfgmgr32.CM_Get_DevNode_Status(ctypes.byref(status), ctypes.byref(problem), devinst, 0)
    if cr != _CR_SUCCESS:
        return None
    if (status.value & _DN_HAS_PROBLEM) and problem.value == _CM_PROB_DISABLED:
        return "disabled"
    if (status.value & _DN_NEED_RESTART) or (
        (status.value & _DN_HAS_PROBLEM) and problem.value == _CM_PROB_NEED_RESTART
    ):
        return "reboot_required"
    if status.value & _DN_STARTED:
        return "started"
    return "present"


def _is_safe_windows_id_syntax(cleaned: str) -> bool:
    """Strict syntax gate for any Windows PnP instance ID before it reaches pnputil/cfgmgr32."""
    if not cleaned or len(cleaned) > _MAX_WINDOWS_DEVICE_ID_LEN:
        return False
    if ".." in cleaned or "&&" in cleaned or _WINDOWS_FORBIDDEN_CHARS.search(cleaned):
        return False
    if not _WINDOWS_ID_ALLOWED_RE.fullmatch(cleaned):
        return False
    parts = cleaned.split("\\")
    return len(parts) == 3 and all(parts)


def is_valid_windows_usb_device_id(device_id: str) -> bool:
    """Return True only if device_id is a genuine, non-root-hub Windows USB/USBSTOR PnP ID.

    Accepts canonical parent IDs (``USB\\VID_xxxx&PID_xxxx\\<instance>``), composite
    interfaces and USBSTOR LUNs; rejects anything with shell/path metacharacters, ``..``,
    ``&&``, whitespace, non-ASCII, more than three path segments, or over 200 characters
    (``MAX_DEVICE_ID_LEN``).
    """
    if not isinstance(device_id, str):
        return False
    cleaned = device_id.strip()
    if not _is_safe_windows_id_syntax(cleaned):
        return False
    upper = cleaned.upper()
    if upper.startswith("USB\\"):
        return not upper.startswith("USB\\ROOT_HUB") and bool(_USB_VIDPID_SEGMENT_RE.match(cleaned.split("\\")[1]))
    return upper.startswith("USBSTOR\\")


def is_canonical_usb_parent(device_id: str | None) -> bool:
    """Return True if ``device_id`` is already a canonical physical USB parent instance ID."""
    if not device_id or not is_valid_windows_usb_device_id(device_id):
        return False
    upper = device_id.strip().upper()
    return upper.startswith("USB\\") and "&MI_" not in upper


_is_canonical_usb_parent = is_canonical_usb_parent


def _live_usb_parent_lookup(device_id: str) -> str | None:
    """Read-only cfgmgr32 walk from a present devnode up to its physical USB device node."""
    if os.name != "nt":
        return None
    cfgmgr32 = _get_cfgmgr32()
    if cfgmgr32 is None or not hasattr(cfgmgr32, "CM_Get_Parent"):
        return None
    devinst = ctypes.c_uint32(0)
    if cfgmgr32.CM_Locate_DevNodeW(ctypes.byref(devinst), device_id, _CM_LOCATE_DEVNODE_NORMAL) != _CR_SUCCESS:
        return None
    for _ in range(8):
        parent = ctypes.c_uint32(0)
        if cfgmgr32.CM_Get_Parent(ctypes.byref(parent), devinst.value, 0) != _CR_SUCCESS:
            return None
        buf = ctypes.create_unicode_buffer(512)
        if cfgmgr32.CM_Get_Device_IDW(parent.value, buf, 512, 0) != _CR_SUCCESS:
            return None
        if _is_canonical_usb_parent(buf.value):
            return buf.value
        devinst = parent
    return None


def _inventory_attr(device: Any, name: str) -> Any:
    if isinstance(device, dict):
        return device.get(name)
    return getattr(device, name, None)


def canonicalize_usb_parent_id(device_id: str, *, inventory: Mapping[str, Any] | None = None) -> str | None:
    """Map a USB-related PnP ID to its physical parent USB device ID when determinable.

    * ``USB\\VID_xxxx&PID_xxxx\\<instance>`` -> itself (already canonical).
    * ``USB\\...&MI_xx\\...``, ``USBSTOR\\...``, ``SCSI\\DISK...`` (UASP), ``HID\\...`` ->
      the parent ``USB\\VID_xxxx&PID_xxxx\\<instance>``, using the inventory (``canonical_usb_id``
      / ``parent_device_id`` / ``child_device_ids`` provenance) first, then a read-only cfgmgr32
      parent walk on Windows.
    * Linux ``USB/<port>/...`` or bare ``<bus>-<port>`` IDs -> themselves when valid.

    Returns ``None`` for malformed/injection-shaped input or when the parent cannot be
    determined (never guesses by VID/PID alone).
    """
    if not isinstance(device_id, str):
        return None
    cleaned = device_id.strip()
    if extract_linux_usb_port(cleaned) is not None and len(cleaned) <= _MAX_LINUX_DEVICE_ID_LEN:
        return cleaned
    if not _is_safe_windows_id_syntax(cleaned):
        return None
    if _is_canonical_usb_parent(cleaned):
        return cleaned
    upper = cleaned.upper()
    if not upper.startswith(("USB\\", "USBSTOR\\", "SCSI\\", "HID\\")) or upper.startswith("USB\\ROOT_HUB"):
        return None

    if inventory:
        cf = cleaned.casefold()
        by_cf = {str(key).casefold(): dev for key, dev in inventory.items()}
        dev = by_cf.get(cf)
        if dev is not None:
            provenance = _inventory_attr(dev, "provenance") or {}
            for candidate in (provenance.get("canonical_usb_id"), _inventory_attr(dev, "parent_device_id")):
                if _is_canonical_usb_parent(candidate):
                    return str(candidate).strip()
        for key, parent_dev in by_cf.items():
            provenance = _inventory_attr(parent_dev, "provenance") or {}
            children = str(provenance.get("child_device_ids") or "")
            if children and cf in {c.casefold() for c in children.split("|") if c}:
                parent_id = _inventory_attr(parent_dev, "device_id") or key
                if _is_canonical_usb_parent(parent_id):
                    return str(parent_id).strip()

    live = _live_usb_parent_lookup(cleaned)
    return live if _is_canonical_usb_parent(live) else None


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
    """Return True only if device_id is a safe USB device identifier on Windows or Linux.

    Canonical parent IDs from :func:`canonicalize_usb_parent_id` are accepted; SCSI/HID child
    IDs are not (canonicalize them first).
    """
    if not isinstance(device_id, str) or len(device_id.strip()) > _MAX_LINUX_DEVICE_ID_LEN:
        return False
    return is_valid_windows_usb_device_id(device_id) or extract_linux_usb_port(device_id) is not None


class DeviceBlocker(Protocol):
    def disable_device(self, device_id: str) -> tuple[bool, str]:
        """Disable/block the device. Returns (success, status_message)."""

    def enable_device(self, device_id: str) -> tuple[bool, str]:
        """Re-enable/unblock the device. Returns (success, status_message)."""


class WindowsPnpUtilBlocker:
    """Disables and enables a validated Windows USB PnP device using pnputil.

    ``disable_device_result`` / ``enable_device_result`` return a truthful
    :class:`EnforcementResult`; ``blocked_active_port`` / ``unblocked_active_port`` are
    reported only after post-state verification (cfgmgr32, then ``pnputil /enum-devices``)
    confirms the new state. The legacy ``(bool, str)`` methods wrap ``as_legacy_tuple()``.
    pnputil is always invoked with a list argv (no shell) after strict ID validation.
    """

    def __init__(
        self,
        dry_run: bool = False,
        status_probe: Callable[[str], str | None] | None = None,
    ) -> None:
        self.dry_run = dry_run
        self._status_probe = status_probe

    def _probe_status(self, device_id: str) -> str | None:
        if self._status_probe is not None:
            return self._status_probe(device_id)
        return _probe_cfgmgr32_status(device_id)

    def _pnputil_executable(self) -> str:
        from usb_analyzer.core.win32_ctypes import resolve_system32_executable

        return resolve_system32_executable("pnputil") or "pnputil"

    def _verify_device_state(self, device_id: str, *, expect_disabled: bool) -> tuple[bool | None, str | None]:
        """Verify post-command state. Returns (True=confirmed, False=contradicted, None=unknown, detail)."""
        probe = self._probe_status(device_id)
        if probe is not None:
            if probe == "reboot_required":
                return None, "reboot_required"
            if expect_disabled:
                if probe == "started":
                    return False, "Post-check verification failed: device still reports Status: Started"
                if probe == "disabled":
                    return True, "Disabled"
                if probe in ("disconnected", "missing"):
                    return None, f"device no longer present ({probe}); disabled state cannot be confirmed"
            else:
                if probe == "disabled":
                    return False, "Post-check verification failed: device still reports Status: Disabled"
                if probe == "started":
                    return True, "Started"
                if probe in ("disconnected", "missing"):
                    return False, f"Post-check verification failed: device reports {probe}"

        cmd = [self._pnputil_executable(), "/enum-devices", "/instanceid", device_id]
        try:
            check = subprocess.run(  # noqa: S603 - list argv, device_id strictly validated
                cmd,
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            logger.debug("Post-enforcement status verification skipped for %s: %s", device_id, exc)
            return None, f"post-state query failed: {exc}"

        check_code = int(check.returncode)
        if check_code in (_ERROR_NO_MORE_ITEMS, _ERROR_NOT_FOUND, _ERROR_FILE_NOT_FOUND):
            msg = f"pnputil /enum-devices exited {check_code} (device not present)"
            return (None, msg) if expect_disabled else (False, f"Post-check verification failed: {msg}")
        if check_code != 0:
            msg = f"pnputil /enum-devices exited with code {check_code}"
            return (None, msg) if expect_disabled else (False, f"Post-check verification failed: {msg}")

        output = ((check.stdout or "") + "\n" + (check.stderr or "")).strip()
        match = _PNPUTIL_STATUS_RE.search(output)
        if not match:
            return None, "post-state could not be parsed from pnputil output"

        raw_status = match.group(1).strip()
        status_val = raw_status.lower()
        if expect_disabled:
            if status_val in {"started", "ok"}:
                return False, f"Post-check verification failed: device still reports Status: {raw_status}"
            if status_val == "disabled":
                return True, raw_status
        else:
            if status_val == "disabled":
                return False, f"Post-check verification failed: device still reports Status: {raw_status}"
            if status_val in {"started", "ok"}:
                return True, raw_status
        return None, f"unrecognized post-state Status: {raw_status}"

    def _run_pnputil_result(self, action_flag: str, device_id: str, *, expect_disabled: bool) -> EnforcementResult:
        ok_status = EnforcementStatus.BLOCKED_ACTIVE_PORT if expect_disabled else EnforcementStatus.UNBLOCKED_ACTIVE_PORT
        fail_status = EnforcementStatus.BLOCK_FAILED if expect_disabled else EnforcementStatus.UNBLOCK_FAILED
        if not is_valid_windows_usb_device_id(device_id):
            msg = f"Refused: non-USB or protected device ID '{device_id}'"
            logger.warning(msg)
            return EnforcementResult(EnforcementStatus.UNAVAILABLE, msg, str(device_id))
        device_id = device_id.strip()

        verb = "disable" if expect_disabled else "enable"
        if self.dry_run:
            msg = f"[DryRun] dry-run: would execute pnputil {action_flag} {device_id}; device state not changed"
            logger.info(msg)
            return EnforcementResult(EnforcementStatus.UNVERIFIED, msg, device_id)

        cmd = [self._pnputil_executable(), action_flag, device_id]
        logger.info("Executing device %s command: %s", verb, cmd)
        try:
            result = subprocess.run(  # noqa: S603 - list argv (no shell), device_id strictly validated
                cmd,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
        except FileNotFoundError as error:
            return EnforcementResult(EnforcementStatus.UNAVAILABLE, f"pnputil not found: {error}", device_id)
        except PermissionError as error:
            status = EnforcementStatus.BLOCK_REQUIRES_ELEVATION if expect_disabled else EnforcementStatus.UNBLOCK_FAILED
            return EnforcementResult(status, f"Access is denied launching pnputil: {error}", device_id)
        except subprocess.TimeoutExpired:
            verified, detail = self._verify_device_state(device_id, expect_disabled=expect_disabled)
            if verified:
                return EnforcementResult(ok_status, f"pnputil timed out but post-state verified: {detail}", device_id)
            return EnforcementResult(fail_status, f"pnputil {verb} timed out ({detail or 'state unknown'})", device_id)
        except (OSError, subprocess.SubprocessError) as error:
            logger.exception("Failed to %s device %s", verb, device_id)
            return EnforcementResult(fail_status, f"Execution error: {error}", device_id)

        output = ((result.stdout or "") + " " + (result.stderr or "")).strip()
        output_lower = output.lower()
        code = int(result.returncode)

        if code == _ERROR_ACCESS_DENIED or any(tok in output_lower for tok in _ACCESS_DENIED_TOKENS):
            msg = f"pnputil error ({code}): {output} - Administrator privileges are required"
            logger.warning("pnputil %s denied for %s: %s", verb, device_id, output)
            status = EnforcementStatus.BLOCK_REQUIRES_ELEVATION if expect_disabled else EnforcementStatus.UNBLOCK_FAILED
            return EnforcementResult(status, msg, device_id)

        reboot = code in (_ERROR_SUCCESS_REBOOT_REQUIRED, _ERROR_SUCCESS_REBOOT_INITIATED) or any(
            tok in output_lower for tok in _REBOOT_TOKENS
        )
        if reboot:
            msg = f"pnputil {verb} accepted ({code}) but a system restart is required to complete: {output}"
            logger.warning(msg)
            status = EnforcementStatus.BLOCK_REQUIRES_REBOOT if expect_disabled else EnforcementStatus.UNVERIFIED
            return EnforcementResult(status, msg, device_id)

        if code != 0 or any(tok in output_lower for tok in _FAILURE_TOKENS):
            logger.warning("pnputil %s failed (code %d) for %s: %s", verb, code, device_id, output)
            return EnforcementResult(fail_status, f"pnputil error ({code}): {output}", device_id)

        verified, detail = self._verify_device_state(device_id, expect_disabled=expect_disabled)
        if detail == "reboot_required":
            msg = f"pnputil {verb} requires a system restart to complete (cfgmgr32 DN_NEED_RESTART)"
            status = EnforcementStatus.BLOCK_REQUIRES_REBOOT if expect_disabled else EnforcementStatus.UNVERIFIED
            return EnforcementResult(status, msg, device_id)
        if verified is False:
            # Mirrors LinuxSysfsBlocker: command accepted but post-state disagrees -> unverified.
            logger.warning("pnputil %s verification failed for %s: %s", verb, device_id, detail)
            return EnforcementResult(EnforcementStatus.UNVERIFIED, detail or f"pnputil {verb} verification failed", device_id)
        if verified is None:
            msg = f"pnputil {verb} reported success but the resulting state is unverified ({detail}): {output}"
            logger.warning(msg)
            return EnforcementResult(EnforcementStatus.UNVERIFIED, msg, device_id)

        label = "Disabled" if expect_disabled else "Enabled"
        logger.info("Successfully %s device %s: %s [Verified Status: %s]", label.lower(), device_id, output, detail)
        return EnforcementResult(ok_status, f"{label} device: {output} [Verified Status: {detail}]".strip(), device_id)

    def disable_device_result(self, device_id: str) -> EnforcementResult:
        return self._run_pnputil_result("/disable-device", device_id, expect_disabled=True)

    def enable_device_result(self, device_id: str) -> EnforcementResult:
        if not is_valid_windows_usb_device_id(device_id):
            msg = f"Refused: non-USB or protected device ID '{device_id}'"
            logger.warning(msg)
            return EnforcementResult(EnforcementStatus.UNAVAILABLE, msg, str(device_id))
        cleaned = device_id.strip()
        if not self.dry_run:
            probe = self._probe_status(cleaned)
            if probe == "started":
                logger.info("Device %s already reports Started; skipping pnputil /enable-device.", cleaned)
                return EnforcementResult(
                    EnforcementStatus.UNBLOCKED_ACTIVE_PORT,
                    f"Device {cleaned} is already enabled (Started)",
                    cleaned,
                )
            if probe in ("missing", "disconnected"):
                return EnforcementResult(
                    EnforcementStatus.UNBLOCK_FAILED,
                    f"Device {cleaned} is currently disconnected or unavailable ({probe})",
                    cleaned,
                )
        return self._run_pnputil_result("/enable-device", cleaned, expect_disabled=False)

    def _legacy(self, result: EnforcementResult) -> tuple[bool, str]:
        # Same as LinuxSysfsBlocker: legacy callers still see True for dry-run (nothing changed).
        is_dry_run = self.dry_run and result.message.startswith("[DryRun]")
        return result.succeeded or is_dry_run, result.message

    def disable_device(self, device_id: str) -> tuple[bool, str]:
        """Legacy wrapper: True only for verified ``blocked_active_port`` (or dry-run)."""
        return self._legacy(self.disable_device_result(device_id))

    def enable_device(self, device_id: str) -> tuple[bool, str]:
        """Legacy wrapper: True only for verified ``unblocked_active_port`` (or dry-run)."""
        return self._legacy(self.enable_device_result(device_id))


class LinuxSysfsBlocker:
    """De-authorizes and re-authorizes a validated USB device on Linux via sysfs."""

    def __init__(self, sysfs_root: str = "/sys/bus/usb/devices", dry_run: bool = False) -> None:
        self.sysfs_root = sysfs_root
        self.dry_run = dry_run

    def _set_authorized_result(self, device_id: str, value: str) -> Any:
        """Write ``authorized`` and classify the outcome as a ``core.contracts.EnforcementResult``.

        * invalid / non-USB id or missing sysfs node -> ``unavailable``
        * dry-run (nothing written)                 -> ``unverified``
        * permission denied                          -> ``block_requires_elevation`` (unblock: ``unblock_failed``)
        * other OS error                             -> ``block_failed`` / ``unblock_failed``
        * write accepted but read-back differs/fails -> ``unverified``
        * read-back confirms the value               -> ``blocked_active_port`` / ``unblocked_active_port``
        """
        from usb_analyzer.core.contracts import EnforcementResult, EnforcementStatus

        unblock = value == "1"
        failed = EnforcementStatus.UNBLOCK_FAILED if unblock else EnforcementStatus.BLOCK_FAILED

        def _result(status: EnforcementStatus, message: str) -> EnforcementResult:
            return EnforcementResult(status=status, message=message, device_id=device_id)

        port = extract_linux_usb_port(device_id)
        if port is None:
            msg = f"Refused: non-USB or invalid sysfs port ID '{device_id}'"
            logger.warning(msg)
            return _result(EnforcementStatus.UNAVAILABLE, msg)

        if self.dry_run:
            msg = f"[DryRun] Would write {value} to sysfs authorized for port {port} ({device_id})"
            logger.info(msg)
            return _result(EnforcementStatus.UNVERIFIED, msg)

        port_dir = Path(self.sysfs_root) / port
        authorized_path = port_dir / "authorized"
        try:
            node_present = port_dir.exists() and authorized_path.exists()
        except OSError as error:
            return _result(EnforcementStatus.UNAVAILABLE, f"Sysfs path not accessible for {device_id}: {error}")
        if not node_present:
            return _result(
                EnforcementStatus.UNAVAILABLE,
                f"Sysfs path not found for {device_id} (expected {authorized_path})",
            )

        try:
            authorized_path.write_text(f"{value}\n", encoding="utf-8")
        except PermissionError as error:
            logger.warning("Permission denied writing sysfs authorized=%s for %s: %s", value, device_id, error)
            status = EnforcementStatus.UNBLOCK_FAILED if unblock else EnforcementStatus.BLOCK_REQUIRES_ELEVATION
            return _result(
                status,
                f"Sysfs write error: permission denied writing {authorized_path} "
                f"(requires root or udev group write access): {error}",
            )
        except FileNotFoundError as error:  # device unplugged between check and write
            return _result(EnforcementStatus.UNAVAILABLE, f"Sysfs write error: device node vanished: {error}")
        except OSError as error:
            logger.exception("Failed to set sysfs authorized=%s for %s", value, device_id)
            return _result(failed, f"Sysfs write error: {error}")

        try:
            observed = authorized_path.read_text(encoding="utf-8", errors="replace").strip()
        except OSError as error:
            return _result(
                EnforcementStatus.UNVERIFIED,
                f"Sysfs verification failed at {authorized_path}: wrote '{value}' but read-back failed: {error}",
            )
        if observed != value:
            return _result(
                EnforcementStatus.UNVERIFIED,
                f"Sysfs verification failed at {authorized_path}: expected '{value}', observed '{observed}'",
            )
        action_word = "De-authorized" if value == "0" else "Authorized"
        logger.info("%s Linux USB device at %s", action_word, authorized_path)
        status = EnforcementStatus.UNBLOCKED_ACTIVE_PORT if unblock else EnforcementStatus.BLOCKED_ACTIVE_PORT
        return _result(status, f"Written {value} to {authorized_path}")

    def _set_authorized(self, device_id: str, value: str) -> tuple[bool, str]:
        """Legacy ``(bool, message)`` form; dry-run keeps reporting True as before."""
        result = self._set_authorized_result(device_id, value)
        is_dry_run = self.dry_run and result.message.startswith("[DryRun]")
        return result.succeeded or is_dry_run, result.message

    def disable_device_result(self, device_id: str) -> Any:
        return self._set_authorized_result(device_id, "0")

    def enable_device_result(self, device_id: str) -> Any:
        return self._set_authorized_result(device_id, "1")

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

    def disable_device_result(self, device_id: str) -> EnforcementResult:
        ok, msg = self.disable_device(device_id)
        return enforcement_result_from_legacy(ok, msg, device_id=str(device_id))

    def enable_device_result(self, device_id: str) -> EnforcementResult:
        ok, msg = self.enable_device(device_id)
        return enforcement_result_from_legacy(ok, msg, device_id=str(device_id), unblock=True)


def disable_device_with_result(blocker: Any, device_id: str) -> EnforcementResult:
    """Prefer a blocker's ``disable_device_result``; classify legacy ``(bool, str)`` otherwise."""
    method = getattr(blocker, "disable_device_result", None)
    if callable(method):
        result = method(device_id)
        if isinstance(result, EnforcementResult):
            return result
    ok, msg = blocker.disable_device(device_id)
    return enforcement_result_from_legacy(ok, msg, device_id=str(device_id))


def enable_device_with_result(blocker: Any, device_id: str) -> EnforcementResult:
    """Prefer a blocker's ``enable_device_result``; classify legacy ``(bool, str)`` otherwise."""
    method = getattr(blocker, "enable_device_result", None)
    if callable(method):
        result = method(device_id)
        if isinstance(result, EnforcementResult):
            return result
    ok, msg = blocker.enable_device(device_id)
    return enforcement_result_from_legacy(ok, msg, device_id=str(device_id), unblock=True)


def get_platform_blocker(dry_run: bool = False) -> DeviceBlocker:
    """Return appropriate OS blocker for current platform."""
    if os.name == "nt":
        return WindowsPnpUtilBlocker(dry_run=dry_run)
    return LinuxSysfsBlocker(dry_run=dry_run)
