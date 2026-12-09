import ctypes
import errno
import hashlib
import importlib
import logging
import os
import re
import secrets
import sys
import threading
import time
from collections import deque
from collections.abc import Callable
from contextlib import suppress
from ctypes import wintypes
from dataclasses import dataclass
from typing import Any, Protocol

from usb_analyzer.core.events import DeviceEvent, EventSeverity
from usb_analyzer.core.win32_ctypes import get_last_win32_error, load_windll
from usb_analyzer.hid_detector.tracker import InjectionAlert, KeystrokeDynamicsTracker
from usb_analyzer.policy.enforcement import is_enforceable_usb_device_id
from usb_analyzer.policy.engine import PolicyEngine, action_taken_for_status

logger = logging.getLogger(__name__)

_VID_RE = re.compile(r"VID_([0-9A-F]{4})", re.IGNORECASE)
_PID_RE = re.compile(r"PID_([0-9A-F]{4})", re.IGNORECASE)


class HidEventSink(Protocol):
    def add(self, event: DeviceEvent) -> DeviceEvent:
        """Publish a device security event."""


@dataclass(frozen=True)
class HidKeystrokeEvent:
    """Timing-only HID keystroke event (never carries plaintext characters)."""

    timestamp: float
    key_token: str
    device_path: str | None = None
    device_id: str | None = None
    vendor_id: str | None = None
    product_id: str | None = None
    device_name: str | None = None
    attribution_method: str = "unattributed"
    is_auto_repeat: bool = False


class HidCaptureBackend(Protocol):
    name: str
    per_device_attribution: bool

    def start(self, on_event: Callable[[HidKeystrokeEvent], None]) -> bool:
        """Start capturing HID timing events."""

    def stop(self) -> None:
        """Stop capturing HID timing events and release OS handles."""

    def get_status(self) -> dict[str, Any]:
        """Return truthful backend status metadata."""


def parse_raw_input_device_path(raw_path: str) -> dict[str, str | None]:
    """Parse a Windows Raw Input RIDI_DEVICENAME path into normalized PnP metadata."""
    cleaned = raw_path.strip()
    if cleaned.startswith(("\\\\?\\", "\\??\\")):
        cleaned = cleaned[4:]
    if "#" in cleaned:
        parts = cleaned.split("#")
        # Strip trailing interface class GUID segment like {884b96c3-...}
        if parts and parts[-1].startswith("{") and parts[-1].endswith("}"):
            parts = parts[:-1]
        pnp_id = "\\".join(parts)
    else:
        pnp_id = cleaned

    vid_match = _VID_RE.search(pnp_id)
    pid_match = _PID_RE.search(pnp_id)
    vid = vid_match.group(1).upper() if vid_match else None
    pid = pid_match.group(1).upper() if pid_match else None
    pnp_parts = pnp_id.split("\\")
    instance_id = pnp_parts[2] if len(pnp_parts) >= 3 else None

    return {
        "pnp_id": pnp_id or None,
        "vendor_id": vid,
        "product_id": pid,
        "instance_id": instance_id,
    }


def _default_linux_input_resolver(path: str) -> str | None:
    """Map ``/dev/input/eventN`` to the inventory device id via A4's sysfs-ancestry helper.

    The evdev ``phys`` string cannot be used: it omits the USB bus number (``1.2`` vs
    the inventory's ``1-1.2``), breaks on controller names containing '-', and the HID
    ``uniq`` differs from the USB ``serial`` the inventory uses. Imported lazily because
    ``device_monitor.linux`` imports this module.
    """
    from usb_analyzer.device_monitor.linux import resolve_input_event_usb_device_id

    return resolve_input_event_usb_device_id(path)


class NullHidBackend:
    """Fallback backend when OS-native HID timing hooks are unavailable."""

    name = "null"
    per_device_attribution = False

    def __init__(self, reason: str = "No native HID capture backend available on this platform") -> None:
        self._reason = reason

    def start(self, on_event: Callable[[HidKeystrokeEvent], None]) -> bool:
        del on_event
        return False

    def stop(self) -> None:
        return None

    def get_status(self) -> dict[str, Any]:
        return {
            "status": "UNAVAILABLE",
            "per_device_attribution": False,
            "backend": self.name,
            "detail": self._reason,
        }


def _configure_basic_user32_signatures(user32: Any, kernel32: Any | None = None) -> None:
    """Apply explicit 64-bit safe argtypes/restype signatures for Win32 message control."""
    user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    user32.PostMessageW.restype = wintypes.BOOL
    user32.PostQuitMessage.argtypes = [ctypes.c_int]
    user32.PostQuitMessage.restype = None
    user32.TranslateMessage.argtypes = [ctypes.POINTER(wintypes.MSG)]
    user32.TranslateMessage.restype = wintypes.BOOL
    user32.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
    user32.DispatchMessageW.restype = ctypes.c_ssize_t
    if kernel32 is not None:
        kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
        kernel32.GetModuleHandleW.restype = wintypes.HMODULE


def _current_windows_session_id() -> int | None:
    """Return current Windows Session ID, or None if unavailable."""
    if os.name != "nt":
        return None
    try:
        kernel32 = load_windll("kernel32")
        kernel32.ProcessIdToSessionId.argtypes = [wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        kernel32.ProcessIdToSessionId.restype = wintypes.BOOL
        sid = wintypes.DWORD(0)
        if kernel32.ProcessIdToSessionId(os.getpid(), ctypes.byref(sid)):
            return int(sid.value)
    except OSError:
        return None
    return None


class WindowsRawInputBackend:
    """Windows Raw Input (WM_INPUT) keyboard timing backend via ctypes/user32.

    Registers RIDEV_INPUTSINK on a dedicated message-only window so every key-down
    event carries its hardware hDevice handle via GetRawInputDeviceInfoW(RIDI_DEVICENAME).
    Never stores, translates, or logs typed characters.
    """

    name = "windows_raw_input"
    per_device_attribution = True

    def __init__(
        self,
        *,
        cache_ttl_seconds: float = 5.0,
        max_cache_entries: int = 256,
    ) -> None:
        self._salt = secrets.token_bytes(16)
        self._thread: threading.Thread | None = None
        self._hwnd: Any = None
        self._wndproc_ref: Any = None
        self._device_cache: dict[int, dict[str, str | None]] = {}
        self._device_cache_ts: dict[int, float] = {}
        self._cache_ttl_seconds = max(1.0, float(cache_ttl_seconds))
        self._max_cache_entries = max(16, int(max_cache_entries))
        self._on_event: Callable[[HidKeystrokeEvent], None] | None = None
        self._ready = threading.Event()
        self._status = "INACTIVE"
        self._detail = "Windows Raw Input listener not started"
        self._last_error: str | None = None
        self._stopping = False
        self._lock = threading.Lock()

    def _hash_scancode(self, make_code: int, vkey: int, flags: int) -> str:
        raw = f"{make_code}:{vkey}:{flags & 0x06}".encode("ascii")
        return hashlib.blake2b(self._salt + raw, digest_size=8).hexdigest()

    def start(self, on_event: Callable[[HidKeystrokeEvent], None]) -> bool:
        if os.name != "nt":
            self._status = "UNAVAILABLE"
            self._detail = "Windows Raw Input is only supported on Windows"
            return False

        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return self._status in ("ACTIVE", "DEGRADED")

            self._on_event = on_event
            self._ready.clear()
            self._stopping = False
            self._last_error = None
            self._hwnd = None
            self._status = "INACTIVE"
            self._detail = "Starting Windows Raw Input message pump"

            self._thread = threading.Thread(
                target=self._run_message_loop,
                name="usb-analyzer-raw-input",
                daemon=True,
            )
            self._thread.start()

        self._ready.wait(timeout=3.0)
        return self._status in ("ACTIVE", "DEGRADED")

    def invalidate_device_cache(self) -> None:
        """Clear cached hDevice -> PNP path entries (e.g., on USB attach/detach to avoid handle reuse)."""
        with self._lock:
            self._device_cache.clear()
            self._device_cache_ts.clear()

    def stop(self) -> None:
        with self._lock:
            self._stopping = True
            hwnd = self._hwnd
            thread = self._thread
        if hwnd and os.name == "nt":
            try:
                user32 = load_windll("user32")
                _configure_basic_user32_signatures(user32)
                user32.PostMessageW(hwnd, 0x0010, 0, 0)  # WM_CLOSE
            except OSError as exc:
                logger.debug("Error posting WM_CLOSE to Raw Input window: %s", exc)
        if thread is not None and thread.is_alive():
            thread.join(timeout=2.0)
        with self._lock:
            self._thread = None
            self._hwnd = None
            self._wndproc_ref = None
            self._on_event = None
            self._device_cache.clear()
            self._device_cache_ts.clear()
            if self._status in ("ACTIVE", "DEGRADED"):
                self._status = "INACTIVE"
                self._detail = "Windows Raw Input listener stopped"

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            thread = self._thread
            if self._status in ("ACTIVE", "DEGRADED") and (thread is None or not thread.is_alive()) and not self._stopping:
                self._status = "ERROR"
                self._detail = "Windows Raw Input message pump is no longer running"
                self._last_error = self._last_error or self._detail
            return {
                "status": self._status,
                "per_device_attribution": self._status == "ACTIVE",
                "backend": self.name,
                "detail": self._detail,
                "last_error": self._last_error,
            }

    def _fail(self, detail: str) -> None:
        self._status = "UNAVAILABLE"
        self._detail = detail
        self._last_error = detail
        self._ready.set()

    def _run_message_loop(self) -> None:
        windll_factory = getattr(ctypes, "WinDLL", None)
        win_func_factory = getattr(ctypes, "WINFUNCTYPE", None)
        if windll_factory is None or win_func_factory is None:
            self._fail("ctypes WinDLL/WINFUNCTYPE unavailable")
            return

        user32 = windll_factory("user32", use_last_error=True)
        kernel32 = windll_factory("kernel32", use_last_error=True)

        lresult_type = ctypes.c_ssize_t
        wndproc_type = win_func_factory(
            lresult_type,
            wintypes.HWND,
            wintypes.UINT,
            wintypes.WPARAM,
            wintypes.LPARAM,
        )

        class WNDCLASSEXW(ctypes.Structure):
            _fields_ = [
                ("cbSize", wintypes.UINT),
                ("style", wintypes.UINT),
                ("lpfnWndProc", wndproc_type),
                ("cbClsExtra", ctypes.c_int),
                ("cbWndExtra", ctypes.c_int),
                ("hInstance", wintypes.HINSTANCE),
                ("hIcon", wintypes.HANDLE),
                ("hCursor", wintypes.HANDLE),
                ("hbrBackground", wintypes.HANDLE),
                ("lpszMenuName", wintypes.LPCWSTR),
                ("lpszClassName", wintypes.LPCWSTR),
                ("hIconSm", wintypes.HANDLE),
            ]

        class RAWINPUTDEVICE(ctypes.Structure):
            _fields_ = [
                ("usUsagePage", wintypes.USHORT),
                ("usUsage", wintypes.USHORT),
                ("dwFlags", wintypes.DWORD),
                ("hwndTarget", wintypes.HWND),
            ]

        class RAWINPUTHEADER(ctypes.Structure):
            _fields_ = [
                ("dwType", wintypes.DWORD),
                ("dwSize", wintypes.DWORD),
                ("hDevice", wintypes.HANDLE),
                ("wParam", wintypes.WPARAM),
            ]

        class RAWKEYBOARD(ctypes.Structure):
            _fields_ = [
                ("MakeCode", wintypes.USHORT),
                ("Flags", wintypes.USHORT),
                ("Reserved", wintypes.USHORT),
                ("VKey", wintypes.USHORT),
                ("Message", wintypes.UINT),
                ("ExtraInformation", wintypes.ULONG),
            ]

        class RAWMOUSE_PAD(ctypes.Structure):
            _fields_ = [
                ("usFlags", wintypes.USHORT),
                ("ulButtons", wintypes.ULONG),
                ("ulRawButtons", wintypes.ULONG),
                ("lLastX", ctypes.c_long),
                ("lLastY", ctypes.c_long),
                ("ulExtraInformation", wintypes.ULONG),
            ]

        class _RAWINPUT_DATA(ctypes.Union):
            _fields_ = [
                ("mouse", RAWMOUSE_PAD),
                ("keyboard", RAWKEYBOARD),
            ]

        class RAWINPUT(ctypes.Structure):
            _fields_ = [
                ("header", RAWINPUTHEADER),
                ("data", _RAWINPUT_DATA),
            ]

        _configure_basic_user32_signatures(user32, kernel32)
        user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
        user32.DefWindowProcW.restype = lresult_type
        user32.RegisterClassExW.argtypes = [ctypes.POINTER(WNDCLASSEXW)]
        user32.RegisterClassExW.restype = wintypes.ATOM
        user32.CreateWindowExW.argtypes = [
            wintypes.DWORD,
            wintypes.LPCWSTR,
            wintypes.LPCWSTR,
            wintypes.DWORD,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            wintypes.HWND,
            wintypes.HMENU,
            wintypes.HINSTANCE,
            wintypes.LPVOID,
        ]
        user32.CreateWindowExW.restype = wintypes.HWND
        user32.DestroyWindow.argtypes = [wintypes.HWND]
        user32.DestroyWindow.restype = wintypes.BOOL
        user32.UnregisterClassW.argtypes = [wintypes.LPCWSTR, wintypes.HINSTANCE]
        user32.UnregisterClassW.restype = wintypes.BOOL
        user32.RegisterRawInputDevices.argtypes = [
            ctypes.POINTER(RAWINPUTDEVICE),
            wintypes.UINT,
            wintypes.UINT,
        ]
        user32.RegisterRawInputDevices.restype = wintypes.BOOL
        user32.GetRawInputData.argtypes = [
            wintypes.HANDLE,
            wintypes.UINT,
            wintypes.LPVOID,
            ctypes.POINTER(wintypes.UINT),
            wintypes.UINT,
        ]
        user32.GetRawInputData.restype = wintypes.UINT
        user32.GetRawInputDeviceInfoW.argtypes = [
            wintypes.HANDLE,
            wintypes.UINT,
            wintypes.LPVOID,
            ctypes.POINTER(wintypes.UINT),
        ]
        user32.GetRawInputDeviceInfoW.restype = wintypes.UINT
        user32.GetMessageW.argtypes = [
            ctypes.POINTER(wintypes.MSG),
            wintypes.HWND,
            wintypes.UINT,
            wintypes.UINT,
        ]
        user32.GetMessageW.restype = wintypes.BOOL

        wm_destroy = 0x0002
        wm_close = 0x0010
        wm_input = 0x00FF
        hwnd_message = wintypes.HWND(-3)
        ridev_inputsink = 0x00000100
        ridev_remove = 0x00000001
        rid_input = 0x10000003
        ridi_devicename = 0x20000007
        rim_typekeyboard = 1
        ri_key_break = 0x0001

        def _evict_device_cache_locked(now: float) -> None:
            expired = [h for h, ts in self._device_cache_ts.items() if (now - ts) > self._cache_ttl_seconds]
            for h in expired:
                self._device_cache.pop(h, None)
                self._device_cache_ts.pop(h, None)
            while len(self._device_cache) >= self._max_cache_entries and self._device_cache_ts:
                oldest = min(self._device_cache_ts, key=self._device_cache_ts.__getitem__)
                self._device_cache.pop(oldest, None)
                self._device_cache_ts.pop(oldest, None)

        def resolve_device(hdevice: Any) -> dict[str, str | None]:
            handle_int = int(hdevice or 0)
            if handle_int == 0:
                return {"pnp_id": None, "vendor_id": None, "product_id": None, "instance_id": None}
            now = time.monotonic()
            with self._lock:
                cached = self._device_cache.get(handle_int)
                cached_at = self._device_cache_ts.get(handle_int, 0.0)
                if cached is not None and (now - cached_at) <= self._cache_ttl_seconds:
                    self._device_cache_ts[handle_int] = now
                    return cached
                self._device_cache.pop(handle_int, None)
                self._device_cache_ts.pop(handle_int, None)

            cch = wintypes.UINT(0)
            user32.GetRawInputDeviceInfoW(hdevice, ridi_devicename, None, ctypes.byref(cch))
            if cch.value == 0:
                return {"pnp_id": None, "vendor_id": None, "product_id": None, "instance_id": None}
            buf = ctypes.create_unicode_buffer(cch.value)
            written = user32.GetRawInputDeviceInfoW(hdevice, ridi_devicename, buf, ctypes.byref(cch))
            if written == 0xFFFFFFFF:
                return {"pnp_id": None, "vendor_id": None, "product_id": None, "instance_id": None}
            parsed = parse_raw_input_device_path(buf.value)
            with self._lock:
                _evict_device_cache_locked(now)
                self._device_cache[handle_int] = parsed
                self._device_cache_ts[handle_int] = now
            return parsed

        def wndproc(hwnd: Any, msg: int, wparam: Any, lparam: Any) -> int:
            if msg == wm_input:
                size = wintypes.UINT(0)
                user32.GetRawInputData(
                    wintypes.HANDLE(lparam),
                    rid_input,
                    None,
                    ctypes.byref(size),
                    ctypes.sizeof(RAWINPUTHEADER),
                )
                if size.value > 0:
                    buf = (ctypes.c_ubyte * max(size.value, ctypes.sizeof(RAWINPUT)))()
                    read_bytes = user32.GetRawInputData(
                        wintypes.HANDLE(lparam),
                        rid_input,
                        buf,
                        ctypes.byref(size),
                        ctypes.sizeof(RAWINPUTHEADER),
                    )
                    if read_bytes != 0xFFFFFFFF and read_bytes >= ctypes.sizeof(RAWINPUTHEADER):
                        raw = ctypes.cast(buf, ctypes.POINTER(RAWINPUT)).contents
                        if raw.header.dwType == rim_typekeyboard:
                            kbd = raw.data.keyboard
                            # Key-down Make events only
                            if (kbd.Flags & ri_key_break) == 0 and self._on_event is not None:
                                dev_info = resolve_device(raw.header.hDevice)
                                hdev_int = int(raw.header.hDevice or 0)
                                method = (
                                    "windows_raw_input_hdevice"
                                    if hdev_int != 0 and dev_info.get("pnp_id")
                                    else "software_or_unattributed"
                                )
                                ev = HidKeystrokeEvent(
                                    timestamp=time.monotonic(),
                                    key_token=self._hash_scancode(kbd.MakeCode, kbd.VKey, kbd.Flags),
                                    device_path=dev_info.get("pnp_id"),
                                    vendor_id=dev_info.get("vendor_id"),
                                    product_id=dev_info.get("product_id"),
                                    attribution_method=method,
                                )
                                try:
                                    self._on_event(ev)
                                except (RuntimeError, ValueError, TypeError, OSError, LookupError) as exc:
                                    self._last_error = f"Dispatch error: {type(exc).__name__}: {exc}"
                                    logger.exception("Error dispatching Raw Input keystroke timing event")
                return 0
            if msg == wm_close:
                user32.DestroyWindow(hwnd)
                return 0
            if msg == wm_destroy:
                user32.PostQuitMessage(0)
                return 0
            return int(user32.DefWindowProcW(hwnd, msg, wparam, lparam))

        hinst = kernel32.GetModuleHandleW(None)
        cls_name = f"UsbAnalyzerRawInput_{threading.get_ident()}_{id(self)}"
        proc_ref = wndproc_type(wndproc)
        self._wndproc_ref = proc_ref

        wc = WNDCLASSEXW(
            cbSize=ctypes.sizeof(WNDCLASSEXW),
            lpfnWndProc=proc_ref,
            hInstance=hinst,
            lpszClassName=cls_name,
        )
        atom = user32.RegisterClassExW(ctypes.byref(wc))
        if not atom:
            err = get_last_win32_error()
            self._fail(f"RegisterClassExW failed (WinError {err})")
            return

        hwnd = user32.CreateWindowExW(
            0,
            cls_name,
            cls_name,
            0,
            0,
            0,
            0,
            0,
            hwnd_message,
            None,
            hinst,
            None,
        )
        if not hwnd:
            err = get_last_win32_error()
            user32.UnregisterClassW(cls_name, hinst)
            self._fail(f"CreateWindowExW failed (WinError {err})")
            return

        rid = RAWINPUTDEVICE(
            usUsagePage=0x01,
            usUsage=0x06,
            dwFlags=ridev_inputsink,
            hwndTarget=hwnd,
        )
        if not user32.RegisterRawInputDevices(ctypes.byref(rid), 1, ctypes.sizeof(RAWINPUTDEVICE)):
            err = get_last_win32_error()
            user32.DestroyWindow(hwnd)
            user32.UnregisterClassW(cls_name, hinst)
            self._fail(f"RegisterRawInputDevices failed (WinError {err})")
            return

        self._hwnd = hwnd
        session_id = _current_windows_session_id()
        if session_id == 0:
            self._status = "DEGRADED"
            self._detail = (
                "DEGRADED in Windows Session 0 service context: Raw Input cannot observe interactive "
                "desktop keystrokes; run the monitor in interactive user scheduled-task mode for full HID visibility"
            )
        else:
            self._status = "ACTIVE"
            self._detail = "Windows Raw Input WM_INPUT keyboard sink active (timing-only, no keylogging)"
        self._ready.set()

        msg = wintypes.MSG()
        try:
            while True:
                got = user32.GetMessageW(ctypes.byref(msg), None, 0, 0)
                if got == 0:
                    break  # WM_QUIT (normal shutdown)
                if got < 0:
                    err = get_last_win32_error()
                    self._status = "ERROR"
                    self._detail = f"GetMessageW failed (WinError {err}); Raw Input monitoring stopped"
                    self._last_error = self._detail
                    break
                user32.TranslateMessage(ctypes.byref(msg))
                user32.DispatchMessageW(ctypes.byref(msg))
            if not self._stopping and self._status in ("ACTIVE", "DEGRADED"):
                self._status = "ERROR"
                self._detail = "Windows Raw Input message pump exited unexpectedly"
                self._last_error = self._detail
        finally:
            with self._lock:
                self._device_cache.clear()
                self._device_cache_ts.clear()
                self._hwnd = None
            with suppress(OSError):
                user32.DestroyWindow(hwnd)
            rid_remove = RAWINPUTDEVICE(
                usUsagePage=0x01,
                usUsage=0x06,
                dwFlags=ridev_remove,
                hwndTarget=None,
            )
            user32.RegisterRawInputDevices(ctypes.byref(rid_remove), 1, ctypes.sizeof(RAWINPUTDEVICE))
            user32.UnregisterClassW(cls_name, hinst)


class LinuxEvdevBackend:
    """Linux evdev (/dev/input/event*) non-logging keyboard timing backend with hot-plug support."""

    name = "linux_evdev"
    per_device_attribution = True

    def __init__(
        self,
        *,
        evdev_module: Any | None = None,
        select_module: Any | None = None,
        pyudev_module: Any | None = None,
        hotplug_rescan_seconds: float = 0.5,
        device_id_resolver: Callable[[str], str | None] | None = None,
    ) -> None:
        self._device_id_resolver = device_id_resolver or _default_linux_input_resolver
        # path -> inventory device id (or None for non-USB input); resolved once per node.
        self._device_id_cache: dict[str, str | None] = {}
        self._evdev_module = evdev_module
        self._select_module = select_module
        self._pyudev_module = pyudev_module
        self._hotplug_rescan_seconds = max(0.05, float(hotplug_rescan_seconds))
        self._salt = secrets.token_bytes(16)
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._devices: list[Any] = []
        self._devices_lock = threading.Lock()
        self._wake_r: int | None = None
        self._wake_w: int | None = None
        self._wake_written = False
        self._wake_lock = threading.Lock()
        self._on_event: Callable[[HidKeystrokeEvent], None] | None = None
        self._status = "INACTIVE"
        self._detail = "Linux evdev listener not started"
        self._last_error: str | None = None
        self._permission_denied = 0

    def _hash_code(self, code: int) -> str:
        return hashlib.blake2b(self._salt + str(code).encode("ascii"), digest_size=8).hexdigest()

    def _load_evdev(self) -> Any:
        if self._evdev_module is not None:
            return self._evdev_module
        return importlib.import_module("evdev")

    def _load_select(self) -> Any:
        if self._select_module is not None:
            return self._select_module
        import select
        return select

    def _scan_new_keyboards(
        self,
        evdev_mod: Any,
        known_paths: set[str],
    ) -> tuple[list[Any], int]:
        """Discover and open any newly attached accessible keyboard evdev nodes."""
        ecodes = evdev_mod.ecodes
        paths = list(evdev_mod.list_devices())
        newly_opened: list[Any] = []
        permission_denied = 0

        for path in paths:
            if path in known_paths:
                continue
            try:
                dev = evdev_mod.InputDevice(path)
                caps = dev.capabilities(verbose=False)
                key_codes = set(caps.get(ecodes.EV_KEY, ()))
                if ecodes.KEY_A in key_codes and ecodes.KEY_ENTER in key_codes:
                    newly_opened.append(dev)
                else:
                    close_fn = getattr(dev, "close", None)
                    if callable(close_fn):
                        close_fn()
            except PermissionError:
                permission_denied += 1
            except OSError as exc:
                logger.debug("Skipping evdev input %s: %s", path, exc)
        return newly_opened, permission_denied

    def _resolve_device_id(self, path: str) -> str | None:
        if path in self._device_id_cache:
            return self._device_id_cache[path]
        try:
            resolved = self._device_id_resolver(path)
        except (OSError, ValueError, ImportError) as exc:
            logger.debug("Could not resolve USB parent of %s: %s", path, exc)
            resolved = None
        if len(self._device_id_cache) >= 256:
            self._device_id_cache.clear()
        self._device_id_cache[path] = resolved
        return resolved

    def _emit_evdev_event(self, ev: Any, dev: Any, ecodes: Any) -> None:
        cb = self._on_event
        if ev.type != ecodes.EV_KEY or ev.value not in (1, 2) or cb is None:
            return
        info = getattr(dev, "info", None)
        vid = f"{int(info.vendor):04X}" if info and getattr(info, "vendor", 0) else None
        pid = f"{int(info.product):04X}" if info and getattr(info, "product", 0) else None
        dev_path = getattr(dev, "path", None)
        dev_id = self._resolve_device_id(str(dev_path)) if dev_path else None
        try:
            cb(
                HidKeystrokeEvent(
                    timestamp=time.monotonic(),
                    key_token=self._hash_code(int(ev.code)),
                    device_path=getattr(dev, "path", None),
                    device_id=dev_id,
                    vendor_id=vid,
                    product_id=pid,
                    device_name=getattr(dev, "name", None),
                    attribution_method="linux_evdev",
                    is_auto_repeat=(ev.value == 2),
                )
            )
        except (RuntimeError, ValueError, TypeError, OSError, LookupError) as exc:
            self._last_error = f"Dispatch error: {type(exc).__name__}: {exc}"
            logger.exception("Error dispatching Linux evdev keystroke timing event")

    def start(self, on_event: Callable[[HidKeystrokeEvent], None]) -> bool:
        self._last_error = None
        if not sys.platform.startswith("linux") and self._evdev_module is None:
            self._status = "UNAVAILABLE"
            self._detail = "Linux evdev backend is only supported on Linux"
            return False

        try:
            evdev_mod = self._load_evdev()
        except ImportError:
            self._status = "UNAVAILABLE"
            self._detail = "python-evdev package is not installed"
            self._last_error = self._detail
            return False

        try:
            keyboards, permission_denied = self._scan_new_keyboards(evdev_mod, set())
        except OSError as exc:
            self._status = "UNAVAILABLE"
            self._detail = f"Failed to enumerate /dev/input/event*: {exc}"
            return False

        # Permission model: reading /dev/input/event* needs membership of the 'input'
        # group (or an equivalent udev ACL). Root is NOT required and is never assumed;
        # missing access is reported, not escalated.
        self._permission_denied = permission_denied
        if not keyboards and permission_denied > 0:
            self._status = "UNAVAILABLE"
            self._detail = (
                "Permission denied accessing /dev/input/event*; "
                "add the service user to the 'input' group (root is not required) or grant CAP_DAC_READ_SEARCH"
            )
            self._last_error = self._detail
            return False

        with self._devices_lock:
            self._devices = keyboards
        self._on_event = on_event
        self._stop_event.clear()
        self._open_wake_pipe()
        self._update_runtime_status(len(keyboards), permission_denied)
        self._thread = threading.Thread(
            target=self._read_loop,
            args=(evdev_mod,),
            name="usb-analyzer-evdev",
            daemon=True,
        )
        self._thread.start()
        return True

    def _open_wake_pipe(self) -> None:
        with self._wake_lock:
            if self._wake_r is not None or self._wake_w is not None:
                return
            try:
                r_fd, w_fd = os.pipe()
            except OSError:
                return
            set_blocking = getattr(os, "set_blocking", None)
            if callable(set_blocking):
                for fd in (r_fd, w_fd):
                    with suppress(OSError):
                        set_blocking(fd, False)
            self._wake_r = r_fd
            self._wake_w = w_fd
            self._wake_written = False

    def _signal_wake_pipe(self) -> None:
        with self._wake_lock:
            w_fd = self._wake_w
            if w_fd is None:
                return
            with suppress(OSError):
                os.write(w_fd, b"\x01")
                self._wake_written = True

    def _close_wake_pipe(self) -> None:
        with self._wake_lock:
            r_fd, w_fd = self._wake_r, self._wake_w
            self._wake_r = None
            self._wake_w = None
            self._wake_written = False
        for fd in (r_fd, w_fd):
            if fd is not None:
                with suppress(OSError):
                    os.close(fd)

    def _open_udev_monitor(self) -> tuple[Any | None, int | None]:
        if self._evdev_module is not None and self._pyudev_module is None:
            return None, None
        try:
            pyudev = self._pyudev_module if self._pyudev_module is not None else importlib.import_module("pyudev")
            ctx = pyudev.Context()
            mon = pyudev.Monitor.from_netlink(ctx)
            mon.filter_by(subsystem="input")
            mon.start()
            fd = int(mon.fileno())
            return mon, fd
        except (ImportError, OSError, RuntimeError, ValueError, AttributeError, TypeError) as exc:
            logger.debug("pyudev input monitor unavailable (%s); falling back to bounded rescan", exc)
            return None, None

    def _update_runtime_status(self, active_count: int, permission_denied: int) -> None:
        if self._stop_event.is_set() or self._status == "ERROR":
            return
        self._permission_denied = permission_denied
        if permission_denied > 0:
            self._status = "DEGRADED"
            if active_count:
                self._detail = (
                    f"Linux evdev degraded on {active_count} keyboard device(s); "
                    f"{permission_denied} input node(s) not readable (add the service user to the 'input' group)"
                )
            else:
                self._detail = (
                    f"Linux evdev degraded (watching for keyboards); "
                    f"{permission_denied} input node(s) not readable (add the service user to the 'input' group)"
                )
            self._last_error = f"Permission denied accessing {permission_denied} /dev/input/event* node(s)"
        else:
            self._status = "ACTIVE"
            if active_count:
                self._detail = f"Linux evdev active on {active_count} keyboard device(s) (hot-plug timing-only)"
            else:
                self._detail = "Linux evdev active (watching for hot-plugged USB keyboards)"
            self._last_error = None

    @staticmethod
    def _fd_is_dead(select_mod: Any, fd: int) -> bool:
        if fd < 0:
            return True
        try:
            select_mod.select([fd], [], [], 0)
            return False
        except (OSError, ValueError):
            return True

    def _drop_dead_device(
        self,
        fd: int,
        dev: Any,
        fd_map: dict[int, Any],
        known_paths: set[str],
    ) -> None:
        fd_map.pop(fd, None)
        dev_path = getattr(dev, "path", None)
        if dev_path:
            known_paths.discard(str(dev_path))
            self._device_id_cache.pop(str(dev_path), None)
        with self._devices_lock:
            if dev in self._devices:
                self._devices.remove(dev)
        close_fn = getattr(dev, "close", None)
        if callable(close_fn):
            with suppress(OSError, ValueError):
                close_fn()

    def _read_loop(self, evdev_mod: Any) -> None:
        udev_mon: Any = None
        try:
            select_mod = self._load_select()
            ecodes = evdev_mod.ecodes
            with self._devices_lock:
                fd_map: dict[int, Any] = {dev.fd: dev for dev in self._devices}
            known_paths: set[str] = {
                str(getattr(dev, "path", "")) for dev in fd_map.values() if getattr(dev, "path", None)
            }
            udev_mon, udev_fd = self._open_udev_monitor()
            trigger_hotplug_scan = False
            next_hotplug_scan = time.monotonic() + self._hotplug_rescan_seconds
            while not self._stop_event.is_set():
                now = time.monotonic()
                do_scan = trigger_hotplug_scan or (udev_fd is None and now >= next_hotplug_scan)
                if do_scan:
                    trigger_hotplug_scan = False
                    if udev_fd is None:
                        next_hotplug_scan = now + self._hotplug_rescan_seconds
                    try:
                        new_devs, perm_denied = self._scan_new_keyboards(evdev_mod, known_paths)
                        if new_devs:
                            with self._devices_lock:
                                for dev in new_devs:
                                    self._devices.append(dev)
                                    fd_map[dev.fd] = dev
                                    if getattr(dev, "path", None):
                                        known_paths.add(str(dev.path))
                        self._update_runtime_status(len(fd_map), perm_denied)
                    except OSError as exc:
                        logger.debug("evdev hot-plug rescan skipped: %s", exc)

                wake_r = self._wake_r
                can_select_wake = wake_r is not None and (self._select_module is not None or os.name != "nt")
                select_fds = list(fd_map.keys())
                if udev_fd is not None:
                    select_fds.append(udev_fd)
                if can_select_wake and wake_r is not None:
                    select_fds.append(wake_r)

                if not fd_map and udev_fd is None and not (can_select_wake and self._select_module is None):
                    self._stop_event.wait(min(0.2, self._hotplug_rescan_seconds))
                    continue

                if not select_fds:
                    self._stop_event.wait(min(0.2, self._hotplug_rescan_seconds))
                    continue

                if udev_fd is not None and can_select_wake:
                    select_timeout: float | None = None
                elif udev_fd is not None:
                    select_timeout = min(0.5, self._hotplug_rescan_seconds)
                else:
                    select_timeout = max(0.01, min(0.25, next_hotplug_scan - time.monotonic()))

                try:
                    readable, _, _ = select_mod.select(select_fds, [], [], select_timeout)
                except (OSError, ValueError) as exc:
                    if isinstance(exc, OSError) and getattr(exc, "errno", None) == errno.EINTR:
                        continue
                    logger.debug("evdev select interrupted (%s); probing FDs individually", exc)
                    for fd, dev in list(fd_map.items()):
                        dev_fd = getattr(dev, "fd", -1)
                        if dev_fd < 0 or dev_fd != fd or self._fd_is_dead(select_mod, fd):
                            self._drop_dead_device(fd, dev, fd_map, known_paths)
                    if udev_fd is not None and self._fd_is_dead(select_mod, udev_fd):
                        with suppress(OSError, AttributeError):
                            close_udev = getattr(udev_mon, "close", None)
                            if callable(close_udev):
                                close_udev()
                        udev_mon = None
                        udev_fd = None
                        next_hotplug_scan = time.monotonic() + self._hotplug_rescan_seconds
                    if can_select_wake and wake_r is not None and self._fd_is_dead(select_mod, wake_r):
                        self._close_wake_pipe()
                    self._update_runtime_status(len(fd_map), self._permission_denied)
                    continue

                if wake_r is not None and wake_r in readable:
                    if self._wake_written:
                        with suppress(OSError):
                            os.read(wake_r, 64)
                        with self._wake_lock:
                            self._wake_written = False
                        if self._stop_event.is_set():
                            break
                    elif not fd_map and udev_fd is None:
                        self._stop_event.wait(min(0.2, self._hotplug_rescan_seconds))

                if udev_fd is not None and udev_fd in readable and udev_mon is not None:
                    drained = 0
                    while drained < 256:
                        try:
                            if udev_mon.poll(timeout=0) is None:
                                break
                        except (OSError, ValueError):
                            break
                        drained += 1
                    trigger_hotplug_scan = True

                for fd in readable:
                    if fd in (wake_r, udev_fd):
                        continue
                    dev = fd_map.get(fd)
                    if dev is None:
                        continue
                    try:
                        for ev in dev.read():
                            self._emit_evdev_event(ev, dev, ecodes)
                    except BlockingIOError:
                        continue
                    except OSError:
                        self._drop_dead_device(fd, dev, fd_map, known_paths)
                        self._update_runtime_status(len(fd_map), self._permission_denied)
        except Exception as exc:
            self._status = "ERROR"
            self._last_error = f"{type(exc).__name__}: {exc}"
            self._detail = f"Linux evdev listener crashed: {self._last_error}"
            logger.exception("Linux evdev listener loop failed unexpectedly")
        finally:
            if udev_mon is not None:
                with suppress(OSError, AttributeError):
                    close_udev = getattr(udev_mon, "close", None)
                    if callable(close_udev):
                        close_udev()
            self._close_wake_pipe()
            with self._devices_lock:
                open_devs = list(self._devices)
                self._devices = []
            seen_ids = {id(d) for d in open_devs}
            for dev in fd_map.values():
                if id(dev) not in seen_ids:
                    open_devs.append(dev)
                    seen_ids.add(id(dev))
            for dev in open_devs:
                close_fn = getattr(dev, "close", None)
                if callable(close_fn):
                    with suppress(OSError, AttributeError):
                        close_fn()

    def stop(self) -> None:
        self._stop_event.set()
        self._signal_wake_pipe()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        self._close_wake_pipe()
        with self._devices_lock:
            devices = list(self._devices)
            self._devices = []
        for dev in devices:
            close_fn = getattr(dev, "close", None)
            if callable(close_fn):
                try:
                    close_fn()
                except OSError as exc:
                    logger.debug("Error closing evdev device: %s", exc)
        self._thread = None
        self._on_event = None
        if self._status in ("ACTIVE", "DEGRADED"):
            self._status = "INACTIVE"
            self._detail = "Linux evdev listener stopped"

    def get_status(self) -> dict[str, Any]:
        status = self._status
        detail = self._detail
        if (
            status in ("ACTIVE", "DEGRADED")
            and self._thread is not None
            and not self._thread.is_alive()
            and not self._stop_event.is_set()
        ):
            status = "ERROR"
            detail = self._last_error or "Linux evdev listener thread exited unexpectedly"
        return {
            "status": status,
            "per_device_attribution": status == "ACTIVE",
            "backend": self.name,
            "detail": detail,
            "last_error": self._last_error,
        }


def get_default_hid_backend() -> HidCaptureBackend:
    """Select the native non-logging HID capture backend for the current OS."""
    if os.name == "nt":
        return WindowsRawInputBackend()
    if sys.platform.startswith("linux"):
        return LinuxEvdevBackend()
    return NullHidBackend(f"Unsupported OS for native HID capture: {sys.platform}")


@dataclass(frozen=True)
class _Attribution:
    """Where a keystroke came from and whether that source may be contained."""

    device_id: str
    name: str
    method: str
    # Only exact / unambiguous physical attributions may lead to containment.
    blockable: bool
    quality: str


_SOFTWARE_SOURCE_ID = "SOFTWARE\\UNATTRIBUTED_INPUT"
_UNKNOWN_SOURCE_ID = "USB\\UNKNOWN_HID_DEVICE"


class BadUsbDetector:
    """Detects keystroke injection attacks (BadUSB / Rubber Ducky) with per-device attribution.

    Decision flow for a timing alert (see ``tracker`` for the confidence model):

    1. Attribution. Input that cannot be tied to exactly one physical device (Raw Input
       ``hDevice == 0`` / software injection, several identical keyboards with no
       distinguishing serial, nothing at all) is never blamed on a real device: it is
       alerted under a pseudo device id and never triggers containment.
    2. Context. ``newly_attached`` (enumerated after monitoring started and within
       ``new_device_window_seconds``), console enrollment (protected) and strong-identity
       whitelist entries are attached to the alert.
    3. Policy. Blockable alerts go to ``PolicyEngine.block_threat`` which applies the
       confidence / mode / console-protection gates and returns a truthful
       ``EnforcementResult``-backed event.
    """

    def __init__(
        self,
        event_sink: HidEventSink,
        policy_engine: PolicyEngine | None = None,
        tracker: KeystrokeDynamicsTracker | None = None,
        backend: HidCaptureBackend | None = None,
        *,
        new_device_window_seconds: float = 120.0,
        pending_attribution_seconds: float = 10.0,
        tracker_ttl_seconds: float = 1800.0,
        max_device_trackers: int = 256,
    ) -> None:
        self.event_sink = event_sink
        self.policy_engine = policy_engine
        self.tracker = tracker or KeystrokeDynamicsTracker()
        self.backend: HidCaptureBackend = backend or get_default_hid_backend()
        # A BadUSB normally starts typing within seconds of enumeration; 120 s also
        # covers payloads with a deliberate start-up DELAY while still excluding
        # devices that have been in use for a long time.
        self.new_device_window_seconds = new_device_window_seconds
        self.pending_attribution_seconds = pending_attribution_seconds
        self.tracker_ttl_seconds = max(1.0, float(tracker_ttl_seconds))
        self.max_device_trackers = max(16, int(max_device_trackers))
        self._recent_hid_devices: deque[dict[str, Any]] = deque(maxlen=256)
        self._trackers_by_device: dict[str, KeystrokeDynamicsTracker] = {}
        self._tracker_last_seen: dict[str, float] = {}
        self._pending_alerts: dict[tuple[str, str], tuple[float, InjectionAlert]] = {}
        self._lock = threading.Lock()
        self._running = False
        self._last_error: str | None = None
        self._unattributed_events = 0
        self._attributed_events = 0

    def _evict_stale_state_locked(self, now: float) -> None:
        expired_pending = [
            alert_key
            for alert_key, (held_at, _) in self._pending_alerts.items()
            if (now - held_at) > self.pending_attribution_seconds
        ]
        for alert_key in expired_pending:
            self._pending_alerts.pop(alert_key, None)

        expired_trackers = [
            tracker_key
            for tracker_key, last_seen in self._tracker_last_seen.items()
            if (now - last_seen) > self.tracker_ttl_seconds
        ]
        for tracker_key in expired_trackers:
            self._trackers_by_device.pop(tracker_key, None)
            self._tracker_last_seen.pop(tracker_key, None)

    def _new_device_tracker(self, attribution_method: str) -> KeystrokeDynamicsTracker:
        return KeystrokeDynamicsTracker(**self.tracker.tuning(), attribution_method=attribution_method)

    def register_hid_device(
        self,
        device_id: str,
        name: str | None = None,
        *,
        vendor_id: str | None = None,
        product_id: str | None = None,
        serial_number: str | None = None,
        hardware_ids: tuple[str, ...] = (),
        is_initial_inventory: bool = False,
        port_location: str | None = None,
        policy_device_id: str | None = None,
    ) -> None:
        """Track a connected HID device so keystrokes can be attributed accurately."""
        vid = vendor_id
        pid = product_id
        for candidate in (device_id, *hardware_ids):
            if not vid:
                m_vid = _VID_RE.search(candidate)
                if m_vid:
                    vid = m_vid.group(1).upper()
            if not pid:
                m_pid = _PID_RE.search(candidate)
                if m_pid:
                    pid = m_pid.group(1).upper()

        record: dict[str, Any] = {
            "device_id": device_id,
            "policy_device_id": policy_device_id or device_id,
            "name": name or "USB Keyboard Device",
            "vendor_id": vid.upper() if vid else None,
            "product_id": pid.upper() if pid else None,
            "serial_number": serial_number,
            "port_location": port_location,
            "is_initial_inventory": is_initial_inventory,
            "connected_at": time.time(),
            "registered_monotonic": time.monotonic(),
        }
        with self._lock:
            self._recent_hid_devices = deque(
                [d for d in self._recent_hid_devices if d["device_id"].casefold() != device_id.casefold()],
                maxlen=256,
            )
            self._recent_hid_devices.append(record)
            pending = None
            if vid and pid and not is_initial_inventory:
                pending = self._pending_alerts.pop((vid.upper(), pid.upper()), None)
        invalidate_cache = getattr(self.backend, "invalidate_device_cache", None)
        if callable(invalidate_cache):
            invalidate_cache()
        logger.info("Registered active HID device for monitoring: %s", device_id)

        # A newly enumerated device whose injection burst was seen before the monitor
        # registered it: re-attribute the held alert now that the source is known.
        if pending is not None:
            held_at, alert = pending
            if time.monotonic() - held_at <= self.pending_attribution_seconds:
                attribution = _Attribution(
                    device_id=device_id,
                    name=record["name"],
                    method="vid_pid_late_registration",
                    blockable=True,
                    quality="unique_vid_pid",
                )
                self._handle_alert(alert, attribution=attribution)

    def unregister_hid_device(self, device_id: str) -> None:
        target_cf = device_id.casefold()
        with self._lock:
            removed: list[dict[str, Any]] = []
            kept: list[dict[str, Any]] = []
            for item in self._recent_hid_devices:
                if (
                    item["device_id"].casefold() == target_cf
                    or str(item.get("policy_device_id") or "").casefold() == target_cf
                ):
                    removed.append(item)
                else:
                    kept.append(item)
            self._recent_hid_devices = deque(kept, maxlen=256)
            self._trackers_by_device.pop(target_cf, None)
            self._tracker_last_seen.pop(target_cf, None)
        invalidate_cache = getattr(self.backend, "invalidate_device_cache", None)
        if callable(invalidate_cache):
            invalidate_cache()
        with self._lock:
            for item in removed:
                for key_val in (item.get("device_id"), item.get("policy_device_id")):
                    if key_val:
                        cf = str(key_val).casefold()
                        self._trackers_by_device.pop(cf, None)
                        self._tracker_last_seen.pop(cf, None)
                vid = (item.get("vendor_id") or "").upper()
                pid = (item.get("product_id") or "").upper()
                if not (vid and pid):
                    continue
                same_vp_remaining = any(
                    (other.get("vendor_id") or "").upper() == vid
                    and (other.get("product_id") or "").upper() == pid
                    for other in kept
                )
                if not same_vp_remaining:
                    vp_key = f"vidpid:{vid}:{pid}".casefold()
                    self._trackers_by_device.pop(vp_key, None)
                    self._tracker_last_seen.pop(vp_key, None)
                    self._pending_alerts.pop((vid, pid), None)
                    marker = f"vid_{vid}&pid_{pid}".casefold()
                    for t_key in [k for k in self._trackers_by_device if marker in k]:
                        self._trackers_by_device.pop(t_key, None)
                        self._tracker_last_seen.pop(t_key, None)
                else:
                    serial_cf = str(item.get("serial_number") or "").strip().casefold()
                    if serial_cf:
                        for t_key in [k for k in self._trackers_by_device if serial_cf in k]:
                            self._trackers_by_device.pop(t_key, None)
                            self._tracker_last_seen.pop(t_key, None)

    def _registration_for(self, device_id: str) -> dict[str, Any] | None:
        with self._lock:
            for item in reversed(self._recent_hid_devices):
                if item["device_id"].casefold() == device_id.casefold():
                    return dict(item)
        return None

    def _resolve_attribution(
        self,
        *,
        device_id: str | None,
        device_path: str | None,
        vendor_id: str | None,
        product_id: str | None,
        device_name: str | None,
        attribution_method: str | None,
    ) -> _Attribution:
        with self._lock:
            registered = list(self._recent_hid_devices)

        # 0. OS software / synthetic input (Raw Input hDevice == 0) is never a physical device.
        if attribution_method == "software_or_unattributed":
            return _Attribution(
                _SOFTWARE_SOURCE_ID,
                device_name or "Virtual / Software Input Source",
                "software_or_unattributed",
                blockable=False,
                quality="software",
            )

        # 1. Exact device_id match against registered devices
        if device_id:
            for item in reversed(registered):
                if item["device_id"].casefold() == device_id.casefold():
                    return _Attribution(
                        item["device_id"],
                        device_name or item["name"],
                        attribution_method or "hardware_device_id",
                        blockable=True,
                        quality="exact",
                    )

        # 2. Hardware VID/PID: unique registered match, or a serial hint that singles one out
        if vendor_id and product_id:
            vid_up = vendor_id.upper()
            pid_up = product_id.upper()
            matches = [
                item
                for item in reversed(registered)
                if (item.get("vendor_id") or "").upper() == vid_up and (item.get("product_id") or "").upper() == pid_up
            ]
            if len(matches) == 1:
                chosen = matches[0]
                return _Attribution(
                    chosen["device_id"],
                    device_name or chosen["name"],
                    attribution_method or "vid_pid_hardware_handle",
                    blockable=True,
                    quality="unique_vid_pid",
                )
            if len(matches) > 1:
                path_cf = (device_path or "").casefold()
                hinted = [
                    item
                    for item in matches
                    if (sn := (item.get("serial_number") or "").strip().casefold())
                    and len(sn) >= 4
                    and set(sn) - {"0", "-", "_"}
                    and re.search(rf"(?<![0-9a-z]){re.escape(sn)}(?![0-9a-z])", path_cf)
                ]
                if len(hinted) == 1:
                    chosen = hinted[0]
                    return _Attribution(
                        chosen["device_id"],
                        device_name or chosen["name"],
                        attribution_method or "vid_pid_serial_handle",
                        blockable=True,
                        quality="serial_hint",
                    )
                # Several identical devices and nothing distinguishes them: never pick one.
                return _Attribution(
                    f"HID\\AMBIGUOUS\\VID_{vid_up}&PID_{pid_up}",
                    device_name or f"One of {len(matches)} identical HID devices ({vid_up}:{pid_up})",
                    "ambiguous_vid_pid",
                    blockable=False,
                    quality="ambiguous",
                )

        # 3. Backend supplied a hardware device id that the monitor has not registered
        #    (e.g. Linux evdev port-derived id): attributable to that physical port.
        if device_id:
            return _Attribution(
                device_id,
                device_name or "USB Keyboard Device",
                attribution_method or "hardware_device_id",
                blockable=is_enforceable_usb_device_id(device_id),
                quality="hardware_id_unregistered",
            )

        # 4. VID/PID from a Raw Input path, device not (yet) registered by the monitor.
        #    The HID child path does not identify the USB parent instance, so alert only;
        #    the alert is held briefly so a just-enumerated device can be re-attributed.
        if vendor_id and product_id:
            parsed = parse_raw_input_device_path(device_path) if device_path else {}
            instance = parsed.get("instance_id") or "RAW_INPUT"
            return _Attribution(
                f"USB\\VID_{vendor_id.upper()}&PID_{product_id.upper()}\\{instance}",
                device_name or f"USB HID Device ({vendor_id.upper()}:{product_id.upper()})",
                attribution_method or "hardware_device_handle",
                blockable=False,
                quality="unregistered_vid_pid",
            )
        if device_path:
            return _Attribution(
                device_path,
                device_name or "System HID Keyboard",
                attribution_method or "hardware_device_path",
                blockable=False,
                quality="path_only",
            )

        # 5. Nothing identifies the source: never blame the most recently registered device.
        return _Attribution(
            _UNKNOWN_SOURCE_ID,
            device_name or "Unidentified Keyboard",
            attribution_method or "unattributed",
            blockable=False,
            quality="unattributed",
        )

    def _on_backend_event(self, ev: HidKeystrokeEvent) -> None:
        self.on_keystroke(
            key_name=ev.key_token,
            timestamp=ev.timestamp,
            device_id=ev.device_id,
            device_path=ev.device_path,
            vendor_id=ev.vendor_id,
            product_id=ev.product_id,
            device_name=ev.device_name,
            attribution_method=ev.attribution_method,
            is_auto_repeat=ev.is_auto_repeat,
        )

    @staticmethod
    def _source_key(
        device_id: str | None,
        device_path: str | None,
        vendor_id: str | None,
        product_id: str | None,
        attribution_method: str | None,
    ) -> str:
        """Stable per-source tracker key (independent of later registration/attribution)."""
        if attribution_method == "software_or_unattributed":
            return "software"
        for value in (device_id, device_path):
            if value:
                return value.casefold()
        if vendor_id and product_id:
            return f"vidpid:{vendor_id}:{product_id}".casefold()
        return "unattributed"

    def on_keystroke(
        self,
        key_name: str = "key",
        timestamp: float | None = None,
        *,
        device_id: str | None = None,
        device_path: str | None = None,
        vendor_id: str | None = None,
        product_id: str | None = None,
        device_name: str | None = None,
        attribution_method: str | None = None,
        is_auto_repeat: bool = False,
    ) -> InjectionAlert | None:
        """Handle a single non-logged keystroke timing observation."""
        source_key = self._source_key(device_id, device_path, vendor_id, product_id, attribution_method)
        now_mono = time.monotonic()
        if source_key == "unattributed":
            dev_tracker = self.tracker
        else:
            with self._lock:
                self._evict_stale_state_locked(now_mono)
                existing = self._trackers_by_device.get(source_key)
                if existing is None:
                    existing = self._new_device_tracker(attribution_method or "hardware")
                    while len(self._trackers_by_device) >= self.max_device_trackers and self._tracker_last_seen:
                        oldest_key = min(self._tracker_last_seen, key=self._tracker_last_seen.__getitem__)
                        self._trackers_by_device.pop(oldest_key, None)
                        self._tracker_last_seen.pop(oldest_key, None)
                    self._trackers_by_device[source_key] = existing
                self._tracker_last_seen[source_key] = now_mono
                dev_tracker = existing

        alert = dev_tracker.record_keystroke(
            key=key_name,
            timestamp=timestamp,
            is_auto_repeat=is_auto_repeat,
            attribution_method=attribution_method,
        )
        if alert is None:
            return None
        attribution = self._resolve_attribution(
            device_id=device_id,
            device_path=device_path,
            vendor_id=vendor_id,
            product_id=product_id,
            device_name=device_name,
            attribution_method=attribution_method,
        )
        alert.device_attribution_method = attribution.method
        alert.evidence["device_attribution_method"] = attribution.method
        with self._lock:
            if attribution.blockable:
                self._attributed_events += 1
            else:
                self._unattributed_events += 1
            if attribution.quality == "unregistered_vid_pid" and vendor_id and product_id:
                self._pending_alerts[(vendor_id.upper(), product_id.upper())] = (time.monotonic(), alert)
        self._handle_alert(alert, attribution=attribution)
        return alert

    def _context_for(self, device_id: str) -> dict[str, Any]:
        reg = self._registration_for(device_id)
        newly_attached = False
        registered_for = None
        if reg is not None:
            elapsed = time.monotonic() - float(reg.get("registered_monotonic") or 0.0)
            registered_for = round(elapsed, 1)
            newly_attached = (
                (not reg.get("is_initial_inventory"))
                and self.new_device_window_seconds > 0
                and elapsed <= self.new_device_window_seconds
            )
        policy_id = (reg or {}).get("policy_device_id") or device_id
        protected = False
        whitelisted = False
        if self.policy_engine is not None:
            protected = self.policy_engine.is_protected_console_hid(device_id) or self.policy_engine.is_protected_console_hid(
                policy_id
            )
            whitelisted = self._strong_whitelist_match(device_id, policy_id, reg)
        return {
            "newly_attached": newly_attached,
            "seconds_since_attach": registered_for,
            "present_at_monitor_start": bool(reg and reg.get("is_initial_inventory")),
            "console_hid_protected": protected,
            "whitelisted_strong_identity": whitelisted,
            "policy_device_id": policy_id,
        }

    def _strong_whitelist_match(self, device_id: str, policy_id: str, reg: dict[str, Any] | None) -> bool:
        """Operator whitelisted this exact unit (by instance id or factory serial), not just a VID/PID."""
        store = getattr(self.policy_engine, "store", None)
        finder = getattr(type(store), "find_match", None) if store is not None else None
        if store is None or not callable(finder):
            return False
        serial = (reg or {}).get("serial_number")
        vid = (reg or {}).get("vendor_id")
        pid = (reg or {}).get("product_id")
        for cand in {device_id, policy_id}:
            try:
                entry = store.find_match(serial_number=serial, vendor_id=vid, product_id=pid, device_id=cand)
            except Exception:  # noqa: BLE001 - sqlite errors fall back to "not whitelisted"
                return False
            if entry is not None and ((entry.serial_number or "").strip() or (entry.device_id or "").strip()):
                return True
        return False

    def _handle_alert(self, alert: InjectionAlert, *, attribution: _Attribution) -> None:
        device_id = attribution.device_id
        device_name = attribution.name
        is_software_origin = attribution.quality == "software"
        context = self._context_for(device_id) if attribution.blockable else {
            "newly_attached": False,
            "console_hid_protected": False,
            "whitelisted_strong_identity": False,
            "policy_device_id": device_id,
        }
        high = alert.confidence_level == "high"
        severity = EventSeverity.CRITICAL if (high and attribution.blockable) else EventSeverity.WARNING
        log_fn = logger.critical if severity == EventSeverity.CRITICAL else logger.warning
        log_fn(
            "ALERT: %s on %s (%s) [attribution=%s/%s]",
            alert.summary,
            device_id,
            device_name,
            attribution.method,
            attribution.quality,
        )

        will_consult_policy = (
            self.policy_engine is not None
            and attribution.blockable
            and not context.get("whitelisted_strong_identity")
        )
        if is_software_origin:
            threat = "High-Speed Synthetic / Unattributed Input Burst"
        elif high:
            threat = "Keystroke Injection Attack (BadUSB / Rubber Ducky)"
        else:
            threat = "Possible Automated Keystroke Burst"

        event = DeviceEvent(
            device_id=device_id,
            source="hid-detector",
            severity=severity,
            event_type="hid.injection_detected",
            details={
                "threat": threat,
                "summary": alert.summary,
                "typing_speed_cps": alert.characters_per_second,
                "average_iki_ms": alert.average_iki_ms,
                "std_dev_iki_ms": alert.std_dev_iki_ms,
                "coefficient_of_variation": alert.coefficient_of_variation,
                "burst_length": alert.burst_length,
                "is_robotic_cadence": alert.is_robotic,
                "keystrokes_counted": alert.keystroke_count,
                "distinct_key_transitions": alert.distinct_key_transitions,
                "distinct_keys": alert.distinct_keys,
                "confidence": alert.confidence,
                "confidence_level": alert.confidence_level,
                "signals": dict(alert.signals),
                "device_attribution_method": attribution.method,
                "attribution_quality": attribution.quality,
                "attribution_blockable": attribution.blockable,
                "evidence": dict(alert.evidence),
                "device_name": device_name,
                "software_origin": is_software_origin,
                "context": dict(context),
                "suppress_toast": will_consult_policy,
            },
        )
        if not will_consult_policy:
            if is_software_origin:
                note = "Logged Only (Software/Unattributed Input — Physical Ports Preserved)"
            elif not attribution.blockable:
                note = "Alert Only (Input Not Attributable to a Single Physical Device)"
            elif context.get("whitelisted_strong_identity"):
                note = "Alert Only (Device Whitelisted by Exact Identity)"
            else:
                note = "Alert Only (Detection Only — No Policy Engine)"
            event.details.update(
                {
                    "action_taken": note,
                    "enforcement_status": "detection_only",
                    "enforcement_message": note,
                    "blocked": False,
                }
            )
        self.event_sink.add(event)

        if not will_consult_policy or self.policy_engine is None:
            return
        policy_id = str(context.get("policy_device_id") or device_id)
        block_decision, block_event = self.policy_engine.block_threat(
            device_id=policy_id,
            reason=alert.summary,
            threat_type="badusb_keystroke_injection",
            details={
                "typing_speed_cps": alert.characters_per_second,
                "device_name": device_name,
                "confidence": alert.confidence,
                "confidence_level": alert.confidence_level,
                "signals": dict(alert.signals),
                "device_attribution_method": attribution.method,
                "attribution_quality": attribution.quality,
                "newly_attached": bool(context.get("newly_attached")),
                "context": dict(context),
                "evidence": dict(alert.evidence),
            },
            alternate_device_ids=(device_id,) if policy_id != device_id else (),
        )
        status = block_decision.enforcement_status or "detection_only"
        block_event.details["action_taken"] = action_taken_for_status(
            status,
            mode=self.policy_engine.mode,
            console_protected=bool(block_decision.details.get("console_hid_protected")),
        )
        if block_decision.action == "alert_only":
            block_event.details["action_taken"] = "Alert Only (Below Containment Threshold)"
        self.event_sink.add(block_event)

    def start_listener(self) -> bool:
        """Start OS-native non-logging HID timing backend."""
        try:
            started = self.backend.start(self._on_backend_event)
        except Exception as exc:  # noqa: BLE001 - backend failures are reported, never raised into the monitor
            started = False
            self._last_error = f"{type(exc).__name__}: {exc}"
            logger.exception("HID BadUSB backend failed to start")
        self._running = bool(started)
        status = self.backend.get_status()
        if started:
            self._last_error = None
            logger.info("HID BadUSB backend active: %s (%s)", status.get("backend"), status.get("detail"))
        else:
            self._last_error = self._last_error or str(status.get("detail") or "backend did not start")
            logger.warning("HID BadUSB backend unavailable: %s (%s)", status.get("backend"), status.get("detail"))
        return started

    def stop_listener(self) -> None:
        try:
            self.backend.stop()
        except (OSError, RuntimeError) as exc:
            logger.debug("Error stopping HID backend: %s", exc)
            self._last_error = f"{type(exc).__name__}: {exc}"
        with self._lock:
            self._trackers_by_device.clear()
            self._tracker_last_seen.clear()
            self._pending_alerts.clear()
        self._running = False

    @property
    def is_monitoring(self) -> bool:
        """True only while the backend is running AND reports ACTIVE or DEGRADED capture."""
        status = str(self.backend.get_status().get("status") or "")
        return self._running and status in ("ACTIVE", "DEGRADED")

    def get_capability_status(self) -> dict[str, Any]:
        """Return truthful runtime capability status for HID monitoring."""
        backend_status = dict(self.backend.get_status())
        raw_status = str(backend_status.get("status") or ("ACTIVE" if self._running else "INACTIVE"))
        if not self._running and raw_status in ("ACTIVE", "DEGRADED"):
            raw_status = "INACTIVE"
        with self._lock:
            monitored_count = len(self._recent_hid_devices)
            attributed = self._attributed_events
            unattributed = self._unattributed_events
        last_error = backend_status.get("last_error") or self._last_error
        return {
            "status": raw_status,
            "is_monitoring": self._running and raw_status in ("ACTIVE", "DEGRADED"),
            "per_device_attribution": bool(
                self._running and raw_status == "ACTIVE" and backend_status.get("per_device_attribution")
            ),
            "backend": str(backend_status.get("backend") or self.backend.name),
            "detail": str(backend_status.get("detail") or ""),
            "last_error": str(last_error) if last_error else None,
            "monitored_devices": monitored_count,
            "alerts_attributed": attributed,
            "alerts_unattributed": unattributed,
        }
