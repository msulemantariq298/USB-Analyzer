import ctypes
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
from usb_analyzer.policy.engine import PolicyEngine
from usb_analyzer.policy.models import PolicyMode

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


def _extract_linux_evdev_bus_port(phys: str | None) -> str | None:
    """Extract USB bus-port hint from Linux evdev dev.phys (e.g. usb-0000:00:14.0-1.2/input0)."""
    if not phys:
        return None
    match = re.search(r"usb-[^-]+-([0-9]+(?:\.[0-9]+)*)(?:/|:|$)", phys, re.IGNORECASE)
    if match:
        return match.group(1)
    return None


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

    def __init__(self) -> None:
        self._salt = secrets.token_bytes(16)
        self._thread: threading.Thread | None = None
        self._hwnd: Any = None
        self._wndproc_ref: Any = None
        self._device_cache: dict[int, dict[str, str | None]] = {}
        self._on_event: Callable[[HidKeystrokeEvent], None] | None = None
        self._ready = threading.Event()
        self._status = "INACTIVE"
        self._detail = "Windows Raw Input listener not started"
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
                return self._status == "ACTIVE"

            self._on_event = on_event
            self._ready.clear()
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
        return self._status == "ACTIVE"

    def stop(self) -> None:
        with self._lock:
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
            self._thread = None
            self._hwnd = None
            self._wndproc_ref = None
            self._on_event = None
            if self._status in ("ACTIVE", "DEGRADED"):
                self._status = "INACTIVE"
                self._detail = "Windows Raw Input listener stopped"

    def get_status(self) -> dict[str, Any]:
        return {
            "status": self._status,
            "per_device_attribution": self._status == "ACTIVE",
            "backend": self.name,
            "detail": self._detail,
        }

    def _run_message_loop(self) -> None:
        windll_factory = getattr(ctypes, "WinDLL", None)
        win_func_factory = getattr(ctypes, "WINFUNCTYPE", None)
        if windll_factory is None or win_func_factory is None:
            self._status = "UNAVAILABLE"
            self._detail = "ctypes WinDLL/WINFUNCTYPE unavailable"
            self._ready.set()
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

        def resolve_device(hdevice: Any) -> dict[str, str | None]:
            handle_int = int(hdevice or 0)
            if handle_int == 0:
                return {"pnp_id": None, "vendor_id": None, "product_id": None, "instance_id": None}
            cached = self._device_cache.get(handle_int)
            if cached is not None:
                return cached

            cch = wintypes.UINT(0)
            user32.GetRawInputDeviceInfoW(hdevice, ridi_devicename, None, ctypes.byref(cch))
            if cch.value == 0:
                return {"pnp_id": None, "vendor_id": None, "product_id": None, "instance_id": None}
            buf = ctypes.create_unicode_buffer(cch.value)
            written = user32.GetRawInputDeviceInfoW(hdevice, ridi_devicename, buf, ctypes.byref(cch))
            if written == 0xFFFFFFFF:
                return {"pnp_id": None, "vendor_id": None, "product_id": None, "instance_id": None}
            parsed = parse_raw_input_device_path(buf.value)
            if len(self._device_cache) >= 256:
                self._device_cache.clear()
            self._device_cache[handle_int] = parsed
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
                                except (RuntimeError, ValueError, TypeError, OSError, LookupError):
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
            self._status = "UNAVAILABLE"
            self._detail = f"RegisterClassExW failed (WinError {err})"
            self._ready.set()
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
            self._status = "UNAVAILABLE"
            self._detail = f"CreateWindowExW failed (WinError {err})"
            self._ready.set()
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
            self._status = "UNAVAILABLE"
            self._detail = f"RegisterRawInputDevices failed (WinError {err})"
            self._ready.set()
            return

        self._hwnd = hwnd
        session_id = _current_windows_session_id()
        if session_id == 0:
            self._status = "DEGRADED"
            self._detail = (
                "Running in Windows Session 0 service context: Raw Input cannot observe desktop "
                "session keystrokes; launch interactive desktop HID helper for full visibility"
            )
        else:
            self._status = "ACTIVE"
            self._detail = "Windows Raw Input WM_INPUT keyboard sink active (timing-only, no keylogging)"
        self._ready.set()

        msg = wintypes.MSG()
        try:
            while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
                user32.TranslateMessage(ctypes.byref(msg))
                user32.DispatchMessageW(ctypes.byref(msg))
        finally:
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
        hotplug_rescan_seconds: float = 0.5,
    ) -> None:
        self._evdev_module = evdev_module
        self._select_module = select_module
        self._hotplug_rescan_seconds = max(0.05, float(hotplug_rescan_seconds))
        self._salt = secrets.token_bytes(16)
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._devices: list[Any] = []
        self._devices_lock = threading.Lock()
        self._on_event: Callable[[HidKeystrokeEvent], None] | None = None
        self._status = "INACTIVE"
        self._detail = "Linux evdev listener not started"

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

    def _emit_evdev_event(self, ev: Any, dev: Any, ecodes: Any) -> None:
        if ev.type != ecodes.EV_KEY or ev.value not in (1, 2) or self._on_event is None:
            return
        info = getattr(dev, "info", None)
        vid = f"{int(info.vendor):04X}" if info and getattr(info, "vendor", 0) else None
        pid = f"{int(info.product):04X}" if info and getattr(info, "product", 0) else None
        phys = getattr(dev, "phys", None)
        uniq = getattr(dev, "uniq", None)
        port = _extract_linux_evdev_bus_port(phys)
        dev_id: str | None = None
        if port and vid and pid:
            dev_id = f"USB/{port}/VID_{vid}&PID_{pid}"
            if uniq:
                dev_id += f"/{uniq}"
        self._on_event(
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

    def start(self, on_event: Callable[[HidKeystrokeEvent], None]) -> bool:
        if not sys.platform.startswith("linux") and self._evdev_module is None:
            self._status = "UNAVAILABLE"
            self._detail = "Linux evdev backend is only supported on Linux"
            return False

        try:
            evdev_mod = self._load_evdev()
        except ImportError:
            self._status = "UNAVAILABLE"
            self._detail = "python-evdev package is not installed"
            return False

        try:
            keyboards, permission_denied = self._scan_new_keyboards(evdev_mod, set())
        except OSError as exc:
            self._status = "UNAVAILABLE"
            self._detail = f"Failed to enumerate /dev/input/event*: {exc}"
            return False

        if not keyboards and permission_denied > 0:
            self._status = "UNAVAILABLE"
            self._detail = (
                "Permission denied accessing /dev/input/event*; "
                "add user to 'input' group or grant CAP_DAC_READ_SEARCH"
            )
            return False

        with self._devices_lock:
            self._devices = keyboards
        self._on_event = on_event
        self._stop_event.clear()
        self._status = "ACTIVE"
        if keyboards:
            self._detail = f"Linux evdev active on {len(keyboards)} keyboard device(s) (hot-plug timing-only)"
        else:
            self._detail = "Linux evdev active (watching for hot-plugged USB keyboards)"
        self._thread = threading.Thread(
            target=self._read_loop,
            args=(evdev_mod,),
            name="usb-analyzer-evdev",
            daemon=True,
        )
        self._thread.start()
        return True

    def _read_loop(self, evdev_mod: Any) -> None:
        select_mod = self._load_select()
        ecodes = evdev_mod.ecodes
        with self._devices_lock:
            fd_map: dict[int, Any] = {dev.fd: dev for dev in self._devices}
        known_paths: set[str] = {
            str(getattr(dev, "path", "")) for dev in fd_map.values() if getattr(dev, "path", None)
        }
        next_hotplug_scan = time.monotonic() + self._hotplug_rescan_seconds

        while not self._stop_event.is_set():
            now = time.monotonic()
            if now >= next_hotplug_scan:
                next_hotplug_scan = now + self._hotplug_rescan_seconds
                try:
                    new_devs, _ = self._scan_new_keyboards(evdev_mod, known_paths)
                    if new_devs:
                        with self._devices_lock:
                            for dev in new_devs:
                                self._devices.append(dev)
                                fd_map[dev.fd] = dev
                                if getattr(dev, "path", None):
                                    known_paths.add(str(dev.path))
                        self._detail = (
                            f"Linux evdev active on {len(fd_map)} keyboard device(s) (hot-plug timing-only)"
                        )
                except OSError as exc:
                    logger.debug("evdev hot-plug rescan skipped: %s", exc)

            if not fd_map:
                self._stop_event.wait(min(0.2, self._hotplug_rescan_seconds))
                continue

            try:
                readable, _, _ = select_mod.select(
                    list(fd_map.keys()),
                    [],
                    [],
                    min(0.25, self._hotplug_rescan_seconds),
                )
            except (OSError, ValueError) as exc:
                logger.debug("evdev select interrupted: %s", exc)
                # Drop any closed descriptors before exiting loop
                dead_fds = [fd for fd, dev in fd_map.items() if getattr(dev, "fd", -1) < 0]
                for fd in dead_fds:
                    removed = fd_map.pop(fd, None)
                    if removed is not None and getattr(removed, "path", None):
                        known_paths.discard(str(removed.path))
                if not dead_fds:
                    break
                continue

            for fd in readable:
                dev = fd_map.get(fd)
                if dev is None:
                    continue
                try:
                    for ev in dev.read():
                        self._emit_evdev_event(ev, dev, ecodes)
                except BlockingIOError:
                    continue
                except OSError:
                    fd_map.pop(fd, None)
                    if getattr(dev, "path", None):
                        known_paths.discard(str(dev.path))
                    with self._devices_lock:
                        if dev in self._devices:
                            self._devices.remove(dev)
                    close_fn = getattr(dev, "close", None)
                    if callable(close_fn):
                        with suppress(OSError):
                            close_fn()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)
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
        if self._status == "ACTIVE":
            self._status = "INACTIVE"
            self._detail = "Linux evdev listener stopped"

    def get_status(self) -> dict[str, Any]:
        return {
            "status": self._status,
            "per_device_attribution": self._status == "ACTIVE",
            "backend": self.name,
            "detail": self._detail,
        }


def get_default_hid_backend() -> HidCaptureBackend:
    """Select the native non-logging HID capture backend for the current OS."""
    if os.name == "nt":
        return WindowsRawInputBackend()
    if sys.platform.startswith("linux"):
        return LinuxEvdevBackend()
    return NullHidBackend(f"Unsupported OS for native HID capture: {sys.platform}")


class BadUsbDetector:
    """Detects keystroke injection attacks (BadUSB / Rubber Ducky) with per-device attribution."""

    def __init__(
        self,
        event_sink: HidEventSink,
        policy_engine: PolicyEngine | None = None,
        tracker: KeystrokeDynamicsTracker | None = None,
        backend: HidCaptureBackend | None = None,
    ) -> None:
        self.event_sink = event_sink
        self.policy_engine = policy_engine
        self.tracker = tracker or KeystrokeDynamicsTracker()
        self.backend: HidCaptureBackend = backend or get_default_hid_backend()
        self._recent_hid_devices: deque[dict[str, Any]] = deque(maxlen=16)
        self._trackers_by_device: dict[str, KeystrokeDynamicsTracker] = {}
        self._lock = threading.Lock()
        self._running = False

    def _new_device_tracker(self, attribution_method: str) -> KeystrokeDynamicsTracker:
        return KeystrokeDynamicsTracker(
            window_size=self.tracker.window_size,
            burst_threshold_cps=self.tracker.burst_threshold_cps,
            max_avg_iki_ms=self.tracker.max_avg_iki_ms,
            robotic_std_dev_ms=self.tracker.robotic_std_dev_ms,
            min_distinct_transitions=self.tracker.min_distinct_transitions,
            min_distinct_keys=self.tracker.min_distinct_keys,
            attribution_method=attribution_method,
        )

    def register_hid_device(
        self,
        device_id: str,
        name: str | None = None,
        *,
        vendor_id: str | None = None,
        product_id: str | None = None,
        serial_number: str | None = None,
        hardware_ids: tuple[str, ...] = (),
    ) -> None:
        """Track newly connected HID device so keystrokes can be attributed accurately."""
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

        with self._lock:
            self._recent_hid_devices = deque(
                [d for d in self._recent_hid_devices if d["device_id"] != device_id],
                maxlen=16,
            )
            self._recent_hid_devices.append({
                "device_id": device_id,
                "name": name or "USB Keyboard Device",
                "vendor_id": vid,
                "product_id": pid,
                "serial_number": serial_number,
                "connected_at": time.time(),
            })
            logger.info("Registered active HID device for monitoring: %s", device_id)

    def unregister_hid_device(self, device_id: str) -> None:
        with self._lock:
            self._recent_hid_devices = deque(
                [d for d in self._recent_hid_devices if d["device_id"] != device_id],
                maxlen=16,
            )
            self._trackers_by_device.pop(device_id.casefold(), None)

    def _resolve_attribution(
        self,
        *,
        device_id: str | None,
        device_path: str | None,
        vendor_id: str | None,
        product_id: str | None,
        device_name: str | None,
        attribution_method: str | None,
    ) -> tuple[str, str, str]:
        with self._lock:
            registered = list(self._recent_hid_devices)

        # 1. Exact device_id match against registered devices
        if device_id:
            for item in reversed(registered):
                if item["device_id"].casefold() == device_id.casefold():
                    return (
                        item["device_id"],
                        device_name or item["name"],
                        attribution_method or "hardware_device_id",
                    )

        # 2. Match by hardware VID/PID (+ instance/serial hint if multiple)
        if vendor_id and product_id:
            vid_up = vendor_id.upper()
            pid_up = product_id.upper()
            vid_pid_matches = [
                item
                for item in reversed(registered)
                if (item.get("vendor_id") or "").upper() == vid_up
                and (item.get("product_id") or "").upper() == pid_up
            ]
            if len(vid_pid_matches) == 1:
                chosen = vid_pid_matches[0]
                return (
                    chosen["device_id"],
                    device_name or chosen["name"],
                    attribution_method or "vid_pid_hardware_handle",
                )
            if len(vid_pid_matches) > 1 and device_path:
                path_cf = device_path.casefold()
                for item in vid_pid_matches:
                    sn = (item.get("serial_number") or "").strip().casefold()
                    if sn and sn in path_cf:
                        return (
                            item["device_id"],
                            device_name or item["name"],
                            attribution_method or "vid_pid_serial_handle",
                        )
                chosen = vid_pid_matches[0]
                return (
                    chosen["device_id"],
                    device_name or chosen["name"],
                    attribution_method or "vid_pid_hardware_handle",
                )

        # 3. Direct hardware path / VID_PID attribution even if not yet registered
        if device_id:
            return (
                device_id,
                device_name or "USB Keyboard Device",
                attribution_method or "hardware_device_id",
            )
        if vendor_id and product_id:
            parsed = parse_raw_input_device_path(device_path) if device_path else {}
            instance = parsed.get("instance_id") or "RAW_INPUT"
            constructed_id = f"USB\\VID_{vendor_id.upper()}&PID_{product_id.upper()}\\{instance}"
            return (
                constructed_id,
                device_name or f"USB HID Device ({vendor_id.upper()}:{product_id.upper()})",
                attribution_method or "hardware_device_handle",
            )
        if device_path:
            return (
                device_path,
                device_name or "System HID Keyboard",
                attribution_method or "hardware_device_path",
            )

        # 4. Never attribute OS software/synthetic events (hDevice == 0) to a physical USB keyboard
        if attribution_method == "software_or_unattributed":
            return (
                "SOFTWARE\\UNATTRIBUTED_INPUT",
                device_name or "Virtual / Software Input Source",
                "software_or_unattributed",
            )

        # 5. Unattributed direct call fallback (explicit legacy test helper calls without backend attribution)
        if registered:
            latest = registered[-1]
            return (
                latest["device_id"],
                device_name or latest["name"],
                attribution_method or "recent_hid_registration",
            )
        return (
            "USB\\UNKNOWN_HID_DEVICE",
            device_name or "Unidentified Keyboard",
            attribution_method or "unattributed",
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
        resolved_id, resolved_name, resolved_method = self._resolve_attribution(
            device_id=device_id,
            device_path=device_path,
            vendor_id=vendor_id,
            product_id=product_id,
            device_name=device_name,
            attribution_method=attribution_method,
        )

        # Keep isolated tracker bucket for software-injected / unattributed input
        if (
            device_id is None
            and device_path is None
            and vendor_id is None
            and product_id is None
            and attribution_method != "software_or_unattributed"
        ):
            dev_tracker = self.tracker
        else:
            key = resolved_id.casefold()
            with self._lock:
                existing_tracker = self._trackers_by_device.get(key)
                if existing_tracker is None:
                    existing_tracker = self._new_device_tracker(resolved_method)
                    self._trackers_by_device[key] = existing_tracker
                dev_tracker = existing_tracker

        alert = dev_tracker.record_keystroke(
            key=key_name,
            timestamp=timestamp,
            is_auto_repeat=is_auto_repeat,
            attribution_method=resolved_method,
        )
        if alert is not None:
            self._handle_alert(
                alert,
                device_id=resolved_id,
                device_name=resolved_name,
            )
        return alert

    def _handle_alert(
        self,
        alert: InjectionAlert,
        *,
        device_id: str,
        device_name: str,
    ) -> None:
        is_software_origin = (
            alert.device_attribution_method == "software_or_unattributed"
            or device_id == "SOFTWARE\\UNATTRIBUTED_INPUT"
        )
        severity = EventSeverity.WARNING if is_software_origin else EventSeverity.CRITICAL
        log_fn = logger.warning if is_software_origin else logger.critical
        log_fn(
            "ALERT: %s on %s (%s) [attribution=%s]",
            alert.summary,
            device_id,
            device_name,
            alert.device_attribution_method,
        )

        event = DeviceEvent(
            device_id=device_id,
            source="hid-detector",
            severity=severity,
            event_type="hid.injection_detected",
            details={
                "threat": (
                    "High-Speed Synthetic / Unattributed Input Burst"
                    if is_software_origin
                    else "Keystroke Injection Attack (BadUSB / Rubber Ducky)"
                ),
                "summary": alert.summary,
                "typing_speed_cps": alert.characters_per_second,
                "average_iki_ms": alert.average_iki_ms,
                "std_dev_iki_ms": alert.std_dev_iki_ms,
                "is_robotic_cadence": alert.is_robotic,
                "keystrokes_counted": alert.keystroke_count,
                "distinct_key_transitions": alert.distinct_key_transitions,
                "distinct_keys": alert.distinct_keys,
                "confidence": alert.confidence,
                "device_attribution_method": alert.device_attribution_method,
                "evidence": dict(alert.evidence),
                "device_name": device_name,
                "software_origin": is_software_origin,
                "suppress_toast": (self.policy_engine is not None and not is_software_origin),
            },
        )
        if is_software_origin:
            event.details["action_taken"] = "Logged Only (Software/Unattributed Input — Physical Ports Preserved)"
        self.event_sink.add(event)

        if self.policy_engine is not None and not is_software_origin:
            block_decision, block_event = self.policy_engine.block_threat(
                device_id=device_id,
                reason=alert.summary,
                threat_type="badusb_keystroke_injection",
                details={
                    "typing_speed_cps": alert.characters_per_second,
                    "device_name": device_name,
                    "confidence": alert.confidence,
                    "device_attribution_method": alert.device_attribution_method,
                    "evidence": dict(alert.evidence),
                },
            )
            if self.policy_engine.mode == PolicyMode.AUDIT_ONLY or block_decision.action == "audit_violation":
                block_event.details["action_taken"] = "Logged (Audit Mode — Port Not Disabled)"
            elif block_decision.blocked_successfully:
                block_event.details["action_taken"] = "Hardware Blocked (Port Disabled)"
            else:
                block_event.details["action_taken"] = "Block Failed (Administrator Privileges Required)"
            self.event_sink.add(block_event)

    def start_listener(self) -> bool:
        """Start OS-native non-logging HID timing backend."""
        started = self.backend.start(self._on_backend_event)
        self._running = bool(started)
        status = self.backend.get_status()
        if started:
            logger.info("HID BadUSB backend active: %s (%s)", status.get("backend"), status.get("detail"))
        else:
            logger.warning("HID BadUSB backend unavailable: %s (%s)", status.get("backend"), status.get("detail"))
        return started

    def stop_listener(self) -> None:
        try:
            self.backend.stop()
        except (OSError, RuntimeError) as exc:
            logger.debug("Error stopping HID backend: %s", exc)
        self._running = False

    def get_capability_status(self) -> dict[str, Any]:
        """Return truthful runtime capability status for HID monitoring."""
        backend_status = dict(self.backend.get_status())
        raw_status = str(backend_status.get("status") or ("ACTIVE" if self._running else "INACTIVE"))
        if not self._running and raw_status == "ACTIVE":
            raw_status = "INACTIVE"
        with self._lock:
            monitored_count = len(self._recent_hid_devices)
        return {
            "status": raw_status,
            "per_device_attribution": bool(
                self._running and raw_status == "ACTIVE" and backend_status.get("per_device_attribution")
            ),
            "backend": str(backend_status.get("backend") or self.backend.name),
            "detail": str(backend_status.get("detail") or ""),
            "monitored_devices": monitored_count,
        }
