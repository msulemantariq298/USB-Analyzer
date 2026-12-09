"""Platform-safe wrappers for Windows-only ctypes attributes.

`ctypes.WinDLL` and `ctypes.get_last_error` are only declared in typeshed when
`sys.platform == "win32"`. Accessing them dynamically via `getattr` keeps static
type checking clean across Linux/macOS and Windows without unused ignores.
"""

from __future__ import annotations

import ctypes
import os
import shutil
from pathlib import Path
from typing import Any


def resolve_system32_executable(name: str) -> str | None:
    """Resolve a Windows system binary from ``%SYSTEMROOT%\\System32`` before searching PATH."""
    if os.name == "nt":
        exe = name if name.lower().endswith(".exe") else f"{name}.exe"
        system_root = Path(os.environ.get("SYSTEMROOT", r"C:\Windows"))
        candidate = system_root / "System32" / exe
        if candidate.is_file():
            return str(candidate)
    return shutil.which(name)


def load_windll(name: str, *, use_last_error: bool = True) -> Any:
    """Load a Windows DLL via `ctypes.WinDLL`, raising OSError off Windows."""
    factory: Any = getattr(ctypes, "WinDLL", None)
    if factory is None:
        raise OSError(f"ctypes.WinDLL is unavailable on this platform ({name})")
    return factory(name, use_last_error=use_last_error)


def get_last_win32_error() -> int:
    """Return the thread's last Win32 error code captured by ctypes."""
    getter: Any = getattr(ctypes, "get_last_error", None)
    if getter is None:
        return 0
    return int(getter())
