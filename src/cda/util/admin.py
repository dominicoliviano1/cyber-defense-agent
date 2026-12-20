"""Check for administrator rights (least privilege: ask only when needed)."""

from __future__ import annotations

import ctypes
import os
import sys


def is_admin() -> bool:
    """True if the current process runs elevated (Windows) or as root (elsewhere)."""
    try:
        if sys.platform == "win32":
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except (AttributeError, OSError):
        return False


def require_admin(action: str) -> None:
    """Raise ``PermissionError`` naming the action if we are not elevated."""
    if not is_admin():
        raise PermissionError(
            f"'{action}' needs administrator rights. Re-run from an elevated terminal."
        )
