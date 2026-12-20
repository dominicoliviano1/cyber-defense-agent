"""The only way this project starts another program.

Always ``shell=False`` with an argument list, always a timeout, output always
captured. Text from the LLM or the user must never become a shell string.
"""

from __future__ import annotations

import subprocess  # noqa: S404 - this module is the single, audited wrapper
import sys
from collections.abc import Sequence

DEFAULT_TIMEOUT = 60.0


class ProcError(RuntimeError):
    """The program could not be started or did not finish in time."""


def run(args: Sequence[str], timeout: float = DEFAULT_TIMEOUT) -> subprocess.CompletedProcess[str]:
    """Run ``args`` without a shell and return the completed process.

    A non-zero exit code is not an error here: the caller reads ``returncode``.
    Raises ``ProcError`` if the program is missing or times out, and
    ``ValueError`` if ``args`` is not a non-empty list of strings.
    """
    # A bare string would be split into characters or handed to a shell; refuse it.
    if isinstance(args, str | bytes) or not args:
        raise ValueError("args must be a non-empty list of strings, not a string")
    if not all(isinstance(a, str) for a in args):
        raise ValueError("every argument must be a string")
    if timeout <= 0:
        raise ValueError("timeout must be positive")

    try:
        raw = subprocess.run(  # noqa: S603 - shell=False with a validated arg list
            list(args),
            shell=False,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        raise ProcError(f"program not found: {args[0]}") from None
    except subprocess.TimeoutExpired:
        raise ProcError(f"{args[0]} timed out after {timeout} s") from None
    return subprocess.CompletedProcess(
        raw.args, raw.returncode, decode(raw.stdout), decode(raw.stderr)
    )


def decode(data: bytes) -> str:
    """UTF-8 if the bytes are valid UTF-8 (netsh often is), else the console code page."""
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("oem" if sys.platform == "win32" else "latin-1", errors="replace")
