"""Append-only JSONL audit log with a SHA-256 hash chain.

Each line is one JSON event. ``hash`` is the SHA-256 of the event's other fields
(canonical JSON), and ``prev_hash`` is the previous line's ``hash``. Changing,
deleting, inserting or reordering any line breaks the chain, and ``verify_log``
reports the first bad line.

Limits: deleting lines from the very end cannot be detected by the chain alone
(the remaining lines are still a valid chain). Phase 7 adds encryption.
One process writes at a time; concurrent writers are not supported.
"""

from __future__ import annotations

import hashlib
import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, get_args
from uuid import uuid4

from pydantic import BaseModel

Actor = Literal["llm", "user", "system"]
GENESIS_HASH = "0" * 64
FIELDS = {"timestamp", "session_id", "event", "actor", "details", "prev_hash", "hash"}


class AuditError(RuntimeError):
    """The log file is corrupt, so appending would extend a broken chain."""


class VerifyResult(BaseModel):
    ok: bool
    entries: int = 0
    bad_line: int | None = None
    message: str = ""


def _canonical(data: Any) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class AuditLog:
    def __init__(self, path: Path, session_id: str | None = None) -> None:
        self.path = Path(path)
        self.session_id = session_id or uuid4().hex
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._last_hash = self._read_last_hash()

    @staticmethod
    def hash_entry(entry: dict[str, Any]) -> str:
        """SHA-256 of every field except ``hash`` itself."""
        body = {k: v for k, v in entry.items() if k != "hash"}
        return hashlib.sha256(_canonical(body).encode("utf-8")).hexdigest()

    def record(self, event: str, actor: Actor, details: dict[str, Any]) -> dict[str, Any]:
        """Append one event and return it (with its hash)."""
        if actor not in get_args(Actor):
            raise ValueError(f"unknown actor {actor!r}")
        entry = {
            "timestamp": datetime.now(UTC).isoformat(),
            "session_id": self.session_id,
            "event": event,
            "actor": actor,
            # Round-trip through JSON so what we hash is exactly what a reader gets back.
            "details": json.loads(json.dumps(details, default=str, ensure_ascii=False)),
            "prev_hash": self._last_hash,
        }
        entry["hash"] = self.hash_entry(entry)
        with self.path.open("a", encoding="utf-8") as f:
            f.write(_canonical(entry) + "\n")
            f.flush()
            os.fsync(f.fileno())  # an audit entry must survive a crash right after it
        self._last_hash = entry["hash"]
        return entry

    def _read_last_hash(self) -> str:
        if not self.path.exists():
            return GENESIS_HASH
        # shortcut: reads the whole file; fine for a per-engagement log, seek from the end if huge.
        lines = self.path.read_text(encoding="utf-8").splitlines()
        if not lines:
            return GENESIS_HASH
        try:
            last = json.loads(lines[-1])
            return str(last["hash"])
        except (ValueError, KeyError, TypeError) as exc:
            raise AuditError(
                f"{self.path}: last line is not a valid entry; run 'cda verify-log'"
            ) from exc


def verify_log(path: Path) -> VerifyResult:
    """Check every line and every link of the chain. Stops at the first problem."""
    path = Path(path)
    if not path.exists():
        return VerifyResult(ok=False, message=f"log not found: {path}")
    expected_prev = GENESIS_HASH
    lines = path.read_text(encoding="utf-8").splitlines()
    for number, line in enumerate(lines, start=1):
        problem = _check_line(line, expected_prev)
        if problem:
            return VerifyResult(ok=False, entries=number - 1, bad_line=number, message=problem)
        expected_prev = json.loads(line)["hash"]
    return VerifyResult(ok=True, entries=len(lines), message="chain intact")


def _check_line(line: str, expected_prev: str) -> str:
    """Return a description of what is wrong with this line, or '' if it is valid."""
    try:
        entry = json.loads(line)
    except ValueError:
        return "not valid JSON"
    if not isinstance(entry, dict) or set(entry) != FIELDS:
        return "wrong fields (line added or edited)"
    if entry["prev_hash"] != expected_prev:
        return "prev_hash does not match the previous line (line deleted, inserted or moved)"
    if entry["hash"] != AuditLog.hash_entry(entry):
        return "hash does not match the content (line edited)"
    return ""
