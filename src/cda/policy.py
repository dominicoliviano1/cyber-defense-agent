"""Policy engine and approval gate: the only path from a ToolCall to a running tool.

For every call, in order:
1. The tool must be in the registry (allowlist).
2. The session action limit must not be reached.
3. Arguments must validate, and the target must pass the tool's own checks
   (scope, size, protected IPs). This builds the exact commands.
4. Read tools then run automatically.
5. Change tools only preview their commands (dry run) unless BOTH
   ``dry_run: false`` is set in settings AND ``apply=True`` (the ``--apply`` flag).
   Live changes also need admin rights and a human typing "yes".
"""

from __future__ import annotations

import subprocess  # noqa: S404 - only list2cmdline, to display commands as Windows runs them
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from cda.audit import AuditLog
from cda.config import Settings
from cda.models import ActionRecord, ToolCall
from cda.tools.base import Tool, ToolError
from cda.util import admin
from cda.util.proc import ProcError

Status = Literal["done", "dry_run", "rejected", "refused", "failed"]


class ApprovalRequest(BaseModel):
    tool: str
    action: Literal["run", "undo"]
    args: dict[str, Any]
    commands: list[list[str]]


Approver = Callable[[ApprovalRequest], bool]


class Outcome(BaseModel):
    """What happened to one call. ``refused`` = policy said no, ``rejected`` = human said no."""

    tool: str
    status: Status
    reason: str = ""
    commands: list[list[str]] = Field(default_factory=list)
    result: Any = None
    args: dict[str, Any] = Field(default_factory=dict)  # validated args of a run


def console_approver(
    request: ApprovalRequest,
    input_fn: Callable[[str], str] = input,
    print_fn: Callable[[str], None] = print,
) -> bool:
    """Show the exact commands and approve only if the user types 'yes'."""
    print_fn(f"\nApproval needed to {request.action} '{request.tool}' with {request.args}")
    print_fn("These exact commands will run:")
    for cmd in request.commands:
        print_fn("    " + subprocess.list2cmdline(cmd))
    try:
        answer = input_fn("Type 'yes' to run, anything else to cancel: ")
    except (EOFError, KeyboardInterrupt):
        return False
    return answer.strip().lower() == "yes"


class Policy:
    def __init__(
        self,
        registry: dict[str, Tool],
        settings: Settings,
        approver: Approver | None = None,
        apply: bool = False,
        audit: AuditLog | None = None,
    ) -> None:
        self.registry = registry
        self.settings = settings
        self.approver = approver
        self.apply = apply
        self.audit = audit
        self.actions_used = 0
        self.applied: list[ActionRecord] = []  # change records from this session, for undo

    @property
    def dry_run(self) -> bool:
        return self.settings.dry_run or not self.apply

    def execute(self, call: ToolCall) -> Outcome:
        """Check a call against policy, run it if allowed, and audit the outcome."""
        return self._log_outcome("run", call.args, self._execute(call))

    def undo(self, record: ActionRecord) -> Outcome:
        """Revert an applied change. Undo is a change too, so it passes the same gate."""
        return self._log_outcome("undo", record.args, self._undo(record))

    def _execute(self, call: ToolCall) -> Outcome:
        tool = self.registry.get(call.tool)
        refused = self._precheck(call.tool, tool)
        if refused:
            return refused
        now = datetime.now(UTC)  # one timestamp, so the approved commands are the ones run
        try:
            args = tool.validate(call.args)
            commands = tool.commands(args, now=now)
        except (ValueError, ToolError, ProcError) as exc:  # ToolError: e.g. no gateway found
            return Outcome(tool=call.tool, status="refused", reason=str(exc))

        self.actions_used += 1
        if tool.risk == "change":
            blocked = self._gate(tool, "run", args.model_dump(), commands)
            if blocked:
                return blocked
        try:
            result = tool.run(args, now=now) if tool.risk == "change" else tool.run(args)
        except (ToolError, ProcError, PermissionError, ValueError) as exc:
            return Outcome(tool=tool.name, status="failed", reason=str(exc), commands=commands)
        if isinstance(result, ActionRecord):
            self.applied.append(result)
        return Outcome(
            tool=tool.name, status="done", commands=commands, result=result, args=args.model_dump()
        )

    def _undo(self, record: ActionRecord) -> Outcome:
        tool = self.registry.get(record.tool)
        refused = self._precheck(record.tool, tool)
        if refused:
            return refused
        if tool.risk != "change":
            return Outcome(tool=tool.name, status="refused", reason="read tools have no undo")
        try:
            commands = tool.undo_commands(record)
        except ValueError as exc:
            return Outcome(tool=tool.name, status="refused", reason=str(exc))

        self.actions_used += 1
        blocked = self._gate(tool, "undo", record.args, commands)
        if blocked:
            return blocked
        try:
            updated = tool.undo(record)
        except (ToolError, ProcError, PermissionError, ValueError) as exc:
            return Outcome(tool=tool.name, status="failed", reason=str(exc), commands=commands)
        self.applied = [updated if r.id == record.id else r for r in self.applied]
        return Outcome(tool=tool.name, status="done", commands=commands, result=updated)

    def _precheck(self, name: str, tool: Tool | None) -> Outcome | None:
        if tool is None:
            return Outcome(tool=name, status="refused", reason=f"unknown tool {name!r}")
        limit = self.settings.max_actions_per_session
        if self.actions_used >= limit:
            return Outcome(tool=name, status="refused", reason=f"session limit of {limit} actions")
        return None

    def _gate(
        self, tool: Tool, action: Literal["run", "undo"], args: dict[str, Any], commands: list
    ) -> Outcome | None:
        """Return an Outcome that stops a change, or None if it may proceed."""
        if self.dry_run:
            how = "set dry_run: false in settings and pass --apply to make real changes"
            return Outcome(tool=tool.name, status="dry_run", reason=how, commands=commands)
        if tool.needs_admin and not admin.is_admin():
            reason = f"'{tool.name}' needs administrator rights; re-run from an elevated terminal"
            return Outcome(tool=tool.name, status="refused", reason=reason, commands=commands)
        request = ApprovalRequest(tool=tool.name, action=action, args=args, commands=commands)
        approved = self.approver is not None and self.approver(request)
        if self.audit:
            self.audit.record("approval", "user", {**request.model_dump(), "approved": approved})
        if not approved:
            return Outcome(
                tool=tool.name, status="rejected", reason="not approved", commands=commands
            )
        return None

    def _log_outcome(self, action: str, args: dict[str, Any], outcome: Outcome) -> Outcome:
        if self.audit:
            details = {
                "action": action,
                "args": args,
                **outcome.model_dump(mode="json", exclude={"args"}),
            }
            self.audit.record("tool_call", "system", details)
        return outcome
