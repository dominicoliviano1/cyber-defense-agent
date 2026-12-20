"""Pydantic data models shared across the agent.

All models forbid unknown fields, so malformed LLM output fails validation
instead of being silently accepted.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

Severity = Literal["info", "low", "medium", "high", "critical"]
FindingStatus = Literal["open", "accepted", "rejected", "fixed"]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ToolCall(StrictModel):
    """One step of a plan: a tool name plus its arguments (validated by the tool later)."""

    tool: str = Field(min_length=1, max_length=64, pattern=r"^[a-z][a-z0-9_]*$")
    args: dict[str, Any] = Field(default_factory=dict)


class Plan(StrictModel):
    """What the planner (LLM or rules) proposes. Nothing runs until policy approves it."""

    reasoning_summary: str = Field(max_length=300)
    steps: list[ToolCall] = Field(max_length=20)


class Finding(StrictModel):
    """A security observation with a rule-based severity and recommendation."""

    id: str = Field(default_factory=lambda: uuid4().hex)
    title: str
    severity: Severity
    host: str
    port: int | None = Field(default=None, ge=0, le=65535)
    evidence: str
    recommendation: str
    requires_internet: bool = False
    fix_tool: ToolCall | None = None
    status: FindingStatus = "open"


class ActionRecord(StrictModel):
    """A state-changing action that was applied, with what ``undo`` needs to revert it."""

    id: str = Field(default_factory=lambda: uuid4().hex)
    tool: str
    args: dict[str, Any]
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    undo_data: dict[str, Any] = Field(default_factory=dict)  # e.g. firewall rule names
    undone: bool = False
