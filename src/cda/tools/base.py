"""Tool base class: every action the agent can take is a subclass of ``Tool``.

A tool declares its name, a pydantic ``args_schema`` and a ``risk``:
``read`` tools only look; ``change`` tools alter the system and must also
implement ``commands`` (what will run, for the approval prompt) and ``undo``.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, ClassVar, Literal

from pydantic import BaseModel

from cda.config import Scope, Settings
from cda.models import ActionRecord

Risk = Literal["read", "change"]


class ToolError(RuntimeError):
    """A tool ran but failed (bad exit code, unparseable output, ...)."""


class Tool(ABC):
    name: ClassVar[str]
    description: ClassVar[str]
    args_schema: ClassVar[type[BaseModel]]
    risk: ClassVar[Risk]

    def __init__(self, settings: Settings, scope: Scope) -> None:
        self.settings = settings
        self.scope = scope

    def validate(self, raw_args: dict[str, Any]) -> BaseModel:
        """Turn untrusted arguments (from the LLM or user) into a validated model."""
        return self.args_schema.model_validate(raw_args)

    @abstractmethod
    def run(self, args: Any) -> Any:
        """Do the work. ``args`` must come from ``validate``."""

    def undo(self, record: ActionRecord) -> ActionRecord:
        """Revert a change made by ``run``. Read-only tools have nothing to undo."""
        raise NotImplementedError(f"{self.name} is read-only; there is nothing to undo")
