"""Tool registry: the allowlist. A tool not listed here cannot be called."""

from __future__ import annotations

from cda.config import Scope, Settings
from cda.tools.base import Tool, ToolError
from cda.tools.firewall import BlockIpTool
from cda.tools.local_inspect import ListFirewallRulesTool, ListListeningPortsTool
from cda.tools.nmap_scan import NmapScanTool

TOOL_CLASSES: tuple[type[Tool], ...] = (
    NmapScanTool,
    ListListeningPortsTool,
    ListFirewallRulesTool,
    BlockIpTool,
)


def build_registry(settings: Settings, scope: Scope) -> dict[str, Tool]:
    """Create one instance of every allowed tool, keyed by tool name."""
    return {cls.name: cls(settings, scope) for cls in TOOL_CLASSES}


__all__ = ["TOOL_CLASSES", "Tool", "ToolError", "build_registry"]
