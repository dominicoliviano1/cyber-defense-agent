"""Read-only inspection of this PC: listening TCP ports and Windows Firewall rules."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from datetime import datetime
from typing import Any

import psutil
from pydantic import BaseModel

from cda.models import StrictModel
from cda.tools.base import Tool, ToolError
from cda.util import proc

ALL_INTERFACES = {"0.0.0.0", "::"}
CDA_RULE_PREFIX = "CDA-"


# --- list_listening_ports --------------------------------------------------


class NoArgs(StrictModel):
    pass


class ListeningPort(BaseModel):
    address: str
    port: int
    pid: int | None
    process: str


def _process_name(pid: int | None) -> str:
    if not pid:
        return ""
    try:
        return psutil.Process(pid).name()
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return ""  # system processes are often hidden from a normal user


def summarize_listeners(
    connections: Iterable[Any], name_of: Callable[[int | None], str] = _process_name
) -> list[ListeningPort]:
    """Keep LISTEN sockets and attach process names. Rating them is findings.py's job."""
    found: dict[tuple[str, int], ListeningPort] = {}
    for conn in connections:
        if conn.status != psutil.CONN_LISTEN or not conn.laddr:
            continue
        address, port = conn.laddr.ip, conn.laddr.port
        found[(address, port)] = ListeningPort(
            address=address, port=port, pid=conn.pid, process=name_of(conn.pid)
        )
    return sorted(found.values(), key=lambda p: (p.port, p.address))


class ListListeningPortsTool(Tool):
    name = "list_listening_ports"
    description = "List TCP ports this PC is listening on, with process names."
    args_schema = NoArgs
    risk = "read"

    def run(self, args: NoArgs) -> list[ListeningPort]:
        try:
            connections = psutil.net_connections(kind="inet")
        except psutil.AccessDenied as exc:
            raise ToolError("not allowed to list connections on this system") from exc
        return summarize_listeners(connections)


# --- list_firewall_rules ---------------------------------------------------


class FirewallRulesArgs(StrictModel):
    cda_only: bool = False  # True = only rules this agent created (name starts with CDA-)


class FirewallRule(BaseModel):
    name: str
    enabled: bool
    direction: str
    action: str
    remote_ip: str = ""
    protocol: str = ""
    local_port: str = ""  # "3306", "135,445", "1000-2000", "Any", "RPC"...
    profiles: str = ""


SHOW_RULES_COMMAND = ["netsh", "advfirewall", "firewall", "show", "rule", "name=all"]


def parse_netsh_rules(text: str) -> list[FirewallRule]:
    """Parse ``netsh advfirewall firewall show rule`` output.

    shortcut: relies on English labels ("Rule Name:", "Enabled:"...); on a non-English
    Windows this returns no rules. Upgrade to PowerShell Get-NetFirewallRule if needed.
    """
    rules = []
    for block in text.split("Rule Name:")[1:]:
        lines = block.splitlines()
        fields = {"name": lines[0].strip()}
        for line in lines[1:]:
            # Continuation lines (e.g. ICMP type tables) are indented: skip them.
            if ":" in line and not line[:1].isspace():
                key, value = line.split(":", 1)
                fields[key.strip().lower()] = value.strip()
        rules.append(
            FirewallRule(
                name=fields["name"],
                enabled=fields.get("enabled", "").lower() == "yes",
                direction=fields.get("direction", ""),
                action=fields.get("action", ""),
                remote_ip=fields.get("remoteip", ""),
                protocol=fields.get("protocol", ""),
                local_port=fields.get("localport", ""),
                profiles=fields.get("profiles", ""),
            )
        )
    return rules


class ListFirewallRulesTool(Tool):
    name = "list_firewall_rules"
    description = "List Windows Firewall rules (cda_only: only rules created by this agent)."
    args_schema = FirewallRulesArgs
    risk = "read"

    def commands(self, args: FirewallRulesArgs, now: datetime | None = None) -> list[list[str]]:
        return [SHOW_RULES_COMMAND]

    def run(self, args: FirewallRulesArgs) -> list[FirewallRule]:
        result = proc.run(SHOW_RULES_COMMAND)
        # netsh exits 1 with "No rules match" when the firewall has no rules at all.
        if result.returncode != 0 and "No rules match" not in result.stdout:
            raise ToolError(f"netsh failed ({result.returncode}): {result.stdout.strip()}")
        rules = parse_netsh_rules(result.stdout)
        if args.cda_only:
            rules = [r for r in rules if r.name.startswith(CDA_RULE_PREFIX)]
        return rules
