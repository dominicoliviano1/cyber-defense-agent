"""``block_ip`` (risk: change): block one IP in Windows Firewall, with undo.

Creates an inbound and an outbound block rule sharing one name,
``CDA-BLOCK-<ip>-<timestamp>``, so a single ``delete rule name=...`` undoes both.
The approval prompt (phase 3) shows ``commands()`` before ``run()`` is called.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import UTC, datetime

import psutil

from cda.models import ActionRecord, StrictModel
from cda.tools.base import Tool, ToolError
from cda.util import proc
from cda.util.admin import require_admin
from cda.util.validation import IPAddress, check_blockable, parse_ip

RULE_NAME_RE = re.compile(r"^CDA-BLOCK-[0-9A-Fa-f.:]+-\d{8}T\d{6}Z$")
NETSH_RULE = ["netsh", "advfirewall", "firewall"]


class BlockIpArgs(StrictModel):
    ip: str


def local_addresses() -> set[IPAddress]:
    """Every IP assigned to this PC's network adapters."""
    found = set()
    for addrs in psutil.net_if_addrs().values():
        for a in addrs:
            try:
                found.add(ipaddress.ip_address(a.address.split("%")[0]))  # drop IPv6 zone id
            except ValueError:
                continue  # MAC addresses are listed here too
    return found


def parse_default_gateways(route_print: str) -> set[IPAddress]:
    """Extract IPv4 default gateways from ``route print -4 0.0.0.0`` output.

    Uses only the numeric columns, so it works on any Windows language.
    """
    gateways = set()
    for line in route_print.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[0] == "0.0.0.0" and parts[1] == "0.0.0.0":
            try:
                gateways.add(ipaddress.ip_address(parts[2]))
            except ValueError:
                continue  # "On-link"
    return gateways


def default_gateways() -> set[IPAddress]:
    result = proc.run(["route", "print", "-4", "0.0.0.0"], timeout=15)
    if result.returncode != 0:
        raise ToolError("could not read the routing table to find the gateway")
    return parse_default_gateways(result.stdout)


def rule_name(ip: IPAddress, now: datetime | None = None) -> str:
    stamp = (now or datetime.now(UTC)).strftime("%Y%m%dT%H%M%SZ")
    return f"CDA-BLOCK-{ip}-{stamp}"


def add_commands(name: str, ip: IPAddress) -> list[list[str]]:
    return [
        [*NETSH_RULE, "add", "rule", f"name={name}", f"dir={d}", "action=block", f"remoteip={ip}"]
        for d in ("in", "out")
    ]


def delete_command(name: str) -> list[str]:
    if not RULE_NAME_RE.match(name):
        raise ValueError(f"refusing to delete a rule this tool did not create: {name!r}")
    return [*NETSH_RULE, "delete", "rule", f"name={name}"]


class BlockIpTool(Tool):
    name = "block_ip"
    description = "Block all traffic to and from one IP in Windows Firewall. Needs approval."
    args_schema = BlockIpArgs
    risk = "change"
    needs_admin = True

    def check_target(self, args: BlockIpArgs) -> IPAddress:
        """Refuse loopback, special, protected, own and gateway addresses."""
        ip = parse_ip(args.ip)
        # Fails closed: if the gateway cannot be found, default_gateways raises.
        protected = [*self.settings.protected_ips, *local_addresses(), *default_gateways()]
        check_blockable(ip, protected)
        return ip

    def commands(self, args: BlockIpArgs, now: datetime | None = None) -> list[list[str]]:
        """The exact commands ``run`` would execute (shown in the approval prompt)."""
        ip = self.check_target(args)
        return add_commands(rule_name(ip, now), ip)

    def run(self, args: BlockIpArgs, now: datetime | None = None) -> ActionRecord:
        require_admin(self.name)
        ip = self.check_target(args)
        name = rule_name(ip, now)
        for cmd in add_commands(name, ip):
            result = proc.run(cmd)
            if result.returncode != 0:
                self._delete_quietly(name)  # don't leave a half-applied block behind
                raise ToolError(f"netsh failed ({result.returncode}): {result.stdout.strip()}")
        return ActionRecord(tool=self.name, args={"ip": str(ip)}, undo_data={"rule_name": name})

    def undo_commands(self, record: ActionRecord) -> list[list[str]]:
        return [delete_command(str(record.undo_data.get("rule_name", "")))]

    def undo(self, record: ActionRecord) -> ActionRecord:
        if record.tool != self.name:
            raise ValueError(f"record belongs to {record.tool!r}, not {self.name!r}")
        if record.undone:
            raise ValueError("this action was already undone")
        require_admin(f"undo {self.name}")
        (cmd,) = self.undo_commands(record)
        result = proc.run(cmd)
        if result.returncode != 0:
            raise ToolError(f"netsh failed ({result.returncode}): {result.stdout.strip()}")
        return record.model_copy(update={"undone": True})

    def _delete_quietly(self, name: str) -> None:
        try:
            proc.run(delete_command(name))
        except (proc.ProcError, ValueError):
            pass  # rollback is best effort; the original error is what gets reported
