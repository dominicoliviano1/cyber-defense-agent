import ipaddress
from datetime import UTC, datetime

import pytest

from cda.models import ActionRecord
from cda.tools import firewall
from cda.tools.base import ToolError
from cda.tools.firewall import BlockIpTool, delete_command, parse_default_gateways
from cda.util import admin

NOW = datetime(2026, 12, 20, 10, 15, 0, tzinfo=UTC)
NAME = "CDA-BLOCK-192.168.1.99-20261220T101500Z"


@pytest.fixture
def tool(settings, scope, monkeypatch):
    """block_ip with this PC's IP and gateway faked, so nothing real is queried."""
    monkeypatch.setattr(firewall, "local_addresses", lambda: {ipaddress.ip_address("192.168.1.14")})
    monkeypatch.setattr(firewall, "default_gateways", lambda: {ipaddress.ip_address("192.168.1.1")})
    return BlockIpTool(settings, scope)


@pytest.fixture
def as_admin(monkeypatch):
    monkeypatch.setattr(admin, "is_admin", lambda: True)


@pytest.fixture
def not_admin(monkeypatch):
    monkeypatch.setattr(admin, "is_admin", lambda: False)


# --- command construction (nothing runs) -------------------------------------


def test_block_commands_inbound_and_outbound(tool):
    cmds = tool.commands(tool.validate({"ip": "192.168.1.99"}), now=NOW)
    base = ["netsh", "advfirewall", "firewall", "add", "rule", f"name={NAME}"]
    assert cmds == [
        [*base, "dir=in", "action=block", "remoteip=192.168.1.99"],
        [*base, "dir=out", "action=block", "remoteip=192.168.1.99"],
    ]


def test_public_ip_can_be_blocked(tool):
    # Blocking an attacker's public IP is the main use; no scan-scope check here.
    cmds = tool.commands(tool.validate({"ip": "203.0.113.7"}), now=NOW)
    assert cmds[0][-1] == "remoteip=203.0.113.7"


def test_ipv6_block_command(tool):
    cmds = tool.commands(tool.validate({"ip": "2001:db8::5"}), now=NOW)
    assert cmds[0][5] == "name=CDA-BLOCK-2001:db8::5-20261220T101500Z"


def test_delete_command():
    assert delete_command(NAME) == [
        "netsh", "advfirewall", "firewall", "delete", "rule", f"name={NAME}"
    ]  # fmt: skip


@pytest.mark.parametrize(
    "name",
    ["", "Core Networking - DNS (UDP-Out)", "all", "CDA-BLOCK-1.2.3.4", f"{NAME} dir=in"],
)
def test_delete_refuses_rules_we_did_not_create(name):
    with pytest.raises(ValueError):
        delete_command(name)


@pytest.mark.parametrize(
    ("ip", "reason"),
    [
        ("127.0.0.1", "loopback"),
        ("::1", "loopback"),
        ("0.0.0.0", "unspecified"),
        ("192.168.1.14", "protected"),  # this PC
        ("192.168.1.1", "protected"),  # gateway
        ("192.168.1.250", "protected"),  # protected_ips in settings
    ],
)
def test_refused_targets(tool, ip, reason):
    with pytest.raises(ValueError, match=reason):
        tool.commands(tool.validate({"ip": ip}))


@pytest.mark.parametrize("ip", ["192.168.1.0/24", "evil.com", "1.2.3.4 dir=in", ""])
def test_malformed_ip_refused(tool, ip):
    with pytest.raises(ValueError):
        tool.commands(tool.validate({"ip": ip}))


def test_gateway_lookup_failure_fails_closed(settings, scope, monkeypatch, fake_proc):
    monkeypatch.setattr(firewall, "local_addresses", set)
    fake_proc.queue(returncode=1)
    tool = BlockIpTool(settings, scope)
    with pytest.raises(ToolError, match="gateway"):
        tool.commands(tool.validate({"ip": "192.168.1.99"}))


ROUTE_PRINT = """\
IPv4 Route Table
===========================================================================
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0         26.0.0.1     26.12.81.175   9257
          0.0.0.0          0.0.0.0      192.168.1.1     192.168.1.14     35
          0.0.0.0          0.0.0.0         On-link      10.0.0.5       5
===========================================================================
Persistent Routes:
  Network Address          Netmask  Gateway Address  Metric
          0.0.0.0          0.0.0.0         26.0.0.1    9256
"""


def test_parse_default_gateways():
    assert parse_default_gateways(ROUTE_PRINT) == {
        ipaddress.ip_address("26.0.0.1"),
        ipaddress.ip_address("192.168.1.1"),
    }


# --- run / undo (netsh is faked) ---------------------------------------------


def test_run_refuses_without_admin(tool, not_admin, fake_proc):
    with pytest.raises(PermissionError, match="block_ip"):
        tool.run(tool.validate({"ip": "192.168.1.99"}))
    assert fake_proc.calls == []


def test_run_executes_both_rules_and_records_name(tool, as_admin, fake_proc):
    record = tool.run(tool.validate({"ip": "192.168.1.99"}), now=NOW)
    assert fake_proc.calls == tool.commands(tool.validate({"ip": "192.168.1.99"}), now=NOW)
    assert record.tool == "block_ip"
    assert record.undo_data == {"rule_name": NAME}
    assert record.undone is False


def test_run_rolls_back_when_second_rule_fails(tool, as_admin, fake_proc):
    fake_proc.queue(0)
    fake_proc.queue(1, "The requested operation requires elevation")
    with pytest.raises(ToolError):
        tool.run(tool.validate({"ip": "192.168.1.99"}), now=NOW)
    assert fake_proc.calls[-1] == delete_command(NAME)


def test_undo_deletes_rule(tool, as_admin, fake_proc):
    record = ActionRecord(
        tool="block_ip", args={"ip": "192.168.1.99"}, undo_data={"rule_name": NAME}
    )
    undone = tool.undo(record)
    assert fake_proc.calls == [delete_command(NAME)]
    assert undone.undone is True
    assert record.undone is False  # original record is not mutated


def test_undo_refuses_without_admin(tool, not_admin, fake_proc):
    record = ActionRecord(tool="block_ip", args={}, undo_data={"rule_name": NAME})
    with pytest.raises(PermissionError):
        tool.undo(record)
    assert fake_proc.calls == []


@pytest.mark.parametrize(
    "record",
    [
        ActionRecord(tool="block_ip", args={}, undo_data={"rule_name": NAME}, undone=True),
        ActionRecord(tool="other_tool", args={}, undo_data={"rule_name": NAME}),
        ActionRecord(tool="block_ip", args={}, undo_data={"rule_name": "Remote Desktop"}),
        ActionRecord(tool="block_ip", args={}, undo_data={}),
    ],
)
def test_undo_refuses_bad_records(tool, as_admin, fake_proc, record):
    with pytest.raises(ValueError):
        tool.undo(record)
    assert fake_proc.calls == []


def test_undo_raises_when_netsh_fails(tool, as_admin, fake_proc):
    fake_proc.queue(1, "No rules match the specified criteria.")
    record = ActionRecord(tool="block_ip", args={}, undo_data={"rule_name": NAME})
    with pytest.raises(ToolError, match="No rules match"):
        tool.undo(record)
