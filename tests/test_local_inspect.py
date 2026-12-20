from types import SimpleNamespace

import psutil
import pytest

from cda.tools.base import ToolError
from cda.tools.local_inspect import (
    SHOW_RULES_COMMAND,
    ListFirewallRulesTool,
    ListListeningPortsTool,
    parse_netsh_rules,
    summarize_listeners,
)


def conn(ip, port, status=psutil.CONN_LISTEN, pid=100):
    return SimpleNamespace(laddr=SimpleNamespace(ip=ip, port=port), status=status, pid=pid)


# --- list_listening_ports -----------------------------------------------------


def test_summarize_listeners_flags_exposed_risky_services():
    conns = [
        conn("0.0.0.0", 3389, pid=1),  # RDP on all interfaces: risky
        conn("127.0.0.1", 445, pid=4),  # SMB on loopback only: fine
        conn("::", 23, pid=2),  # Telnet on all IPv6 interfaces: risky
        conn("0.0.0.0", 8080, pid=3),  # not in the risky list
        conn("192.168.1.14", 50000, status=psutil.CONN_ESTABLISHED),  # not listening
        SimpleNamespace(laddr=(), status=psutil.CONN_LISTEN, pid=None),  # no address
    ]
    ports = summarize_listeners(conns, name_of=lambda pid: f"proc{pid}")
    assert [(p.address, p.port) for p in ports] == [
        ("::", 23),
        ("127.0.0.1", 445),
        ("0.0.0.0", 3389),
        ("0.0.0.0", 8080),
    ]
    risky = {p.port: p.note for p in ports if p.risky}
    assert risky == {
        23: "Telnet listening on all interfaces",
        3389: "RDP listening on all interfaces",
    }
    assert ports[2].process == "proc1"


def test_duplicate_sockets_are_merged():
    ports = summarize_listeners([conn("0.0.0.0", 80), conn("0.0.0.0", 80)], name_of=str)
    assert len(ports) == 1


def test_listening_ports_tool_uses_psutil(settings, scope, monkeypatch):
    monkeypatch.setattr(psutil, "net_connections", lambda kind: [conn("0.0.0.0", 445, pid=None)])
    tool = ListListeningPortsTool(settings, scope)
    (port,) = tool.run(tool.validate({}))
    assert port.risky and port.process == ""


def test_listening_ports_access_denied(settings, scope, monkeypatch):
    def denied(kind):
        raise psutil.AccessDenied()

    monkeypatch.setattr(psutil, "net_connections", denied)
    tool = ListListeningPortsTool(settings, scope)
    with pytest.raises(ToolError):
        tool.run(tool.validate({}))


def test_listening_ports_on_this_machine(settings, scope):
    # Read-only and local: safe to run for real, needs no admin.
    tool = ListListeningPortsTool(settings, scope)
    assert isinstance(tool.run(tool.validate({})), list)


# --- list_firewall_rules ------------------------------------------------------

NETSH_OUTPUT = """
Rule Name:                            Core Networking - Teredo (ICMPv6-Out)
----------------------------------------------------------------------
Enabled:                              Yes
Direction:                            Out
Profiles:                             Domain,Private,Public
Grouping:                             Core Networking
LocalIP:                              Any
RemoteIP:                             Any
Protocol:                             ICMPv6
                                      Type    Code
                                      128     Any
Edge traversal:                       No
Action:                               Allow

Rule Name:                            CDA-BLOCK-192.168.1.99-20261220T101500Z
----------------------------------------------------------------------
Enabled:                              Yes
Direction:                            In
Profiles:                             Domain,Private,Public
Grouping:
LocalIP:                              Any
RemoteIP:                             192.168.1.99/32
Protocol:                             Any
Edge traversal:                       No
Action:                               Block

Rule Name:                            Old: disabled rule
----------------------------------------------------------------------
Enabled:                              No
Direction:                            In
Action:                               Allow
Ok.
"""


def test_parse_netsh_rules():
    rules = parse_netsh_rules(NETSH_OUTPUT)
    assert [r.name for r in rules] == [
        "Core Networking - Teredo (ICMPv6-Out)",
        "CDA-BLOCK-192.168.1.99-20261220T101500Z",
        "Old: disabled rule",
    ]
    teredo, block, old = rules
    assert teredo.protocol == "ICMPv6"  # indented type/code table ignored
    assert (block.enabled, block.direction, block.action) == (True, "In", "Block")
    assert block.remote_ip == "192.168.1.99/32"
    assert old.enabled is False


def test_parse_empty_output():
    assert parse_netsh_rules("No rules match the specified criteria.") == []


def test_firewall_tool_filters_cda_rules(settings, scope, fake_proc):
    fake_proc.queue(stdout=NETSH_OUTPUT)
    tool = ListFirewallRulesTool(settings, scope)
    rules = tool.run(tool.validate({}))
    assert [r.name for r in rules] == ["CDA-BLOCK-192.168.1.99-20261220T101500Z"]
    assert fake_proc.calls == [SHOW_RULES_COMMAND]


def test_firewall_tool_all_rules(settings, scope, fake_proc):
    fake_proc.queue(stdout=NETSH_OUTPUT)
    tool = ListFirewallRulesTool(settings, scope)
    assert len(tool.run(tool.validate({"cda_only": False}))) == 3


def test_firewall_tool_no_rules_is_not_an_error(settings, scope, fake_proc):
    fake_proc.queue(1, "\nNo rules match the specified criteria.\n")
    tool = ListFirewallRulesTool(settings, scope)
    assert tool.run(tool.validate({})) == []


def test_firewall_tool_netsh_failure(settings, scope, fake_proc):
    fake_proc.queue(1, "The following command was not found")
    tool = ListFirewallRulesTool(settings, scope)
    with pytest.raises(ToolError):
        tool.run(tool.validate({}))
