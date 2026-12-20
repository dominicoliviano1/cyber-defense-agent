import pytest

from cda.models import ActionRecord
from cda.tools import build_registry


def test_registry_contains_exactly_the_allowed_tools(settings, scope):
    registry = build_registry(settings, scope)
    assert set(registry) == {"nmap_scan", "list_listening_ports", "list_firewall_rules", "block_ip"}


def test_risk_levels(settings, scope):
    risks = {name: tool.risk for name, tool in build_registry(settings, scope).items()}
    assert risks == {
        "nmap_scan": "read",
        "list_listening_ports": "read",
        "list_firewall_rules": "read",
        "block_ip": "change",
    }


def test_change_tools_have_commands_and_undo(settings, scope):
    for tool in build_registry(settings, scope).values():
        if tool.risk == "change":
            assert callable(tool.commands) and callable(tool.undo_commands)


def test_read_tools_cannot_undo(settings, scope):
    tool = build_registry(settings, scope)["nmap_scan"]
    with pytest.raises(NotImplementedError):
        tool.undo(ActionRecord(tool="nmap_scan", args={}))
