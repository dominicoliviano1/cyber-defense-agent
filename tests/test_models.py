import pytest
from pydantic import ValidationError

from cda.models import ActionRecord, Finding, Plan, ToolCall


def test_plan_parses_spec_example():
    plan = Plan.model_validate_json(
        '{"reasoning_summary": "scan LAN", "steps": [{"tool": "nmap_scan",'
        ' "args": {"target": "192.168.1.0/24", "profile": "top_ports"}}]}'
    )
    assert plan.steps[0].tool == "nmap_scan"
    assert plan.steps[0].args["profile"] == "top_ports"


@pytest.mark.parametrize(
    "data",
    [
        {"reasoning_summary": "x", "steps": [], "extra": 1},  # extra field
        {"reasoning_summary": "x" * 301, "steps": []},  # summary too long
        {"reasoning_summary": "x", "steps": [{"tool": "nmap_scan", "cmd": "rm"}]},
        {"reasoning_summary": "x", "steps": [{"tool": "nmap scan; rm"}]},  # bad tool name
        {"reasoning_summary": "x", "steps": [{"tool": "t"}] * 21},  # too many steps
        {"steps": []},  # missing summary
    ],
)
def test_plan_rejects_bad_llm_output(data):
    with pytest.raises(ValidationError):
        Plan.model_validate(data)


def test_finding_defaults_and_limits():
    f = Finding(
        title="RDP exposed",
        severity="high",
        host="192.168.1.20",
        port=3389,
        evidence="3389/tcp open on 0.0.0.0",
        recommendation="Disable RDP or restrict it to the LAN",
        fix_tool=ToolCall(tool="block_ip", args={"ip": "192.168.1.99"}),
    )
    assert f.status == "open"
    assert f.requires_internet is False
    assert f.id
    with pytest.raises(ValidationError):
        Finding(**{**f.model_dump(), "severity": "scary"})
    with pytest.raises(ValidationError):
        Finding(**{**f.model_dump(), "port": 70000})


def test_action_record_round_trips_json():
    rec = ActionRecord(
        tool="block_ip", args={"ip": "192.168.1.99"}, undo_data={"rules": ["CDA-BLOCK-x"]}
    )
    again = ActionRecord.model_validate_json(rec.model_dump_json())
    assert again == rec
    assert again.timestamp.tzinfo is not None
