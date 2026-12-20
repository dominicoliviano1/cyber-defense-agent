"""Phase 3 acceptance: change tools never run without approval; blocked targets are refused."""

from pathlib import Path

import pytest

from cda.config import Settings, default_scope
from cda.models import ActionRecord, ToolCall
from cda.policy import ApprovalRequest, Policy, console_approver
from cda.tools import build_registry
from cda.tools.firewall import delete_command

SAMPLE_XML = (Path(__file__).parent.parent / "samples" / "nmap_sample.xml").read_text("utf-8")
BLOCK = ToolCall(tool="block_ip", args={"ip": "192.168.1.99"})
SCAN = ToolCall(tool="nmap_scan", args={"target": "192.168.1.0/24", "profile": "top_ports"})


class Approver:
    """Records every approval request and answers with a fixed decision."""

    def __init__(self, answer: bool):
        self.answer = answer
        self.requests: list[ApprovalRequest] = []

    def __call__(self, request: ApprovalRequest) -> bool:
        self.requests.append(request)
        return self.answer


def make_policy(approver=None, apply=False, **settings_kw):
    settings = Settings(**{"protected_ips": ["192.168.1.250"], **settings_kw})
    registry = build_registry(settings, default_scope())
    return Policy(registry, settings, approver=approver, apply=apply)


@pytest.fixture(autouse=True)
def _fakes(fake_host):
    """Every test here fakes this PC's IP and gateway lookups."""


# --- refusals: nothing runs, nobody is asked ---------------------------------


@pytest.mark.parametrize(
    ("call", "reason"),
    [
        (ToolCall(tool="rm_rf", args={}), "unknown tool"),
        (ToolCall(tool="nmap_scan", args={"target": "8.8.8.8"}), "outside the authorized scope"),
        (ToolCall(tool="nmap_scan", args={"target": "10.0.0.0/16"}), "limit is 256"),
        (ToolCall(tool="nmap_scan", args={"target": "10.0.0.1", "flags": "-A"}), "flags"),
        (ToolCall(tool="nmap_scan", args={"target": "10.0.0.1", "profile": "evil"}), "profile"),
        (ToolCall(tool="block_ip", args={"ip": "127.0.0.1"}), "loopback"),
        (ToolCall(tool="block_ip", args={"ip": "192.168.1.1"}), "protected"),  # gateway
        (ToolCall(tool="block_ip", args={"ip": "192.168.1.14"}), "protected"),  # this PC
        (ToolCall(tool="block_ip", args={"ip": "192.168.1.250"}), "protected"),  # settings
        (ToolCall(tool="block_ip", args={"ip": "1.2.3.4; netsh ..."}), "not a valid IP"),
    ],
)
def test_blocked_calls_are_refused(fake_proc, as_admin, call, reason):
    approver = Approver(True)
    policy = make_policy(approver, apply=True, dry_run=False)
    outcome = policy.execute(call)
    assert outcome.status == "refused"
    assert reason in outcome.reason
    assert fake_proc.calls == []
    assert approver.requests == []


# --- read tools run automatically --------------------------------------------


def test_read_tool_runs_without_approval(fake_proc):
    fake_proc.queue(stdout=SAMPLE_XML)
    approver = Approver(False)
    outcome = make_policy(approver).execute(SCAN)
    assert outcome.status == "done"
    assert len(outcome.result.hosts) == 3
    assert outcome.commands == fake_proc.calls  # what was shown is what ran
    assert approver.requests == []


def test_read_tool_failure_is_reported(fake_proc):
    fake_proc.queue(returncode=1, stderr="boom")
    outcome = make_policy().execute(SCAN)
    assert outcome.status == "failed"
    assert "boom" in outcome.reason


# --- change tools: dry run is the default ------------------------------------


@pytest.mark.parametrize(
    ("dry_run_setting", "apply"),
    [(True, False), (True, True), (False, False)],  # only dry_run: false AND --apply runs
)
def test_change_tool_is_dry_run_unless_both_switches_on(
    fake_proc, as_admin, dry_run_setting, apply
):
    approver = Approver(True)
    outcome = make_policy(approver, apply=apply, dry_run=dry_run_setting).execute(BLOCK)
    assert outcome.status == "dry_run"
    assert outcome.commands[0][:5] == ["netsh", "advfirewall", "firewall", "add", "rule"]
    assert fake_proc.calls == []
    assert approver.requests == []


def test_default_settings_are_dry_run(fake_proc, as_admin):
    assert make_policy(Approver(True), apply=True).execute(BLOCK).status == "dry_run"


def test_dry_run_works_without_admin(fake_proc, not_admin):
    assert make_policy().execute(BLOCK).status == "dry_run"


# --- change tools: approval gate ---------------------------------------------


def live_policy(approver):
    return make_policy(approver, apply=True, dry_run=False)


def test_change_tool_never_runs_when_rejected(fake_proc, as_admin):
    approver = Approver(False)
    outcome = live_policy(approver).execute(BLOCK)
    assert outcome.status == "rejected"
    assert fake_proc.calls == []
    assert len(approver.requests) == 1


def test_change_tool_never_runs_without_an_approver(fake_proc, as_admin):
    outcome = make_policy(None, apply=True, dry_run=False).execute(BLOCK)
    assert outcome.status == "rejected"
    assert fake_proc.calls == []


def test_approved_change_runs_exactly_the_shown_commands(fake_proc, as_admin):
    approver = Approver(True)
    policy = live_policy(approver)
    outcome = policy.execute(BLOCK)
    assert outcome.status == "done"
    (request,) = approver.requests
    assert request.tool == "block_ip"
    assert request.action == "run"
    assert fake_proc.calls == request.commands == outcome.commands
    assert isinstance(outcome.result, ActionRecord)
    assert policy.applied == [outcome.result]


def test_not_admin_is_refused_before_asking(fake_proc, not_admin):
    approver = Approver(True)
    outcome = live_policy(approver).execute(BLOCK)
    assert outcome.status == "refused"
    assert "administrator" in outcome.reason
    assert approver.requests == []
    assert fake_proc.calls == []


def test_change_failure_is_reported(fake_proc, as_admin):
    fake_proc.queue(1, "access denied")
    outcome = live_policy(Approver(True)).execute(BLOCK)
    assert outcome.status == "failed"


# --- undo goes through the same gate -----------------------------------------


def test_undo_needs_approval_and_marks_record(fake_proc, as_admin):
    approver = Approver(True)
    policy = live_policy(approver)
    record = policy.execute(BLOCK).result
    fake_proc.calls.clear()

    outcome = policy.undo(record)
    assert outcome.status == "done"
    assert approver.requests[-1].action == "undo"
    assert fake_proc.calls == [delete_command(record.undo_data["rule_name"])]
    assert outcome.result.undone is True
    assert policy.applied == [outcome.result]


def test_rejected_undo_runs_nothing(fake_proc, as_admin):
    record = ActionRecord(
        tool="block_ip", args={}, undo_data={"rule_name": "CDA-BLOCK-1.2.3.4-20261220T101500Z"}
    )
    outcome = live_policy(Approver(False)).undo(record)
    assert outcome.status == "rejected"
    assert fake_proc.calls == []


def test_undo_in_dry_run_only_shows_command(fake_proc, as_admin):
    record = ActionRecord(
        tool="block_ip", args={}, undo_data={"rule_name": "CDA-BLOCK-1.2.3.4-20261220T101500Z"}
    )
    outcome = make_policy(Approver(True)).undo(record)
    assert outcome.status == "dry_run"
    assert outcome.commands == [delete_command("CDA-BLOCK-1.2.3.4-20261220T101500Z")]
    assert fake_proc.calls == []


@pytest.mark.parametrize(
    "record",
    [
        ActionRecord(tool="nmap_scan", args={}),  # read tool
        ActionRecord(tool="nope", args={}),  # unknown tool
        ActionRecord(tool="block_ip", args={}, undo_data={"rule_name": "Remote Desktop"}),
    ],
)
def test_bad_undo_is_refused(fake_proc, as_admin, record):
    approver = Approver(True)
    outcome = live_policy(approver).undo(record)
    assert outcome.status == "refused"
    assert approver.requests == []
    assert fake_proc.calls == []


# --- session limit -----------------------------------------------------------


def test_session_limit(fake_proc):
    policy = make_policy(max_actions_per_session=2)
    listing = ToolCall(tool="list_firewall_rules", args={})
    assert policy.execute(ToolCall(tool="nope", args={})).status == "refused"  # not counted
    assert policy.execute(listing).status == "done"
    assert policy.execute(BLOCK).status == "dry_run"  # previews count too
    outcome = policy.execute(listing)
    assert outcome.status == "refused"
    assert "limit of 2" in outcome.reason
    assert len(fake_proc.calls) == 1


# --- console approval prompt -------------------------------------------------


def prompt(answer, printed):
    request = ApprovalRequest(
        tool="block_ip",
        action="run",
        args={"ip": "192.168.1.99"},
        commands=[["netsh", "advfirewall", "firewall", "add", "rule", "name=CDA-X", "dir=in"]],
    )

    def fake_input(_text):
        if isinstance(answer, BaseException):
            raise answer
        return answer

    return console_approver(request, input_fn=fake_input, print_fn=printed.append)


@pytest.mark.parametrize(("answer", "approved"), [("yes", True), (" YES ", True), ("y", False),
                                                  ("", False), ("no", False)])  # fmt: skip
def test_console_approver_needs_the_word_yes(answer, approved):
    assert prompt(answer, []) is approved


@pytest.mark.parametrize("error", [EOFError(), KeyboardInterrupt()])
def test_console_approver_treats_ctrl_c_and_eof_as_no(error):
    assert prompt(error, []) is False


def test_console_approver_shows_exact_command():
    printed: list[str] = []
    prompt("no", printed)
    assert "netsh advfirewall firewall add rule name=CDA-X dir=in" in "\n".join(printed)
