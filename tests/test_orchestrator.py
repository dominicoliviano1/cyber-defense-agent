"""Phase 5: goal -> plan -> policy -> outcomes, end to end with fakes; and `cda run`."""

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from cda import cli
from cda.audit import AuditLog, verify_log
from cda.cli import app
from cda.config import Settings, default_scope
from cda.models import Plan, ToolCall
from cda.orchestrator import Orchestrator
from cda.planner import PlannerError, PlanResult
from cda.policy import Policy
from cda.tools import build_registry

SAMPLE_XML = (Path(__file__).parent.parent / "samples" / "nmap_sample.xml").read_text("utf-8")


class FakePlanner:
    def __init__(self, *steps, source="llm"):
        self.result = PlanResult(
            plan=Plan(reasoning_summary="test plan", steps=list(steps)), source=source
        )

    def plan(self, goal):
        return self.result


def make(tmp_path, planner, **policy_kw):
    settings = Settings()
    audit = AuditLog(tmp_path / "audit.jsonl")
    policy = Policy(build_registry(settings, default_scope()), settings, audit=audit, **policy_kw)
    return Orchestrator(planner, policy, audit), tmp_path / "audit.jsonl"


def events(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def test_run_executes_plan_and_audits_everything(tmp_path, fake_proc, fake_host):
    fake_proc.queue(stdout=SAMPLE_XML)
    planner = FakePlanner(
        ToolCall(tool="nmap_scan", args={"target": "192.168.1.0/24"}),
        ToolCall(tool="nmap_scan", args={"target": "8.8.8.8"}),
        ToolCall(tool="block_ip", args={"ip": "192.168.1.99"}),
    )
    orchestrator, log = make(tmp_path, planner)
    report = orchestrator.run("scan and block")

    assert [o.status for o in report.outcomes] == ["done", "refused", "dry_run"]
    assert len(fake_proc.calls) == 1  # only the in-scope scan ran
    core = {"goal", "plan", "tool_call"}
    assert [(e["event"], e["actor"]) for e in events(log) if e["event"] in core] == [
        ("goal", "user"),
        ("plan", "llm"),
        ("tool_call", "system"),
        ("tool_call", "system"),
        ("tool_call", "system"),
    ]
    assert verify_log(log).ok


def test_rule_plans_are_attributed_to_system(tmp_path):
    orchestrator, log = make(tmp_path, FakePlanner(source="rules"))
    report = orchestrator.run("nothing")
    assert report.outcomes == []
    assert events(log)[1]["actor"] == "system"


# --- cda run ----------------------------------------------------------------------

runner = CliRunner()


@pytest.fixture
def workdir(tmp_path, monkeypatch, fake_host):
    """Run the CLI in an empty folder: default settings and scope, log in ./logs."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "detect_home_network", lambda scope, max_addresses: None)
    return tmp_path


def test_cli_run_with_rules(workdir, fake_proc):
    result = runner.invoke(app, ["run", "check this pc", "--no-llm"])
    assert result.exit_code == 0, result.output
    assert "Plan (rules)" in result.output
    assert "list_listening_ports" in result.output
    assert "list_firewall_rules" in result.output
    assert "Running step 1/2" in result.output
    assert "Findings (" in result.output
    assert "Report: " in result.output
    assert list((workdir / "reports").glob("*/report.html"))
    assert verify_log(workdir / "logs" / "audit.jsonl").ok


def test_cli_run_falls_back_when_ollama_is_down(workdir, fake_proc, monkeypatch):
    def down(self, messages, schema):
        raise PlannerError("cannot reach Ollama")

    monkeypatch.setattr(cli.OllamaClient, "chat", down)
    result = runner.invoke(app, ["run", "block 192.168.1.99"])
    assert result.exit_code == 0, result.output
    assert "cannot reach Ollama" in result.output
    assert "Plan (rules)" in result.output
    assert "DRY_RUN" in result.output
    assert "netsh advfirewall firewall add rule" in result.output
    assert fake_proc.calls == []


def test_cli_apply_asks_and_respects_no(workdir, fake_proc, as_admin):
    (workdir / "config").mkdir()
    (workdir / "config" / "settings.yaml").write_text("dry_run: false\n", encoding="utf-8")
    result = runner.invoke(app, ["run", "block 192.168.1.99", "--no-llm", "--apply"], input="no\n")
    assert result.exit_code == 0, result.output
    assert "Type 'yes' to run" in result.output
    assert "REJECTED" in result.output
    assert fake_proc.calls == []


def test_cli_apply_yes_blocks(workdir, fake_proc, as_admin):
    (workdir / "config").mkdir()
    (workdir / "config" / "settings.yaml").write_text("dry_run: false\n", encoding="utf-8")
    result = runner.invoke(app, ["run", "block 192.168.1.99", "--no-llm", "--apply"], input="yes\n")
    assert result.exit_code == 0, result.output
    assert "DONE" in result.output
    assert len(fake_proc.calls) == 2  # inbound + outbound rule


def test_cli_bad_config_exits_2(workdir):
    (workdir / "config").mkdir()
    (workdir / "config" / "scope.yaml").write_text("entries:\n  - cidr: 8.8.8.0/24\n", "utf-8")
    result = runner.invoke(app, ["run", "scan my network", "--no-llm"])
    assert result.exit_code == 2
