"""Phase 6: subagents, spawn cap, and the orchestrator using them."""

from pathlib import Path

import pytest

from cda.agents import AgentPool, ScanAgent, SpawnLimitError
from cda.audit import AuditLog
from cda.config import Settings, default_scope
from cda.models import Plan, ToolCall
from cda.orchestrator import Orchestrator, dedupe_steps
from cda.planner import PlanResult
from cda.policy import Policy
from cda.reporter import RuleSummarizer
from cda.tools import build_registry

SAMPLE_XML = (Path(__file__).parent.parent / "samples" / "nmap_sample.xml").read_text("utf-8")


def scan_call(target, profile="top_ports"):
    return ToolCall(tool="nmap_scan", args={"target": target, "profile": profile})


class FakePlanner:
    def __init__(self, *steps):
        self.steps = list(steps)

    def plan(self, goal):
        return PlanResult(plan=Plan(reasoning_summary="test", steps=self.steps), source="rules")


def make(tmp_path, *steps, max_agents=6, on_step=None, baseline_path=None):
    settings = Settings(max_agents=max_agents)
    audit = AuditLog(tmp_path / "audit.jsonl")
    policy = Policy(build_registry(settings, default_scope()), settings, audit=audit)
    return Orchestrator(
        FakePlanner(*steps),
        policy,
        audit,
        summarizer=RuleSummarizer(),
        reports_dir=tmp_path / "reports",
        max_agents=max_agents,
        on_step=on_step,
        baseline_path=baseline_path,
    )


# --- pool ------------------------------------------------------------------------------


def test_pool_enforces_spawn_cap():
    pool = AgentPool(cap=2)
    pool.spawn(ScanAgent, execute=lambda step: None)
    pool.spawn(ScanAgent, execute=lambda step: None)
    with pytest.raises(SpawnLimitError):
        pool.spawn(ScanAgent, execute=lambda step: None)
    assert len(pool.agents) == 2
    assert [a.name for a in pool.agents] == ["scan-1", "scan-2"]


def test_settings_require_room_for_the_core_agents():
    with pytest.raises(ValueError):
        Settings(max_agents=3)


# --- orchestrator with agents ------------------------------------------------------------


def test_full_run_produces_report_with_severities(tmp_path, fake_proc):
    fake_proc.queue(stdout=SAMPLE_XML)
    report = make(tmp_path, scan_call("192.168.1.0/24")).run("scan my network")
    severities = {f.severity for f in report.findings}
    assert {"high", "medium"} <= severities  # Telnet / RDP high, SMB medium in the sample
    assert report.summary_source == "rules"
    md = next(p for p in report.report_paths if p.name == "report.md").read_text("utf-8")
    assert "HIGH" in md and "Recommendation" in md


def test_one_scan_agent_per_target_up_to_the_cap(tmp_path, fake_proc):
    targets = [f"192.168.{i}.0/24" for i in range(5)]
    for _ in targets:
        fake_proc.queue(stdout=SAMPLE_XML)
    orchestrator = make(tmp_path, *[scan_call(t) for t in targets], max_agents=5)
    report = orchestrator.run("scan five subnets")
    assert len(report.outcomes) == 5 and all(o.status == "done" for o in report.outcomes)
    names = report.agents
    assert len(names) <= 5
    assert names.count("analysis-1") == 1 and names.count("report-1") == 1
    assert len([n for n in names if n.startswith("scan-")]) == 3  # 5 - analysis - report


def test_change_steps_go_to_remediation_agent_and_stay_gated(tmp_path, fake_proc, fake_host):
    report = make(tmp_path, ToolCall(tool="block_ip", args={"ip": "192.168.1.99"})).run("block")
    assert [o.status for o in report.outcomes] == ["dry_run"]
    assert "remediation-1" in report.agents
    assert fake_proc.calls == []


def test_progress_callback_sees_every_step(tmp_path, fake_proc):
    seen = []
    steps = [scan_call("192.168.1.0/24"), ToolCall(tool="list_firewall_rules", args={})]
    make(tmp_path, *steps, on_step=lambda i, n, step: seen.append((i, n, step.tool))).run("x")
    assert seen == [(1, 2, "nmap_scan"), (2, 2, "list_firewall_rules")]


def test_no_steps_means_no_report(tmp_path):
    report = make(tmp_path).run("nothing")
    assert report.report_paths == []


# --- dedupe -------------------------------------------------------------------------------


def test_dedupe_drops_top_ports_when_services_covers_it():
    steps = [
        scan_call("192.168.1.0/24", "top_ports"),
        scan_call("192.168.1.0/24", "services"),
        scan_call("10.0.0.0/24", "top_ports"),
        scan_call("10.0.0.0/24", "top_ports"),  # exact duplicate
        ToolCall(tool="list_listening_ports", args={}),
    ]
    kept, removed = dedupe_steps(steps)
    assert kept == [steps[1], steps[2], steps[4]]
    assert removed == [steps[0], steps[3]]


def test_second_scan_flags_new_open_port(tmp_path, fake_proc):
    baseline = tmp_path / "reports" / "baseline.json"
    fake_proc.queue(stdout=SAMPLE_XML)
    first = make(tmp_path, scan_call("192.168.1.0/24"), baseline_path=baseline).run("scan")
    assert not any("since last scan" in f.title for f in first.findings)

    fake_proc.queue(stdout=SAMPLE_XML.replace('portid="80"', 'portid="8081"'))
    second = make(tmp_path, scan_call("192.168.1.0/24"), baseline_path=baseline).run("scan")
    new = [(f.host, f.port, f.severity) for f in second.findings if "since last scan" in f.title]
    assert new == [("192.168.1.1", 8081, "medium")]
