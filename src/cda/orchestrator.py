"""Agent loop: goal -> plan -> subagents (through policy) -> findings -> report, all audited."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Literal, Protocol

from pydantic import BaseModel, Field

from cda.agents import (
    AgentPool,
    AnalysisAgent,
    AnalysisTask,
    RemediationAgent,
    ReportAgent,
    ReportTask,
    ScanAgent,
    SpawnLimitError,
    StepsTask,
)
from cda.audit import AuditLog
from cda.findings import FindingsStore
from cda.models import Finding, ToolCall
from cda.planner import PlanResult
from cda.policy import Outcome, Policy
from cda.reporter import RuleSummarizer, Summarizer
from cda.util.validation import parse_target

OnStep = Callable[[int, int, ToolCall], None]


class Planner(Protocol):
    def plan(self, goal: str) -> PlanResult: ...


class RunReport(BaseModel):
    goal: str
    planned: PlanResult
    outcomes: list[Outcome]
    findings: list[Finding] = Field(default_factory=list)
    summary: str = ""
    summary_source: Literal["llm", "rules"] = "rules"
    report_paths: list[Path] = Field(default_factory=list)
    agents: list[str] = Field(default_factory=list)


def _target(step: ToolCall) -> str:
    raw = str(step.args.get("target", ""))
    try:
        return str(parse_target(raw))
    except ValueError:
        return raw  # policy will refuse it later; keep it as typed


def dedupe_steps(steps: list[ToolCall]) -> tuple[list[ToolCall], list[ToolCall]]:
    """Drop exact repeats, and top_ports scans already covered by a services scan."""
    with_services = {
        _target(s) for s in steps if s.tool == "nmap_scan" and s.args.get("profile") == "services"
    }
    kept: list[ToolCall] = []
    removed: list[ToolCall] = []
    seen: set[str] = set()
    for step in steps:
        args = {**step.args, "target": _target(step)} if "target" in step.args else step.args
        key = json.dumps([step.tool, args], sort_keys=True, default=str)
        covered = (
            step.tool == "nmap_scan"
            and step.args.get("profile", "top_ports") == "top_ports"
            and _target(step) in with_services
        )
        if covered or key in seen:
            removed.append(step)
        else:
            seen.add(key)
            kept.append(step)
    return kept, removed


class Orchestrator:
    def __init__(
        self,
        planner: Planner,
        policy: Policy,
        audit: AuditLog,
        *,
        summarizer: Summarizer | None = None,
        reports_dir: Path | None = None,
        max_agents: int = 6,
        on_step: OnStep | None = None,
        baseline_path: Path | None = None,
    ) -> None:
        self.planner = planner
        self.policy = policy
        self.audit = audit
        self.summarizer = summarizer or RuleSummarizer()
        self.reports_dir = reports_dir
        self.max_agents = max_agents
        self.on_step = on_step
        self.baseline_path = baseline_path
        self._done = 0
        self._total = 0

    def make_plan(self, goal: str) -> PlanResult:
        self.audit.record("goal", "user", {"goal": goal})
        planned = self.planner.plan(goal)
        kept, removed = dedupe_steps(planned.plan.steps)
        planned = planned.model_copy(
            update={"plan": planned.plan.model_copy(update={"steps": kept}), "removed": removed}
        )
        actor = "system" if planned.source == "rules" else "llm"
        self.audit.record("plan", actor, planned.model_dump(mode="json"))
        return planned

    def run(self, goal: str) -> RunReport:
        return self.execute(goal, self.make_plan(goal))

    def execute(self, goal: str, planned: PlanResult) -> RunReport:
        steps = planned.plan.steps
        if not steps:
            return RunReport(goal=goal, planned=planned, outcomes=[])
        self._done, self._total = 0, len(steps)

        store = FindingsStore()
        pool = AgentPool(self.max_agents, on_spawn=self._log_spawn)
        read, change = self._split(steps)
        # Core agents first, so the remaining capacity is what scan agents may use.
        analysis = pool.spawn(AnalysisAgent, store=store, baseline_path=self.baseline_path)
        reporter = pool.spawn(
            ReportAgent, store=store, summarizer=self.summarizer, reports_dir=self.reports_dir
        )
        remediation = pool.spawn(RemediationAgent, execute=self._step) if change else None

        outcomes: list[Outcome] = []
        scanners: list[ScanAgent] = []
        for i, group in enumerate(self._group_by_target(read)):
            try:
                scanner = pool.spawn(ScanAgent, execute=self._step)
                scanners.append(scanner)
            except SpawnLimitError:
                scanner = scanners[i % len(scanners)]  # cap reached: reuse an existing agent
            outcomes += scanner.run(StepsTask(steps=group)).outcomes
        if remediation:
            outcomes += remediation.run(StepsTask(steps=change)).outcomes

        analysis.run(AnalysisTask(outcomes=outcomes))
        done = reporter.run(
            ReportTask(
                goal=goal, planned=planned, outcomes=outcomes, audit_log=str(self.audit.path)
            )
        )
        self.audit.record("findings", "system", {"counts": store.counts(),
                                                 "findings": [f.model_dump(mode="json")
                                                              for f in done.findings]})  # fmt: skip
        summary_actor = "llm" if done.summary_source == "llm" else "system"
        self.audit.record("summary", summary_actor, {"summary": done.summary})
        self.audit.record("report", "system", {"paths": [str(p) for p in done.paths]})
        return RunReport(
            goal=goal,
            planned=planned,
            outcomes=outcomes,
            findings=done.findings,
            summary=done.summary,
            summary_source=done.summary_source,
            report_paths=done.paths,
            agents=[a.name for a in pool.agents],
        )

    def _step(self, step: ToolCall) -> Outcome:
        self._done += 1
        if self.on_step:
            self.on_step(self._done, self._total, step)
        return self.policy.execute(step)

    def _split(self, steps: list[ToolCall]) -> tuple[list[ToolCall], list[ToolCall]]:
        def is_change(step: ToolCall) -> bool:
            tool = self.policy.registry.get(step.tool)
            return tool is not None and tool.risk == "change"

        return [s for s in steps if not is_change(s)], [s for s in steps if is_change(s)]

    @staticmethod
    def _group_by_target(steps: list[ToolCall]) -> list[list[ToolCall]]:
        """One group per scan target (subnet), plus one for local inspection tools."""
        groups: dict[str, list[ToolCall]] = {}
        for step in steps:
            key = _target(step) if step.tool == "nmap_scan" else "local"
            groups.setdefault(key, []).append(step)
        return list(groups.values())

    def _log_spawn(self, agent: object) -> None:
        self.audit.record("agent_spawned", "system", {"agent": getattr(agent, "name", "?")})
