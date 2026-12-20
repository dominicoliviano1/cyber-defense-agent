"""Subagents: small classes that each do one job, talking only through typed messages.

- ScanAgent runs read-only tool calls (one agent per scan target, up to the cap).
- AnalysisAgent turns outcomes into findings in the shared FindingsStore.
- RemediationAgent handles change calls; they still pass the policy gate, so
  nothing is applied without dry-run being off, admin rights and a typed "yes".
- ReportAgent writes the summary and report files.

Agents never call tools directly: ScanAgent and RemediationAgent get an
``execute`` function that sends each call through Policy. Agents run one at a
time, so only one model is loaded in RAM.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import ClassVar, Literal

from pydantic import BaseModel, Field

from cda.findings import FindingsStore, analyze, compare_baseline, load_baseline, save_baseline
from cda.models import Finding, ToolCall
from cda.planner import PlanResult
from cda.policy import Outcome
from cda.reporter import ReportData, RuleSummarizer, Summarizer, write_report
from cda.tools.nmap_scan import ScanResult

Execute = Callable[[ToolCall], Outcome]


class SpawnLimitError(RuntimeError):
    """The agent cap for this run is reached."""


# --- messages ----------------------------------------------------------------------------


class StepsTask(BaseModel):
    steps: list[ToolCall]


class StepsDone(BaseModel):
    agent: str
    outcomes: list[Outcome]


class AnalysisTask(BaseModel):
    outcomes: list[Outcome]


class AnalysisDone(BaseModel):
    agent: str
    new_findings: int


class ReportTask(BaseModel):
    goal: str
    planned: PlanResult
    outcomes: list[Outcome]
    audit_log: str = ""


class ReportDone(BaseModel):
    agent: str
    summary: str
    summary_source: Literal["llm", "rules"]
    findings: list[Finding]
    paths: list[Path] = Field(default_factory=list)


# --- agents ------------------------------------------------------------------------------


class Agent:
    kind: ClassVar[str]

    def __init__(self, name: str) -> None:
        self.name = name


class ScanAgent(Agent):
    kind = "scan"

    def __init__(self, name: str, execute: Execute) -> None:
        super().__init__(name)
        self.execute = execute

    def run(self, task: StepsTask) -> StepsDone:
        return StepsDone(agent=self.name, outcomes=[self.execute(s) for s in task.steps])


class RemediationAgent(ScanAgent):
    """Same mechanics as ScanAgent, for change calls; the policy gate does the approving."""

    kind = "remediation"


class AnalysisAgent(Agent):
    kind = "analysis"

    def __init__(self, name: str, store: FindingsStore, baseline_path: Path | None = None) -> None:
        super().__init__(name)
        self.store = store
        self.baseline_path = baseline_path

    def run(self, task: AnalysisTask) -> AnalysisDone:
        before = len(self.store.all())
        self.store.add(analyze(task.outcomes))
        scans = [
            o.result
            for o in task.outcomes
            if o.status == "done" and isinstance(o.result, ScanResult)
        ]  # noqa: E501
        if self.baseline_path and scans:
            changes, baseline = compare_baseline(scans, load_baseline(self.baseline_path))
            self.store.add(changes)
            save_baseline(self.baseline_path, baseline)
        return AnalysisDone(agent=self.name, new_findings=len(self.store.all()) - before)


class ReportAgent(Agent):
    kind = "report"

    def __init__(
        self,
        name: str,
        store: FindingsStore,
        summarizer: Summarizer | None = None,
        reports_dir: Path | None = None,
    ) -> None:
        super().__init__(name)
        self.store = store
        self.summarizer = summarizer or RuleSummarizer()
        self.reports_dir = reports_dir

    def run(self, task: ReportTask) -> ReportDone:
        findings = self.store.all()
        summary = self.summarizer.summarize(findings)
        paths: list[Path] = []
        if self.reports_dir is not None:
            data = ReportData(
                goal=task.goal,
                planned=task.planned,
                outcomes=task.outcomes,
                findings=findings,
                summary=summary.text,
                summary_source=summary.source,
                audit_log=task.audit_log,
            )
            paths = write_report(data, self.reports_dir)
        return ReportDone(
            agent=self.name,
            summary=summary.text,
            summary_source=summary.source,
            findings=findings,
            paths=paths,
        )


# --- pool --------------------------------------------------------------------------------


class AgentPool:
    """Creates agents with names like scan-1, scan-2 and refuses to exceed ``cap``."""

    def __init__(self, cap: int, on_spawn: Callable[[Agent], None] | None = None) -> None:
        self.cap = cap
        self.agents: list[Agent] = []
        self.on_spawn = on_spawn

    def spawn(self, cls: type[Agent], **kwargs: object) -> Agent:
        if len(self.agents) >= self.cap:
            raise SpawnLimitError(f"agent cap of {self.cap} reached")
        number = sum(a.kind == cls.kind for a in self.agents) + 1
        agent = cls(f"{cls.kind}-{number}", **kwargs)  # type: ignore[arg-type]
        self.agents.append(agent)
        if self.on_spawn:
            self.on_spawn(agent)
        return agent
