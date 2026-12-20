"""Agent loop: goal -> planner -> policy (one step at a time) -> outcomes, all audited."""

from __future__ import annotations

from typing import Protocol

from pydantic import BaseModel

from cda.audit import AuditLog
from cda.planner import PlanResult
from cda.policy import Outcome, Policy


class Planner(Protocol):
    def plan(self, goal: str) -> PlanResult: ...


class RunReport(BaseModel):
    goal: str
    planned: PlanResult
    outcomes: list[Outcome]


class Orchestrator:
    def __init__(self, planner: Planner, policy: Policy, audit: AuditLog) -> None:
        self.planner = planner
        self.policy = policy
        self.audit = audit

    def make_plan(self, goal: str) -> PlanResult:
        self.audit.record("goal", "user", {"goal": goal})
        planned = self.planner.plan(goal)
        actor = "system" if planned.source == "rules" else "llm"
        self.audit.record("plan", actor, planned.model_dump(mode="json"))
        return planned

    def execute(self, goal: str, planned: PlanResult) -> RunReport:
        outcomes = [self.policy.execute(step) for step in planned.plan.steps]
        return RunReport(goal=goal, planned=planned, outcomes=outcomes)

    def run(self, goal: str) -> RunReport:
        return self.execute(goal, self.make_plan(goal))
