"""Command-line interface: ``cda run "<goal>"`` and ``cda verify-log``."""

from __future__ import annotations

import json
import subprocess  # noqa: S404 - only list2cmdline, to display commands
from pathlib import Path
from typing import Annotated

import typer

from cda.audit import AuditError, AuditLog, verify_log
from cda.config import ConfigError, load_scope, load_settings
from cda.models import ActionRecord, ToolCall
from cda.orchestrator import Orchestrator
from cda.planner import LLMPlanner, OllamaClient, RulePlanner, detect_home_network
from cda.policy import Outcome, Policy, console_approver
from cda.reporter import LLMSummarizer, RuleSummarizer, Summarizer
from cda.tools import build_registry
from cda.tools.nmap_scan import ScanResult

NOTICE = (
    "Authorized use only: scan and change only systems you own or have written permission "
    "to test. Not legal advice; see the README."
)

app = typer.Typer(help="Cyber Defense Agent: the LLM proposes, code disposes.")


@app.callback()
def main() -> None:
    """Print the authorized-use notice before every command."""
    typer.echo(NOTICE)


@app.command("verify-log")
def verify_log_command(
    path: Annotated[
        Path | None, typer.Argument(help="Audit log (default: audit_log in settings)")
    ] = None,
) -> None:
    """Check the audit log's hash chain. Exit 0 = intact, 1 = tampered, 2 = missing/bad config."""
    if path is None:
        try:
            path = load_settings().audit_log
        except ConfigError as exc:
            typer.echo(f"Config error: {exc}", err=True)
            raise typer.Exit(2) from exc
    if not path.exists():
        typer.echo(f"Log not found: {path}", err=True)
        raise typer.Exit(2)
    result = verify_log(path)
    if result.ok:
        typer.echo(f"OK: {path} has {result.entries} entries, chain intact.")
        return
    typer.echo(
        f"FAILED: {path} line {result.bad_line}: {result.message}. "
        f"The first {result.entries} entries are intact."
    )
    raise typer.Exit(1)


@app.command("run")
def run_command(
    goal: Annotated[str, typer.Argument(help='What to do, e.g. "scan my network"')],
    apply: Annotated[
        bool, typer.Option("--apply", help="Allow real changes (each still asks for approval)")
    ] = False,
    no_llm: Annotated[
        bool, typer.Option("--no-llm", help="Skip Ollama; use the rule-based planner")
    ] = False,
) -> None:
    """Plan a goal, show the plan, then run each step through the policy gate."""
    try:
        settings = load_settings()
        scope = load_scope()
        audit = AuditLog(settings.audit_log)
    except (ConfigError, AuditError) as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(2) from exc

    registry = build_registry(settings, scope)
    home = detect_home_network(scope, settings.max_scan_addresses)
    rules = RulePlanner(home)
    summarizer: Summarizer = RuleSummarizer()
    if no_llm:
        planner = rules
    else:
        client = OllamaClient(settings.ollama_url, settings.model)
        planner = LLMPlanner(client.chat, registry, rules, home)
        summarizer = LLMSummarizer(client.chat)
        typer.echo(f"Planning with {settings.model} (this can take a minute on CPU)...")

    policy = Policy(registry, settings, approver=console_approver, apply=apply, audit=audit)
    if policy.dry_run:
        why = " (dry_run is true in settings)" if apply else ""
        typer.echo(f"Mode: DRY RUN{why}. Changes are previewed, never applied.")
    else:
        typer.echo("Mode: APPLY. Every change shows its commands and asks for approval.")

    def progress(i: int, total: int, step: ToolCall) -> None:
        typer.echo(f"\nRunning step {i}/{total}: {step.tool} {json.dumps(step.args)} ...")

    orchestrator = Orchestrator(
        planner,
        policy,
        audit,
        summarizer=summarizer,
        reports_dir=settings.reports_dir,
        max_agents=settings.max_agents,
        on_step=progress,
    )
    planned = orchestrator.make_plan(goal)
    for error in planned.errors:
        typer.echo(f"LLM plan rejected: {error}")
    typer.echo(f"\nPlan ({planned.source}): {planned.plan.reasoning_summary}")
    for i, step in enumerate(planned.plan.steps, start=1):
        typer.echo(f"  {i}. {step.tool} {json.dumps(step.args)}")
    for step in planned.removed:
        typer.echo(f"  (skipped duplicate: {step.tool} {json.dumps(step.args)})")

    report = orchestrator.execute(goal, planned)
    for outcome in report.outcomes:
        typer.echo("")
        for line in describe(outcome):
            typer.echo(line)
    if report.outcomes:
        typer.echo(f"\nFindings ({len(report.findings)}):")
        for f in report.findings:
            where = f"{f.host}:{f.port}" if f.port is not None else f.host
            typer.echo(f"  [{f.severity.upper()}] {f.title} - {where}")
        typer.echo(f"\nSummary ({report.summary_source}): {report.summary}")
        for path in report.report_paths:
            if path.suffix == ".html":
                typer.echo(f"Report: {path}  (also .md and findings.json in that folder)")
    typer.echo(f"Audit log: {settings.audit_log}")


def describe(outcome: Outcome) -> list[str]:
    """Plain-text lines for one outcome."""
    head = f"[{outcome.status.upper()}] {outcome.tool}"
    if outcome.status in ("refused", "rejected", "failed"):
        return [f"{head}: {outcome.reason}"]
    if outcome.status == "dry_run":
        cmds = ["    " + subprocess.list2cmdline(c) for c in outcome.commands]
        return [f"{head}: would run:", *cmds, f"    ({outcome.reason})"]
    result = outcome.result
    if isinstance(result, ScanResult):
        up = [h for h in result.hosts if h.status == "up"]
        lines = [f"{head}: {len(up)} host(s) up in {result.target}"]
        for host in up:
            name = f" ({host.hostname})" if host.hostname else ""
            ports = ", ".join(
                f"{p.port}/{p.protocol} {p.service}".strip()
                for p in host.ports
                if p.state == "open"
            )
            lines.append(f"    {host.address}{name}: {ports or 'no open ports found'}")
        return lines
    if isinstance(result, ActionRecord):
        return [f"{head}: created rule {result.undo_data.get('rule_name')} (record {result.id})"]
    if outcome.tool == "list_listening_ports":
        risky = [p for p in result if p.risky]
        lines = [f"{head}: {len(result)} listening TCP port(s), {len(risky)} risky"]
        lines += [f"    {p.address}:{p.port} {p.process} - {p.note}" for p in risky]
        return lines
    if outcome.tool == "list_firewall_rules":
        lines = [f"{head}: {len(result)} rule(s)"]
        lines += [f"    {r.name} ({r.direction} {r.action} {r.remote_ip})" for r in result]
        return lines
    return [f"{head}: {result}"]
