"""Command-line interface: ``cda run``, ``cda engage``, ``cda unseal``, ``cda verify-log``."""

from __future__ import annotations

import json
import shutil
import subprocess  # noqa: S404 - only list2cmdline, to display commands
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

import typer

from cda.audit import AuditError, AuditLog, verify_log
from cda.config import ConfigError, Scope, Settings, load_scope, load_settings
from cda.models import ActionRecord, Finding, ToolCall
from cda.orchestrator import Orchestrator, RunReport
from cda.planner import LLMPlanner, OllamaClient, PlanResult, RulePlanner, detect_home_network
from cda.policy import Outcome, Policy, console_approver
from cda.reporter import LLMSummarizer, ReportData, RuleSummarizer, Summarizer, write_report
from cda.tools import build_registry
from cda.tools.local_inspect import ALL_INTERFACES
from cda.tools.nmap_scan import ScanResult
from cda.util.crypto import (
    MIN_PASSPHRASE,
    DecryptError,
    decrypt,
    encrypt,
    pack_folder,
    unpack_folder,
)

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

    orchestrator = _orchestrator(
        settings,
        scope,
        audit,
        apply=apply,
        no_llm=no_llm,
        reports_dir=settings.reports_dir,
        baseline_path=settings.baseline_file,
    )
    planned = orchestrator.make_plan(goal)
    _show_plan(planned)
    report = orchestrator.execute(goal, planned)
    _show_results(report)
    for path in report.report_paths:
        if path.suffix == ".html":
            typer.echo(f"Report: {path}  (also .md and findings.json in that folder)")
    typer.echo(f"Audit log: {settings.audit_log}")


@app.command("engage")
def engage_command(
    goal: Annotated[str, typer.Option(help="What to check")] = "check this pc",
    no_llm: Annotated[
        bool, typer.Option("--no-llm", help="Skip Ollama; use the rule-based planner")
    ] = False,
    out: Annotated[Path, typer.Option(help="Where the encrypted file is written")] = Path(
        "engagements"
    ),
) -> None:
    """Customer visit: consent, checks, accept/reject each fix, encrypted log on the drive.

    Working files live in a temporary folder on the host PC and are deleted at the end,
    even after an error. Only the encrypted .cda file is written to the drive.
    """
    if not _ask_yes("Is the owner's WRITTEN consent for this engagement on file?"):
        typer.echo("Stopped: get written consent from the owner before any engagement.")
        raise typer.Exit(1)
    try:
        settings = load_settings()
        scope = load_scope()
    except ConfigError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(2) from exc
    customer = typer.prompt("Customer or site name").strip()
    passphrase = typer.prompt(
        "Passphrase for the encrypted log (not stored anywhere)",
        hide_input=True,
        confirmation_prompt=True,
    )
    if len(passphrase) < MIN_PASSPHRASE:
        typer.echo(f"Passphrase must be at least {MIN_PASSPHRASE} characters.", err=True)
        raise typer.Exit(2)

    work = Path(tempfile.mkdtemp(prefix="cda-engage-"))
    try:
        sealed = _engagement(goal, no_llm, customer, passphrase, settings, scope, work, out)
    finally:
        shutil.rmtree(work, ignore_errors=True)  # never leave plaintext customer data behind
    typer.echo(f"\nSealed: {sealed}")
    typer.echo("Keep the passphrase safe: it is not stored and cannot be recovered.")
    typer.echo(f'Back at the office: cda unseal "{sealed}" --out <folder>')


@app.command("unseal")
def unseal_command(
    file: Annotated[Path, typer.Argument(help="An engagement .cda file")],
    out: Annotated[Path, typer.Option(help="New or empty folder to extract into")] = Path(
        "unsealed"
    ),
) -> None:
    """Decrypt an engagement file into a folder (audit log, reports, findings)."""
    if not file.is_file():
        typer.echo(f"File not found: {file}", err=True)
        raise typer.Exit(2)
    passphrase = typer.prompt("Passphrase", hide_input=True)
    try:
        data = decrypt(file.read_bytes(), passphrase)
        written = unpack_folder(data, out)
    except DecryptError as exc:
        typer.echo(f"Cannot open {file}: {exc}")
        raise typer.Exit(1) from exc
    except OSError as exc:  # includes FileExistsError for a non-empty folder
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(2) from exc
    typer.echo(f"Unsealed {len(written)} file(s) into {out}")
    typer.echo(f"Check the log: cda verify-log {out / 'audit.jsonl'}")


# --- shared helpers --------------------------------------------------------------------


def _orchestrator(
    settings: Settings,
    scope: Scope,
    audit: AuditLog,
    *,
    apply: bool,
    no_llm: bool,
    reports_dir: Path | None = None,
    baseline_path: Path | None = None,
) -> Orchestrator:
    registry = build_registry(settings, scope)
    home = detect_home_network(scope, settings.max_scan_addresses)
    rules = RulePlanner(home)
    summarizer: Summarizer = RuleSummarizer()
    planner: RulePlanner | LLMPlanner = rules
    if not no_llm:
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

    return Orchestrator(
        planner,
        policy,
        audit,
        summarizer=summarizer,
        max_agents=settings.max_agents,
        on_step=progress,
        reports_dir=reports_dir,
        baseline_path=baseline_path,
    )


def _show_plan(planned: PlanResult) -> None:
    for error in planned.errors:
        typer.echo(f"LLM plan rejected: {error}")
    typer.echo(f"\nPlan ({planned.source}): {planned.plan.reasoning_summary}")
    for i, step in enumerate(planned.plan.steps, start=1):
        typer.echo(f"  {i}. {step.tool} {json.dumps(step.args)}")
    for step in planned.removed:
        typer.echo(f"  (skipped duplicate: {step.tool} {json.dumps(step.args)})")


def _show_results(report: RunReport) -> None:
    for outcome in report.outcomes:
        typer.echo("")
        for line in describe(outcome):
            typer.echo(line)
    if report.outcomes:
        typer.echo(f"\nFindings ({len(report.findings)}):")
        for f in report.findings:
            typer.echo(f"  [{f.severity.upper()}] {f.title} - {_where(f)}")
        typer.echo(f"\nSummary ({report.summary_source}): {report.summary}")


def _where(f: Finding) -> str:
    return f"{f.host}:{f.port}" if f.port is not None else f.host


def _ask_yes(question: str) -> bool:
    """Only the word 'yes' counts as yes."""
    answer = typer.prompt(f"{question} (yes/no)", default="", show_default=False)
    return answer.strip().lower() == "yes"


def _engagement(
    goal: str,
    no_llm: bool,
    customer: str,
    passphrase: str,
    settings: Settings,
    scope: Scope,
    work: Path,
    out: Path,
) -> Path:
    """Run checks and the review in ``work``, then seal ``work`` into ``out``."""
    settings = settings.model_copy(
        update={"audit_log": work / "audit.jsonl", "reports_dir": work / "reports"}
    )
    audit = AuditLog(settings.audit_log)
    audit.record(
        "engagement_start", "user", {"customer": customer, "written_consent": True, "goal": goal}
    )
    orchestrator = _orchestrator(settings, scope, audit, apply=False, no_llm=no_llm)
    planned = orchestrator.make_plan(goal)
    _show_plan(planned)
    report = orchestrator.execute(goal, planned)
    _show_results(report)

    decided = _review(report.findings, audit)
    write_report(
        ReportData(
            goal=goal,
            planned=planned,
            outcomes=report.outcomes,
            findings=decided,
            summary=report.summary,
            summary_source=report.summary_source,
            audit_log="audit.jsonl",
        ),
        settings.reports_dir,
    )
    counts = {s: sum(f.status == s for f in decided) for s in ("accepted", "rejected")}
    audit.record("engagement_end", "system", counts)

    blob = encrypt(pack_folder(work), passphrase)
    out.mkdir(parents=True, exist_ok=True)
    sealed = out / f"engagement-{datetime.now(UTC):%Y%m%d-%H%M%S}.cda"
    partial = sealed.with_suffix(".partial")
    partial.write_bytes(blob)
    partial.replace(sealed)  # never leave a half-written file that looks complete
    return sealed


def _review(findings: list[Finding], audit: AuditLog) -> list[Finding]:
    """The customer accepts or rejects each finding. Rejected = report only."""
    if not findings:
        typer.echo("\nNo findings to review.")
        return []
    typer.echo("\nReview each finding with the customer. Rejected fixes stay in the report only.")
    decided = []
    for i, f in enumerate(findings, start=1):
        typer.echo(f"\n{i}/{len(findings)} [{f.severity.upper()}] {f.title} - {_where(f)}")
        typer.echo(f"    Evidence: {f.evidence}")
        typer.echo(f"    Fix: {f.recommendation}")
        accepted = _ask_yes("Customer accepts this fix?")
        internet_consent = None
        if accepted and f.requires_internet:
            internet_consent = _ask_yes(
                "This fix needs the internet (e.g. a firmware download). "
                "Does the customer consent to going online for it?"
            )
            accepted = internet_consent
        status = "accepted" if accepted else "rejected"
        audit.record(
            "decision",
            "user",
            {"finding_id": f.id, "title": f.title, "host": f.host, "port": f.port,
             "decision": status, "internet_consent": internet_consent},
        )  # fmt: skip
        decided.append(f.model_copy(update={"status": status}))
    accepted_count = sum(f.status == "accepted" for f in decided)
    typer.echo(
        f"\n{accepted_count} fix(es) accepted. This version records decisions only; "
        "apply accepted fixes by hand (no automatic changes are made)."
    )
    return decided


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
        exposed = sum(p.address in ALL_INTERFACES for p in result)
        return [f"{head}: {len(result)} listening TCP port(s), {exposed} on all interfaces"]
    if outcome.tool == "list_firewall_rules":
        if not outcome.args.get("cda_only"):
            return [f"{head}: {len(result)} rule(s) checked; risky ones are listed under Findings"]
        lines = [f"{head}: {len(result)} CDA rule(s) (rules created by this tool)"]
        lines += [f"    {r.name} ({r.direction} {r.action} {r.remote_ip})" for r in result[:15]]
        if len(result) > 15:
            lines.append(f"    ... and {len(result) - 15} more")
        return lines
    return [f"{head}: {result}"]
