"""Reports: a plain-language summary plus Markdown and HTML files.

The summary may come from the local LLM, but severities and recommendations
always come from the rules in ``findings.py``. All text is escaped, because
hostnames and service banners come from the network and cannot be trusted.
"""

from __future__ import annotations

import html
import json
import re
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, Protocol

from pydantic import BaseModel, Field

from cda.findings import SEVERITY_ORDER
from cda.models import Finding
from cda.planner import PlannerError, PlanResult
from cda.policy import Outcome

NOTICE = (
    "Authorized use only: this report covers systems the operator owns or has written "
    "permission to test."
)
SUMMARY_SCHEMA = {
    "type": "object",
    "properties": {"summary": {"type": "string"}},
    "required": ["summary"],
}
MAX_SUMMARY = 1200
NEEDS_INTERNET = "yes (offer only with the owner's consent)"


# --- summary ------------------------------------------------------------------------


class SummaryResult(BaseModel):
    text: str
    source: Literal["llm", "rules"]


def _counts(findings: list[Finding]) -> dict[str, int]:
    return {s: sum(f.severity == s for f in findings) for s in SEVERITY_ORDER}


class Summarizer(Protocol):
    def summarize(self, findings: list[Finding]) -> SummaryResult: ...


class RuleSummarizer:
    def summarize(self, findings: list[Finding]) -> SummaryResult:
        if not findings:
            return SummaryResult(text="No issues found in the checks that ran.", source="rules")
        counts = ", ".join(f"{n} {s}" for s, n in _counts(findings).items() if n)
        worst = min(findings, key=lambda f: SEVERITY_ORDER.index(f.severity))
        text = f"{len(findings)} finding(s): {counts}. "
        if worst.severity in ("critical", "high", "medium"):
            where = f"{worst.host}:{worst.port}" if worst.port else worst.host
            text += f"Most severe: {worst.title} on {where} ({worst.severity}). "
            text += "Start with the most severe items; each has a recommended fix below."
        else:
            text += "Nothing urgent; review the items below when convenient."
        return SummaryResult(text=text, source="rules")


class LLMSummarizer:
    """Asks the model for a short plain-language summary; falls back to rules."""

    def __init__(self, chat: Callable[[list[dict[str, str]], dict[str, Any]], str]) -> None:
        self.chat = chat
        self.fallback = RuleSummarizer()

    def summarize(self, findings: list[Finding]) -> SummaryResult:
        if not findings:
            return self.fallback.summarize(findings)
        # Only rule-made fields: evidence (hostnames, banners) comes from the network.
        facts = [
            {"title": f.title, "severity": f.severity, "host": f.host, "port": f.port,
             "fix": f.recommendation}
            for f in findings
        ]  # fmt: skip
        messages = [
            {
                "role": "system",
                "content": "You explain security scan findings to a small-business owner. "
                "Write 3 to 5 short plain sentences, no markdown, no lists. Mention the most "
                "severe items first. Match your wording to the severity: critical or high = "
                "fix now; medium = worth fixing soon; low or info = review when convenient. "
                "Never call medium, low or info items urgent or say they need immediate "
                "attention. Every 'exposed' finding means other devices on the network can "
                "reach that service; 'this PC' only names the computer it runs on, so never "
                "say the exposure is limited to this PC or only local. "
                "Do not change any severity and do not invent findings. "
                'Reply as JSON: {"summary": "..."}',
            },
            {"role": "user", "content": json.dumps(facts)},
        ]
        try:
            text = str(json.loads(self.chat(messages, SUMMARY_SCHEMA))["summary"]).strip()
        except (PlannerError, ValueError, KeyError, TypeError):
            return self.fallback.summarize(findings)
        if not text:
            return self.fallback.summarize(findings)
        return SummaryResult(text=text[:MAX_SUMMARY], source="llm")


# --- report data ---------------------------------------------------------------------


class ReportData(BaseModel):
    goal: str
    planned: PlanResult
    outcomes: list[Outcome]
    findings: list[Finding]
    summary: str
    summary_source: Literal["llm", "rules"]
    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    audit_log: str = ""


def _sorted(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (SEVERITY_ORDER.index(f.severity), f.host, f.port or 0))


def _where(f: Finding) -> str:
    return f"{f.host}:{f.port}" if f.port is not None else f.host


def _summary_note(source: str) -> str:
    who = "the local LLM" if source == "llm" else "fixed rules"
    return f"Summary written by {who}. Severities and recommendations always come from fixed rules."


# --- Markdown -------------------------------------------------------------------------

_MD_SPECIAL = re.compile(r"([\\`*_\[\]<>|#])")


def _md(text: object) -> str:
    """Escape Markdown so untrusted text cannot add links, HTML or formatting."""
    return _MD_SPECIAL.sub(r"\\\1", str(text)).replace("\n", " ")


def render_markdown(data: ReportData) -> str:
    lines = [
        "# Security report",
        "",
        f"- Generated: {data.generated_at:%Y-%m-%d %H:%M UTC}",
        f"- Goal: {_md(data.goal)}",
        f"- Plan ({data.planned.source}): {_md(data.planned.plan.reasoning_summary)}",
        "",
        f"> {NOTICE}",
        "",
        "## Summary",
        "",
        _md(data.summary),
        "",
        f"_{_summary_note(data.summary_source)}_",
        "",
        "## Findings by severity",
        "",
        "| Severity | Count |",
        "|---|---|",
        *(f"| {s.upper()} | {n} |" for s, n in _counts(data.findings).items()),
        "",
        "## Findings",
        "",
    ]
    if not data.findings:
        lines += ["No findings.", ""]
    for i, f in enumerate(_sorted(data.findings), start=1):
        lines += [
            f"### {i}. [{f.severity.upper()}] {_md(f.title)} - {_md(_where(f))}",
            "",
            f"- **Evidence:** {_md(f.evidence)}",
            f"- **Recommendation:** {_md(f.recommendation)}",
            f"- **Needs internet:** {NEEDS_INTERNET if f.requires_internet else 'no'}",
            f"- **Status:** {f.status}",
            "",
        ]
    lines += ["## Actions", ""]
    for o in data.outcomes:
        reason = f": {_md(o.reason)}" if o.reason else ""
        lines.append(f"- {_md(o.tool)} - {o.status}{reason}")
    if data.audit_log:
        lines += ["", f"Audit log: {_md(data.audit_log)}"]
    return "\n".join(lines) + "\n"


# --- HTML -----------------------------------------------------------------------------

_COLORS = {
    "critical": "#7b1fa2",
    "high": "#c62828",
    "medium": "#ef6c00",
    "low": "#1565c0",
    "info": "#546e7a",
}


def _h(text: object) -> str:
    return html.escape(str(text), quote=True)


def _badge(severity: str) -> str:
    return f'<span class="badge" style="background:{_COLORS[severity]}">{severity.upper()}</span>'


def render_html(data: ReportData) -> str:
    counts = "".join(
        f"<tr><td>{_badge(s)}</td><td>{n}</td></tr>" for s, n in _counts(data.findings).items()
    )
    rows = "".join(
        f"<tr><td>{_badge(f.severity)}</td><td>{_h(f.title)}</td><td>{_h(_where(f))}</td>"
        f"<td>{_h(f.evidence)}</td><td>{_h(f.recommendation)}</td>"
        f"<td>{'yes' if f.requires_internet else 'no'}</td><td>{_h(f.status)}</td></tr>"
        for f in _sorted(data.findings)
    )
    findings_html = (
        "<table><tr><th>Severity</th><th>Finding</th><th>Where</th><th>Evidence</th>"
        f"<th>Recommendation</th><th>Needs internet</th><th>Status</th></tr>{rows}</table>"
        if data.findings
        else "<p>No findings.</p>"
    )
    actions = "".join(
        f"<li><code>{_h(o.tool)}</code>: {_h(o.status)}{': ' + _h(o.reason) if o.reason else ''}</li>"  # noqa: E501
        for o in data.outcomes
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security report {data.generated_at:%Y-%m-%d %H:%M}</title>
<style>
body {{ font-family: system-ui, sans-serif; max-width: 1100px; margin: 2rem auto; padding: 0 1rem;
       color: #1a1a1a; line-height: 1.5; }}
table {{ border-collapse: collapse; width: 100%; margin: 1rem 0; }}
th, td {{ border: 1px solid #ccc; padding: .4rem .6rem; text-align: left; vertical-align: top; }}
th {{ background: #f2f2f2; }}
.badge {{ color: #fff; padding: .1rem .5rem; border-radius: .3rem; font-size: .85rem;
         font-weight: 600; }}
.notice {{ border-left: 4px solid #ef6c00; background: #fff8e1; padding: .5rem 1rem; }}
.note {{ color: #555; font-size: .9rem; }}
</style>
</head>
<body>
<h1>Security report</h1>
<p>Generated {data.generated_at:%Y-%m-%d %H:%M UTC}<br>
Goal: {_h(data.goal)}<br>
Plan ({_h(data.planned.source)}): {_h(data.planned.plan.reasoning_summary)}</p>
<p class="notice">{_h(NOTICE)}</p>
<h2>Summary</h2>
<p>{_h(data.summary)}</p>
<p class="note">{_h(_summary_note(data.summary_source))}</p>
<h2>Findings by severity</h2>
<table style="width:auto"><tr><th>Severity</th><th>Count</th></tr>{counts}</table>
<h2>Findings</h2>
{findings_html}
<h2>Actions</h2>
<ul>{actions}</ul>
{f'<p class="note">Audit log: {_h(data.audit_log)}</p>' if data.audit_log else ""}
</body>
</html>
"""


# --- files ----------------------------------------------------------------------------


def write_report(data: ReportData, reports_dir: Path) -> list[Path]:
    """Write report.md, report.html and findings.json to a new timestamped folder."""
    stamp = f"{data.generated_at:%Y%m%d-%H%M%S}"
    folder = reports_dir / stamp
    n = 1
    while folder.exists():  # two runs in the same second
        n += 1
        folder = reports_dir / f"{stamp}-{n}"
    folder.mkdir(parents=True)
    md, page, js = folder / "report.md", folder / "report.html", folder / "findings.json"
    md.write_text(render_markdown(data), encoding="utf-8")
    page.write_text(render_html(data), encoding="utf-8")
    findings = [f.model_dump(mode="json") for f in _sorted(data.findings)]
    js.write_text(json.dumps(findings, indent=2, ensure_ascii=False), encoding="utf-8")
    return [md, page, js]
