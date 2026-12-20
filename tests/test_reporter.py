"""Phase 6: Markdown/HTML reports and the plain-language summary."""

import json

from cda.models import Finding, Plan, ToolCall
from cda.planner import PlannerError, PlanResult
from cda.policy import Outcome
from cda.reporter import (
    LLMSummarizer,
    ReportData,
    RuleSummarizer,
    render_html,
    render_markdown,
    write_report,
)

RDP = Finding(
    title="Remote Desktop (RDP) exposed",
    severity="high",
    host="192.168.1.20",
    port=3389,
    evidence="3389/tcp open",
    recommendation="Disable RDP if unused.",
)
SMB = Finding(
    title="SMB file sharing exposed",
    severity="medium",
    host="192.168.1.21",
    port=445,
    evidence="445/tcp open",
    recommendation="Turn off file sharing if unused.",
    requires_internet=False,
)


def data(findings=(RDP, SMB), summary="Two issues found.", **kw):
    planned = PlanResult(
        plan=Plan(reasoning_summary="Scan the LAN.", steps=[ToolCall(tool="nmap_scan", args={})]),
        source="rules",
    )
    outcomes = [
        Outcome(tool="nmap_scan", status="done", commands=[["nmap", "-sT", "192.168.1.0/24"]]),
        Outcome(tool="block_ip", status="dry_run", reason="dry run"),
    ]
    return ReportData(
        goal="scan my network",
        planned=planned,
        outcomes=outcomes,
        findings=list(findings),
        summary=summary,
        summary_source="rules",
        **kw,
    )


# --- summaries -----------------------------------------------------------------------


def test_rule_summary_counts_and_names_most_urgent():
    result = RuleSummarizer().summarize([RDP, SMB])
    assert result.source == "rules"
    assert "1 high" in result.text and "1 medium" in result.text
    assert "Most severe: Remote Desktop" in result.text
    assert "urgent" not in result.text.lower()


def test_rule_summary_with_no_findings():
    assert "No issues" in RuleSummarizer().summarize([]).text


class FakeChat:
    def __init__(self, reply):
        self.reply = reply
        self.messages = None

    def __call__(self, messages, schema):
        self.messages = messages
        if isinstance(self.reply, Exception):
            raise self.reply
        return self.reply


def test_llm_summary_used_when_valid():
    chat = FakeChat(json.dumps({"summary": "Your office PC allows remote desktop. Turn it off."}))
    result = LLMSummarizer(chat).summarize([RDP])
    assert result.source == "llm"
    assert result.text.startswith("Your office PC")
    sent = chat.messages[-1]["content"]
    assert "high" in sent and "Remote Desktop" in sent
    assert "3389/tcp open" not in sent  # evidence text is not sent to the model
    assert "worth fixing soon" in chat.messages[0]["content"]
    assert "never say the exposure is limited to this PC" in chat.messages[0]["content"]


def test_llm_summary_falls_back_on_bad_output_or_error():
    for reply in ["not json", json.dumps({"summary": ""}), PlannerError("Ollama down")]:
        result = LLMSummarizer(FakeChat(reply)).summarize([RDP])
        assert result.source == "rules"
        assert "1 high" in result.text


def test_llm_not_called_when_no_findings():
    chat = FakeChat("unused")
    assert LLMSummarizer(chat).summarize([]).source == "rules"
    assert chat.messages is None


# --- rendering ------------------------------------------------------------------------


def test_markdown_has_severities_and_recommendations():
    md = render_markdown(data())
    assert "# Security report" in md
    assert "Two issues found." in md
    assert "HIGH" in md and "MEDIUM" in md
    assert "Disable RDP if unused." in md
    assert md.index("Remote Desktop") < md.index("SMB file sharing")  # most severe first
    assert "dry_run" in md
    assert "Authorized use only" in md


def test_html_has_severities_and_recommendations():
    page = render_html(data())
    assert page.startswith("<!DOCTYPE html>")
    assert "HIGH" in page and "Disable RDP if unused." in page
    assert "Two issues found." in page


def test_html_escapes_untrusted_text():
    evil = Finding(
        title="Open port",
        severity="info",
        host="192.168.1.50",
        port=80,
        evidence='hostname <script>alert("x")</script>',
        recommendation="ok",
    )
    page = render_html(data(findings=[evil], summary="<img src=x onerror=alert(1)>"))
    assert "<script>" not in page
    assert "<img" not in page
    assert "&lt;script&gt;" in page


def test_report_with_no_findings():
    md = render_markdown(data(findings=[], summary="No issues found."))
    assert "No findings" in md


def test_write_report_creates_three_files(tmp_path):
    paths = write_report(data(), tmp_path / "reports")
    assert sorted(p.name for p in paths) == ["findings.json", "report.html", "report.md"]
    assert all(p.exists() and p.stat().st_size > 0 for p in paths)
    assert paths[0].parent.parent == tmp_path / "reports"
