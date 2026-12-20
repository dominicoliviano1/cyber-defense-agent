"""Phase 7: portable engagement flow (consent, accept/reject, internet consent, sealed log)."""

import json
from types import SimpleNamespace

import psutil
import pytest
from typer.testing import CliRunner

from cda import cli
from cda.audit import verify_log
from cda.cli import app

runner = CliRunner()
PASSPHRASE = "test passphrase 1"


def conn(ip, port, pid=None):
    return SimpleNamespace(
        laddr=SimpleNamespace(ip=ip, port=port), status=psutil.CONN_LISTEN, pid=pid
    )


@pytest.fixture
def drive(tmp_path, monkeypatch, fake_host, fake_proc):
    """cwd = the 'flash drive'; host temp work folder is tracked; PC has RDP and HTTP open."""
    drive = tmp_path / "drive"
    drive.mkdir()
    monkeypatch.chdir(drive)
    monkeypatch.setattr(cli, "detect_home_network", lambda scope, max_addresses: None)
    monkeypatch.setattr(
        psutil, "net_connections", lambda kind: [conn("0.0.0.0", 3389), conn("0.0.0.0", 80)]
    )
    work = tmp_path / "host-temp" / "cda-engage-x"

    def fake_mkdtemp(prefix=""):
        work.mkdir(parents=True)
        return str(work)

    monkeypatch.setattr(cli.tempfile, "mkdtemp", fake_mkdtemp)
    return SimpleNamespace(path=drive, work=work)


def answers(*lines):
    return "".join(line + "\n" for line in lines)


START = ("yes", "Acme Bakery", PASSPHRASE, PASSPHRASE)


def engage(*decisions):
    return runner.invoke(app, ["engage", "--no-llm"], input=answers(*START, *decisions))


def unseal(sealed, out, passphrase=PASSPHRASE):
    return runner.invoke(app, ["unseal", str(sealed), "--out", str(out)], input=passphrase + "\n")


def test_full_engagement_is_sealed_and_decisions_recorded(drive):
    # Findings come most severe first: RDP (high), then HTTP admin (low, needs internet).
    result = engage("yes", "yes", "no")
    assert result.exit_code == 0, result.output
    assert "needs the internet" in result.output

    (sealed,) = (drive.path / "engagements").glob("*.cda")
    assert b"Acme" not in sealed.read_bytes()  # customer data is encrypted on the drive
    assert sorted(p.name for p in drive.path.iterdir()) == ["engagements"]  # nothing else
    assert not drive.work.exists()  # plaintext work folder deleted from the host

    out = drive.path.parent / "office"
    opened = unseal(sealed, out)
    assert opened.exit_code == 0, opened.output
    findings = json.loads(next(out.glob("reports/*/findings.json")).read_text("utf-8"))
    assert {f["port"]: f["status"] for f in findings} == {3389: "accepted", 80: "rejected"}

    assert verify_log(out / "audit.jsonl").ok
    events = [json.loads(line) for line in (out / "audit.jsonl").read_text("utf-8").splitlines()]
    start = next(e for e in events if e["event"] == "engagement_start")
    assert start["details"]["customer"] == "Acme Bakery"
    assert start["details"]["written_consent"] is True
    decisions = [e["details"] for e in events if e["event"] == "decision"]
    assert [(d["port"], d["decision"]) for d in decisions] == [(3389, "accepted"), (80, "rejected")]
    assert decisions[1]["internet_consent"] is False
    report = next(out.glob("reports/*/report.md")).read_text("utf-8")
    assert "**Status:** accepted" in report and "**Status:** rejected" in report


def test_internet_fix_accepted_with_consent(drive):
    assert engage("no", "yes", "yes").exit_code == 0
    (sealed,) = (drive.path / "engagements").glob("*.cda")
    out = drive.path.parent / "office"
    unseal(sealed, out)
    findings = json.loads(next(out.glob("reports/*/findings.json")).read_text("utf-8"))
    assert {f["port"]: f["status"] for f in findings} == {3389: "rejected", 80: "accepted"}


def test_no_written_consent_stops_before_anything_runs(drive, fake_proc):
    result = runner.invoke(app, ["engage", "--no-llm"], input=answers("no"))
    assert result.exit_code == 1
    assert "written consent" in result.output.lower()
    assert list(drive.path.iterdir()) == []
    assert fake_proc.calls == []


def test_short_passphrase_refused(drive):
    result = runner.invoke(
        app, ["engage", "--no-llm"], input=answers("yes", "Acme", "short", "short")
    )
    assert result.exit_code == 2
    assert list(drive.path.iterdir()) == []


def test_crash_still_removes_plaintext_work_folder(drive, monkeypatch):
    def boom(self, goal):
        raise RuntimeError("scanner crashed")

    monkeypatch.setattr(cli.Orchestrator, "make_plan", boom)
    result = engage()
    assert result.exit_code != 0
    assert not drive.work.exists()


def test_unseal_wrong_passphrase(drive):
    engage("no", "no")
    (sealed,) = (drive.path / "engagements").glob("*.cda")
    out = drive.path.parent / "office"
    result = unseal(sealed, out, passphrase="not the passphrase")
    assert result.exit_code == 1
    assert "wrong passphrase" in result.output
    assert not out.exists()


def test_unseal_missing_file_does_not_ask_for_passphrase(drive):
    result = runner.invoke(app, ["unseal", "engagements/<file>.cda", "--out", "x"], input="")
    assert result.exit_code == 2
    assert "File not found" in result.output


def test_firewall_line_says_when_only_cda_rules_were_listed():
    from cda.cli import describe
    from cda.policy import Outcome

    cda = Outcome(tool="list_firewall_rules", status="done", result=[], args={"cda_only": True})
    every = Outcome(tool="list_firewall_rules", status="done", result=[], args={"cda_only": False})
    assert "0 CDA rule(s)" in describe(cda)[0]
    assert describe(every) == [
        "[DONE] list_firewall_rules: 0 rule(s) checked; risky ones are listed under Findings"
    ]
