"""Phase 4 acceptance: tampering with one line makes verification fail."""

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from typer.testing import CliRunner

from cda.audit import GENESIS_HASH, AuditError, AuditLog, verify_log
from cda.cli import app
from cda.config import Settings, default_scope
from cda.models import ToolCall
from cda.policy import Policy
from cda.tools import build_registry


@pytest.fixture
def log_path(tmp_path):
    return tmp_path / "logs" / "audit.jsonl"  # folder does not exist yet


def write_three(path: Path) -> AuditLog:
    log = AuditLog(path, session_id="s1")
    log.record("plan", "llm", {"goal": "scan my network"})
    log.record("approval", "user", {"tool": "block_ip", "approved": False})
    log.record("result", "system", {"status": "done", "hosts": 3})
    return log


def lines(path: Path) -> list[str]:
    return path.read_text(encoding="utf-8").splitlines()


def entries(path: Path) -> list[dict]:
    return [json.loads(line) for line in lines(path)]


def rewrite(path: Path, new_lines: list[str]) -> None:
    path.write_text("".join(line + "\n" for line in new_lines), encoding="utf-8")


# --- writing ------------------------------------------------------------------


def test_entries_have_required_fields_and_chain(log_path):
    write_three(log_path)
    first, second, third = entries(log_path)
    assert set(first) == {
        "timestamp", "session_id", "event", "actor", "details", "prev_hash", "hash"
    }  # fmt: skip
    assert first["prev_hash"] == GENESIS_HASH
    assert second["prev_hash"] == first["hash"]
    assert third["prev_hash"] == second["hash"]
    assert (first["session_id"], first["event"], first["actor"]) == ("s1", "plan", "llm")
    assert datetime.fromisoformat(first["timestamp"]).tzinfo is not None


def test_clean_log_verifies(log_path):
    write_three(log_path)
    result = verify_log(log_path)
    assert result.ok and result.entries == 3 and result.bad_line is None


def test_chain_continues_across_sessions(log_path):
    write_three(log_path)
    second_session = AuditLog(log_path)
    entry = second_session.record("startup", "system", {})
    assert entry["prev_hash"] == entries(log_path)[2]["hash"]
    assert entry["session_id"] != "s1"
    assert verify_log(log_path).entries == 4


def test_non_json_details_are_stored_as_text_and_still_verify(log_path):
    log = AuditLog(log_path)
    log.record("x", "system", {"when": datetime(2026, 1, 1, tzinfo=UTC), "path": Path("a/b")})
    log.record("unicode", "user", {"note": "Café ✓ 日本"})
    assert entries(log_path)[0]["details"]["path"] == str(Path("a/b"))
    assert verify_log(log_path).ok


def test_invalid_actor_refused(log_path):
    with pytest.raises(ValueError):
        AuditLog(log_path).record("x", "hacker", {})


def test_opening_a_corrupt_log_refuses_to_append(log_path):
    write_three(log_path)
    with log_path.open("a", encoding="utf-8") as f:
        f.write("not json\n")
    with pytest.raises(AuditError):
        AuditLog(log_path)


# --- tampering: every kind must fail verification ------------------------------


def test_editing_a_value_is_detected(log_path):
    write_three(log_path)
    content = lines(log_path)
    content[1] = content[1].replace('"approved":false', '"approved":true')
    assert content[1] != lines(log_path)[1]
    rewrite(log_path, content)
    result = verify_log(log_path)
    assert not result.ok and result.bad_line == 2
    assert "hash" in result.message


def test_edit_with_recomputed_hash_breaks_the_next_link(log_path):
    write_three(log_path)
    data = entries(log_path)
    data[1]["details"]["approved"] = True
    data[1].pop("hash")
    data[1]["hash"] = AuditLog.hash_entry(data[1])  # attacker fixes up this line's hash
    rewrite(log_path, [json.dumps(e) for e in data])
    result = verify_log(log_path)
    assert not result.ok and result.bad_line == 3
    assert "prev_hash" in result.message


def test_deleting_a_middle_line_is_detected(log_path):
    write_three(log_path)
    content = lines(log_path)
    rewrite(log_path, [content[0], content[2]])
    assert verify_log(log_path).bad_line == 2


def test_deleting_the_first_line_is_detected(log_path):
    write_three(log_path)
    rewrite(log_path, lines(log_path)[1:])
    assert verify_log(log_path).bad_line == 1


def test_reordering_lines_is_detected(log_path):
    write_three(log_path)
    a, b, c = lines(log_path)
    rewrite(log_path, [a, c, b])
    assert not verify_log(log_path).ok


@pytest.mark.parametrize("junk", ["not json", "", "[]", '{"event": "x"}'])
def test_inserted_junk_line_is_detected(log_path, junk):
    write_three(log_path)
    content = lines(log_path)
    rewrite(log_path, [content[0], junk, *content[1:]])
    result = verify_log(log_path)
    assert not result.ok and result.bad_line == 2


def test_empty_log_is_valid(log_path):
    log_path.parent.mkdir(parents=True)
    log_path.write_text("", encoding="utf-8")
    assert verify_log(log_path).ok


def test_missing_log_is_an_error(log_path):
    result = verify_log(log_path)
    assert not result.ok and "not found" in result.message


# --- policy writes every decision to the log ----------------------------------


def test_policy_audits_calls_and_approvals(log_path, fake_proc, fake_host, as_admin):
    settings = Settings(dry_run=False)
    audit = AuditLog(log_path)
    policy = Policy(
        build_registry(settings, default_scope()),
        settings,
        approver=lambda request: False,
        apply=True,
        audit=audit,
    )
    policy.execute(ToolCall(tool="nmap_scan", args={"target": "8.8.8.8"}))  # refused
    policy.execute(ToolCall(tool="block_ip", args={"ip": "192.168.1.99"}))  # human says no

    events = [(e["event"], e["actor"]) for e in entries(log_path)]
    assert events == [
        ("tool_call", "system"),
        ("approval", "user"),
        ("tool_call", "system"),
    ]
    refused, approval, rejected = entries(log_path)
    assert refused["details"]["status"] == "refused"
    assert refused["details"]["args"] == {"target": "8.8.8.8"}
    assert approval["details"]["approved"] is False
    assert approval["details"]["commands"][0][0] == "netsh"
    assert rejected["details"]["status"] == "rejected"
    assert verify_log(log_path).ok


# --- CLI: cda verify-log --------------------------------------------------------

runner = CliRunner()


def test_cli_verify_ok(log_path):
    write_three(log_path)
    result = runner.invoke(app, ["verify-log", str(log_path)])
    assert result.exit_code == 0, result.output
    assert "3 entries" in result.output


def test_cli_verify_tampered(log_path):
    write_three(log_path)
    content = lines(log_path)
    content[0] = content[0].replace("scan my network", "nothing to see")
    rewrite(log_path, content)
    result = runner.invoke(app, ["verify-log", str(log_path)])
    assert result.exit_code == 1
    assert "line 1" in result.output


def test_cli_verify_missing(log_path):
    result = runner.invoke(app, ["verify-log", str(log_path)])
    assert result.exit_code == 2


def test_cli_prints_authorized_use_notice(log_path):
    write_three(log_path)
    assert "Authorized use only" in runner.invoke(app, ["verify-log", str(log_path)]).output
