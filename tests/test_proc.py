import subprocess
import sys

import pytest

from cda.util import proc


def test_run_captures_output():
    result = proc.run([sys.executable, "-c", "print('hello')"])
    assert result.returncode == 0
    assert result.stdout.strip() == "hello"


def test_nonzero_exit_is_returned_not_raised():
    result = proc.run([sys.executable, "-c", "import sys; sys.exit(3)"])
    assert result.returncode == 3


def test_shell_metacharacters_are_not_interpreted():
    # With a shell, "&" would start a second command. Here it is one literal argument.
    result = proc.run([sys.executable, "-c", "import sys; print(sys.argv[1])", "a & echo pwned"])
    assert result.stdout.strip() == "a & echo pwned"


def test_always_uses_shell_false(monkeypatch):
    seen = {}

    def fake_run(args, **kwargs):
        seen.update(kwargs)
        return subprocess.CompletedProcess(args, 0, b"", b"")

    monkeypatch.setattr(proc.subprocess, "run", fake_run)
    proc.run(["netsh", "advfirewall", "show", "currentprofile"])
    assert seen["shell"] is False
    assert seen["timeout"] == proc.DEFAULT_TIMEOUT
    assert seen["capture_output"] is True


@pytest.mark.parametrize("bad", ["netsh advfirewall", b"netsh", [], ["netsh", 5], ("netsh", None)])
def test_rejects_strings_and_non_string_args(bad):
    with pytest.raises(ValueError):
        proc.run(bad)


def test_rejects_non_positive_timeout():
    with pytest.raises(ValueError):
        proc.run([sys.executable, "-c", "pass"], timeout=0)


def test_timeout_raises_proc_error():
    with pytest.raises(proc.ProcError, match="timed out"):
        proc.run([sys.executable, "-c", "import time; time.sleep(10)"], timeout=0.5)


def test_missing_program_raises_proc_error():
    with pytest.raises(proc.ProcError, match="not found"):
        proc.run(["cda-no-such-program-xyz"])


def test_decode_prefers_utf8_and_falls_back():
    assert proc.decode("McAfee® 腾讯".encode()) == "McAfee® 腾讯"
    assert proc.decode(b"caf\x82") in ("café", "caf\x82", "caf\ufffd")  # cp437 é, not utf-8
    assert proc.decode(b"") == ""
