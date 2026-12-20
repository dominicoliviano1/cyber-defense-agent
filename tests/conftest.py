import subprocess

import pytest

from cda.config import Settings, default_scope
from cda.util import proc


@pytest.fixture
def settings():
    return Settings(protected_ips=["192.168.1.250"])


@pytest.fixture
def scope():
    return default_scope()


class FakeProc:
    """Stands in for ``proc.run``: records every command, never starts a program."""

    def __init__(self):
        self.calls: list[list[str]] = []
        self.results: list[tuple[int, str, str]] = []  # queued (returncode, stdout, stderr)

    def queue(self, returncode=0, stdout="", stderr=""):
        self.results.append((returncode, stdout, stderr))

    def __call__(self, args, timeout=proc.DEFAULT_TIMEOUT):
        self.calls.append(list(args))
        code, out, err = self.results.pop(0) if self.results else (0, "", "")
        return subprocess.CompletedProcess(args, code, out, err)


@pytest.fixture
def fake_proc(monkeypatch):
    fake = FakeProc()
    monkeypatch.setattr(proc, "run", fake)
    return fake
