import pytest

from cda.util import admin


def test_is_admin_returns_bool_on_this_machine():
    assert isinstance(admin.is_admin(), bool)


def test_require_admin_passes_when_elevated(monkeypatch):
    monkeypatch.setattr(admin, "is_admin", lambda: True)
    admin.require_admin("block_ip")


def test_require_admin_refuses_when_not_elevated(monkeypatch):
    monkeypatch.setattr(admin, "is_admin", lambda: False)
    with pytest.raises(PermissionError, match="block_ip"):
        admin.require_admin("block_ip")


def test_is_admin_false_when_check_fails(monkeypatch):
    # e.g. ctypes.windll missing or the Windows API call failing
    def boom():
        raise OSError("no shell32")

    monkeypatch.setattr(admin.sys, "platform", "win32")
    monkeypatch.setattr(admin, "ctypes", type("FakeCtypes", (), {"windll": None}))
    assert admin.is_admin() is False
    monkeypatch.setattr(admin.sys, "platform", "linux")
    monkeypatch.setattr(admin.os, "geteuid", boom, raising=False)
    assert admin.is_admin() is False


def test_is_admin_uses_windows_api(monkeypatch):
    class Shell32:
        @staticmethod
        def IsUserAnAdmin():  # noqa: N802 - Windows API name
            return 1

    fake_ctypes = type("FakeCtypes", (), {"windll": type("W", (), {"shell32": Shell32})})
    monkeypatch.setattr(admin.sys, "platform", "win32")
    monkeypatch.setattr(admin, "ctypes", fake_ctypes)
    assert admin.is_admin() is True
