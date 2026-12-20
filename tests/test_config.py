from pathlib import Path

import pytest

from cda.config import (
    ConfigError,
    ScopeError,
    Settings,
    default_scope,
    load_scope,
    load_settings,
)

CONFIG_DIR = Path(__file__).resolve().parent.parent / "config"


def write(tmp_path, text):
    path = tmp_path / "file.yaml"
    path.write_text(text, encoding="utf-8")
    return path


# --- scope: defaults -------------------------------------------------------


def test_missing_scope_file_means_private_ranges_only(tmp_path):
    scope = load_scope(tmp_path / "nope.yaml")
    assert scope == default_scope()


@pytest.mark.parametrize(
    "target", ["192.168.1.0/24", "192.168.1.10", "10.20.30.0/24", "172.16.5.5", "127.0.0.1"]
)
def test_default_scope_allows_private(target):
    default_scope().check(target)


@pytest.mark.parametrize(
    "target", ["8.8.8.8", "1.1.1.0/24", "172.32.0.1", "0.0.0.0/0", "2001:4860:4860::8888"]
)
def test_default_scope_refuses_public(target):
    with pytest.raises(ScopeError):
        default_scope().check(target)


def test_target_must_lie_entirely_inside_one_entry():
    # 192.168.0.0/15 starts inside 192.168/16 but spills out of it
    with pytest.raises(ScopeError):
        default_scope().check("192.168.0.0/15")


def test_scope_check_rejects_malformed_target():
    with pytest.raises(ValueError):
        default_scope().check("192.168.1.1; whoami")


# --- scope: from file ------------------------------------------------------


def test_scope_file_limits_targets(tmp_path):
    scope = load_scope(write(tmp_path, "entries:\n  - cidr: 192.168.1.0/24\n"))
    scope.check("192.168.1.0/24")
    scope.check("192.168.1.77")
    with pytest.raises(ScopeError):
        scope.check("192.168.2.1")
    with pytest.raises(ScopeError):
        scope.check("10.0.0.1")


def test_public_range_without_authorization_is_refused_at_load(tmp_path):
    with pytest.raises(ConfigError, match="public range"):
        load_scope(write(tmp_path, "entries:\n  - cidr: 1.2.3.0/24\n"))
    with pytest.raises(ConfigError, match="public range"):
        load_scope(write(tmp_path, "entries:\n  - cidr: 8.8.8.8/32\n    authorized: false\n"))


def test_public_range_with_authorization_is_allowed(tmp_path):
    text = "entries:\n  - cidr: 8.8.8.8/32\n    authorized: true\n    note: test\n"
    scope = load_scope(write(tmp_path, text))
    scope.check("8.8.8.8")
    with pytest.raises(ScopeError):
        scope.check("8.8.4.4")


def test_ipv4_target_against_ipv6_scope_is_refused_not_crash(tmp_path):
    scope = load_scope(write(tmp_path, "entries:\n  - cidr: fd00::/64\n"))
    scope.check("fd00::5")
    with pytest.raises(ScopeError):
        scope.check("192.168.1.1")


@pytest.mark.parametrize(
    "text",
    [
        "entries:\n  - cidr: 192.168.1.5/24\n",  # host bits set
        "entries:\n  - cidr: not-an-ip\n",
        "entries:\n  - cidr: 10.0.0.0/8\n    typo_field: 1\n",  # unknown key
        "entries: [\n",  # broken YAML
        "- just a list\n",  # wrong top level
        "{}\n",  # missing entries
    ],
)
def test_bad_scope_file_raises_config_error(tmp_path, text):
    with pytest.raises(ConfigError):
        load_scope(write(tmp_path, text))


def test_example_scope_file_loads():
    scope = load_scope(CONFIG_DIR / "scope.example.yaml")
    scope.check("192.168.1.0/24")
    with pytest.raises(ScopeError):
        scope.check("8.8.8.8")


# --- settings --------------------------------------------------------------


def test_missing_settings_file_gives_safe_defaults(tmp_path):
    settings = load_settings(tmp_path / "nope.yaml")
    assert settings == Settings()
    assert settings.dry_run is True
    assert settings.max_scan_addresses == 256


def test_empty_settings_file_gives_defaults(tmp_path):
    assert load_settings(write(tmp_path, "")) == Settings()


def test_example_settings_file_loads():
    settings = load_settings(CONFIG_DIR / "settings.example.yaml")
    assert settings.dry_run is True
    assert str(settings.protected_ips[0]) == "192.168.1.1/32"


@pytest.mark.parametrize(
    "text",
    [
        "max_scan_addresses: 0\n",
        "protected_ips: [not-an-ip]\n",
        "dry_run: maybe\n",
        "unknown_key: 1\n",
    ],
)
def test_bad_settings_raise_config_error(tmp_path, text):
    with pytest.raises(ConfigError):
        load_settings(write(tmp_path, text))
