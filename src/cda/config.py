"""Load settings and the authorized scope from YAML files in ``config/``.

Missing files fall back to safe defaults: dry-run on, private ranges only.
Bad files raise ``ConfigError`` naming the file, so mistakes are never ignored.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, TypeVar

import yaml
from pydantic import BaseModel, Field, ValidationError, field_validator, model_validator

from cda.models import StrictModel
from cda.util.validation import IPNetwork, is_public, parse_network, parse_target

DEFAULT_SCOPE_PATH = Path("config/scope.yaml")
DEFAULT_SETTINGS_PATH = Path("config/settings.yaml")
PRIVATE_RANGES = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")


class ConfigError(ValueError):
    """A config file exists but cannot be used."""


class ScopeError(ValueError):
    """A target is outside the authorized scope."""


class Settings(StrictModel):
    dry_run: bool = True
    max_actions_per_session: int = Field(default=20, ge=1)
    max_scan_addresses: int = Field(default=256, ge=1)  # 256 = one /24
    scan_timeout_seconds: float = Field(default=300, gt=0)
    nmap_path: str = Field(default="nmap", min_length=1)  # or full path to nmap.exe
    audit_log: Path = Path("logs/audit.jsonl")
    reports_dir: Path = Path("reports")
    baseline_file: Path = Path("reports/baseline.json")  # last scan, for "what changed"
    max_agents: int = Field(default=6, ge=4)  # scan agents + analysis, remediation, report
    ollama_url: str = "http://localhost:11434"
    model: str = "qwen2.5-coder:1.5b"
    protected_ips: list[IPNetwork] = Field(default_factory=list)  # never blocked

    @field_validator("protected_ips", mode="before")
    @classmethod
    def _parse_protected(cls, value: Any) -> Any:
        return [parse_target(v) for v in value] if isinstance(value, list) else value


class ScopeEntry(StrictModel):
    cidr: IPNetwork
    authorized: bool = False
    note: str = ""

    @field_validator("cidr", mode="before")
    @classmethod
    def _parse_cidr(cls, value: Any) -> IPNetwork:
        return parse_network(value)

    @model_validator(mode="after")
    def _public_needs_authorization(self) -> ScopeEntry:
        if is_public(self.cidr) and not self.authorized:
            raise ValueError(
                f"{self.cidr} is a public range; add 'authorized: true' only if you have "
                "written permission to test it"
            )
        return self


class Scope(StrictModel):
    entries: list[ScopeEntry]

    def check(self, target: str | IPNetwork) -> IPNetwork:
        """Return the parsed target if it lies entirely inside one scope entry.

        Raises ``ScopeError`` otherwise (``ValueError`` for malformed input).
        """
        network = parse_target(target) if isinstance(target, str) else target
        for entry in self.entries:
            if network.version == entry.cidr.version and network.subnet_of(entry.cidr):
                return network
        raise ScopeError(f"{network} is outside the authorized scope")


def default_scope() -> Scope:
    return Scope(entries=[ScopeEntry(cidr=c) for c in PRIVATE_RANGES])


M = TypeVar("M", bound=BaseModel)


def _load_yaml_model(path: Path, model: type[M]) -> M:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        if not isinstance(data, dict):
            raise ConfigError(f"{path}: top level must be a mapping")
        return model.model_validate(data)
    except (yaml.YAMLError, ValidationError, OSError) as exc:
        raise ConfigError(f"{path}: {exc}") from exc


def load_settings(path: Path = DEFAULT_SETTINGS_PATH) -> Settings:
    """Load settings, or return safe defaults if the file does not exist."""
    return _load_yaml_model(path, Settings) if path.exists() else Settings()


def load_scope(path: Path = DEFAULT_SCOPE_PATH) -> Scope:
    """Load the scope file, or the private-ranges-only default if it does not exist."""
    return _load_yaml_model(path, Scope) if path.exists() else default_scope()
