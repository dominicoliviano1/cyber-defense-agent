"""Turn tool results into Findings using a fixed rule table, plus a small findings store.

Severity and recommendations come only from ``PORT_RULES`` (never from the LLM),
so the same scan always gives the same findings and each one can be explained.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path
from typing import NamedTuple, get_args

from cda.models import Finding, Severity
from cda.policy import Outcome
from cda.tools.local_inspect import ALL_INTERFACES, CDA_RULE_PREFIX, FirewallRule, ListeningPort
from cda.tools.nmap_scan import ScanResult

SEVERITY_ORDER: tuple[Severity, ...] = ("critical", "high", "medium", "low", "info")
THIS_PC = "this PC"


class Rule(NamedTuple):
    title: str
    severity: Severity
    recommendation: str
    requires_internet: bool = False


_DB = "If only this PC uses it, make it listen on 127.0.0.1 only; otherwise allow only known hosts in the firewall."  # noqa: E501
_WEB = (
    "Use HTTPS for admin pages, change default passwords, and keep the device's firmware updated."
)

PORT_RULES: dict[int, Rule] = {
    21: Rule("FTP service exposed", "medium",
             "FTP sends passwords in clear text. Disable it or switch to SFTP."),
    23: Rule("Telnet service exposed", "high",
             "Telnet sends everything, including passwords, in clear text. Disable it; use SSH."),
    80: Rule("Unencrypted web interface", "low", _WEB, requires_internet=True),
    135: Rule("Windows RPC exposed", "low",
              "Normal on a Windows LAN. Make sure the firewall blocks it on Public networks."),
    139: Rule("NetBIOS file sharing exposed", "low",
              "Disable NetBIOS over TCP/IP if no old devices need it."),
    445: Rule("SMB file sharing exposed", "medium",
              "Turn off file and printer sharing if unused, keep Windows updated, "
              "and never expose port 445 to the internet."),
    1433: Rule("SQL Server database exposed", "medium", _DB),
    3306: Rule("MySQL database exposed", "medium",
               "If only this PC uses it, set bind-address = 127.0.0.1 in my.ini; "
               "otherwise allow only known hosts in the firewall."),
    3389: Rule("Remote Desktop (RDP) exposed", "high",
               "Disable Remote Desktop if unused. Otherwise require Network Level "
               "Authentication, strong passwords, and allow it only from trusted hosts or a VPN."),
    5432: Rule("PostgreSQL database exposed", "medium", _DB),
    5985: Rule("Windows Remote Management (WinRM) exposed", "medium",
               "Disable WinRM if unused (Disable-PSRemoting); otherwise allow only admin hosts."),
    5986: Rule("Windows Remote Management (WinRM) exposed", "medium",
               "Disable WinRM if unused (Disable-PSRemoting); otherwise allow only admin hosts."),
    5900: Rule("VNC remote desktop exposed", "high",
               "Disable VNC if unused; otherwise set a strong password and allow only trusted hosts."),  # noqa: E501
    8080: Rule("Unencrypted web interface", "low", _WEB, requires_internet=True),
    27017: Rule("MongoDB database exposed", "high", _DB),
}  # fmt: skip


def default_rule(port: int, protocol: str, service: str) -> Rule:
    name = f" ({service})" if service else ""
    return Rule(
        f"Open port {port}/{protocol}{name}",
        "info",
        "Confirm this service is expected on this device; close it if not.",
    )


# --- analysis -------------------------------------------------------------------------


def analyze(outcomes: Iterable[Outcome]) -> list[Finding]:
    """Findings for every successful outcome; failed or refused outcomes give none."""
    found: list[Finding] = []
    for outcome in outcomes:
        if outcome.status != "done":
            continue
        if isinstance(outcome.result, ScanResult):
            found += _scan_findings(outcome.result)
        elif outcome.tool == "list_listening_ports":
            found += _listening_findings(outcome.result)
        elif outcome.tool == "list_firewall_rules":
            found += _firewall_findings(outcome.result)
    return found


def _finding(rule: Rule, host: str, port: int | None, evidence: str) -> Finding:
    return Finding(
        title=rule.title,
        severity=rule.severity,
        host=host,
        port=port,
        evidence=evidence,
        recommendation=rule.recommendation,
        requires_internet=rule.requires_internet,
    )


def _scan_findings(result: ScanResult) -> list[Finding]:
    found = []
    for host in result.hosts:
        if host.status != "up":
            continue
        for p in host.ports:
            if p.state != "open":
                continue
            rule = PORT_RULES.get(p.port) or default_rule(p.port, p.protocol, p.service)
            software = " ".join(x for x in (p.service, p.product, p.version) if x)
            name = f" ({host.hostname})" if host.hostname else ""
            evidence = f"{p.port}/{p.protocol} open on {host.address}{name}"
            evidence += f": {software}" if software else ""
            found.append(
                _finding(rule, host.address, p.port, f"{evidence} [nmap {result.profile}]")
            )
    return found


def _listening_findings(ports: list[ListeningPort]) -> list[Finding]:
    """Known risky services listening on every interface (reachable from the network)."""
    by_port: dict[int, list[ListeningPort]] = {}
    for p in ports:
        if p.address in ALL_INTERFACES and p.port in PORT_RULES:
            by_port.setdefault(p.port, []).append(p)
    found = []
    for port, listeners in sorted(by_port.items()):
        first = listeners[0]
        who = f"{first.process or 'unknown process'} (PID {first.pid})"
        addresses = ", ".join(sorted({p.address for p in listeners}))
        evidence = f"{who} listening on {addresses} port {port}"
        found.append(_finding(PORT_RULES[port], THIS_PC, port, evidence))
    return found


def _firewall_findings(rules: list[FirewallRule]) -> list[Finding]:
    block = Rule(
        "Agent firewall block active",
        "info",
        "Undo this block when it is no longer needed.",
    )
    found = [
        _finding(block, THIS_PC, None, f"{r.name}: {r.direction} {r.action} {r.remote_ip}")
        for r in rules
        if r.name.startswith(CDA_RULE_PREFIX)
    ]
    return found + _open_firewall_findings(rules)


def _open_firewall_findings(rules: list[FirewallRule]) -> list[Finding]:
    """Enabled inbound Allow rules from any address on a port in PORT_RULES.

    shortcut: rules for any port (typical per-program rules for games and apps) are not
    rated; they are too common to be useful findings. Rate them if users ask for it.
    """
    by_port: dict[int, list[FirewallRule]] = {}
    for r in rules:
        if (r.enabled and r.direction == "In" and r.action == "Allow"
                and r.remote_ip == "Any" and r.protocol in ("TCP", "Any")):  # fmt: skip
            for port in _risky_ports(r.local_port):
                by_port.setdefault(port, []).append(r)
    found = []
    for port, matched in sorted(by_port.items()):
        service = PORT_RULES[port].title.removesuffix(" exposed")
        rule = Rule(
            f"Firewall allows {service} from any address",
            PORT_RULES[port].severity,
            "In Windows Defender Firewall, set this rule's remote address to Local subnet or "
            "known hosts, or disable the rule if the service is not needed.",
        )
        names = "; ".join(f"{r.name} ({r.profiles or 'all profiles'})" for r in matched)
        evidence = f"Inbound allow from Any to TCP port {port}: {names}"
        found.append(_finding(rule, THIS_PC, port, evidence))
    return found


def _risky_ports(spec: str) -> set[int]:
    """Ports from PORT_RULES named by a rule's LocalPort ("445", "135,445", "1000-2000")."""
    ports: set[int] = set()
    for part in spec.split(","):
        low, _, high = part.strip().partition("-")
        if low.isdigit() and (not high or high.isdigit()):
            ports |= {p for p in PORT_RULES if int(low) <= p <= int(high or low)}
    return ports


# --- store ----------------------------------------------------------------------------


class FindingsStore:
    """Shared findings for one run. Same host + port + title counts once."""

    def __init__(self) -> None:
        self._items: dict[tuple[str, int | None, str], Finding] = {}

    def add(self, findings: Iterable[Finding]) -> None:
        for f in findings:
            self._items.setdefault((f.host, f.port, f.title), f)

    def all(self) -> list[Finding]:
        """Most severe first, then by host and port."""
        return sorted(
            self._items.values(),
            key=lambda f: (SEVERITY_ORDER.index(f.severity), f.host, f.port or 0),
        )

    def counts(self) -> dict[str, int]:
        counts = dict.fromkeys(get_args(Severity), 0)
        for f in self._items.values():
            counts[f.severity] += 1
        return counts

    def save(self, path: Path) -> None:
        data = [f.model_dump(mode="json") for f in self.all()]
        path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")


# --- baseline -------------------------------------------------------------------------

# host -> open ports from the last port scan; None = seen, but ports unknown (discover scan).
Baseline = dict[str, list[int] | None]

NEW_PORT = Rule(
    "New open port since last scan",
    "medium",
    "A port opened since the last scan. Confirm the owner expects this service; close it if not.",
)
NEW_DEVICE = Rule(
    "New device since last scan",
    "info",
    "Confirm this device belongs on the network.",
)


def compare_baseline(
    results: list[ScanResult], baseline: Baseline
) -> tuple[list[Finding], Baseline]:
    """Findings for what changed since ``baseline``, and the updated baseline.

    The first scan (empty baseline) only records. Hosts missing today stay in the
    baseline, because devices are often just switched off.
    """
    found: list[Finding] = []
    updated: Baseline = dict(baseline)
    for result in results:
        ports_known = result.profile != "discover"
        for host in result.hosts:
            if host.status != "up":
                continue
            open_ports = sorted(p.port for p in host.ports if p.state == "open")
            if baseline and host.address not in baseline:
                evidence = f"{host.address} was not seen in the previous scan"
                found.append(_finding(NEW_DEVICE, host.address, None, evidence))
            elif ports_known and baseline.get(host.address) is not None:
                for port in sorted(set(open_ports) - set(baseline[host.address] or [])):
                    evidence = f"{port} open on {host.address}; closed in the previous scan"
                    found.append(_finding(NEW_PORT, host.address, port, evidence))
            if ports_known:
                updated[host.address] = open_ports
            else:
                updated.setdefault(host.address, None)
    return found, updated


def load_baseline(path: Path) -> Baseline:
    """Missing or unreadable baseline counts as a first scan."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def save_baseline(path: Path, baseline: Baseline) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(baseline, indent=2, sort_keys=True), encoding="utf-8")
