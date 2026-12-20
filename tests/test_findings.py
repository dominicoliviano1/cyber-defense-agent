"""Phase 6: severity and recommendations come from rules, not the model."""

import json

import pytest

from cda.findings import FindingsStore, analyze
from cda.policy import Outcome
from cda.tools.local_inspect import FirewallRule, ListeningPort
from cda.tools.nmap_scan import Host, Port, ScanResult


def scan(*hosts):
    return Outcome(
        tool="nmap_scan",
        status="done",
        result=ScanResult(target="192.168.1.0/24", profile="top_ports", hosts=list(hosts)),
    )


def host(address, *ports, status="up", hostname=""):
    return Host(
        address=address,
        status=status,
        hostname=hostname,
        ports=[Port(port=p, protocol="tcp", state=s, service=svc) for p, s, svc in ports],
    )


def by_port(findings):
    return {f.port: f for f in findings}


def test_scan_rules_from_spec():
    findings = by_port(
        analyze(
            [
                scan(
                    host(
                        "192.168.1.20",
                        (3389, "open", "ms-wbt-server"),
                        (23, "open", "telnet"),
                        (445, "open", "microsoft-ds"),
                        (3306, "open", "mysql"),
                        (53, "open", "domain"),
                        (8443, "closed", "https-alt"),  # closed: no finding
                    )
                )
            ]
        )
    )
    assert findings[3389].severity == "high"  # RDP exposed
    assert findings[23].severity == "high"  # Telnet open
    assert findings[445].severity == "medium"  # SMB exposed to the LAN
    assert findings[3306].severity == "medium"
    assert findings[53].severity == "info"  # unknown to the table: informational
    assert 8443 not in findings
    assert "bind-address" in findings[3306].recommendation
    assert findings[3389].host == "192.168.1.20"
    assert "3389/tcp open" in findings[3389].evidence
    assert all(f.status == "open" and f.recommendation for f in findings.values())


def test_down_hosts_and_failed_outcomes_give_no_findings():
    failed = Outcome(tool="nmap_scan", status="failed", reason="timeout")
    down = scan(host("192.168.1.30", (23, "open", "telnet"), status="down"))
    assert analyze([failed, down]) == []


def test_router_web_admin_suggests_firmware_update_needing_internet():
    (finding,) = analyze([scan(host("192.168.1.1", (80, "open", "http")))])
    assert finding.severity == "low"
    assert finding.requires_internet is True


def test_listening_ports_only_flag_known_services_on_all_interfaces():
    ports = [
        ListeningPort(address="0.0.0.0", port=3306, pid=10, process="mysqld.exe"),
        ListeningPort(address="::", port=3306, pid=10, process="mysqld.exe"),
        ListeningPort(address="127.0.0.1", port=3389, pid=11, process="svchost.exe"),  # local only
        ListeningPort(address="0.0.0.0", port=49664, pid=12, process="lsass.exe"),  # not in table
    ]
    (finding,) = analyze([Outcome(tool="list_listening_ports", status="done", result=ports)])
    assert (finding.host, finding.port, finding.severity) == ("this PC", 3306, "medium")
    assert "mysqld.exe" in finding.evidence
    assert "0.0.0.0" in finding.evidence and "::" in finding.evidence


def test_firewall_block_rules_are_info():
    rules = [
        FirewallRule(name="CDA-BLOCK-1.2.3.4-20261220T101500Z", enabled=True, direction="In",
                     action="Block", remote_ip="1.2.3.4/32"),
        FirewallRule(name="Core Networking", enabled=True, direction="In", action="Allow"),
    ]  # fmt: skip
    (finding,) = analyze([Outcome(tool="list_firewall_rules", status="done", result=rules)])
    assert finding.severity == "info"
    assert "1.2.3.4" in finding.evidence


def fw(name="Port 3306", port="3306", **kw):
    values = dict(
        name=name,
        enabled=True,
        direction="In",
        action="Allow",
        remote_ip="Any",
        protocol="TCP",
        local_port=port,
        profiles="Domain,Private,Public",
    )
    values.update(kw)
    return FirewallRule(**values)  # fmt: skip


def firewall_findings(*rules):
    return analyze([Outcome(tool="list_firewall_rules", status="done", result=list(rules))])


def test_firewall_allow_from_anywhere_on_risky_port_is_flagged():
    (finding,) = firewall_findings(fw(), fw(name="MySQL other", port="3306"))
    assert finding.title == "Firewall allows MySQL database from any address"
    assert (finding.host, finding.port, finding.severity) == ("this PC", 3306, "medium")
    assert "Port 3306" in finding.evidence and "MySQL other" in finding.evidence  # grouped
    assert "Domain,Private,Public" in finding.evidence


@pytest.mark.parametrize(
    ("spec", "ports"),
    [("3389", [3389]), ("135,445", [135, 445]), ("1000-2000", [1433]), ("Any", []),
     ("RPC", []), ("5985", [5985]), ("12345", [])],
)  # fmt: skip
def test_firewall_local_port_forms(spec, ports):
    found = firewall_findings(fw(port=spec))
    assert sorted(f.port for f in found) == ports


@pytest.mark.parametrize(
    "change",
    [{"enabled": False}, {"action": "Block"}, {"direction": "Out"},
     {"remote_ip": "LocalSubnet"}, {"remote_ip": "192.168.1.0/24"}, {"protocol": "UDP"}],
)  # fmt: skip
def test_firewall_rules_that_are_not_flagged(change):
    assert firewall_findings(fw(**change)) == []


def test_firewall_protocol_any_counts_as_tcp():
    (finding,) = firewall_findings(fw(protocol="Any", port="3389"))
    assert finding.severity == "high"


# --- store ---------------------------------------------------------------------------


def test_store_dedupes_sorts_counts_and_saves(tmp_path):
    store = FindingsStore()
    outcome = scan(
        host("192.168.1.20", (53, "open", "domain"), (3389, "open", "rdp")),
        host("192.168.1.21", (445, "open", "smb")),
    )
    store.add(analyze([outcome]))
    store.add(analyze([outcome]))  # same findings again: no duplicates
    assert [f.severity for f in store.all()] == ["high", "medium", "info"]
    assert store.counts() == {"critical": 0, "high": 1, "medium": 1, "low": 0, "info": 1}

    path = tmp_path / "findings.json"
    store.save(path)
    saved = json.loads(path.read_text(encoding="utf-8"))
    assert [f["port"] for f in saved] == [3389, 445, 53]


# --- baseline: what changed since the last scan --------------------------------------


def result(profile, *hosts):
    return ScanResult(target="192.168.1.0/24", profile=profile, hosts=list(hosts))


def test_first_scan_only_records_the_baseline():
    from cda.findings import compare_baseline

    found, baseline = compare_baseline(
        [result("top_ports", host("192.168.1.20", (3389, "open", "rdp"), (23, "closed", "")))], {}
    )
    assert found == []
    assert baseline == {"192.168.1.20": [3389]}


def test_new_open_port_is_medium_and_new_device_is_info():
    from cda.findings import compare_baseline

    before = {"192.168.1.20": [3389], "192.168.1.50": [22]}  # .50 is offline today
    found, after = compare_baseline(
        [
            result(
                "top_ports",
                host("192.168.1.20", (3389, "open", "rdp"), (445, "open", "smb")),
                host("192.168.1.30", (80, "open", "http")),
            )
        ],
        before,
    )
    summary = {(f.host, f.port, f.severity) for f in found}
    assert summary == {("192.168.1.20", 445, "medium"), ("192.168.1.30", None, "info")}
    assert {f.title for f in found} == {
        "New open port since last scan",
        "New device since last scan",
    }
    assert after == {"192.168.1.20": [445, 3389], "192.168.1.30": [80], "192.168.1.50": [22]}


def test_discover_scans_do_not_fake_new_ports():
    from cda.findings import compare_baseline

    before = {"192.168.1.20": [3389]}
    found, after = compare_baseline(
        [result("discover", host("192.168.1.20"), host("192.168.1.9"))], before
    )
    assert [(f.host, f.title) for f in found] == [("192.168.1.9", "New device since last scan")]
    assert after == {"192.168.1.20": [3389], "192.168.1.9": None}  # ports unknown for .9
    found, _ = compare_baseline([result("top_ports", host("192.168.1.9", (80, "open", "")))], after)
    assert found == []  # no port list to compare against yet
