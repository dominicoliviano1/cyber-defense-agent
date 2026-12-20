from pathlib import Path

import pytest
from pydantic import ValidationError

from cda.config import ScopeError
from cda.tools.base import ToolError
from cda.tools.nmap_scan import NmapScanTool, parse_nmap_xml

SAMPLE_XML = (Path(__file__).parent.parent / "samples" / "nmap_sample.xml").read_text("utf-8")


# --- parser ----------------------------------------------------------------


def test_parses_hosts_and_ports():
    hosts = parse_nmap_xml(SAMPLE_XML)
    assert [h.address for h in hosts] == ["192.168.1.1", "192.168.1.20", "192.168.1.30"]

    router = hosts[0]
    assert router.status == "up"
    assert router.hostname == "router.lan"
    assert router.mac == "00:11:22:33:44:55"
    assert router.vendor == "ExampleRouter"
    assert [p.port for p in router.ports] == [53, 80, 23]
    dns = router.ports[0]
    assert (dns.protocol, dns.state, dns.service, dns.product, dns.version) == (
        "tcp",
        "open",
        "domain",
        "dnsmasq",
        "2.89",
    )


def test_host_without_ports_or_hostname():
    pc, down = parse_nmap_xml(SAMPLE_XML)[1:]
    assert pc.hostname == ""
    assert {p.port for p in pc.ports} == {135, 139, 445, 3389}
    assert down.status == "down"
    assert down.ports == []


def test_discover_output_with_no_hosts():
    assert parse_nmap_xml('<?xml version="1.0"?><nmaprun></nmaprun>') == []


@pytest.mark.parametrize("bad", ["", "not xml", "<html></html>", "<nmaprun><host>"])
def test_bad_xml_raises_tool_error(bad):
    with pytest.raises(ToolError):
        parse_nmap_xml(bad)


def test_entity_expansion_attack_is_refused():
    bomb = (
        '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaaaaaaaa">'
        '<!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">]><nmaprun>&b;</nmaprun>'
    )
    with pytest.raises(ToolError):
        parse_nmap_xml(bomb)


# --- command construction ---------------------------------------------------


@pytest.mark.parametrize(
    ("profile", "flags"),
    [
        ("discover", ["-sn"]),
        ("top_ports", ["-sT", "--top-ports", "100", "-T3"]),
        ("services", ["-sT", "-sV", "--top-ports", "100", "-T3"]),
    ],
)
def test_command_per_profile(settings, scope, profile, flags):
    tool = NmapScanTool(settings, scope)
    args = tool.validate({"target": "192.168.1.0/24", "profile": profile})
    assert tool.command(args) == ["nmap", *flags, "-oX", "-", "192.168.1.0/24"]


def test_single_ip_target_is_normalized(settings, scope):
    tool = NmapScanTool(settings, scope)
    assert tool.command(tool.validate({"target": " 127.0.0.1 "}))[-1] == "127.0.0.1/32"


def test_out_of_scope_target_refused(settings, scope):
    tool = NmapScanTool(settings, scope)
    with pytest.raises(ScopeError):
        tool.command(tool.validate({"target": "8.8.8.8"}))


def test_oversized_network_refused(settings, scope):
    tool = NmapScanTool(settings, scope)
    with pytest.raises(ValueError, match="limit is 256"):
        tool.command(tool.validate({"target": "192.168.0.0/16"}))


@pytest.mark.parametrize(
    "raw",
    [
        {"target": "192.168.1.1", "profile": "aggressive"},  # unknown profile
        {"target": "192.168.1.1", "flags": "-A --script=vuln"},  # free-form flags
        {"profile": "discover"},  # no target
    ],
)
def test_bad_args_rejected(settings, scope, raw):
    with pytest.raises(ValidationError):
        NmapScanTool(settings, scope).validate(raw)


def test_flag_smuggling_in_target_refused(settings, scope):
    tool = NmapScanTool(settings, scope)
    with pytest.raises(ValueError):
        tool.command(tool.validate({"target": "192.168.1.1 --script=vuln"}))


# --- run (nmap is faked) -----------------------------------------------------


def test_run_parses_output_and_uses_timeout(settings, scope, fake_proc):
    fake_proc.queue(stdout=SAMPLE_XML)
    tool = NmapScanTool(settings, scope)
    result = tool.run(tool.validate({"target": "192.168.1.0/24", "profile": "services"}))
    assert len(result.hosts) == 3
    assert fake_proc.calls[0][0] == "nmap"


def test_run_raises_on_nmap_failure(settings, scope, fake_proc):
    fake_proc.queue(returncode=1, stderr="Failed to resolve")
    tool = NmapScanTool(settings, scope)
    with pytest.raises(ToolError, match="Failed to resolve"):
        tool.run(tool.validate({"target": "192.168.1.1"}))


def test_scope_refusal_happens_before_anything_runs(settings, scope, fake_proc):
    tool = NmapScanTool(settings, scope)
    with pytest.raises(ScopeError):
        tool.run(tool.validate({"target": "1.1.1.1"}))
    assert fake_proc.calls == []
