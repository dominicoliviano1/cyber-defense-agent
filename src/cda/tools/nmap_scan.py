"""``nmap_scan`` (risk: read): scan an in-scope IP or CIDR with a fixed profile.

Only the three profiles below exist. No free-form nmap flags are ever accepted
from the LLM or the user. Output is XML (``-oX -``) parsed with defusedxml.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal
from xml.etree.ElementTree import Element  # noqa: S405 - type only; parsing uses defusedxml

from defusedxml import ElementTree as SafeET
from pydantic import BaseModel, Field

from cda.models import StrictModel
from cda.tools.base import Tool, ToolError
from cda.util import proc
from cda.util.validation import check_network_size

Profile = Literal["discover", "top_ports", "services"]

PROFILES: dict[str, list[str]] = {
    "discover": ["-sn"],
    "top_ports": ["-sT", "--top-ports", "100", "-T3"],
    "services": ["-sT", "-sV", "--top-ports", "100", "-T3"],
}


class NmapArgs(StrictModel):
    target: str = Field(description="Single IP or CIDR inside the authorized scope")
    profile: Profile = "top_ports"


class Port(BaseModel):
    port: int
    protocol: str
    state: str
    service: str = ""
    product: str = ""
    version: str = ""


class Host(BaseModel):
    address: str
    status: str
    hostname: str = ""
    mac: str = ""
    vendor: str = ""
    ports: list[Port] = Field(default_factory=list)


class ScanResult(BaseModel):
    target: str
    profile: Profile
    hosts: list[Host]


class NmapScanTool(Tool):
    name = "nmap_scan"
    description = (
        "Scan an IP or CIDR on the local network. Profiles: discover, top_ports, services."
    )
    args_schema = NmapArgs
    risk = "read"

    def command(self, args: NmapArgs) -> list[str]:
        """Build the exact nmap command, after scope and size checks."""
        network = self.scope.check(args.target)
        check_network_size(network, self.settings.max_scan_addresses)
        # str(network) is rebuilt from the parsed value, so it can never carry extra flags.
        return [self.settings.nmap_path, *PROFILES[args.profile], "-oX", "-", str(network)]

    def commands(self, args: NmapArgs, now: datetime | None = None) -> list[list[str]]:
        return [self.command(args)]

    def run(self, args: NmapArgs) -> ScanResult:
        result = proc.run(self.command(args), timeout=self.settings.scan_timeout_seconds)
        if result.returncode != 0:
            raise ToolError(f"nmap exited with {result.returncode}: {result.stderr.strip()}")
        return ScanResult(
            target=args.target, profile=args.profile, hosts=parse_nmap_xml(result.stdout)
        )


def parse_nmap_xml(xml_text: str) -> list[Host]:
    """Parse nmap ``-oX`` output into ``Host`` models. Raises ``ToolError`` on bad XML."""
    try:
        root = SafeET.fromstring(xml_text)
    except Exception as exc:  # defusedxml raises several types (ParseError, EntitiesForbidden...)
        raise ToolError(f"could not parse nmap XML: {exc}") from exc
    if root.tag != "nmaprun":
        raise ToolError(f"not nmap XML (root element is <{root.tag}>)")
    return [_parse_host(h) for h in root.findall("host")]


def _parse_host(el: Element) -> Host:
    addresses = {a.get("addrtype"): a for a in el.findall("address")}
    ip_el = addresses.get("ipv4")
    if ip_el is None:  # Element truthiness means "has children", so test None explicitly
        ip_el = addresses.get("ipv6")
    mac_el = addresses.get("mac")
    status_el = el.find("status")
    hostname_el = el.find("hostnames/hostname")
    return Host(
        address=ip_el.get("addr", "") if ip_el is not None else "",
        status=status_el.get("state", "unknown") if status_el is not None else "unknown",
        hostname=hostname_el.get("name", "") if hostname_el is not None else "",
        mac=mac_el.get("addr", "") if mac_el is not None else "",
        vendor=mac_el.get("vendor", "") if mac_el is not None else "",
        ports=[_parse_port(p) for p in el.findall("ports/port")],
    )


def _parse_port(el: Element) -> Port:
    state_el = el.find("state")
    svc = el.find("service")
    return Port(
        port=int(el.get("portid", "0")),
        protocol=el.get("protocol", ""),
        state=state_el.get("state", "") if state_el is not None else "",
        service=svc.get("name", "") if svc is not None else "",
        product=svc.get("product", "") if svc is not None else "",
        version=svc.get("version", "") if svc is not None else "",
    )
