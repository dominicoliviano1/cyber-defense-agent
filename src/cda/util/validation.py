"""Input validation built on the standard ``ipaddress`` module.

Every IP or CIDR that comes from a user, a config file or the LLM goes through
these helpers before anything else touches it. They raise ``ValueError`` with a
plain-language message on bad input.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


def _require_str(value: object, what: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{what} must be a string, got {type(value).__name__}")
    value = value.strip()
    if not value:
        raise ValueError(f"{what} is empty")
    return value


def parse_ip(value: object) -> IPAddress:
    """Parse a single IPv4 or IPv6 address. Rejects CIDRs and hostnames."""
    text = _require_str(value, "IP address")
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        raise ValueError(f"not a valid IP address: {text!r}") from None


def parse_network(value: object) -> IPNetwork:
    """Parse a CIDR such as ``192.168.1.0/24``.

    Host bits must be zero (``192.168.1.5/24`` is refused) so the user always
    sees exactly which range is meant.
    """
    text = _require_str(value, "CIDR")
    try:
        return ipaddress.ip_network(text, strict=True)
    except ValueError as exc:
        raise ValueError(f"not a valid CIDR: {text!r} ({exc})") from None


def parse_target(value: object) -> IPNetwork:
    """Parse a scan target: a single IP (treated as /32 or /128) or a CIDR."""
    text = _require_str(value, "target")
    if "/" in text:
        return parse_network(text)
    return ipaddress.ip_network(parse_ip(text))


def check_network_size(network: IPNetwork, max_addresses: int) -> None:
    """Refuse networks with more addresses than ``max_addresses`` (256 = one /24)."""
    if network.num_addresses > max_addresses:
        raise ValueError(
            f"{network} has {network.num_addresses} addresses; the limit is {max_addresses}"
        )


def is_public(address: IPAddress | IPNetwork) -> bool:
    """True unless the address (or every address in the network) is private.

    Stricter than ``is_global`` on purpose: odd ranges such as CGNAT 100.64.0.0/10
    count as public, so they need explicit authorization.
    """
    return not address.is_private


def check_blockable(ip: IPAddress, protected: Iterable[IPAddress | IPNetwork] = ()) -> None:
    """Refuse IPs that must never be firewall-blocked.

    Loopback, unspecified (0.0.0.0, ::), multicast and link-local addresses are
    always refused. ``protected`` holds the caller's own IP, the gateway and any
    protected IPs from settings.
    """
    if ip.is_loopback:
        raise ValueError(f"refusing to block loopback address {ip}")
    if ip.is_unspecified:
        raise ValueError(f"refusing to block unspecified address {ip}")
    if ip.is_multicast:
        raise ValueError(f"refusing to block multicast address {ip}")
    if ip.is_link_local:
        raise ValueError(f"refusing to block link-local address {ip}")
    for item in protected:
        is_net = isinstance(item, ipaddress.IPv4Network | ipaddress.IPv6Network)
        if (ip in item) if is_net else (ip == item):
            raise ValueError(f"refusing to block protected address {ip} (matches {item})")
