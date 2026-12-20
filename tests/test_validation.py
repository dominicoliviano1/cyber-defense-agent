import ipaddress

import pytest

from cda.util.validation import (
    check_blockable,
    check_network_size,
    is_public,
    parse_ip,
    parse_network,
    parse_target,
)


@pytest.mark.parametrize("text", ["192.168.1.10", "10.0.0.1", "::1", "fe80::1", " 8.8.8.8 "])
def test_parse_ip_valid(text):
    assert parse_ip(text) == ipaddress.ip_address(text.strip())


@pytest.mark.parametrize(
    "value",
    [
        "",
        "   ",
        "256.1.1.1",
        "192.168.1",
        "example.com",
        "192.168.1.0/24",  # a CIDR is not a single IP
        "1.1.1.1; del C:\\",  # injection attempt
        "1.1.1.1 -p-",  # nmap flag smuggling
        None,
        1234,
    ],
)
def test_parse_ip_invalid(value):
    with pytest.raises(ValueError):
        parse_ip(value)


@pytest.mark.parametrize("text", ["192.168.1.0/24", "10.0.0.0/8", "192.168.1.7/32", "fd00::/64"])
def test_parse_network_valid(text):
    assert str(parse_network(text)) == text


@pytest.mark.parametrize(
    "text", ["192.168.1.5/24", "192.168.1.0/33", "192.168.1.0/", "abc/24", "1.1.1.1/24"]
)
def test_parse_network_invalid(text):
    with pytest.raises(ValueError):
        parse_network(text)


def test_parse_target_single_ip_becomes_host_network():
    assert parse_target("192.168.1.10") == ipaddress.ip_network("192.168.1.10/32")
    assert parse_target("::1") == ipaddress.ip_network("::1/128")


def test_parse_target_cidr():
    assert parse_target("192.168.1.0/24").num_addresses == 256


def test_parse_target_rejects_injection():
    with pytest.raises(ValueError):
        parse_target("192.168.1.0/24 --script=vuln")


def test_check_network_size():
    check_network_size(parse_network("192.168.1.0/24"), 256)
    with pytest.raises(ValueError, match="limit is 256"):
        check_network_size(parse_network("192.168.0.0/23"), 256)


@pytest.mark.parametrize(
    ("text", "public"),
    [
        ("8.8.8.8", True),
        ("192.168.1.1", False),
        ("10.1.2.3", False),
        ("127.0.0.1", False),
        ("2001:4860:4860::8888", True),
        ("fd00::1", False),
        ("100.64.0.1", True),  # CGNAT: not private, so treated as public
    ],
)
def test_is_public_ip(text, public):
    assert is_public(parse_ip(text)) is public


def test_is_public_network():
    assert is_public(parse_network("8.8.8.0/24"))
    assert not is_public(parse_network("192.168.0.0/16"))


def test_check_blockable_allows_normal_lan_ip():
    check_blockable(parse_ip("192.168.1.50"))


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ("127.0.0.1", "loopback"),
        ("::1", "loopback"),
        ("0.0.0.0", "unspecified"),
        ("224.0.0.1", "multicast"),
        ("169.254.10.10", "link-local"),
    ],
)
def test_check_blockable_refuses_special_addresses(text, reason):
    with pytest.raises(ValueError, match=reason):
        check_blockable(parse_ip(text))


def test_check_blockable_refuses_protected_ip_and_network():
    gateway = parse_ip("192.168.1.1")
    with pytest.raises(ValueError, match="protected"):
        check_blockable(parse_ip("192.168.1.1"), [gateway])
    with pytest.raises(ValueError, match="protected"):
        check_blockable(parse_ip("10.0.0.5"), [parse_network("10.0.0.0/24")])
    check_blockable(parse_ip("10.0.1.5"), [gateway, parse_network("10.0.0.0/24")])
