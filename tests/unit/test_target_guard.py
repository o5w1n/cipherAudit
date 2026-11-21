import socket
from typing import Any

import pytest

from cipheraudit.evidence.target_guard import (
    InvalidTarget,
    ResolutionFailed,
    TargetRejected,
    is_blocked,
    parse_target,
    resolve_target,
)


def resolver_for(*ips: str) -> Any:
    def resolve(host: str, port: int, **_: Any) -> list[tuple[Any, ...]]:
        return [(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))
                for ip in ips]
    return resolve


def test_parse_target() -> None:
    assert parse_target("example.com") == ("example.com", 443)
    assert parse_target("example.com:8443") == ("example.com", 8443)
    assert parse_target("[::1]:8443") == ("::1", 8443)
    assert parse_target("[2001:db8::1]") == ("2001:db8::1", 443)
    assert parse_target("2001:db8::1") == ("2001:db8::1", 443)
    assert parse_target("s03") == ("s03", 443)


@pytest.mark.parametrize("target", [
    "10.0.0.0/8", "a.example,b.example", "a.example b.example", "https://example.com", "example.com:0",
    "example.com:70000", "example.com:https", "*.example.com", "", "[::1", "[::1]x",
])
def test_parse_target_refuses_anything_but_one_host(target: str) -> None:
    with pytest.raises(InvalidTarget):
        parse_target(target)


@pytest.mark.parametrize("ip", [
    "127.0.0.1", "10.1.2.3", "172.16.0.1", "172.31.255.254", "192.168.1.1", "169.254.169.254", "100.64.0.1",
    "0.0.0.0", "::1", "::", "fc00::1", "fd12:3456::1", "fe80::1", "fe80::1%eth0", "::ffff:127.0.0.1",
    "::ffff:169.254.169.254",
])
def test_blocked_ranges(ip: str) -> None:
    assert is_blocked(ip)


@pytest.mark.parametrize("ip", ["192.0.2.1", "8.8.8.8", "172.32.0.1", "100.128.0.1", "2001:db8::1"])
def test_public_addresses_allowed(ip: str) -> None:
    assert not is_blocked(ip)


def test_private_target_rejected_unless_allowed() -> None:
    with pytest.raises(TargetRejected):
        resolve_target("internal.example", 443, allow_private=False, resolver=resolver_for("10.0.0.5"))
    pinned = resolve_target("internal.example", 443, allow_private=True, resolver=resolver_for("10.0.0.5"))
    assert pinned.ip == "10.0.0.5" and pinned.private


def test_first_address_is_pinned() -> None:
    pinned = resolve_target("example.com", 443, allow_private=False,
                            resolver=resolver_for("192.0.2.1", "192.0.2.2"))
    assert pinned.ip == "192.0.2.1" and not pinned.private


def test_pinned_private_address_rejected_even_with_public_alternatives() -> None:
    with pytest.raises(TargetRejected):
        resolve_target("rebind.example", 443, allow_private=False, resolver=resolver_for("127.0.0.1", "192.0.2.1"))


def test_resolution_failure() -> None:
    def fail(*_: Any, **__: Any) -> list[tuple[Any, ...]]:
        raise socket.gaierror("no such host")
    with pytest.raises(ResolutionFailed):
        resolve_target("nope.invalid", 443, allow_private=False, resolver=fail)
