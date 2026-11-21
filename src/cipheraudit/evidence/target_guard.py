"""Target guard (threat model T1, T2): one target per scan, resolved once, private ranges refused, IP pinned."""

from __future__ import annotations

import ipaddress
import re
import socket
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

BLOCKED_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "::/128",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
))

# A single DNS name or IP literal. Anything else (lists, CIDR, URLs, globs) is refused up front.
_HOSTNAME = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,62}[A-Za-z0-9_])?"
                       r"(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,62}[A-Za-z0-9_])?)*\.?$")

Resolver = Callable[..., list[tuple[Any, ...]]]


class InvalidTarget(ValueError):
    pass


class ResolutionFailed(Exception):
    pass


class TargetRejected(Exception):
    pass


@dataclass(frozen=True)
class PinnedTarget:
    host: str
    port: int
    ip: str
    private: bool  # True only when --allow-private let a blocked address through


def parse_target(target: str) -> tuple[str, int]:
    """host, host:port, [v6]:port. Bare IPv6 addresses take the default port."""
    if target.startswith("["):
        host, sep, rest = target[1:].partition("]")
        if not sep or (rest and not rest.startswith(":")):
            raise InvalidTarget(f"invalid target: {target}")
        port_text = rest[1:] if rest else "443"
    elif target.count(":") == 1:
        host, port_text = target.split(":")
    else:
        host, port_text = target, "443"
    if not port_text.isdigit() or not 1 <= int(port_text) <= 65535:
        raise InvalidTarget(f"invalid port in target: {target}")
    if not _is_ip(host) and not _HOSTNAME.match(host):
        raise InvalidTarget(f"expected one host name or IP address, got: {target}")
    return host, int(port_text)


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def is_blocked(ip: str) -> bool:
    address = ipaddress.ip_address(ip.split("%", 1)[0])
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return any(address in network for network in BLOCKED_NETWORKS)


def resolve_target(host: str, port: int, allow_private: bool,
                   resolver: Resolver = socket.getaddrinfo) -> PinnedTarget:
    """Resolve once and pin the first address; every later connection goes to that IP only."""
    try:
        infos = resolver(host, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError) as exc:
        raise ResolutionFailed(f"could not resolve {host}: {exc}") from exc
    if not infos:
        raise ResolutionFailed(f"{host} has no addresses")
    ip = str(infos[0][4][0])
    blocked = is_blocked(ip)
    if blocked and not allow_private:
        raise TargetRejected(
            f"{host} resolves to {ip}, a private, loopback or link-local address. "
            "Pass --allow-private only if you are authorised to scan internal systems.")
    return PinnedTarget(host=host, port=port, ip=ip, private=blocked)
