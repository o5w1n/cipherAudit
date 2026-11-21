"""Server cipher preference (thesis 1.5), which SSLyze 6 does not report.

Two ordinary handshakes through SSLyze's own TLS client (nassl), offering the same accepted suites in opposite
orders. The same suite both times means the server enforces its order; the client's first choice both times means
the client decides; anything else stays undetermined. No TLS messages are built here.
"""

from __future__ import annotations

from collections.abc import Callable

from cipheraudit.models.results import ProtocolVersion

# TLS 1.3 servers may still have a preference, but no rule depends on it.
ORDER_VERSIONS = (ProtocolVersion.SSL3, ProtocolVersion.TLS10, ProtocolVersion.TLS11, ProtocolVersion.TLS12)

# (protocol, use the legacy OpenSSL client, OpenSSL suite names in offer order) -> negotiated suite or None
Handshake = Callable[[ProtocolVersion, bool, list[str]], str | None]


def decide(offered: list[str], first: str | None, second: str | None) -> bool | None:
    """`first` answered `offered`, `second` answered `offered` reversed."""
    if first is None or second is None:
        return None
    if first == second:
        return True
    if first == offered[0] and second == offered[-1]:
        return False
    return None


def offer_set(protocol: ProtocolVersion, suites: list[str],
              requires_legacy: Callable[[str], bool]) -> tuple[bool, list[str]]:
    """Suites one nassl client can offer together: below TLS 1.2 only the legacy client is used (as SSLyze does);
    on TLS 1.2 the modern client is preferred when it supports at least two of the accepted suites."""
    if protocol != ProtocolVersion.TLS12:
        return True, suites
    modern = [s for s in suites if not requires_legacy(s)]
    if len(modern) >= 2:
        return False, modern
    return True, [s for s in suites if requires_legacy(s)]


def server_order(protocol: ProtocolVersion, suites: list[str], handshake: Handshake,
                 requires_legacy: Callable[[str], bool]) -> bool | None:
    legacy, offered = offer_set(protocol, suites, requires_legacy)
    if len(offered) < 2:
        return None
    first = handshake(protocol, legacy, offered)
    second = handshake(protocol, legacy, list(reversed(offered)))
    return decide(offered, first, second)
