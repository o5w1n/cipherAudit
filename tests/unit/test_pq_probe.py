"""Hybrid-group probe: messages are checked byte by byte against RFC 8446 layouts written out by hand."""

from __future__ import annotations

import socket
import struct
from collections.abc import Mapping, Sequence
from typing import Any

import pytest

from cipheraudit.data import RFC10024_GROUPS
from cipheraudit.evidence import pq_probe
from cipheraudit.evidence.pq_probe import Alert, Malformed, ServerHello, build_client_hello, classify, parse_response
from cipheraudit.evidence.ratelimit import RateLimiter
from cipheraudit.evidence.target_guard import PinnedTarget

X25519MLKEM768, SECP256R1MLKEM768, SECP384R1MLKEM1024 = 0x11EC, 0x11EB, 0x11ED
RANDOM = bytes(range(32))
SESSION_ID = bytes(range(0x40, 0x60))
# RFC 8446 4.1.3: SHA-256("HelloRetryRequest"), written out rather than recomputed.
HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")
TARGET = PinnedTarget(host="s16", port=443, ip="192.0.2.16", private=False)


def record(content_type: int, payload: bytes, version: int = 0x0303) -> bytes:
    return struct.pack(">BHH", content_type, version, len(payload)) + payload


def server_hello(random: bytes, extensions: bytes | None, version: int = 0x0303, suite: int = 0x1301) -> bytes:
    body = struct.pack(">H", version) + random + bytes([32]) + SESSION_ID + struct.pack(">HB", suite, 0)
    if extensions is not None:
        body += struct.pack(">H", len(extensions)) + extensions
    return bytes([2]) + len(body).to_bytes(3, "big") + body


def hrr(selected_group: int) -> bytes:
    extensions = bytes.fromhex("002b00020304") + bytes.fromhex("00330002") + struct.pack(">H", selected_group)
    return record(22, server_hello(HRR_RANDOM, extensions))


def alert(description: int, level: int = 2) -> bytes:
    return record(21, bytes([level, description]))


# --- ClientHello ------------------------------------------------------------------

EXPECTED_HELLO_NO_SNI = bytes.fromhex(
    "16" "0301" "0084"                     # handshake record, legacy record version TLS 1.0, length 132
    "01" "000080"                          # ClientHello, length 128
    "0303"                                 # legacy_version TLS 1.2
    + RANDOM.hex()
    + "20" + SESSION_ID.hex()              # legacy_session_id (32 bytes)
    + "0006" "130113021303"                # TLS 1.3 suites only
    "0100"                                 # compression: null only
    "0031"                                 # extensions, 49 bytes
    "002b" "0003" "02" "0304"              # supported_versions: TLS 1.3 only
    "000a" "0004" "0002" "11ec"            # supported_groups: the probed group only
    "0033" "0002" "0000"                   # key_share: no client shares
    "000d" "0018" "0016"                   # signature_algorithms, 11 schemes
    "0403" "0503" "0603" "0804" "0805" "0806" "0807" "0808" "0401" "0501" "0601"
)


def test_client_hello_bytes_without_sni() -> None:
    assert build_client_hello(X25519MLKEM768, None, RANDOM, SESSION_ID) == EXPECTED_HELLO_NO_SNI


def test_client_hello_bytes_with_sni() -> None:
    sni = bytes.fromhex("0000" "0008" "0006" "00" "0003") + b"s16"  # server_name: one host_name entry
    n = len(sni)
    expected = (bytes.fromhex("160301") + struct.pack(">H", 0x84 + n) + b"" + (0x80 + n).to_bytes(3, "big")
                + EXPECTED_HELLO_NO_SNI[9:86] + struct.pack(">H", 0x31 + n) + sni + EXPECTED_HELLO_NO_SNI[88:])
    assert build_client_hello(X25519MLKEM768, "s16", RANDOM, SESSION_ID) == expected


@pytest.mark.parametrize("group", [X25519MLKEM768, SECP256R1MLKEM768, SECP384R1MLKEM1024])
def test_client_hello_lists_exactly_one_group(group: int) -> None:
    hello = build_client_hello(group, None, RANDOM, SESSION_ID)
    assert bytes.fromhex("000a00040002") + struct.pack(">H", group) in hello
    assert hello.count(bytes.fromhex("000a")) == 1


def test_client_hello_rejects_bad_lengths() -> None:
    with pytest.raises(ValueError):
        build_client_hello(X25519MLKEM768, None, b"short", SESSION_ID)
    with pytest.raises(ValueError):
        build_client_hello(X25519MLKEM768, None, RANDOM, bytes(33))


# --- Parsing ----------------------------------------------------------------------

def test_parse_hello_retry_request() -> None:
    message = parse_response(hrr(X25519MLKEM768))
    assert isinstance(message, ServerHello)
    assert message.is_hello_retry_request
    assert message.extensions[0x0033] == bytes.fromhex("11ec")


def test_parse_alert() -> None:
    assert parse_response(alert(40)) == Alert(level=2, description=40)


def test_parse_needs_more_bytes() -> None:
    full = hrr(X25519MLKEM768)
    for cut in (0, 3, 5, 10, len(full) - 1):
        assert parse_response(full[:cut]) is None


def test_parse_handshake_split_across_records() -> None:
    payload = server_hello(HRR_RANDOM, bytes.fromhex("002b0002030400330002") + struct.pack(">H", X25519MLKEM768))
    data = record(22, payload[:20]) + record(22, payload[20:])
    message = parse_response(data)
    assert isinstance(message, ServerHello) and message.extensions[0x0033] == bytes.fromhex("11ec")


def test_parse_tls12_server_hello_without_extensions() -> None:
    message = parse_response(record(22, server_hello(bytes(32), None, suite=0xC02F)))
    assert isinstance(message, ServerHello)
    assert not message.is_hello_retry_request and message.extensions == {}


@pytest.mark.parametrize("data", [
    b"HTTP/1.1 400 Bad Request\r\n\r\n",
    record(23, b"\x00" * 8),                                  # application data before any handshake
    record(22, bytes.fromhex("0b000003000000")),              # Certificate instead of ServerHello
    record(22, bytes.fromhex("02000004") + b"\x03\x03\x00\x00"),  # ServerHello body too short
    record(21, b"\x02"),                                      # truncated alert
    struct.pack(">BHH", 22, 0x0303, 0x5000),                  # record longer than TLS allows
])
def test_parse_rejects_malformed(data: bytes) -> None:
    with pytest.raises(Malformed):
        parse_response(data)


# --- Classification ---------------------------------------------------------------

def test_hrr_naming_the_group_is_supported() -> None:
    message = parse_response(hrr(X25519MLKEM768))
    assert isinstance(message, ServerHello)
    assert classify(message, X25519MLKEM768) == ("supported", "HelloRetryRequest selected 0x11EC")


def test_hrr_naming_another_group_is_inconclusive() -> None:
    message = parse_response(hrr(0x001D))
    assert isinstance(message, ServerHello)
    status, evidence = classify(message, X25519MLKEM768)
    assert status == "inconclusive" and "0x001D" in evidence


def test_handshake_failure_is_not_supported() -> None:
    assert classify(Alert(level=2, description=40), X25519MLKEM768) == (
        "not_supported", "alert handshake_failure (40)")


@pytest.mark.parametrize("description", [70, 47, 109, 80, 112])
def test_other_alerts_are_inconclusive(description: int) -> None:
    status, evidence = classify(Alert(level=2, description=description), X25519MLKEM768)
    assert status == "inconclusive" and f"({description})" in evidence


def test_server_hello_without_retry_is_inconclusive() -> None:
    message = parse_response(record(22, server_hello(bytes(32), None, suite=0xC02F)))
    assert isinstance(message, ServerHello)
    assert classify(message, X25519MLKEM768) == (
        "inconclusive", "ServerHello without HelloRetryRequest (version 0x0303)")


# --- Network behaviour (fake sockets, no network) -------------------------------------

class FakeSocket:
    def __init__(self, replies: list[bytes | BaseException]) -> None:
        self.replies = replies
        self.sent: list[bytes] = []
        self.closed = False

    def __enter__(self) -> FakeSocket:
        return self

    def __exit__(self, *_: Any) -> None:
        self.closed = True

    def settimeout(self, _: float) -> None:
        pass

    def sendall(self, data: bytes) -> None:
        self.sent.append(data)

    def recv(self, _: int) -> bytes:
        reply = self.replies.pop(0) if self.replies else b""
        if isinstance(reply, BaseException):
            raise reply
        return reply


class FakeNetwork:
    def __init__(self, replies: Mapping[int, Sequence[bytes | BaseException]]) -> None:
        self.replies = replies
        self.sockets: list[FakeSocket] = []
        self.addresses: list[tuple[str, int]] = []

    def __call__(self, address: tuple[str, int], timeout: float) -> FakeSocket:
        self.addresses.append(address)
        group = RFC10024_GROUPS[len(self.sockets)]
        sock = FakeSocket(list(self.replies[group]))
        self.sockets.append(sock)
        return sock


def run(replies: Mapping[int, Sequence[bytes | BaseException]]) -> tuple[dict[str, tuple[str, str]], FakeNetwork]:
    network = FakeNetwork(replies)
    results = pq_probe.probe_groups(TARGET, "s16", 5.0, RateLimiter(1000), connect=network)
    return {r.name: (r.status, r.evidence) for r in results}, network


def test_probe_one_supported_group() -> None:
    results, network = run({
        X25519MLKEM768: [hrr(X25519MLKEM768)],
        SECP256R1MLKEM768: [alert(40)],
        SECP384R1MLKEM1024: [alert(40)],
    })
    assert results["X25519MLKEM768"][0] == "supported"
    assert results["SecP256r1MLKEM768"][0] == "not_supported"
    assert results["SecP384r1MLKEM1024"][0] == "not_supported"
    # pinned IP only, one ClientHello per connection, nothing after the reply, every socket closed
    assert network.addresses == [("192.0.2.16", 443)] * 3
    assert all(len(s.sent) == 1 and s.sent[0][:1] == b"\x16" and s.closed for s in network.sockets)


def test_probe_failures_are_inconclusive_never_negative() -> None:
    results, _ = run({
        X25519MLKEM768: [TimeoutError()],
        SECP256R1MLKEM768: [ConnectionResetError("reset by peer")],
        SECP384R1MLKEM1024: [],  # closed without a reply
    })
    assert results == {
        "X25519MLKEM768": ("inconclusive", "timeout after 5s"),
        "SecP256r1MLKEM768": ("inconclusive", "connection error: reset by peer"),
        "SecP384r1MLKEM1024": ("inconclusive", "connection closed before a ServerHello or alert"),
    }


def test_probe_reads_reply_in_pieces() -> None:
    reply = hrr(X25519MLKEM768)
    results, _ = run({
        X25519MLKEM768: [reply[:3], reply[3:11], reply[11:]],
        SECP256R1MLKEM768: [alert(40)],
        SECP384R1MLKEM1024: [b"HTTP/1.1 400 Bad Request\r\n\r\n"],
    })
    assert results["X25519MLKEM768"][0] == "supported"
    assert results["SecP384r1MLKEM1024"][0] == "inconclusive"
    assert results["SecP384r1MLKEM1024"][1].startswith("unparseable response")


def test_probe_stops_reading_an_endless_stream() -> None:
    endless = [record(22, b"\x02\x00\xff\xff")] + [record(22, b"\x00" * 1000)] * 100
    results, _ = run({X25519MLKEM768: endless, SECP256R1MLKEM768: [alert(40)], SECP384R1MLKEM1024: [alert(40)]})
    assert results["X25519MLKEM768"][0] == "inconclusive"


def test_connect_refused_is_inconclusive() -> None:
    def refuse(address: tuple[str, int], timeout: float) -> socket.socket:
        raise ConnectionRefusedError("refused")
    results = pq_probe.probe_groups(TARGET, None, 5.0, RateLimiter(1000), connect=refuse)
    assert {r.status for r in results} == {"inconclusive"}
