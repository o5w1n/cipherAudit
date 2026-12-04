"""Hybrid-group probe (FR-2): tests the RFC 10024 groups, which SSLyze 6.3.1 cannot.

One TLS 1.3 ClientHello per group, listing only that group in supported_groups and sending an empty
key_share. A HelloRetryRequest selecting the group means supported; a handshake_failure alert means not
supported; anything else (other alerts, timeouts, resets, a ServerHello without retry) is inconclusive.
The handshake is never completed: the socket closes after the first ServerHello or alert.

This is the only module that builds TLS messages itself (direction-change note, 19 Oct 2026).
"""

from __future__ import annotations

import os
import socket
import struct
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass
from typing import Protocol

from cipheraudit.data import RFC10024_GROUPS, named_groups
from cipheraudit.evidence.ratelimit import RateLimiter
from cipheraudit.evidence.target_guard import PinnedTarget
from cipheraudit.models.results import PqGroupResult, PqGroupStatus

CONTENT_ALERT, CONTENT_HANDSHAKE = 21, 22
HANDSHAKE_CLIENT_HELLO, HANDSHAKE_SERVER_HELLO = 1, 2
EXT_SERVER_NAME, EXT_SUPPORTED_GROUPS, EXT_SIGNATURE_ALGORITHMS = 0x0000, 0x000A, 0x000D
EXT_SUPPORTED_VERSIONS, EXT_KEY_SHARE = 0x002B, 0x0033
TLS12, TLS13 = 0x0303, 0x0304
TLS13_SUITES = (0x1301, 0x1302, 0x1303)
SIGNATURE_SCHEMES = (0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0807, 0x0808, 0x0401, 0x0501, 0x0601)
HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")  # RFC 8446 4.1.3
ALERT_HANDSHAKE_FAILURE = 40
ALERT_NAMES = {
    0: "close_notify", 10: "unexpected_message", 40: "handshake_failure", 47: "illegal_parameter",
    50: "decode_error", 70: "protocol_version", 71: "insufficient_security", 80: "internal_error",
    109: "missing_extension", 112: "unrecognized_name",
}
MAX_RECORD = 2**14 + 256
MAX_RESPONSE = 32 * 1024  # a ServerHello or alert is far smaller; stop reading after this


class Malformed(Exception):
    pass


@dataclass(frozen=True)
class Alert:
    level: int
    description: int


@dataclass(frozen=True)
class ServerHello:
    legacy_version: int
    random: bytes
    extensions: dict[int, bytes]

    @property
    def is_hello_retry_request(self) -> bool:
        return self.random == HRR_RANDOM


class Socket(AbstractContextManager["Socket"], Protocol):
    def settimeout(self, value: float) -> None: ...
    def sendall(self, data: bytes) -> None: ...
    def recv(self, size: int) -> bytes: ...


Connect = Callable[[tuple[str, int], float], Socket]


# --- ClientHello -------------------------------------------------------------------

def _vector(data: bytes, length_bytes: int) -> bytes:
    return len(data).to_bytes(length_bytes, "big") + data


def _extension(ext_type: int, body: bytes) -> bytes:
    return struct.pack(">H", ext_type) + _vector(body, 2)


def build_client_hello(group: int, sni: str | None, random: bytes, session_id: bytes) -> bytes:
    if len(random) != 32 or len(session_id) > 32:
        raise ValueError("random must be 32 bytes and session_id at most 32")
    extensions = b""
    if sni:
        host_name = b"\x00" + _vector(sni.encode("ascii"), 2)
        extensions += _extension(EXT_SERVER_NAME, _vector(host_name, 2))
    extensions += _extension(EXT_SUPPORTED_VERSIONS, _vector(struct.pack(">H", TLS13), 1))
    extensions += _extension(EXT_SUPPORTED_GROUPS, _vector(struct.pack(">H", group), 2))
    extensions += _extension(EXT_KEY_SHARE, _vector(b"", 2))  # no shares: forces a HelloRetryRequest
    extensions += _extension(EXT_SIGNATURE_ALGORITHMS,
                             _vector(b"".join(struct.pack(">H", s) for s in SIGNATURE_SCHEMES), 2))
    body = (struct.pack(">H", TLS12) + random + _vector(session_id, 1)
            + _vector(b"".join(struct.pack(">H", s) for s in TLS13_SUITES), 2)
            + _vector(b"\x00", 1) + _vector(extensions, 2))
    handshake = bytes([HANDSHAKE_CLIENT_HELLO]) + _vector(body, 3)
    return struct.pack(">BH", CONTENT_HANDSHAKE, 0x0301) + _vector(handshake, 2)


# --- Response parsing ----------------------------------------------------------------

class _Reader:
    def __init__(self, data: bytes) -> None:
        self.data, self.offset = data, 0

    def take(self, n: int) -> bytes:
        if self.offset + n > len(self.data):
            raise Malformed("ServerHello is truncated")
        chunk = self.data[self.offset:self.offset + n]
        self.offset += n
        return chunk

    def uint(self, n: int) -> int:
        return int.from_bytes(self.take(n), "big")

    @property
    def remaining(self) -> int:
        return len(self.data) - self.offset


def _parse_server_hello(body: bytes) -> ServerHello:
    r = _Reader(body)
    legacy_version = r.uint(2)
    random = r.take(32)
    r.take(r.uint(1))  # legacy_session_id_echo
    r.take(3)  # cipher_suite, legacy_compression_method
    extensions: dict[int, bytes] = {}
    if r.remaining:
        ext = _Reader(r.take(r.uint(2)))
        while ext.remaining:
            ext_type = ext.uint(2)
            extensions[ext_type] = ext.take(ext.uint(2))
    return ServerHello(legacy_version=legacy_version, random=random, extensions=extensions)


def parse_response(data: bytes) -> Alert | ServerHello | None:
    """The first alert or ServerHello in `data`, or None if more bytes are needed."""
    handshake = b""
    offset = 0
    while len(data) - offset >= 5:
        content_type, version, length = struct.unpack_from(">BHH", data, offset)
        if content_type not in (CONTENT_ALERT, CONTENT_HANDSHAKE) or version >> 8 != 3 or length > MAX_RECORD:
            raise Malformed(f"not a TLS alert or handshake record (header {data[offset:offset + 5].hex()})")
        if len(data) - offset - 5 < length:
            return None
        fragment = data[offset + 5:offset + 5 + length]
        offset += 5 + length
        if content_type == CONTENT_ALERT:
            if len(fragment) < 2:
                raise Malformed("truncated alert")
            return Alert(level=fragment[0], description=fragment[1])
        handshake += fragment
        if len(handshake) >= 4:
            if handshake[0] != HANDSHAKE_SERVER_HELLO:
                raise Malformed(f"expected ServerHello, got handshake type {handshake[0]}")
            message_length = int.from_bytes(handshake[1:4], "big")
            if len(handshake) >= 4 + message_length:
                return _parse_server_hello(handshake[4:4 + message_length])
    return None


def classify(message: Alert | ServerHello, group: int) -> tuple[PqGroupStatus, str]:
    if isinstance(message, Alert):
        name = ALERT_NAMES.get(message.description, "alert")
        if message.description == ALERT_HANDSHAKE_FAILURE:
            return "not_supported", f"alert {name} ({message.description})"
        return "inconclusive", f"alert {name} ({message.description})"
    if not message.is_hello_retry_request:
        selected = message.extensions.get(EXT_SUPPORTED_VERSIONS)
        version = int.from_bytes(selected, "big") if selected and len(selected) == 2 else message.legacy_version
        return "inconclusive", f"ServerHello without HelloRetryRequest (version 0x{version:04X})"
    key_share = message.extensions.get(EXT_KEY_SHARE)
    if key_share is None or len(key_share) != 2:
        return "inconclusive", "HelloRetryRequest without a selected group"
    selected_group = int.from_bytes(key_share, "big")
    if selected_group != group:
        return "inconclusive", f"HelloRetryRequest selected 0x{selected_group:04X}, not 0x{group:04X}"
    return "supported", f"HelloRetryRequest selected 0x{group:04X}"


# --- Network -----------------------------------------------------------------------

def _read_first_message(sock: Socket) -> Alert | ServerHello | None:
    data = b""
    while len(data) < MAX_RESPONSE:
        chunk = sock.recv(4096)
        if not chunk:
            return None
        data += chunk
        message = parse_response(data)
        if message is not None:
            return message
    raise Malformed(f"no ServerHello or alert within {MAX_RESPONSE} bytes")


def _connect(address: tuple[str, int], timeout: float) -> Socket:
    return socket.create_connection(address, timeout)


def probe_group(target: PinnedTarget, group: int, sni: str | None, timeout: float, limiter: RateLimiter,
                connect: Connect = _connect) -> PqGroupResult:
    hello = build_client_hello(group, sni, os.urandom(32), os.urandom(32))
    status: PqGroupStatus
    limiter.acquire()
    try:
        with connect((target.ip, target.port), timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(hello)
            message = _read_first_message(sock)
    except TimeoutError:
        status, evidence = "inconclusive", f"timeout after {timeout:g}s"
    except OSError as exc:
        status, evidence = "inconclusive", f"connection error: {exc}"
    except Malformed as exc:
        status, evidence = "inconclusive", f"unparseable response: {exc}"
    else:
        if message is None:
            status, evidence = "inconclusive", "connection closed before a ServerHello or alert"
        else:
            status, evidence = classify(message, group)
    return PqGroupResult(group=group, name=named_groups()[group].name, status=status, evidence=evidence)


def probe_groups(target: PinnedTarget, sni: str | None, timeout: float, limiter: RateLimiter,
                 connect: Connect = _connect, groups: tuple[int, ...] = RFC10024_GROUPS) -> list[PqGroupResult]:
    return [probe_group(target, group, sni, timeout, limiter, connect) for group in groups]
