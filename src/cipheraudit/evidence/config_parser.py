"""Offline nginx and Apache TLS configuration analyser (M6, T3 safeguards).

Builds a partial ScanResult (source='config') with facts only. Never executes shell commands,
refuses private keys and path traversal outside the config bundle, and redacts host paths.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.hazmat.primitives.serialization import load_pem_parameters
from nassl.legacy_ssl_client import LegacySslClient
from nassl.ssl_client import OpenSslVersionEnum, SslClient

from cipheraudit.data import RFC10024_GROUPS, cipher_info, cipher_suites, named_groups
from cipheraudit.models.results import (
    CipherInfo,
    CipherResult,
    EngineInfo,
    GroupResult,
    HstsInfo,
    HttpHeadersResult,
    PqGroupResult,
    ProtocolCiphers,
    ProtocolResult,
    ProtocolVersion,
    ScanResult,
    ScanTarget,
    ServerConfigResult,
    VulnResult,
)

MAX_CONFIG_BYTES = 512 * 1024
MAX_TOTAL_BYTES = 2 * 1024 * 1024
MAX_INCLUDE_DEPTH = 5
MAX_BLOCK_DEPTH = 16

_PRIVATE_KEY_MARKERS = (
    "PRIVATE KEY-----",
    "ENCRYPTED PRIVATE KEY-----",
    "RSA PRIVATE KEY-----",
    "EC PRIVATE KEY-----",
    "OPENSSH PRIVATE KEY-----",
)
_PROTO_ALIASES = {
    "sslv2": ProtocolVersion.SSL2,
    "ssl2": ProtocolVersion.SSL2,
    "sslv3": ProtocolVersion.SSL3,
    "ssl3": ProtocolVersion.SSL3,
    "tlsv1": ProtocolVersion.TLS10,
    "tlsv1.0": ProtocolVersion.TLS10,
    "tls1": ProtocolVersion.TLS10,
    "tls1.0": ProtocolVersion.TLS10,
    "tlsv1.1": ProtocolVersion.TLS11,
    "tls1.1": ProtocolVersion.TLS11,
    "tlsv1.2": ProtocolVersion.TLS12,
    "tls1.2": ProtocolVersion.TLS12,
    "tlsv1.3": ProtocolVersion.TLS13,
    "tls1.3": ProtocolVersion.TLS13,
}
_TLS13_SUITES_BY_NAME = {
    "TLS_AES_128_GCM_SHA256": 0x1301,
    "TLS_AES_256_GCM_SHA384": 0x1302,
    "TLS_CHACHA20_POLY1305_SHA256": 0x1303,
    "TLS_AES_128_CCM_SHA256": 0x1304,
    "TLS_AES_128_CCM_8_SHA256": 0x1305,
}
_DEFAULT_TLS13_CODES = (0x1301, 0x1302, 0x1303)
_CURVE_ALIASES = {"prime256v1": "secp256r1", "prime192v1": "secp192r1", "X25519": "x25519", "X448": "x448"}
_DH_SIZE_IN_NAME = re.compile(r"dh[_-]?(\d{3,4})\b", re.IGNORECASE)
_MAX_AGE_RE = re.compile(r"max-age\s*=\s*(\d+)", re.IGNORECASE)


class ConfigError(Exception):
    pass


class ConfigRejected(ConfigError):
    """Raised when a T3 safeguard rejects an unsafe or invalid configuration file."""


@dataclass
class _ParsedTls:
    server_type: Literal["nginx", "apache"]
    server_name: str | None = None
    protocols: set[ProtocolVersion] = field(default_factory=set)
    protocols_configured: bool = False
    cipher_string: str | None = None
    tls13_ciphersuites: str | None = None
    server_order: bool | None = None
    curves: list[str] = field(default_factory=list)
    curves_configured: bool = False
    dhparam_ref: str | None = None
    hsts: HstsInfo = field(default_factory=lambda: HstsInfo(present=False))
    compression_on: bool = False
    insecure_renegotiation: bool = False
    notes: list[str] = field(default_factory=list)


def _check_safety(text: str, size: int) -> None:
    if size > MAX_CONFIG_BYTES:
        raise ConfigRejected(f"Configuration file exceeds {MAX_CONFIG_BYTES} byte limit.")
    upper = text.upper()
    if any(marker in upper for marker in _PRIVATE_KEY_MARKERS):
        raise ConfigRejected("Configuration file contains a private key block; refused (T3).")


def _read_safe(path: Path, total_read: list[int]) -> str:
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise ConfigError(f"Cannot access configuration file: {path.name}") from exc
    if size > MAX_CONFIG_BYTES:
        raise ConfigRejected(f"Configuration file {path.name} exceeds {MAX_CONFIG_BYTES} byte limit.")
    total_read[0] += size
    if total_read[0] > MAX_TOTAL_BYTES:
        raise ConfigRejected(f"Total included configuration size exceeds {MAX_TOTAL_BYTES} byte limit.")
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ConfigError(f"Cannot read UTF-8 configuration file: {path.name}") from exc
    _check_safety(text, len(text.encode("utf-8")))
    return text


def _resolve_include_paths(pattern: str, current_file: Path, bundle_root: Path) -> list[Path]:
    cleaned = pattern.strip().strip("\"'")
    if not cleaned:
        raise ConfigRejected("Empty include path.")
    candidate = Path(cleaned)
    if candidate.is_absolute() or cleaned.startswith(("/", "\\")):
        raise ConfigRejected(f"Absolute include path outside bundle rejected (T3): {cleaned}")
    # Check glob/relative traversal against bundle_root before expanding
    base_dir = current_file.parent.resolve()
    joined = (base_dir / cleaned)
    # Inspect parent directory / anchor safely
    if "*" in cleaned or "?" in cleaned:
        static_prefix = cleaned.split("*", 1)[0].split("?", 1)[0]
        target_dir = (base_dir / static_prefix).resolve() if static_prefix else base_dir
        if not target_dir.is_relative_to(bundle_root):
            raise ConfigRejected(f"Include pattern escapes bundle root (T3): {cleaned}")
        matches = sorted(p for p in base_dir.glob(cleaned) if p.is_file())
        for match in matches:
            if not match.resolve().is_relative_to(bundle_root):
                raise ConfigRejected(f"Included file escapes bundle root (T3): {match.name}")
        return matches
    resolved = joined.resolve()
    if not resolved.is_relative_to(bundle_root):
        raise ConfigRejected(f"Include path escapes bundle root (T3): {cleaned}")
    return [resolved] if resolved.is_file() else []


def detect_server_type(
    text: str, path: Path, override: Literal["nginx", "apache"] | None = None
) -> Literal["nginx", "apache"]:
    if override is not None:
        return override
    name = path.name.lower()
    if "httpd" in name or "apache" in name:
        return "apache"
    if "nginx" in name:
        return "nginx"
    apache_hints = ("<VirtualHost", "SSLEngine", "SSLProtocol", "SSLCipherSuite", "LoadModule")
    nginx_hints = ("ssl_protocols", "ssl_ciphers", "http {", "server_name ")
    apache_score = sum(1 for h in apache_hints if h.lower() in text.lower())
    nginx_score = sum(1 for h in nginx_hints if h.lower() in text.lower())
    return "apache" if apache_score > nginx_score else "nginx"


def _parse_hsts_value(value: str) -> HstsInfo:
    max_match = _MAX_AGE_RE.search(value)
    max_age = int(max_match.group(1)) if max_match else None
    lower = value.lower()
    return HstsInfo(
        present=True,
        max_age=max_age,
        include_subdomains="includesubdomains" in lower,
        preload="preload" in lower,
        raw=value,
    )


def _tokenize_nginx(text: str) -> list[str]:
    tokens: list[str] = []
    buf: list[str] = []
    i = 0
    n = len(text)
    in_quote: str | None = None
    while i < n:
        ch = text[i]
        if in_quote is not None:
            if ch == "\\" and i + 1 < n:
                buf.append(text[i + 1])
                i += 2
                continue
            if ch == in_quote:
                tokens.append("".join(buf))
                buf.clear()
                in_quote = None
            else:
                buf.append(ch)
            i += 1
            continue
        if ch == "#":
            if buf:
                tokens.append("".join(buf))
                buf.clear()
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch in ("'", '"'):
            if buf:
                tokens.append("".join(buf))
                buf.clear()
            in_quote = ch
            i += 1
            continue
        if ch in "{};":
            if buf:
                tokens.append("".join(buf))
                buf.clear()
            tokens.append(ch)
            i += 1
            continue
        if ch.isspace():
            if buf:
                tokens.append("".join(buf))
                buf.clear()
            i += 1
            continue
        buf.append(ch)
        i += 1
    if buf:
        tokens.append("".join(buf))
    return tokens


def _parse_nginx(
    path: Path,
    bundle_root: Path,
    parsed: _ParsedTls,
    total_read: list[int],
    depth: int = 0,
    visited: set[Path] | None = None,
) -> None:
    if depth > MAX_INCLUDE_DEPTH:
        raise ConfigRejected(f"Include nesting exceeds depth {MAX_INCLUDE_DEPTH}.")
    visited = visited if visited is not None else set()
    real = path.resolve()
    if real in visited:
        return
    visited.add(real)

    text = _read_safe(path, total_read)
    tokens = _tokenize_nginx(text)
    block_depth = 0
    stmt: list[str] = []
    for tok in tokens:
        if tok == "{":
            block_depth += 1
            if block_depth > MAX_BLOCK_DEPTH:
                raise ConfigRejected(f"Block nesting exceeds maximum depth {MAX_BLOCK_DEPTH}.")
            stmt.clear()
            continue
        if tok == "}":
            block_depth = max(0, block_depth - 1)
            stmt.clear()
            continue
        if tok == ";":
            if stmt:
                _apply_nginx_directive(stmt, path, bundle_root, parsed, total_read, depth, visited)
                stmt.clear()
            continue
        stmt.append(tok)


def _apply_nginx_directive(
    stmt: list[str],
    current_file: Path,
    bundle_root: Path,
    parsed: _ParsedTls,
    total_read: list[int],
    depth: int,
    visited: set[Path],
) -> None:
    name = stmt[0].lower()
    args = stmt[1:]
    if name == "include" and args:
        for inc_path in _resolve_include_paths(args[0], current_file, bundle_root):
            _parse_nginx(inc_path, bundle_root, parsed, total_read, depth + 1, visited)
    elif name == "server_name" and args and parsed.server_name is None:
        parsed.server_name = args[0]
    elif name == "ssl_protocols":
        parsed.protocols_configured = True
        for arg in args:
            proto = _PROTO_ALIASES.get(arg.lower())
            if proto is not None:
                parsed.protocols.add(proto)
    elif name == "ssl_ciphers" and args:
        parsed.cipher_string = args[0]
    elif name == "ssl_conf_command" and len(args) >= 2 and args[0].lower() == "ciphersuites":
        parsed.tls13_ciphersuites = args[1]
    elif name == "ssl_prefer_server_ciphers" and args:
        parsed.server_order = args[0].lower() == "on"
    elif name == "ssl_ecdh_curve" and args:
        parsed.curves_configured = True
        parsed.curves = [c.strip() for c in args[0].split(":") if c.strip()]
    elif name == "ssl_dhparam" and args:
        parsed.dhparam_ref = args[0]
    elif name == "add_header" and len(args) >= 2 and args[0].lower() == "strict-transport-security":
        parsed.hsts = _parse_hsts_value(args[1])


def _logical_apache_lines(text: str) -> list[str]:
    lines: list[str] = []
    current = ""
    for raw in text.splitlines():
        stripped = raw.rstrip()
        if stripped.endswith("\\"):
            current += stripped[:-1] + " "
        else:
            lines.append(current + stripped)
            current = ""
    if current:
        lines.append(current)
    return lines


def _parse_apache(
    path: Path,
    bundle_root: Path,
    parsed: _ParsedTls,
    total_read: list[int],
    depth: int = 0,
    visited: set[Path] | None = None,
) -> None:
    if depth > MAX_INCLUDE_DEPTH:
        raise ConfigRejected(f"Include nesting exceeds depth {MAX_INCLUDE_DEPTH}.")
    visited = visited if visited is not None else set()
    real = path.resolve()
    if real in visited:
        return
    visited.add(real)

    text = _read_safe(path, total_read)
    block_depth = 0
    for line in _logical_apache_lines(text):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("</"):
            block_depth = max(0, block_depth - 1)
            continue
        if stripped.startswith("<"):
            block_depth += 1
            if block_depth > MAX_BLOCK_DEPTH:
                raise ConfigRejected(f"Block nesting exceeds maximum depth {MAX_BLOCK_DEPTH}.")
            continue
        try:
            parts = shlex.split(stripped, comments=True, posix=True)
        except ValueError:
            parts = stripped.split()
        if not parts:
            continue
        name = parts[0].lower()
        args = parts[1:]
        if name in ("include", "includeoptional") and args:
            for inc_path in _resolve_include_paths(args[0], path, bundle_root):
                _parse_apache(inc_path, bundle_root, parsed, total_read, depth + 1, visited)
        elif name == "servername" and args and parsed.server_name is None:
            parsed.server_name = args[0]
        elif name == "sslprotocol" and args:
            _apply_apache_protocols(args, parsed)
        elif name == "sslciphersuite" and args:
            if args[0].lower() == "tlsv1.3" and len(args) >= 2:
                parsed.tls13_ciphersuites = args[1]
            else:
                parsed.cipher_string = args[0]
        elif name == "sslhonorcipherorder" and args:
            parsed.server_order = args[0].lower() in ("on", "yes", "true", "1")
        elif name == "sslcompression" and args:
            parsed.compression_on = args[0].lower() in ("on", "yes", "true", "1")
        elif name == "sslinsecurerenegotiation" and args:
            parsed.insecure_renegotiation = args[0].lower() in ("on", "yes", "true", "1")
        elif name == "sslopensslconfcmd" and len(args) >= 2:
            cmd = args[0].lower()
            if cmd == "dhparameters":
                parsed.dhparam_ref = args[1]
            elif cmd in ("curves", "groups"):
                parsed.curves_configured = True
                parsed.curves = [c.strip() for c in args[1].split(":") if c.strip()]
            elif cmd == "options":
                for opt in args[1].split(","):
                    tok = opt.strip().lower()
                    if tok == "compression":
                        parsed.compression_on = True
                    elif tok in ("-compression", "nocompression"):
                        parsed.compression_on = False
        elif name == "header" and args:
            _apply_apache_header(args, parsed)


def _apply_apache_protocols(args: list[str], parsed: _ParsedTls) -> None:
    parsed.protocols_configured = True
    has_modifier = any(a.startswith(("+", "-")) for a in args)
    if not has_modifier:
        for arg in args:
            proto = _PROTO_ALIASES.get(arg.lower())
            if proto is not None:
                parsed.protocols.add(proto)
        return
    for arg in args:
        low = arg.lower()
        op = low[0] if low[0] in ("+", "-") else "+"
        key = low[1:] if low[0] in ("+", "-") else low
        if key == "all":
            all_protos = {
                ProtocolVersion.SSL3,
                ProtocolVersion.TLS10,
                ProtocolVersion.TLS11,
                ProtocolVersion.TLS12,
                ProtocolVersion.TLS13,
            }
            if op == "-":
                parsed.protocols.clear()
            else:
                parsed.protocols.update(all_protos)
            continue
        proto = _PROTO_ALIASES.get(key)
        if proto is not None:
            if op == "-":
                parsed.protocols.discard(proto)
            else:
                parsed.protocols.add(proto)


def _apply_apache_header(args: list[str], parsed: _ParsedTls) -> None:
    idx = 0
    if idx < len(args) and args[idx].lower() in ("always", "onsuccess"):
        idx += 1
    if idx + 2 < len(args) and args[idx].lower() in ("set", "setifempty", "append", "add"):
        header_name = args[idx + 1].lower()
        header_val = args[idx + 2]
        if header_name == "strict-transport-security":
            parsed.hsts = _parse_hsts_value(header_val)


def _strip_seclevel(cipher_str: str) -> str:
    parts = [p for p in cipher_str.split(":") if not p.strip().upper().startswith("@SECLEVEL=")]
    return ":".join(parts) if parts else "DEFAULT"


def expand_openssl_ciphers(cipher_str: str, tls13_spec: str | None = None) -> tuple[list[CipherInfo], list[CipherInfo]]:
    """Expand an OpenSSL cipher string using nassl's bundled OpenSSL libraries (no shell execution)."""
    suites = cipher_suites()
    by_ossl = {s.openssl: s for s in suites.values() if s.openssl}
    by_iana = {s.iana: s for s in suites.values()}

    names: list[str] = []
    seen_names: set[str] = set()
    try:
        modern = SslClient(ssl_version=OpenSslVersionEnum.TLSV1_2)
        modern.set_cipher_list(cipher_str)
        for name in modern.get_cipher_list():
            if name not in seen_names:
                names.append(name)
                seen_names.add(name)
    except Exception:  # noqa: BLE001 - fall back cleanly to LegacySslClient / token lookup
        pass

    try:
        legacy_str = _strip_seclevel(cipher_str)
        legacy = LegacySslClient(ssl_version=OpenSslVersionEnum.TLSV1_2)
        legacy.set_cipher_list(legacy_str)
        for name in legacy.get_cipher_list():
            if name not in seen_names:
                names.append(name)
                seen_names.add(name)
    except Exception:  # noqa: BLE001
        pass

    if not names:
        for tok in cipher_str.split(":"):
            tok = tok.strip()
            if tok and (tok in by_ossl or tok in by_iana) and tok not in seen_names:
                names.append(tok)
                seen_names.add(tok)

    pre_tls13: list[CipherInfo] = []
    for name in names:
        suite = by_ossl.get(name) or by_iana.get(name)
        if suite is None or suite.protocols == (ProtocolVersion.TLS13,):
            continue
        pre_tls13.append(cipher_info(suite))

    if tls13_spec:
        tls13_codes = [
            _TLS13_SUITES_BY_NAME[tok.strip()]
            for tok in tls13_spec.split(":")
            if tok.strip() in _TLS13_SUITES_BY_NAME
        ]
    else:
        tls13_codes = list(_DEFAULT_TLS13_CODES)
    tls13_infos = [cipher_info(suites[c]) for c in tls13_codes if c in suites]
    return pre_tls13, tls13_infos


def _resolve_dh_bits(dh_ref: str | None, bundle_root: Path) -> int | None:
    if not dh_ref:
        return None
    candidate = (bundle_root / dh_ref).resolve() if not Path(dh_ref).is_absolute() else None
    if candidate is not None and candidate.is_relative_to(bundle_root) and candidate.is_file():
        try:
            params = load_pem_parameters(candidate.read_bytes())
            if isinstance(params, dh.DHParameters):
                return int(params.parameter_numbers().p.bit_length())
        except Exception:  # noqa: BLE001
            pass
    match = _DH_SIZE_IN_NAME.search(Path(dh_ref).name)
    return int(match.group(1)) if match else None


def _build_scan_result(parsed: _ParsedTls, path: Path, bundle_root: Path) -> ScanResult:
    now = datetime.now(UTC)
    supported: dict[ProtocolVersion, bool | None] = {
        v: (v in parsed.protocols if parsed.protocols_configured else None) for v in ProtocolVersion
    }
    proto_res = ProtocolResult(supported=supported, notes=list(parsed.notes))

    cipher_spec = parsed.cipher_string or "HIGH:!aNULL:!MD5"
    pre_tls13, tls13_infos = expand_openssl_ciphers(cipher_spec, parsed.tls13_ciphersuites)
    suites = cipher_suites()
    per_protocol: list[ProtocolCiphers] = []
    for proto in (
        ProtocolVersion.SSL3,
        ProtocolVersion.TLS10,
        ProtocolVersion.TLS11,
        ProtocolVersion.TLS12,
    ):
        if proto in parsed.protocols:
            matching = [c for c in pre_tls13 if proto in suites[c.code].protocols]
            per_protocol.append(ProtocolCiphers(protocol=proto, ciphers=matching, server_order=parsed.server_order))
    if ProtocolVersion.TLS13 in parsed.protocols:
        per_protocol.append(ProtocolCiphers(protocol=ProtocolVersion.TLS13, ciphers=tls13_infos, server_order=True))

    group_ids = {g.name: g.id for g in named_groups().values()}
    norm_curves = [_CURVE_ALIASES.get(c, c) for c in parsed.curves]
    groups: list[GroupResult] = []
    if norm_curves and parsed.protocols:
        highest = max(parsed.protocols, key=lambda v: list(ProtocolVersion).index(v))
        groups.append(
            GroupResult(
                protocol=highest,
                groups=[group_ids[n] for n in norm_curves if n in group_ids],
                names=norm_curves,
            )
        )

    dh_bits = _resolve_dh_bits(parsed.dhparam_ref, bundle_root)
    ciphers_res = CipherResult(per_protocol=per_protocol, groups=groups, dh_prime_bits=dh_bits)

    pq_groups: list[PqGroupResult] | None = None
    if parsed.curves_configured and ProtocolVersion.TLS13 in parsed.protocols:
        g_map = named_groups()
        pq_groups = []
        for gid in RFC10024_GROUPS:
            gname = g_map[gid].name
            is_listed = gname in norm_curves
            pq_groups.append(
                PqGroupResult(
                    group=gid,
                    name=gname,
                    status="supported" if is_listed else "not_supported",
                    evidence=f"{'listed' if is_listed else 'omitted'} in configured curves",
                )
            )

    target_host = parsed.server_name or path.name
    server_cfg = ServerConfigResult(
        secure_renegotiation=False if parsed.insecure_renegotiation else None,
        extended_master_secret=None,
        fallback_scsv=None,
        http=HttpHeadersResult(url=f"https://{target_host}/", hsts=parsed.hsts),
    )

    vulns = [
        VulnResult(
            id="crime",
            status="vulnerable" if parsed.compression_on else "not_vulnerable",
            evidence="SSLCompression on in server configuration"
            if parsed.compression_on
            else "SSLCompression not enabled in server configuration",
        )
    ]

    return ScanResult(
        source="config",
        engine=EngineInfo(name=f"config-parser:{parsed.server_type}", version="1.0"),
        target=ScanTarget(host=target_host, port=443, ip=None, sni=parsed.server_name),
        started_at=now,
        finished_at=now,
        protocols=proto_res,
        ciphers=ciphers_res,
        certificate=None,
        server_config=server_cfg,
        vulns=vulns,
        pq_groups=pq_groups,
        errors=[],
    )


def parse_config_file(
    path: Path,
    server: Literal["nginx", "apache"] | None = None,
) -> tuple[ScanResult, str, Literal["nginx", "apache"]]:
    """Parse an nginx or Apache config file safely into a partial ScanResult (source='config')."""
    if not path.exists() or not path.is_file():
        raise ConfigError(f"Configuration file not found: {path.name}")
    bundle_root = path.parent.resolve()
    total_read = [0]
    initial_text = _read_safe(path, total_read)
    server_type = detect_server_type(initial_text, path, override=server)

    parsed = _ParsedTls(server_type=server_type)
    total_read = [0]
    if server_type == "nginx":
        _parse_nginx(path, bundle_root, parsed, total_read)
    else:
        _parse_apache(path, bundle_root, parsed, total_read)

    return _build_scan_result(parsed, path, bundle_root), initial_text, server_type
