"""SSLyze -> ScanResult. Facts only: no severities, standards or user-facing judgments.

A scan command that fails is recorded in `errors` and its facts stay None (inconclusive), never a pass.
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from importlib.metadata import version
from pathlib import Path
from traceback import TracebackException

from nassl.ephemeral_key_info import DhEphemeralKeyInfo
from nassl.ssl_client import ClientCertificateRequested
from sslyze.errors import ConnectionToServerFailed, TlsHandshakeFailed
from sslyze.plugins.certificate_info.implementation import CertificateInfoExtraArgument
from sslyze.plugins.openssl_cipher_suites._tls12_workaround import WorkaroundForTls12ForCipherSuites
from sslyze.plugins.openssl_cipher_suites.implementation import CipherSuitesScanResult
from sslyze.plugins.robot._robot_tester import RobotScanResultEnum
from sslyze.plugins.scan_commands import ScanCommand
from sslyze.plugins.session_renegotiation_plugin import SessionRenegotiationExtraArgument
from sslyze.scanner.models import AllScanCommandsAttempts, ScanCommandsExtraArguments, ServerScanRequest
from sslyze.scanner.scan_command_attempt import ScanCommandAttempt, ScanCommandAttemptStatusEnum
from sslyze.scanner.scanner import Scanner
from sslyze.server_connectivity import ServerConnectivityInfo, TlsVersionEnum, check_connectivity_to_server
from sslyze.server_setting import ServerNetworkConfiguration, ServerNetworkLocation

from cipheraudit.data import cipher_info, cipher_suites_by_name, named_groups
from cipheraudit.evidence import cipher_order
from cipheraudit.evidence.certificate import chain_result
from cipheraudit.evidence.ratelimit import RateLimiter
from cipheraudit.evidence.target_guard import PinnedTarget
from cipheraudit.models.results import (
    CertificateResult,
    CipherInfo,
    CipherResult,
    EngineInfo,
    GroupResult,
    HstsInfo,
    HttpHeadersResult,
    ProtocolCiphers,
    ProtocolResult,
    ProtocolVersion,
    ScanResult,
    ScanTarget,
    ServerConfigResult,
    VulnResult,
    VulnStatus,
)

_VERSIONS = {
    TlsVersionEnum.SSL_2_0: ProtocolVersion.SSL2,
    TlsVersionEnum.SSL_3_0: ProtocolVersion.SSL3,
    TlsVersionEnum.TLS_1_0: ProtocolVersion.TLS10,
    TlsVersionEnum.TLS_1_1: ProtocolVersion.TLS11,
    TlsVersionEnum.TLS_1_2: ProtocolVersion.TLS12,
    TlsVersionEnum.TLS_1_3: ProtocolVersion.TLS13,
}
_SSLYZE_VERSIONS = {ours: theirs for theirs, ours in _VERSIONS.items()}
SCAN_COMMANDS = {
    ScanCommand.SSL_2_0_CIPHER_SUITES, ScanCommand.SSL_3_0_CIPHER_SUITES, ScanCommand.TLS_1_0_CIPHER_SUITES,
    ScanCommand.TLS_1_1_CIPHER_SUITES, ScanCommand.TLS_1_2_CIPHER_SUITES, ScanCommand.TLS_1_3_CIPHER_SUITES,
    ScanCommand.ELLIPTIC_CURVES, ScanCommand.CERTIFICATE_INFO, ScanCommand.HTTP_HEADERS,
    ScanCommand.HEARTBLEED, ScanCommand.OPENSSL_CCS_INJECTION, ScanCommand.ROBOT, ScanCommand.TLS_COMPRESSION,
    ScanCommand.SESSION_RENEGOTIATION, ScanCommand.TLS_FALLBACK_SCSV, ScanCommand.TLS_EXTENDED_MASTER_SECRET,
}
# T6: SSLyze limits concurrency, not connection rate; four at a time per host matches the 4 conn/s default.
CONCURRENT_CONNECTIONS = 4
NETWORK_RETRIES = 2
# Only secure-renegotiation support is used; one client renegotiation keeps load on the target minimal.
RENEGOTIATION_ATTEMPTS = 1
# OpenSSL curve names that differ from the IANA registry names.
_CURVE_ALIASES = {"prime256v1": "secp256r1", "prime192v1": "secp192r1", "X25519": "x25519", "X448": "x448"}


class TargetUnreachable(Exception):
    pass


class NoTLS(Exception):
    pass


def engine() -> EngineInfo:
    return EngineInfo(name="sslyze", version=version("sslyze"))


def _error_text(trace: TracebackException | None) -> str:
    return "".join(trace.format_exception_only()).strip() if trace else "no detail"


def _result[T](attempt: ScanCommandAttempt[T], name: str, errors: list[str]) -> T | None:
    if attempt.status == ScanCommandAttemptStatusEnum.COMPLETED:
        return attempt.result
    if attempt.status == ScanCommandAttemptStatusEnum.ERROR:
        reason = attempt.error_reason.value if attempt.error_reason else "error"
        errors.append(f"{name}: {reason}: {_error_text(attempt.error_trace)}")
    return None


def _suite_attempts(a: AllScanCommandsAttempts) -> dict[ProtocolVersion, ScanCommandAttempt[CipherSuitesScanResult]]:
    return {
        ProtocolVersion.SSL2: a.ssl_2_0_cipher_suites, ProtocolVersion.SSL3: a.ssl_3_0_cipher_suites,
        ProtocolVersion.TLS10: a.tls_1_0_cipher_suites, ProtocolVersion.TLS11: a.tls_1_1_cipher_suites,
        ProtocolVersion.TLS12: a.tls_1_2_cipher_suites, ProtocolVersion.TLS13: a.tls_1_3_cipher_suites,
    }


def _protocols_and_ciphers(a: AllScanCommandsAttempts, errors: list[str]) -> tuple[ProtocolResult, CipherResult]:
    suites = cipher_suites_by_name()
    supported: dict[ProtocolVersion, bool | None] = {}
    per_protocol: list[ProtocolCiphers] = []
    sslv2_count: int | None = None
    dh_primes: list[DhEphemeralKeyInfo] = []
    for protocol, attempt in _suite_attempts(a).items():
        result = _result(attempt, f"{protocol.value} cipher suites", errors)
        if result is None:
            supported[protocol] = None
            continue
        accepted = result.accepted_cipher_suites
        supported[protocol] = bool(accepted)
        if protocol == ProtocolVersion.SSL2:
            sslv2_count = len(accepted)
            continue
        infos: list[CipherInfo] = []
        for suite in accepted:
            known = suites.get(suite.cipher_suite.name)
            if known is None:
                errors.append(f"{protocol.value}: no registry entry for cipher suite {suite.cipher_suite.name}")
            else:
                infos.append(cipher_info(known))
            if isinstance(suite.ephemeral_key, DhEphemeralKeyInfo):
                dh_primes.append(suite.ephemeral_key)
        if infos:
            # SSLyze does not report the server's preference order; cipher_order fills it in afterwards.
            per_protocol.append(ProtocolCiphers(protocol=protocol, ciphers=infos, server_order=None))

    weakest_dh = min(dh_primes, key=lambda k: k.size, default=None)
    ciphers = CipherResult(
        per_protocol=per_protocol,
        groups=_groups(a, supported, errors),
        dh_prime_bits=weakest_dh.size if weakest_dh else None,
        dh_prime_sha256=hashlib.sha256(bytes(weakest_dh.prime)).hexdigest() if weakest_dh else None,
    )
    return ProtocolResult(supported=supported, sslv2_cipher_count=sslv2_count), ciphers


def _handshake(server_info: ServerConnectivityInfo, limiter: RateLimiter) -> cipher_order.Handshake:
    def run(protocol: ProtocolVersion, legacy: bool, offered: list[str]) -> str | None:
        limiter.acquire()
        connection = server_info.get_preconfigured_tls_connection(
            override_tls_version=_SSLYZE_VERSIONS[protocol], should_use_legacy_openssl=legacy)
        connection.ssl_client.set_cipher_list(":".join(offered))
        try:
            connection.connect(should_retry_connection=False)
            return connection.ssl_client.get_current_cipher_name()
        except (ConnectionToServerFailed, ClientCertificateRequested, OSError):
            return None
        finally:
            connection.close()
    return run


def _with_server_order(ciphers: CipherResult, server_info: ServerConnectivityInfo, limiter: RateLimiter,
                       errors: list[str]) -> CipherResult:
    handshake = _handshake(server_info, limiter)
    per_protocol: list[ProtocolCiphers] = []
    for pc in ciphers.per_protocol:
        order: bool | None = None
        if pc.protocol in cipher_order.ORDER_VERSIONS:
            names = [c.openssl for c in pc.ciphers if c.openssl]
            try:
                order = cipher_order.server_order(pc.protocol, names, handshake,
                                                  WorkaroundForTls12ForCipherSuites.requires_legacy_openssl)
            except Exception as exc:  # noqa: BLE001 - recorded; an undetermined order is never a pass
                errors.append(f"{pc.protocol.value} cipher order: {type(exc).__name__}: {exc}")
        per_protocol.append(pc.model_copy(update={"server_order": order}))
    return ciphers.model_copy(update={"per_protocol": per_protocol})


def _groups(a: AllScanCommandsAttempts, supported: dict[ProtocolVersion, bool | None],
            errors: list[str]) -> list[GroupResult]:
    result = _result(a.elliptic_curves, "elliptic curves", errors)
    if result is None or result.supported_curves is None:
        return []
    # SSLyze tests curves with the highest version the server supports.
    protocol = next((v for v in (ProtocolVersion.TLS13, ProtocolVersion.TLS12, ProtocolVersion.TLS11,
                                 ProtocolVersion.TLS10, ProtocolVersion.SSL3) if supported.get(v)), None)
    if protocol is None:
        return []
    ids = {g.name: g.id for g in named_groups().values()}
    names = [_CURVE_ALIASES.get(c.name, c.name) for c in result.supported_curves]
    return [GroupResult(protocol=protocol, groups=[ids[n] for n in names if n in ids], names=names)]


def _certificates(a: AllScanCommandsAttempts, server_name: str, now: datetime,
                  errors: list[str]) -> CertificateResult | None:
    result = _result(a.certificate_info, "certificate info", errors)
    if result is None:
        return None
    return CertificateResult(chains=[chain_result(d, server_name, now) for d in result.certificate_deployments])


def _server_config(
    a: AllScanCommandsAttempts, url_host: str, protocols: ProtocolResult, errors: list[str]
) -> ServerConfigResult:
    renegotiation = _result(a.session_renegotiation, "session renegotiation", errors)
    ems = _result(a.tls_extended_master_secret, "extended master secret", errors)
    fallback = _result(a.tls_fallback_scsv, "fallback SCSV", errors)
    headers = _result(a.http_headers, "HTTP headers", errors)
    http: HttpHeadersResult | None = None
    if headers is not None:
        url = f"https://{url_host}{headers.http_path_redirected_to or '/'}"
        if headers.http_error_trace is not None:
            http = HttpHeadersResult(url=url, hsts=HstsInfo(present=False), error=_error_text(headers.http_error_trace))
        else:
            sts = headers.strict_transport_security_header
            http = HttpHeadersResult(url=url, hsts=HstsInfo(
                present=sts is not None, max_age=sts.max_age if sts else None,
                include_subdomains=bool(sts and sts.include_subdomains), preload=bool(sts and sts.preload)))
    has_pre_tls13 = any(
        protocols.supported.get(v) is True
        for v in (
            ProtocolVersion.SSL2,
            ProtocolVersion.SSL3,
            ProtocolVersion.TLS10,
            ProtocolVersion.TLS11,
            ProtocolVersion.TLS12,
        )
    )
    fallback_val = fallback.supports_fallback_scsv if fallback else None
    if not has_pre_tls13 or len(protocols.offered()) < 2:
        fallback_val = None
    return ServerConfigResult(
        secure_renegotiation=renegotiation.supports_secure_renegotiation if renegotiation else None,
        extended_master_secret=ems.supports_ems_extension if ems else None,
        fallback_scsv=fallback_val,
        http=http,
    )


def _vuln(vuln_id: str, flag: bool | None, evidence: str, failed: bool) -> VulnResult:
    status: VulnStatus = "inconclusive" if failed or flag is None else ("vulnerable" if flag else "not_vulnerable")
    return VulnResult(id=vuln_id, status=status, evidence=evidence if not failed else "scan command failed")


def _vulns(a: AllScanCommandsAttempts, errors: list[str]) -> list[VulnResult]:
    # T6: memory-disclosure checks keep only the status, never response bytes (SSLyze returns only a flag).
    heartbleed = _result(a.heartbleed, "Heartbleed", errors)
    ccs = _result(a.openssl_ccs_injection, "CCS injection", errors)
    robot = _result(a.robot, "ROBOT", errors)
    compression = _result(a.tls_compression, "TLS compression", errors)
    robot_flag: bool | None = None
    if robot is not None:
        if robot.robot_result in (RobotScanResultEnum.VULNERABLE_STRONG_ORACLE,
                                  RobotScanResultEnum.VULNERABLE_WEAK_ORACLE):
            robot_flag = True
        elif robot.robot_result != RobotScanResultEnum.UNKNOWN_INCONSISTENT_RESULTS:
            robot_flag = False
    return [
        _vuln("heartbleed", heartbleed.is_vulnerable_to_heartbleed if heartbleed else None,
              "SSLyze heartbleed check", heartbleed is None),
        _vuln("ccs_injection", ccs.is_vulnerable_to_ccs_injection if ccs else None,
              "SSLyze OpenSSL CCS injection check", ccs is None),
        _vuln("robot", robot_flag, f"SSLyze ROBOT: {robot.robot_result.value}" if robot else "", robot is None),
        _vuln("crime", compression.supports_compression if compression else None,
              "TLS-level compression accepted" if compression and compression.supports_compression
              else "TLS-level compression refused", compression is None),
    ]


def scan(target: PinnedTarget, sni: str | None, timeout: float, limiter: RateLimiter,
         ca_bundle: Path | None = None) -> ScanResult:
    started = datetime.now(UTC)
    location = ServerNetworkLocation(hostname=target.host, port=target.port, ip_address=target.ip)
    network = ServerNetworkConfiguration(
        tls_server_name_indication=sni or target.host, network_timeout=max(1, round(timeout)),
        network_max_retries=NETWORK_RETRIES)
    try:
        probing = check_connectivity_to_server(location, network)
    except TlsHandshakeFailed as exc:
        raise NoTLS(f"{target.host}:{target.port}: {exc.error_message}") from exc
    except ConnectionToServerFailed as exc:
        raise TargetUnreachable(f"{target.host}:{target.port} ({target.ip}): {exc.error_message}") from exc

    request = ServerScanRequest(
        server_location=location, network_configuration=network, scan_commands=SCAN_COMMANDS,
        scan_commands_extra_arguments=ScanCommandsExtraArguments(
            certificate_info=CertificateInfoExtraArgument(custom_ca_file=ca_bundle) if ca_bundle else None,
            session_renegotiation=SessionRenegotiationExtraArgument(
                client_renegotiation_attempts=RENEGOTIATION_ATTEMPTS),
        ),
    )
    scanner = Scanner(per_server_concurrent_connections_limit=CONCURRENT_CONNECTIONS, concurrent_server_scans_limit=1)
    scanner.queue_scans([request])
    server_result = next(iter(scanner.get_results()))
    attempts = server_result.scan_result
    if attempts is None:
        raise TargetUnreachable(f"{target.host}:{target.port}: {_error_text(server_result.connectivity_error_trace)}")

    errors: list[str] = []
    now = datetime.now(UTC)
    protocols, ciphers = _protocols_and_ciphers(attempts, errors)
    server_info = ServerConnectivityInfo(server_location=location, network_configuration=network,
                                         tls_probing_result=probing)
    ciphers = _with_server_order(ciphers, server_info, limiter, errors)
    server_name = sni or target.host
    return ScanResult(
        source="live", engine=engine(),
        target=ScanTarget(host=target.host, port=target.port, ip=target.ip, sni=sni),
        started_at=started, finished_at=datetime.now(UTC),
        protocols=protocols, ciphers=ciphers,
        certificate=_certificates(attempts, server_name, now, errors),
        server_config=_server_config(attempts, server_name, protocols, errors),
        vulns=_vulns(attempts, errors),
        errors=errors,
    )
