"""Rules engine (Thesis §3.4.3 - §3.4.5): ScanResult -> list[Finding]. Pure functions backed by rules.yaml."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from functools import cache
from importlib import resources
from typing import Any, Literal

import yaml

from cipheraudit.evaluation.scoring import (
    DEFAULT_WEIGHTS,
    Weights,
    cap_for,
    classify,
    compute_base_points,
    prioritise,
)
from cipheraudit.models.findings import Factors, Finding, PqReadiness, StackRemediation, StandardRef
from cipheraudit.models.results import CertificateInfo, ProtocolVersion, ScanResult

EXPIRY_WARNING_DAYS = 30
HSTS_MIN_SECONDS = 180 * 24 * 3600
WEAK_HASHES = {"sha1", "md5", "md2"}

PQ_LIMITATIONS = (
    "Assesses key exchange only (RFC 10024 hybrid ML-KEM groups; ML-KEM defined in FIPS 203). "
    "Certificates and handshake signatures remain classical, and a network probe cannot verify whether "
    "the server's ML-KEM implementation is FIPS 203 validated. A positive result is not proof of full "
    "post-quantum security."
)

Hit = tuple[str, dict[str, Any]]


class _SafeDict(dict[str, Any]):
    def __missing__(self, key: str) -> str:
        return "{" + key + "}"


@cache
def standards_registry() -> dict[str, dict[str, Any]]:
    text = resources.files("cipheraudit.data").joinpath("standards.yaml").read_text(encoding="utf-8")
    entries: list[dict[str, Any]] = yaml.safe_load(text)
    return {str(e["id"]): e for e in entries}


@cache
def rule_pack() -> dict[str, Any]:
    text = resources.files("cipheraudit.data").joinpath("rules.yaml").read_text(encoding="utf-8")
    data: dict[str, Any] = yaml.safe_load(text)
    return data


@cache
def rule_pack_version() -> str:
    return str(rule_pack()["version"])


@cache
def catalog() -> dict[str, dict[str, Any]]:
    rules: list[dict[str, Any]] = rule_pack()["rules"]
    return {str(e["id"]): e for e in rules}


def _resolve_refs(raw_refs: list[dict[str, str]]) -> list[StandardRef]:
    registry = standards_registry()
    resolved: list[StandardRef] = []
    for ref in raw_refs:
        std_id = ref["std"]
        std = registry[std_id]
        resolved.append(StandardRef(
            std=std_id,
            title=str(std["title"]),
            version=str(std["version"]),
            date=str(std["date"]),
            section=str(ref["section"]),
            status=str(std["status"]),
            role=str(std["role"]),
        ))
    return resolved


def make_finding(
    finding_id: str,
    evidence: dict[str, Any],
    *,
    source: Literal["live", "config"] = "live",
    weights: Weights = DEFAULT_WEIGHTS,
) -> Finding:
    entry = catalog()[finding_id]
    raw_factors = entry["factors"]
    factors = Factors(S=int(raw_factors["S"]), E=int(raw_factors["E"]),
                      I=int(raw_factors["I"]), X=int(raw_factors["X"]))
    base_points = compute_base_points(factors, weights)
    severity, deduct = classify(factors, base_points)
    obsolete_ssl = bool(entry.get("obsolete_ssl", False))
    cap = cap_for(factors, severity, obsolete_ssl)
    rem = entry["remediation"]
    return Finding(
        id=finding_id,
        title=str(entry["title"]),
        severity=severity,
        factors=factors,
        base_points=base_points,
        effort=int(entry["effort"]),
        obsolete_ssl=obsolete_ssl,
        justification=" ".join(str(entry["justification"]).split()),
        plain=" ".join(str(entry["plain"]).split()),
        technical=str(entry["technical"]).format_map(_SafeDict(evidence)),
        refs=_resolve_refs(entry["refs"]),
        remediation=StackRemediation(nginx=str(rem["nginx"]), apache=str(rem["apache"])),
        side_effects=" ".join(str(entry["side_effects"]).split()),
        verify=" ".join(str(entry["verify"]).split()),
        evidence=evidence,
        source=source,
        deduct=deduct,
        cap=cap,
    )


# --- Protocols ---------------------------------------------------------------

def protocol_rules(scan: ScanResult) -> Iterator[Hit]:
    p = scan.protocols
    if p is None:
        return
    s = p.supported
    if s.get(ProtocolVersion.SSL2):
        yield "PROTO_SSL2_ENABLED", {"sslv2_ciphers": p.sslv2_cipher_count}
    if s.get(ProtocolVersion.SSL3):
        yield "PROTO_SSL3_ENABLED", {}
    legacy = [v.value for v in (ProtocolVersion.TLS10, ProtocolVersion.TLS11) if s.get(v)]
    if legacy:
        yield "PROTO_LEGACY_TLS", {"versions": ", ".join(legacy)}
    if s.get(ProtocolVersion.TLS13) is False and any(
        s.get(v) for v in ProtocolVersion if v != ProtocolVersion.TLS13
    ):
        offered = ", ".join(v.value for v in p.offered()) or "none"
        yield "PROTO_TLS13_MISSING", {"offered": offered}


# --- Ciphers -----------------------------------------------------------------

def _names(codes: list[str]) -> str:
    return ", ".join(codes[:8]) + (f" (+{len(codes) - 8} more)" if len(codes) > 8 else "")


def cipher_rules(scan: ScanResult) -> Iterator[Hit]:
    c = scan.ciphers
    if c is None:
        return
    accepted = c.all_ciphers()
    by_category: dict[str, list[str]] = {}
    for cipher in accepted:
        by_category.setdefault(cipher.category, []).append(cipher.iana)
    for category, finding_id in (
        ("NULL", "CIPHER_NULL"),
        ("ANON", "CIPHER_ANON"),
        ("EXPORT", "CIPHER_EXPORT"),
        ("RC4", "CIPHER_RC4"),
    ):
        if by_category.get(category):
            yield finding_id, {"ciphers": _names(by_category[category]), "count": len(by_category[category])}

    block_64 = [x.iana for x in accepted if x.category in ("3DES", "DES") or x.block_bits == 64]
    if block_64:
        yield "CIPHER_64BIT_BLOCK", {"count": len(block_64), "ciphers": _names(block_64)}

    cbc_only = [x.iana for x in accepted if x.category == "CBC" and x.block_bits != 64]
    if cbc_only:
        yield "CIPHER_CBC", {"count": len(cbc_only), "ciphers": _names(cbc_only)}

    no_fs = [x.iana for x in accepted if x.kx in ("RSA", "DH", "ECDH") and x.auth != "anon"]
    if no_fs:
        yield "CIPHER_NO_FORWARD_SECRECY", {"count": len(no_fs), "ciphers": _names(no_fs)}

    client_order = [
        pc.protocol.value
        for pc in c.per_protocol
        if pc.server_order is False and any(not x.aead or not x.fs or x.category != "AEAD" for x in pc.ciphers)
    ]
    if client_order:
        yield "CIPHER_NO_SERVER_ORDER", {"protocols": ", ".join(client_order)}

    if c.dh_prime_bits is not None and c.dh_prime_bits < 2048:
        yield "DH_WEAK", {"bits": c.dh_prime_bits}


# --- Post-quantum readiness --------------------------------------------------

def pq_status(scan: ScanResult) -> tuple[bool | None, str]:
    """Readiness for hybrid post-quantum key exchange. Reported separately and never scored."""
    p = scan.protocols
    if p is not None and p.supported.get(ProtocolVersion.TLS13) is False:
        return False, "Not ready: TLS 1.3 is required for hybrid post-quantum key exchange and is not enabled."
    if scan.pq_groups is None:
        return None, "Not determined: the hybrid-group probe did not run."
    supported = [g.name for g in scan.pq_groups if g.status == "supported"]
    if supported:
        return True, f"Ready: the server accepts hybrid post-quantum key exchange ({', '.join(supported)})."
    if all(g.status == "not_supported" for g in scan.pq_groups):
        return False, "Not ready: no RFC 10024 hybrid ML-KEM key exchange group is accepted."
    return None, "Not determined: some hybrid-group probes were inconclusive."


def pq_readiness(scan: ScanResult) -> PqReadiness:
    ready, summary = pq_status(scan)
    return PqReadiness(
        ready=ready,
        summary=summary,
        groups=list(scan.pq_groups or []),
        citations=_resolve_refs([{"std": "RFC-10024", "section": "4"}, {"std": "FIPS-203", "section": "1"}]),
        limitations=PQ_LIMITATIONS,
    )


# --- Certificate ---------------------------------------------------------------

def _weak_key(cert: CertificateInfo) -> bool:
    if cert.key_type in ("RSA", "DSA"):
        return cert.key_bits < 2048
    if cert.key_type == "EC":
        return cert.key_bits < 224
    return False


def certificate_rules(scan: ScanResult) -> Iterator[Hit]:
    if scan.certificate is None:
        return
    for chain in scan.certificate.chains:
        if not chain.chain:
            continue
        leaf = chain.chain[0]
        trust = chain.trust
        base = {"subject": leaf.subject, "key_family": chain.key_family}
        reason_map = {
            "expired": "CERT_EXPIRED",
            "not_yet_valid": "CERT_NOT_YET_VALID",
            "self_signed": "CERT_UNTRUSTED",
            "untrusted_root": "CERT_UNTRUSTED",
            "incomplete_chain_or_untrusted": "CERT_INCOMPLETE_CHAIN",
        }
        if trust.trusted is False and trust.reason in reason_map:
            yield reason_map[trust.reason], {
                **base,
                "reason": trust.reason,
                "store": trust.store or "unknown",
                "detail": trust.detail or "",
                "not_after": leaf.not_after.date().isoformat(),
                "not_before": leaf.not_before.date().isoformat(),
            }
        if trust.hostname_match is False:
            yield "CERT_HOSTNAME_MISMATCH", {
                **base,
                "host": scan.target.sni or scan.target.host,
                "san": ", ".join(leaf.san_dns + leaf.san_ip) or "(none)",
            }
        if 0 <= leaf.days_until_expiry < EXPIRY_WARNING_DAYS:
            yield "CERT_EXPIRING_SOON", {
                **base,
                "days": leaf.days_until_expiry,
                "not_after": leaf.not_after.date().isoformat(),
            }
        relevant = [c for c in chain.chain if not (c.is_self_signed and c.is_ca and c is not leaf)]
        weak_key = next((c for c in relevant if _weak_key(c)), None)
        if weak_key:
            yield "CERT_WEAK_KEY", {
                "subject": weak_key.subject,
                "key_type": weak_key.key_type,
                "bits": weak_key.key_bits,
            }
        weak_sig = next((c for c in relevant if (c.signature_hash or "").lower() in WEAK_HASHES), None)
        if weak_sig:
            yield "CERT_WEAK_SIGNATURE", {
                "subject": weak_sig.subject,
                "algorithm": weak_sig.signature_algorithm,
            }


# --- Server configuration ----------------------------------------------------

def config_rules(scan: ScanResult) -> Iterator[Hit]:
    cfg = scan.server_config
    if cfg is None:
        return
    pre_tls13_versions = (
        ProtocolVersion.SSL2,
        ProtocolVersion.SSL3,
        ProtocolVersion.TLS10,
        ProtocolVersion.TLS11,
        ProtocolVersion.TLS12,
    )
    has_pre_tls13 = scan.protocols is not None and any(
        scan.protocols.supported.get(v) is True for v in pre_tls13_versions
    )
    if has_pre_tls13 and cfg.secure_renegotiation is False:
        yield "CONFIG_NO_SECURE_RENEGOTIATION", {}
    if (
        has_pre_tls13
        and scan.protocols is not None
        and len(scan.protocols.offered()) >= 2
        and cfg.fallback_scsv is False
    ):
        yield "CONFIG_NO_FALLBACK_SCSV", {}
    http = cfg.http
    if http is None or http.error is not None:
        return
    if not http.hsts.present:
        yield "HSTS_MISSING", {"url": http.url}
    elif http.hsts.max_age is not None and http.hsts.max_age < HSTS_MIN_SECONDS:
        yield "HSTS_SHORT", {"max_age": http.hsts.max_age}


# --- Vulnerabilities ---------------------------------------------------------

def vuln_rules(scan: ScanResult) -> Iterator[Hit]:
    known = catalog()
    for vuln in scan.vulns:
        finding_id = f"VULN_{vuln.id.upper()}"
        if vuln.status == "vulnerable" and finding_id in known:
            yield finding_id, {"evidence": vuln.evidence}


RULES: list[Callable[[ScanResult], Iterator[Hit]]] = [
    protocol_rules,
    cipher_rules,
    certificate_rules,
    config_rules,
    vuln_rules,
]


def evaluate(scan: ScanResult, *, weights: Weights = DEFAULT_WEIGHTS) -> list[Finding]:
    findings: dict[str, Finding] = {}
    for rule in RULES:
        for finding_id, evidence in rule(scan):
            findings.setdefault(
                finding_id, make_finding(finding_id, evidence, source=scan.source, weights=weights)
            )
    return prioritise(list(findings.values()))
