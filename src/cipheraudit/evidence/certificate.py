"""Certificate facts from SSLyze's chains: what each certificate says and which validation step fails.

SSLyze validates name, time and chain in one step per trust store. The trust assessment re-runs the chain step
on its own (at a time inside the leaf's validity, for a name the leaf covers) so that an expired or misnamed
certificate is not also reported as untrusted.
"""

from __future__ import annotations

import hashlib
import ipaddress
from datetime import datetime

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import AuthorityInformationAccessOID, NameOID
from sslyze.plugins.certificate_info._cert_chain_analyzer import CertificateDeploymentAnalysisResult
from sslyze.plugins.certificate_info.trust_stores.trust_store import PathValidationResult

from cipheraudit.models.results import CertificateChainResult, CertificateInfo, TrustResult

# Signature hashes the validator no longer accepts; a chain using one cannot be judged trusted or untrusted.
UNVERIFIABLE_SIGNATURE_HASHES = {"sha1", "md5"}


def _key_facts(cert: x509.Certificate) -> tuple[str, int, str | None, int | None]:
    key = cert.public_key()
    if isinstance(key, rsa.RSAPublicKey):
        return "RSA", key.key_size, None, key.public_numbers().e
    if isinstance(key, ec.EllipticCurvePublicKey):
        return "EC", key.key_size, key.curve.name, None
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "Ed25519", 256, None, None
    if isinstance(key, ed448.Ed448PublicKey):
        return "Ed448", 456, None, None
    if isinstance(key, dsa.DSAPublicKey):
        return "DSA", key.key_size, None, None
    return type(key).__name__, 0, None, None


def _ext[T: x509.ExtensionType](cert: x509.Certificate, ext_type: type[T]) -> T | None:
    try:
        return cert.extensions.get_extension_for_class(ext_type).value
    except (x509.ExtensionNotFound, ValueError):
        return None


def _signature_hash(cert: x509.Certificate) -> str | None:
    try:
        algorithm = cert.signature_hash_algorithm
    except UnsupportedAlgorithm:
        return None
    return algorithm.name if algorithm else None


def describe(cert: x509.Certificate, now: datetime) -> CertificateInfo:
    key_type, key_bits, curve, exponent = _key_facts(cert)
    san = _ext(cert, x509.SubjectAlternativeName)
    aia = _ext(cert, x509.AuthorityInformationAccess)
    crl = _ext(cert, x509.CRLDistributionPoints)
    scts = _ext(cert, x509.PrecertificateSignedCertificateTimestamps)
    basic = _ext(cert, x509.BasicConstraints)
    features = _ext(cert, x509.TLSFeature)
    oid = cert.signature_algorithm_oid
    return CertificateInfo(
        subject=cert.subject.rfc4514_string(),
        issuer=cert.issuer.rfc4514_string(),
        serial_hex=f"{cert.serial_number:X}",
        san_dns=san.get_values_for_type(x509.DNSName) if san else [],
        san_ip=[str(ip) for ip in san.get_values_for_type(x509.IPAddress)] if san else [],
        key_type=key_type,
        key_bits=key_bits,
        key_curve=curve,
        rsa_exponent=exponent,
        signature_algorithm=getattr(oid, "_name", oid.dotted_string),
        signature_hash=_signature_hash(cert),
        not_before=cert.not_valid_before_utc,
        not_after=cert.not_valid_after_utc,
        days_until_expiry=(cert.not_valid_after_utc - now).days,
        is_self_signed=cert.issuer == cert.subject,
        is_ca=bool(basic and basic.ca),
        ocsp_urls=[d.access_location.value for d in aia or []
                   if d.access_method == AuthorityInformationAccessOID.OCSP],
        crl_urls=[n.value for dp in crl or [] for n in dp.full_name or []
                  if isinstance(n, x509.UniformResourceIdentifier)],
        sct_count=len(list(scts)) if scts else 0,
        must_staple=bool(features and x509.TLSFeatureType.status_request in features),
        fingerprint_sha256=hashlib.sha256(cert.public_bytes(Encoding.DER)).hexdigest(),
    )


def _common_name(cert: x509.Certificate) -> str | None:
    attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    value = attrs[0].value if attrs else None
    return value if isinstance(value, str) else None


def hostname_matches(host: str, san_dns: list[str], san_ip: list[str], common_name: str | None) -> bool:
    """RFC 6125 matching: SAN takes precedence over CN; wildcard covers exactly one left-most label."""
    try:
        ip = ipaddress.ip_address(host)
        return any(ipaddress.ip_address(s) == ip for s in san_ip)
    except ValueError:
        pass
    target = host.lower().rstrip(".")
    names = san_dns or ([common_name] if common_name else [])
    for name in names:
        pattern = name.lower().rstrip(".")
        if pattern == target:
            return True
        if pattern.startswith("*.") and "." in target:
            label, rest = target.split(".", 1)
            if label and rest == pattern[2:] and "." in rest:
                return True
    return False


def _covered_name(leaf: x509.Certificate) -> x509.DNSName | x509.IPAddress | None:
    san = _ext(leaf, x509.SubjectAlternativeName)
    if san is None:
        return None
    dns = [n for n in san.get_values_for_type(x509.DNSName) if not n.startswith("*.")]
    if dns:
        return x509.DNSName(dns[0])
    wildcards = san.get_values_for_type(x509.DNSName)
    if wildcards:
        return x509.DNSName("probe." + wildcards[0][2:])
    ips = san.get_values_for_type(x509.IPAddress)
    return x509.IPAddress(ips[0]) if ips else None


def assess_trust(chain: list[x509.Certificate], validations: list[PathValidationResult], server_name: str,
                 now: datetime) -> TrustResult:
    leaf = chain[0]
    san = _ext(leaf, x509.SubjectAlternativeName)
    hostname_match = hostname_matches(
        server_name, san.get_values_for_type(x509.DNSName) if san else [],
        [str(ip) for ip in san.get_values_for_type(x509.IPAddress)] if san else [], _common_name(leaf))

    passed = next((v for v in validations if v.was_validation_successful), None)
    if passed is not None:
        return TrustResult(trusted=True, hostname_match=hostname_match, store=passed.trust_store.name)

    subject = _covered_name(leaf)
    if subject is None:
        return TrustResult(trusted=None, hostname_match=hostname_match, reason="no_subject_alt_name",
                           detail="the leaf has no subjectAltName, so its chain could not be validated on its own")
    inside_validity = leaf.not_valid_before_utc + (leaf.not_valid_after_utc - leaf.not_valid_before_utc) / 2
    pems = [c.public_bytes(Encoding.PEM).decode("ascii") for c in chain]
    try:
        rechecks = [v.trust_store.verify_certificate_chain(pems, subject, inside_validity) for v in validations]
    except ValueError as exc:
        return TrustResult(trusted=None, hostname_match=hostname_match, reason="unverifiable_subject",
                           detail=str(exc))
    chain_ok = next((r for r in rechecks if r.was_validation_successful), None)

    if chain_ok is not None:
        store = chain_ok.trust_store.name
        if now > leaf.not_valid_after_utc:
            return TrustResult(trusted=False, hostname_match=hostname_match, reason="expired", store=store)
        if now < leaf.not_valid_before_utc:
            return TrustResult(trusted=False, hostname_match=hostname_match, reason="not_yet_valid", store=store)
        return TrustResult(trusted=True, hostname_match=hostname_match, store=store)

    detail = "; ".join(sorted({r.validation_error for r in rechecks if r.validation_error}))
    non_root = [c for c in chain if c.issuer != c.subject]
    if any((_signature_hash(c) or "") in UNVERIFIABLE_SIGNATURE_HASHES for c in non_root):
        return TrustResult(trusted=None, hostname_match=hostname_match, reason="unverifiable_signature",
                           detail=detail)
    weak_key = any(
        (_key_facts(c)[0] in ("RSA", "DSA") and _key_facts(c)[1] < 2048)
        or (_key_facts(c)[0] == "EC" and _key_facts(c)[1] < 224)
        for c in non_root
    )
    if weak_key and "key too small" in detail.lower():
        return TrustResult(trusted=None, hostname_match=hostname_match, reason="weak_key", detail=detail)
    reason = "self_signed" if len(chain) == 1 and leaf.issuer == leaf.subject else "incomplete_chain_or_untrusted"
    return TrustResult(trusted=False, hostname_match=hostname_match, reason=reason, detail=detail)


def _key_family(leaf: x509.Certificate) -> str:
    key_type = _key_facts(leaf)[0]
    return {"EC": "ECDSA", "Ed25519": "EdDSA", "Ed448": "EdDSA"}.get(key_type, key_type)


def chain_result(deployment: CertificateDeploymentAnalysisResult, server_name: str,
                 now: datetime) -> CertificateChainResult:
    chain = deployment.received_certificate_chain
    return CertificateChainResult(
        source="sslyze",
        key_family=_key_family(chain[0]),
        chain=[describe(c, now) for c in chain],
        trust=assess_trust(chain, deployment.path_validation_results, server_name, now),
        chain_order_ok=deployment.received_chain_has_valid_order,
        ocsp_stapled=deployment.ocsp_response is not None,
    )
