"""Certificate facts: trust is judged on the chain alone, separately from expiry and hostname."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from sslyze.plugins.certificate_info.trust_stores.trust_store import PathValidationResult, TrustStore

from cipheraudit.evaluation.rules import evaluate
from cipheraudit.evidence.certificate import assess_trust, describe, hostname_matches
from cipheraudit.models.results import CertificateChainResult, CertificateResult

from .factories import modern_scan

NOW = datetime.now(UTC)
Key = rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey


def name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def ca_cert(cn: str, key: Key, issuer: tuple[x509.Name, Key] | None = None) -> x509.Certificate:
    issuer_name, issuer_key = issuer or (name(cn), key)
    return (x509.CertificateBuilder().subject_name(name(cn)).issuer_name(issuer_name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(NOW - timedelta(days=1000)).not_valid_after(NOW + timedelta(days=1000))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
                                         data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                         crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),
                           critical=False)
            .sign(issuer_key, hashes.SHA256()))


def leaf_cert(issuer: x509.Certificate | None, issuer_key: Key | None, san: str = "s01",
              not_before: datetime = NOW - timedelta(days=1), not_after: datetime = NOW + timedelta(days=90),
              key: Key | None = None) -> x509.Certificate:
    key = key or ec.generate_private_key(ec.SECP256R1())
    signer = issuer_key or key
    return (x509.CertificateBuilder().subject_name(name(san))
            .issuer_name(issuer.subject if issuer else name(san)).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(not_before).not_valid_after(not_after)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(san)]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()), critical=False)
            .sign(signer, hashes.SHA256()))


@pytest.fixture(scope="module")
def pki(tmp_path_factory: pytest.TempPathFactory) -> tuple[x509.Certificate, Key, TrustStore]:
    root_key = ec.generate_private_key(ec.SECP256R1())
    root = ca_cert("Lab Root", root_key)
    path: Path = tmp_path_factory.mktemp("store") / "ca.pem"
    path.write_bytes(root.public_bytes(Encoding.PEM))
    return root, root_key, TrustStore(path, "Lab CA", "test")


def validate(chain: list[x509.Certificate], store: TrustStore, server_name: str) -> list[PathValidationResult]:
    """What SSLyze does: one validation per store, with the real name and the current time."""
    pems = [c.public_bytes(Encoding.PEM).decode("ascii") for c in chain]
    return [store.verify_certificate_chain(pems, x509.DNSName(server_name))]


def trust(chain: list[x509.Certificate], store: TrustStore, server_name: str = "s01") -> tuple[object, ...]:
    result = assess_trust(chain, validate(chain, store, server_name), server_name, NOW)
    return result.trusted, result.hostname_match, result.reason


def test_trusted_chain(pki: tuple[x509.Certificate, Key, TrustStore]) -> None:
    root, root_key, store = pki
    assert trust([leaf_cert(root, root_key)], store) == (True, True, None)


def test_expired_leaf_is_expired_not_untrusted(pki: tuple[x509.Certificate, Key, TrustStore]) -> None:
    root, root_key, store = pki
    leaf = leaf_cert(root, root_key, not_before=NOW - timedelta(days=400), not_after=NOW - timedelta(days=30))
    assert trust([leaf], store) == (False, True, "expired")


def test_not_yet_valid_leaf(pki: tuple[x509.Certificate, Key, TrustStore]) -> None:
    root, root_key, store = pki
    leaf = leaf_cert(root, root_key, not_before=NOW + timedelta(days=5), not_after=NOW + timedelta(days=90))
    assert trust([leaf], store) == (False, True, "not_yet_valid")


def test_wrong_name_is_a_mismatch_on_a_trusted_chain(pki: tuple[x509.Certificate, Key, TrustStore]) -> None:
    root, root_key, store = pki
    assert trust([leaf_cert(root, root_key, san="other.lab")], store, "s11") == (True, False, None)


def test_self_signed_leaf(pki: tuple[x509.Certificate, Key, TrustStore]) -> None:
    _, _, store = pki
    assert trust([leaf_cert(None, None, san="s10")], store, "s10") == (False, True, "self_signed")


def test_missing_intermediate_is_incomplete_chain(pki: tuple[x509.Certificate, Key, TrustStore]) -> None:
    root, root_key, store = pki
    intermediate_key = ec.generate_private_key(ec.SECP256R1())
    intermediate = ca_cert("Lab Intermediate", intermediate_key, (root.subject, root_key))
    leaf = leaf_cert(intermediate, intermediate_key, san="s12")
    assert trust([leaf], store, "s12") == (False, True, "incomplete_chain_or_untrusted")
    assert trust([leaf, intermediate], store, "s12") == (True, True, None)


def test_weak_rsa_key_is_not_reported_untrusted(pki: tuple[x509.Certificate, Key, TrustStore]) -> None:
    root, root_key, store = pki
    leaf = leaf_cert(root, root_key, san="s13", key=rsa.generate_private_key(65537, 1024))
    assert trust([leaf], store, "s13") == (True, True, None)
    assert describe(leaf, NOW).key_bits == 1024


def test_sha1_leaf_gives_unverifiable_signature_not_untrusted(pki: tuple[x509.Certificate, Key, TrustStore]) -> None:
    root, root_key, store = pki
    rsa_root_key = rsa.generate_private_key(65537, 2048)
    rsa_root = ca_cert("Lab RSA Root", rsa_root_key)
    leaf_key = rsa.generate_private_key(65537, 2048)
    proto = (
        x509.CertificateBuilder()
        .subject_name(name("s14"))
        .issuer_name(rsa_root.subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - timedelta(days=1))
        .not_valid_after(NOW + timedelta(days=90))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("s14")]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(rsa_root_key.public_key()), critical=False
        )
        .sign(rsa_root_key, hashes.SHA256())
    )
    sha256_alg = bytes.fromhex("300d06092a864886f70d01010b0500")
    sha1_alg = bytes.fromhex("300d06092a864886f70d0101050500")
    tbs = proto.tbs_certificate_bytes.replace(sha256_alg, sha1_alg, 1)
    sig = rsa_root_key.sign(tbs, padding.PKCS1v15(), hashes.SHA1())
    bit_payload = b"\x00" + sig
    bit_len = bytes([0x80 | len(len(bit_payload).to_bytes(2, "big"))]) + len(bit_payload).to_bytes(2, "big")
    body = tbs + sha1_alg + b"\x03" + bit_len + bit_payload
    body_len = len(body).to_bytes(2, "big")
    sha1_leaf = x509.load_der_x509_certificate(b"\x30" + bytes([0x80 | len(body_len)]) + body_len + body)

    trust_res = assess_trust([sha1_leaf], validate([sha1_leaf], store, "s14"), "s14", NOW)
    assert (trust_res.trusted, trust_res.hostname_match, trust_res.reason) == (None, True, "unverifiable_signature")

    scan = modern_scan()
    scan.certificate = CertificateResult(chains=[
        CertificateChainResult(
            source="sslyze",
            key_family="RSA",
            chain=[describe(sha1_leaf, NOW)],
            trust=trust_res,
        )
    ])
    assert [f.id for f in evaluate(scan)] == ["CERT_WEAK_SIGNATURE"]


def test_describe_facts(pki: tuple[x509.Certificate, Key, TrustStore]) -> None:
    root, root_key, _ = pki
    info = describe(leaf_cert(root, root_key, not_after=NOW + timedelta(days=90, hours=1)), NOW)
    assert (info.key_type, info.key_bits, info.key_curve) == ("EC", 256, "secp256r1")
    assert info.san_dns == ["s01"] and info.signature_hash == "sha256" and not info.is_self_signed
    assert info.days_until_expiry == 90


def test_hostname_matching_rules() -> None:
    assert hostname_matches("www.example.com", ["*.example.com"], [], None)
    assert not hostname_matches("a.b.example.com", ["*.example.com"], [], None)
    assert not hostname_matches("example.com", ["*.example.com"], [], None)
    assert hostname_matches("Example.COM.", ["example.com"], [], None)
    assert not hostname_matches("example.com", ["other.com"], [], "example.com")  # SAN wins over CN
    assert hostname_matches("example.com", [], [], "example.com")
    assert hostname_matches("127.0.0.1", ["localhost"], ["127.0.0.1"], None)
    assert not hostname_matches("10.0.0.1", ["10.0.0.1"], [], None)  # IPs only match IP SANs


def test_underscored_san_does_not_crash_assess_trust(pki: tuple[x509.Certificate, Key, TrustStore]) -> None:
    root, root_key, store = pki
    leaf = leaf_cert(root, root_key, san="study_a")
    failed = PathValidationResult(
        trust_store=store,
        verified_certificate_chain=None,
        validation_error="invalid domain name",
    )
    res = assess_trust([leaf], [failed], "study_a", NOW)
    assert (res.trusted, res.hostname_match, res.reason) == (None, True, "unverifiable_subject")
