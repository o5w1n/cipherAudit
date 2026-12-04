"""Live lab tests across S01-S20. Run inside the lab network:
docker compose -f lab/docker-compose.yml run --rm labtest
"""

from functools import cache
from pathlib import Path

import pytest
import yaml

from cipheraudit.evaluation.rules import evaluate
from cipheraudit.evidence import sslyze_adapter
from cipheraudit.evidence.ratelimit import RateLimiter
from cipheraudit.evidence.target_guard import resolve_target
from cipheraudit.models.results import ProtocolVersion as P
from cipheraudit.models.results import ScanResult, TrustResult

pytestmark = pytest.mark.lab
CA_BUNDLE = Path("/pki/ca.pem")
MANIFESTS_DIR = Path(__file__).parents[2] / "lab" / "manifests"
ALL_HOSTS = [
    "s01", "s02", "s03", "s04", "s05", "s06", "s07", "s08", "s09", "s10",
    "s11", "s12", "s13", "s14", "s15a", "s15b", "s16", "s17", "s18", "s19", "s20",
]


@cache
def scan(host: str) -> ScanResult:
    target = resolve_target(host, 443, allow_private=True)
    return sslyze_adapter.scan(target, host, 5.0, RateLimiter(4), CA_BUNDLE)


def offered(host: str) -> set[P]:
    protocols = scan(host).protocols
    assert protocols is not None
    return {v for v, ok in protocols.supported.items() if ok}


def suites(host: str, protocol: P) -> list[str]:
    ciphers = scan(host).ciphers
    assert ciphers is not None
    return [c.iana for c in ciphers.ciphers_for(protocol)]


def categories(host: str, protocol: P) -> set[str]:
    ciphers = scan(host).ciphers
    assert ciphers is not None
    return {c.category for c in ciphers.ciphers_for(protocol)}


def server_order(host: str, protocol: P) -> bool | None:
    ciphers = scan(host).ciphers
    assert ciphers is not None
    return next(pc.server_order for pc in ciphers.per_protocol if pc.protocol == protocol)


def trust(host: str) -> TrustResult:
    certificate = scan(host).certificate
    assert certificate is not None and certificate.chains
    return certificate.chains[0].trust


@pytest.mark.parametrize("host", ALL_HOSTS)
def test_scan_completes_without_command_errors(host: str) -> None:
    assert scan(host).errors == []
    assert scan(host).engine.name == "sslyze"


@pytest.mark.parametrize("host", ["s01", "s02", "s03", "s04", "s05", "s06", "s07", "s08", "s15a", "s15b", "s16",
                                  "s17", "s18", "s19", "s20"])
def test_lab_ca_trusted_and_name_matches(host: str) -> None:
    t = trust(host)
    assert (t.trusted, t.hostname_match, t.reason) == (True, True, None)


@pytest.mark.parametrize("host", ALL_HOSTS)
def test_findings_match_manifest(host: str) -> None:
    manifest_name = host.upper() if not host.startswith("s15") else host[:3].upper() + host[3:]
    manifest = yaml.safe_load((MANIFESTS_DIR / f"{manifest_name}.yaml").read_text(encoding="utf-8"))
    found = {f.id for f in evaluate(scan(host))}
    assert found == set(manifest["expected_findings"])
    assert not (found & set(manifest["must_not_find"]))


def test_s01_modern_control() -> None:
    assert offered("s01") == {P.TLS12, P.TLS13}
    assert categories("s01", P.TLS12) == {"AEAD"}
    assert server_order("s01", P.TLS12) is False


def test_s02_tls13_only() -> None:
    assert offered("s02") == {P.TLS13}


def test_s03_legacy_tls() -> None:
    assert offered("s03") == {P.TLS10, P.TLS11, P.TLS12, P.TLS13}
    assert categories("s03", P.TLS10) == {"CBC"}
    assert server_order("s03", P.TLS12) is True


def test_s04_tls10_with_3des() -> None:
    assert {P.TLS10, P.TLS12, P.TLS13} <= offered("s04")
    assert suites("s04", P.TLS10) == ["TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"]
    assert server_order("s04", P.TLS12) is True


def test_s05_rc4_and_static_rsa() -> None:
    assert offered("s05") == {P.TLS12}
    assert {"TLS_RSA_WITH_RC4_128_SHA", "TLS_RSA_WITH_AES_128_GCM_SHA256"} <= set(suites("s05", P.TLS12))
    assert server_order("s05", P.TLS12) is True


def test_s06_ssl3() -> None:
    assert offered("s06") == {P.SSL3, P.TLS12}
    assert suites("s06", P.SSL3) == ["TLS_DHE_RSA_WITH_AES_128_CBC_SHA"]
    ciphers = scan("s06").ciphers
    assert ciphers is not None and ciphers.dh_prime_bits == 2048


def test_s07_weak_dh() -> None:
    ciphers = scan("s07").ciphers
    assert ciphers is not None and ciphers.dh_prime_bits == 1024


def test_s08_cbc_first_client_order() -> None:
    assert "CBC" in categories("s08", P.TLS12)
    assert server_order("s08", P.TLS12) is False


def test_s09_expired_only() -> None:
    t = trust("s09")
    assert (t.trusted, t.hostname_match, t.reason) == (False, True, "expired")


def test_s10_self_signed() -> None:
    t = trust("s10")
    assert (t.trusted, t.reason) == (False, "self_signed")


def test_s11_hostname_mismatch() -> None:
    t = trust("s11")
    assert (t.trusted, t.hostname_match) == (True, False)


def test_s12_incomplete_chain() -> None:
    t = trust("s12")
    assert (t.trusted, t.reason) == (False, "incomplete_chain_or_untrusted")


def test_s13_weak_key() -> None:
    cert = scan("s13").certificate
    assert cert is not None and cert.chains[0].chain[0].key_bits == 1024


def test_s14_sha1_signature() -> None:
    t = trust("s14")
    assert (t.trusted, t.reason) == (None, "unverifiable_signature")


def test_s17_compression_crime() -> None:
    vulns = {v.id: v.status for v in scan("s17").vulns}
    assert vulns["crime"] == "vulnerable"


def test_s18_heartbleed_and_single_version_scsv() -> None:
    vulns = {v.id: v.status for v in scan("s18").vulns}
    assert vulns["heartbleed"] == "vulnerable"
    cfg = scan("s18").server_config
    assert cfg is not None and cfg.fallback_scsv is None
