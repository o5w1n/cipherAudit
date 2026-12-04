import pytest

from cipheraudit.evaluation.rules import catalog, evaluate, make_finding, pq_readiness, pq_status
from cipheraudit.evaluation.scoring import (
    evidence_complete,
    grade_for,
    kendall_tau_b,
    prioritise,
    score,
    sensitivity_analysis,
)
from cipheraudit.models.findings import Factors, Severity
from cipheraudit.models.results import (
    CipherResult,
    HstsInfo,
    ScanResult,
    ServerConfigResult,
    TrustResult,
    VulnResult,
)
from cipheraudit.models.results import ProtocolVersion as P

from .factories import certificate, leaf, modern_scan, per_protocol, protocols


def finding_ids(scan: ScanResult) -> set[str]:
    return {f.id for f in evaluate(scan)}


# --- rules ---------------------------------------------------------------------

def test_modern_config_has_no_findings_and_scores_100() -> None:
    scan = modern_scan()
    findings = evaluate(scan)
    assert findings == []
    bd = score(findings, complete=evidence_complete(scan))
    assert bd.score == 100 and bd.grade == "A"
    assert pq_status(scan)[0] is True
    readiness = pq_readiness(scan)
    assert readiness.ready is True and {r.std for r in readiness.citations} == {"RFC-10024", "FIPS-203"}


def test_old_protocols_flagged() -> None:
    scan = modern_scan()
    scan.protocols = protocols(P.TLS10, P.TLS11, P.TLS12)
    assert {"PROTO_LEGACY_TLS", "PROTO_TLS13_MISSING"} <= finding_ids(scan)


def test_weak_cipher_categories() -> None:
    scan = modern_scan()
    scan.ciphers = CipherResult(per_protocol=[
        per_protocol(P.TLS12, [0xC02F, 0x000A, 0x0005, 0x0003, 0x002F], server_order=False),
    ])
    found = finding_ids(scan)
    assert {
        "CIPHER_64BIT_BLOCK",
        "CIPHER_RC4",
        "CIPHER_EXPORT",
        "CIPHER_CBC",
        "CIPHER_NO_FORWARD_SECRECY",
        "CIPHER_NO_SERVER_ORDER",
    } <= found


def test_cipher_cbc_excludes_3des() -> None:
    scan = modern_scan()
    scan.ciphers = CipherResult(per_protocol=[per_protocol(P.TLS12, [0xC02F, 0x000A], server_order=True)])
    found = finding_ids(scan)
    assert "CIPHER_64BIT_BLOCK" in found
    assert "CIPHER_CBC" not in found


def test_cipher_no_server_order_fires_only_when_weaker_suites_accepted() -> None:
    # S01: TLS 1.2 AEAD+FS only with client order -> must NOT fire CIPHER_NO_SERVER_ORDER
    s01 = modern_scan()
    s01.ciphers = CipherResult(per_protocol=[
        per_protocol(P.TLS12, [0xC02B, 0xC02C], server_order=False),
        per_protocol(P.TLS13, [0x1301, 0x1302], server_order=False),
    ])
    assert "CIPHER_NO_SERVER_ORDER" not in finding_ids(s01)

    # S08: TLS 1.2 includes CBC alongside AEAD with client order -> MUST fire CIPHER_NO_SERVER_ORDER
    s08 = modern_scan()
    s08.ciphers = CipherResult(per_protocol=[
        per_protocol(P.TLS12, [0xC023, 0xC02B], server_order=False),
        per_protocol(P.TLS13, [0x1301], server_order=False),
    ])
    assert {"CIPHER_CBC", "CIPHER_NO_SERVER_ORDER"} <= finding_ids(s08)


def test_tls13_only_and_single_version_config_gates() -> None:
    # S02: TLS 1.3 only -> renegotiation and fallback_scsv must NOT fire even if reported False by SSLyze
    s02 = modern_scan()
    s02.protocols = protocols(P.TLS13)
    s02.ciphers = CipherResult(per_protocol=[per_protocol(P.TLS13, [0x1301, 0x1302])])
    s02.server_config = ServerConfigResult(
        secure_renegotiation=False,
        fallback_scsv=False,
        http=s02.server_config.http if s02.server_config else None,
    )
    assert "CONFIG_NO_SECURE_RENEGOTIATION" not in finding_ids(s02)
    assert "CONFIG_NO_FALLBACK_SCSV" not in finding_ids(s02)

    # Single-version TLS 1.2 server -> fallback_scsv must NOT fire
    s05 = modern_scan()
    s05.protocols = protocols(P.TLS12)
    assert s05.server_config is not None
    s05.server_config.fallback_scsv = False
    assert "CONFIG_NO_FALLBACK_SCSV" not in finding_ids(s05)

    # Multi-version server offering TLS 1.0 + 1.2 with fallback_scsv=False -> DOES fire
    multi = modern_scan()
    multi.protocols = protocols(P.TLS10, P.TLS12, P.TLS13)
    assert multi.server_config is not None
    multi.server_config.fallback_scsv = False
    assert "CONFIG_NO_FALLBACK_SCSV" in finding_ids(multi)


def test_dh_thresholds() -> None:
    scan = modern_scan()
    assert scan.ciphers is not None
    scan.ciphers.dh_prime_bits = 1024
    assert "DH_WEAK" in finding_ids(scan)
    scan.ciphers.dh_prime_bits = 512
    assert "DH_WEAK" in finding_ids(scan)


def test_certificate_problems() -> None:
    scan = modern_scan()
    scan.certificate = certificate(
        cert=leaf(days=10, key_type="RSA", bits=1024, sig_hash="sha1"),
        trust=TrustResult(trusted=False, hostname_match=False, reason="self_signed"),
        stapled=False,
    )
    assert {
        "CERT_UNTRUSTED",
        "CERT_HOSTNAME_MISMATCH",
        "CERT_EXPIRING_SOON",
        "CERT_WEAK_KEY",
        "CERT_WEAK_SIGNATURE",
    } <= finding_ids(scan)


def test_expired_certificate() -> None:
    scan = modern_scan()
    scan.certificate = certificate(
        cert=leaf(days=-3),
        trust=TrustResult(trusted=False, hostname_match=True, reason="expired"),
    )
    found = finding_ids(scan)
    assert "CERT_EXPIRED" in found and "CERT_EXPIRING_SOON" not in found


def test_pq_not_ready_when_no_hybrid_group_accepted() -> None:
    scan = modern_scan()
    assert scan.pq_groups is not None
    scan.pq_groups = [g.model_copy(update={"status": "not_supported"}) for g in scan.pq_groups]
    assert pq_status(scan)[0] is False
    assert evaluate(scan) == []


def test_pq_not_ready_without_tls13() -> None:
    scan = modern_scan()
    scan.protocols = protocols(P.TLS12)
    assert pq_status(scan)[0] is False


def test_pq_unknown_when_probe_inconclusive_or_skipped() -> None:
    scan = modern_scan()
    assert scan.pq_groups is not None
    scan.pq_groups = [
        g.model_copy(update={"status": "inconclusive"}) if g.status == "supported" else g
        for g in scan.pq_groups
    ]
    assert pq_status(scan)[0] is None
    scan.pq_groups = None
    assert pq_status(scan)[0] is None


def test_short_hsts_flagged() -> None:
    hsts = HstsInfo(present=True, max_age=600)
    scan = modern_scan()
    assert scan.server_config is not None and scan.server_config.http is not None
    scan.server_config.http.hsts = hsts
    assert "HSTS_SHORT" in finding_ids(scan)


# --- scoring (Table 3.6 worked examples, caps, completeness, properties) -------

def test_worked_example_default_server_scores_73_grade_c() -> None:
    scan = modern_scan()
    scan.protocols = protocols(P.TLS10, P.TLS11, P.TLS12, P.TLS13)
    scan.ciphers = CipherResult(per_protocol=[
        per_protocol(P.TLS12, [0xC02F, 0xC013, 0x002F, 0x000A], server_order=True),
        per_protocol(P.TLS13, [0x1301]),
    ])
    findings = evaluate(scan)
    assert {f.id for f in findings} == {
        "PROTO_LEGACY_TLS",
        "CIPHER_64BIT_BLOCK",
        "CIPHER_NO_FORWARD_SECRECY",
        "CIPHER_CBC",
    }
    bd = score(findings)
    assert bd.total_deductions == 27  # 8 + 8 + 8 + 3
    assert bd.score == 73 and bd.grade == "C"


def test_worked_example_ssl3_obsolete_cap_at_59_grade_f() -> None:
    f = make_finding("PROTO_SSL3_ENABLED", {})
    assert f.base_points == 7 and f.severity == Severity.HIGH and f.deduct == 20 and f.cap == 59
    bd = score([f])
    assert bd.score == 59 and bd.grade == "F" and bd.cap_reason == f.title


def test_worked_example_heartbleed_floor_critical_59_grade_f() -> None:
    f = make_finding("VULN_HEARTBLEED", {"evidence": "OpenSSL 1.0.1f vulnerable"})
    assert f.factors == Factors(S=0, E=3, I=3, X=2)
    assert f.base_points == 8
    assert f.severity == Severity.CRITICAL and f.deduct == 40 and f.cap == 59
    bd = score([f])
    assert bd.score == 59 and bd.grade == "F"


def test_incomplete_evidence_produces_no_numeric_grade() -> None:
    scan = modern_scan()
    scan.errors = ["HTTP headers: timeout"]
    assert evidence_complete(scan) is False
    bd = score([], complete=evidence_complete(scan))
    assert bd.complete is False and bd.score is None and bd.grade == "Incomplete"

    scan_none = modern_scan()
    scan_none.protocols = None
    assert evidence_complete(scan_none) is False


def test_grade_boundaries() -> None:
    expected = ["A", "A", "B", "B", "C", "C", "D", "D", "F", "F"]
    assert [grade_for(s) for s in (100, 90, 89, 80, 79, 70, 69, 60, 59, 0)] == expected


def test_technical_text_filled_from_evidence() -> None:
    f = make_finding("DH_WEAK", {"bits": 1024})
    assert f.technical == "DHE prime size is 1024 bits (minimum 2048 bits required)."


def test_score_monotonicity_and_determinism() -> None:
    all_findings = [make_finding(rid, {"evidence": "x", "bits": 1024}) for rid in sorted(catalog())]
    # Adding a finding never raises score; removing never lowers score
    for idx in range(len(all_findings)):
        subset = all_findings[:idx]
        added = all_findings[: idx + 1]
        s_sub = score(subset).score
        s_add = score(added).score
        assert s_sub is not None and s_add is not None
        assert s_add <= s_sub

    # Single-addition check across representative combinations
    pairs = [
        ("CIPHER_CBC", "HSTS_SHORT"),
        ("PROTO_LEGACY_TLS", "DH_WEAK"),
        ("PROTO_SSL3_ENABLED", "CIPHER_RC4"),
        ("VULN_CRIME", "VULN_HEARTBLEED"),
    ]
    for a_id, b_id in pairs:
        fa = make_finding(a_id, {"evidence": "e", "bits": 1024})
        fb = make_finding(b_id, {"evidence": "e", "bits": 1024})
        sa = score([fa]).score
        sb = score([fb]).score
        sab = score([fa, fb]).score
        assert sa is not None and sb is not None and sab is not None
        assert sab <= sa and sab <= sb

    # Deterministic priority order
    reversed_order = list(reversed(all_findings))
    p1 = prioritise(all_findings)
    p2 = prioritise(reversed_order)
    assert [f.id for f in p1] == [f.id for f in p2]
    assert [f.priority_rank for f in p1] == list(range(1, len(all_findings) + 1))


def test_sensitivity_analysis_baseline_and_tau() -> None:
    s_clean = modern_scan()
    s_default = modern_scan()
    s_default.protocols = protocols(P.TLS10, P.TLS11, P.TLS12, P.TLS13)
    s_default.ciphers = CipherResult(per_protocol=[
        per_protocol(P.TLS12, [0xC02F, 0xC013, 0x002F, 0x000A], server_order=True),
    ])
    s_heartbleed = modern_scan()
    s_heartbleed.vulns = [VulnResult(id="heartbleed", status="vulnerable", evidence="vulnerable")]

    rows = sensitivity_analysis({"S01": s_clean, "S19": s_default, "S18": s_heartbleed})
    assert len(rows) == 20
    for row in rows:
        assert -1.0 <= row.tau_b <= 1.0
        if row.weight == 1.0:
            assert row.class_changes == 0 and row.grade_changes == 0
            assert row.tau_b == pytest.approx(1.0)
    assert kendall_tau_b([1, 2, 3], [1, 2, 3]) == pytest.approx(1.0)
    assert kendall_tau_b([1, 2, 3], [3, 2, 1]) == pytest.approx(-1.0)
