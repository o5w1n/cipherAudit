from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from cipheraudit.cli import EXIT_OK, EXIT_REFUSED, app
from cipheraudit.evaluation.rules import evaluate, pq_readiness
from cipheraudit.evidence.config_parser import ConfigRejected, parse_config_file
from cipheraudit.remediation.diff import apply_remediation_to_config, suggest_config_diff

LAB_DIR = Path(__file__).parents[2] / "lab"
SCENARIOS_DIR = LAB_DIR / "scenarios"
MANIFESTS_DIR = LAB_DIR / "manifests"

CONFIG_PARITY_SCENARIOS = [
    ("S01", "nginx.conf", True),
    ("S02", "nginx.conf", True),
    ("S03", "nginx.conf", True),
    ("S04", "httpd.conf", False),
    ("S05", "nginx.conf", True),
    ("S06", "httpd.conf", True),
    ("S07", "nginx.conf", True),
    ("S08", "nginx.conf", True),
    ("S15a", "httpd.conf", True),
    ("S15b", "httpd.conf", True),
    ("S16", "nginx.conf", True),
    ("S17", "httpd.conf", True),
    ("S19", "httpd.conf", False),
    ("S20", "nginx.conf", False),
]


def test_t3_refuses_private_key_block(tmp_path: Path) -> None:
    cfg = tmp_path / "nginx.conf"
    cfg.write_text(
        "http { server { ssl_protocols TLSv1.2 TLSv1.3; }\n# -----BEGIN PRIVATE KEY-----\n}",
        encoding="utf-8",
    )
    with pytest.raises(ConfigRejected, match="private key"):
        parse_config_file(cfg)
    res = CliRunner().invoke(app, ["scan", "--config", str(cfg)])
    assert res.exit_code == EXIT_REFUSED


def test_t3_refuses_include_traversal_and_absolute_paths(tmp_path: Path) -> None:
    outside = tmp_path / "outside.conf"
    outside.write_text("ssl_protocols TLSv1.2;\n", encoding="utf-8")
    bundle = tmp_path / "bundle"
    bundle.mkdir()

    rel_escape = bundle / "nginx.conf"
    rel_escape.write_text("http { include ../outside.conf; }\n", encoding="utf-8")
    with pytest.raises(ConfigRejected, match="escapes bundle"):
        parse_config_file(rel_escape)
    assert CliRunner().invoke(app, ["scan", "--config", str(rel_escape)]).exit_code == EXIT_REFUSED

    abs_escape = bundle / "httpd.conf"
    abs_escape.write_text("<VirtualHost *:443>\nInclude /etc/passwd\n</VirtualHost>\n", encoding="utf-8")
    with pytest.raises(ConfigRejected, match="outside bundle"):
        parse_config_file(abs_escape)


def test_t3_allows_in_bundle_include(tmp_path: Path) -> None:
    sub = tmp_path / "conf.d"
    sub.mkdir()
    (sub / "tls.conf").write_text(
        "ssl_protocols TLSv1.2 TLSv1.3;\n"
        "ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256;\n"
        "add_header Strict-Transport-Security \"max-age=63072000\" always;\n",
        encoding="utf-8",
    )
    main = tmp_path / "nginx.conf"
    main.write_text("http { server { include conf.d/tls.conf; } }\n", encoding="utf-8")
    scan, _, server_type = parse_config_file(main)
    assert server_type == "nginx"
    assert evaluate(scan) == []


def test_t3_refuses_oversized_and_deeply_nested_config(tmp_path: Path) -> None:
    big = tmp_path / "big.conf"
    big.write_text("ssl_protocols TLSv1.3;\n" + ("#" * (600 * 1024)), encoding="utf-8")
    with pytest.raises(ConfigRejected, match="byte limit"):
        parse_config_file(big)

    deep = tmp_path / "deep.conf"
    deep.write_text(("http { " * 20) + "ssl_protocols TLSv1.3;" + (" }" * 20), encoding="utf-8")
    with pytest.raises(ConfigRejected, match="Block nesting"):
        parse_config_file(deep)


@pytest.mark.parametrize(("scenario", "filename", "check_pq"), CONFIG_PARITY_SCENARIOS)
def test_lab_configs_match_manifest_findings(scenario: str, filename: str, check_pq: bool) -> None:
    manifest = yaml.safe_load((MANIFESTS_DIR / f"{scenario}.yaml").read_text(encoding="utf-8"))
    cfg_path = SCENARIOS_DIR / scenario / filename
    scan, _, _ = parse_config_file(cfg_path)
    assert scan.source == "config"
    findings = evaluate(scan)
    assert all(f.source == "config" for f in findings)
    assert {f.id for f in findings} == set(manifest["expected_findings"])
    if check_pq:
        assert pq_readiness(scan).ready == manifest["pq_ready"]


def test_user_study_scenarios_a_and_b_matched_profiles() -> None:
    expected_a = {"DH_WEAK", "PROTO_LEGACY_TLS", "CIPHER_64BIT_BLOCK", "CIPHER_CBC"}
    expected_b = {"CIPHER_RC4", "CIPHER_NO_FORWARD_SECRECY", "HSTS_MISSING", "CIPHER_NO_SERVER_ORDER"}
    expected_severities = ["high", "medium", "medium", "low"]

    for cfg_name in ("nginx.conf", "httpd.conf"):
        scan_a, _, _ = parse_config_file(SCENARIOS_DIR / "study_A" / cfg_name)
        findings_a = evaluate(scan_a)
        assert {f.id for f in findings_a} == expected_a
        assert [f.severity.value for f in findings_a] == expected_severities

        scan_b, _, _ = parse_config_file(SCENARIOS_DIR / "study_B" / cfg_name)
        findings_b = evaluate(scan_b)
        assert {f.id for f in findings_b} == expected_b
        assert [f.severity.value for f in findings_b] == expected_severities


def test_config_diff_and_cli_scan_never_edits_source(tmp_path: Path) -> None:
    src = (SCENARIOS_DIR / "S20" / "nginx.conf").read_text(encoding="utf-8")
    cfg = tmp_path / "nginx.conf"
    cfg.write_text(src, encoding="utf-8")

    scan, text, server_type = parse_config_file(cfg)
    findings = evaluate(scan)
    diff = suggest_config_diff(text, server_type, findings, filename="nginx.conf")
    assert "--- a/nginx.conf" in diff and "+++ b/nginx.conf" in diff
    assert "+        ssl_protocols TLSv1.2 TLSv1.3;" in diff

    fixed = apply_remediation_to_config(text, server_type, findings)
    fixed_path = tmp_path / "fixed.conf"
    fixed_path.write_text(fixed, encoding="utf-8")
    fixed_scan, _, _ = parse_config_file(fixed_path)
    assert evaluate(fixed_scan) == []

    res = CliRunner().invoke(app, ["scan", "--config", str(cfg)])
    assert res.exit_code == EXIT_OK
    assert "[configured]" in res.output
    assert "Suggested configuration diff" in res.output
    assert cfg.read_text(encoding="utf-8") == src
