import os
import socket
import subprocess
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from cipheraudit.cli import EXIT_ERROR, EXIT_OK, EXIT_REFUSED, EXIT_UNAUTHORIZED, app
from cipheraudit.config import ScanOptions
from cipheraudit.evidence.ratelimit import RateLimiter
from cipheraudit.evidence.target_guard import PinnedTarget
from cipheraudit.models.findings import Report
from cipheraudit.models.results import ProtocolVersion as P
from cipheraudit.report.security import is_owner_only, restrict_windows_acl, verify_content_sha256, write_owner_only

from .factories import modern_scan, protocols


def public_resolver(host: str, port: int, **_: Any) -> list[tuple[Any, ...]]:
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.10", port))]


def test_refusing_permission_exits_2_without_scanning(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "cipheraudit.cli.resolve_target",
        lambda h, p, a: PinnedTarget(host=h, port=p, ip="192.0.2.10", private=False),
    )
    result = CliRunner().invoke(app, ["scan", "example.com"], input="n\n")
    assert result.exit_code == EXIT_UNAUTHORIZED
    assert "Scanning" not in result.output


def test_private_target_refused_before_permission_prompt() -> None:
    result = CliRunner().invoke(app, ["scan", "127.0.0.1:8443", "--i-have-permission"])
    assert result.exit_code == EXIT_REFUSED
    assert "Scanning" not in result.output


def test_target_list_rejected() -> None:
    result = CliRunner().invoke(app, ["scan", "a.example,b.example", "--i-have-permission"])
    assert result.exit_code == 1
    assert "Scanning" not in result.output


def test_sni_never_an_ip_literal() -> None:
    assert ScanOptions(host="192.0.2.1").server_name is None
    assert ScanOptions(host="::1").server_name is None
    assert ScanOptions(host="example.com").server_name == "example.com"
    assert ScanOptions(host="192.0.2.1", sni="example.com").server_name == "example.com"


def test_rate_limiter_rejects_nonpositive_rate() -> None:
    with pytest.raises(ValueError):
        RateLimiter(0)


def test_scan_redact_checksum_and_html_order(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    scan = modern_scan()
    scan.protocols = protocols(P.TLS10, P.TLS12, P.TLS13)
    monkeypatch.setattr(
        "cipheraudit.cli.resolve_target",
        lambda h, p, a: PinnedTarget(host=h, port=p, ip="192.0.2.1", private=False),
    )
    monkeypatch.setattr("cipheraudit.cli.run_scan", lambda opts, target: scan)

    json_file = tmp_path / "report.json"
    html_file = tmp_path / "report.html"
    result = CliRunner().invoke(
        app,
        ["scan", "example.com", "--i-have-permission", "--redact", "--json", str(json_file), "--html", str(html_file)],
    )
    assert result.exit_code == EXIT_OK

    json_text = json_file.read_text(encoding="utf-8")
    html_text = html_file.read_text(encoding="utf-8")
    assert "example.com" not in json_text and "192.0.2.1" not in json_text
    assert "example.com" not in html_text and "192.0.2.1" not in html_text
    assert "[REDACTED-HOST]" in json_text and "[REDACTED-IP]" in json_text

    loaded = Report.model_validate_json(json_text)
    assert loaded.redacted is True
    assert verify_content_sha256(loaded) is True
    tampered = loaded.model_copy(update={"score": 100})
    assert verify_content_sha256(tampered) is False

    # Thesis §3.4.6 section ordering in HTML report
    headings = [
        "TLS security report",
        "Top priority issues",
        "Post-quantum key exchange readiness",
        "All findings",
        "Raw evidence",
        "Pinned standards baseline",
    ]
    positions = [html_text.index(h) for h in headings]
    assert positions == sorted(positions)


def test_owner_only_permissions_helpers(tmp_path: Path) -> None:
    sample = tmp_path / "out.json"
    calls: list[list[str]] = []

    def fake_run(cmd: list[str], **_: Any) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout=f"{sample} KIARA\\user:(R,W)\n", stderr="")

    assert restrict_windows_acl(sample, runner=fake_run) is True
    assert "/inheritance:r" in calls[0] and "/grant:r" in calls[0]

    if os.name == "nt":
        assert is_owner_only(sample, runner=fake_run) is True

        def bad_acl(cmd: list[str], **_: Any) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(cmd, 0, stdout=f"{sample} BUILTIN\\Users:(I)(M)\n", stderr="")

        assert is_owner_only(sample, runner=bad_acl) is False
    else:
        write_owner_only(sample, "{}")
        assert is_owner_only(sample) is True


def test_cli_verify_outcomes(monkeypatch: pytest.MonkeyPatch) -> None:
    unknown = CliRunner().invoke(app, ["verify", "NO_SUCH_RULE", "example.com", "--i-have-permission"])
    assert unknown.exit_code == EXIT_ERROR
    assert "Unknown rule ID" in unknown.output

    monkeypatch.setattr(
        "cipheraudit.cli.resolve_target",
        lambda h, p, a: PinnedTarget(host=h, port=p, ip="192.0.2.1", private=False),
    )

    # Resolved
    monkeypatch.setattr("cipheraudit.cli.run_scan", lambda opts, target: modern_scan())
    resolved = CliRunner().invoke(app, ["verify", "PROTO_LEGACY_TLS", "example.com", "--i-have-permission"])
    assert resolved.exit_code == EXIT_OK
    assert "RESOLVED" in resolved.output

    # Still present
    legacy_scan = modern_scan()
    legacy_scan.protocols = protocols(P.TLS10, P.TLS12, P.TLS13)
    monkeypatch.setattr("cipheraudit.cli.run_scan", lambda opts, target: legacy_scan)
    still = CliRunner().invoke(app, ["verify", "PROTO_LEGACY_TLS", "example.com", "--i-have-permission"])
    assert still.exit_code == EXIT_ERROR
    assert "STILL PRESENT" in still.output

    # Inconclusive
    inc_scan = modern_scan()
    inc_scan.protocols = None
    monkeypatch.setattr("cipheraudit.cli.run_scan", lambda opts, target: inc_scan)
    inc = CliRunner().invoke(app, ["verify", "PROTO_LEGACY_TLS", "example.com", "--i-have-permission"])
    assert inc.exit_code == EXIT_ERROR
    assert "INCONCLUSIVE" in inc.output
