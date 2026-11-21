"""Collects evidence into a ScanResult (facts), then evaluates it into a Report (judgments)."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from cipheraudit import __version__
from cipheraudit.config import ScanOptions
from cipheraudit.evaluation.rules import evaluate, pq_readiness, rule_pack_version
from cipheraudit.evaluation.scoring import DISCLAIMER, evidence_complete, score
from cipheraudit.evidence import config_parser, pq_probe, sslyze_adapter
from cipheraudit.evidence.ratelimit import RateLimiter
from cipheraudit.evidence.target_guard import PinnedTarget
from cipheraudit.models.findings import Authorization, Report
from cipheraudit.models.results import ProtocolVersion, ScanResult
from cipheraudit.remediation.diff import suggest_config_diff
from cipheraudit.report.security import compute_content_sha256, redact_report


def run_scan(options: ScanOptions, target: PinnedTarget) -> ScanResult:
    limiter = RateLimiter(options.rate)
    scan = sslyze_adapter.scan(target, options.server_name, options.timeout, limiter, options.ca_bundle)
    if scan.protocols is not None and scan.protocols.supported.get(ProtocolVersion.TLS13) is not False:
        scan.pq_groups = pq_probe.probe_groups(target, options.server_name, options.timeout, limiter)
    scan.finished_at = datetime.now(UTC)
    return scan


def run_config_scan(
    config_path: Path,
    server: Literal["nginx", "apache"] | None = None,
) -> tuple[ScanResult, str, Literal["nginx", "apache"]]:
    return config_parser.parse_config_file(config_path, server=server)


def build_report(
    scan: ScanResult,
    authorization: Authorization,
    *,
    redact: bool = False,
    config_text: str | None = None,
    server_type: Literal["nginx", "apache"] | None = None,
    config_name: str = "config",
) -> Report:
    findings = evaluate(scan)
    complete = evidence_complete(scan)
    breakdown = score(findings, complete=complete)
    readiness = pq_readiness(scan)
    diff: str | None = None
    if config_text is not None and server_type is not None and findings:
        diff = suggest_config_diff(config_text, server_type, findings, filename=config_name) or None
    report = Report(
        tool_version=__version__,
        engine_version=scan.engine.version,
        rule_pack_version=rule_pack_version(),
        disclaimer=DISCLAIMER,
        authorization=authorization,
        scan=scan,
        findings=findings,
        score=breakdown.score,
        grade=breakdown.grade,
        scoring=breakdown,
        pq_readiness=readiness,
        pq_ready=readiness.ready,
        pq_explanation=readiness.summary,
        suggested_diff=diff,
    )
    report = report.model_copy(update={"content_sha256": compute_content_sha256(report)})
    if redact:
        report = redact_report(report)
    return report
