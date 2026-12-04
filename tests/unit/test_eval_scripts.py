from pathlib import Path

import pytest

from cipheraudit.models.findings import Authorization
from cipheraudit.models.results import ProtocolVersion as P
from cipheraudit.orchestrator import build_report
from eval.detect import evaluate_detection, wilson_ci
from eval.remediate import evaluate_config_remediation

from .factories import modern_scan, protocols

LAB_DIR = Path(__file__).parents[2] / "lab"


def test_wilson_ci_bounds() -> None:
    lo, hi = wilson_ci(19, 20)
    assert 0.75 < lo < 0.95 < hi <= 1.0
    assert wilson_ci(0, 0) == (0.0, 0.0)


def test_evaluate_detection_metrics() -> None:
    auth = Authorization(method="flag", operator="tester", confirmed_at="2026-11-16T00:00:00+00:00")

    s01 = modern_scan()
    assert s01.pq_groups is not None
    s01.pq_groups = [g.model_copy(update={"status": "not_supported"}) for g in s01.pq_groups]
    r01 = build_report(s01, auth)

    s02 = modern_scan()
    s02.protocols = protocols(P.TLS13)
    assert s02.pq_groups is not None
    s02.pq_groups = [g.model_copy(update={"status": "not_supported"}) for g in s02.pq_groups]
    r02 = build_report(s02, auth)

    s16 = modern_scan()
    r16 = build_report(s16, auth)

    metrics = evaluate_detection({"S01": r01, "S02": r02, "S16": r16}, LAB_DIR / "manifests")
    assert metrics.per_scenario_exact_match == {"S01": True, "S02": True, "S16": True}
    assert metrics.exact_match_rate == pytest.approx(1.0)
    assert metrics.fp == 0 and metrics.fn == 0 and metrics.inconclusive_count == 0


def test_evaluate_config_remediation_full_fix_no_regressions() -> None:
    metrics = evaluate_config_remediation(LAB_DIR / "scenarios", LAB_DIR / "manifests")
    assert metrics.total_scenarios == 11
    assert metrics.config_valid_rate == pytest.approx(1.0)
    assert metrics.snippet_fix_rate == pytest.approx(1.0)
    assert metrics.regression_rate == pytest.approx(0.0)
    assert metrics.verify_agreement_rate == pytest.approx(1.0)
