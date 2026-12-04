"""Scoring, prioritisation, and sensitivity analysis (Thesis §3.4.4, §3.5.2).

score = 100 - sum(deductions), floored at 0, then capped at the lowest cap among all findings.
Grades: A >= 90, B >= 80, C >= 70, D >= 60, F < 60 (or Incomplete when evidence is missing).
"""

from __future__ import annotations

import math
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass

from pydantic import BaseModel

from cipheraudit.models.findings import Factors, Finding, ScoreBreakdown, Severity
from cipheraudit.models.results import ScanResult

GRADE_THRESHOLDS: list[tuple[int, str]] = [(90, "A"), (80, "B"), (70, "C"), (60, "D")]

DISCLAIMER = (
    "This score is an experimental configuration severity measure, not an organisational risk rating. "
    "Real risk depends on asset value, data sensitivity, threats, and compensating controls."
)

METHOD = (
    "Each finding receives four ordinal factors (S standards status, E ease of exploit, I impact, X exposure) "
    "summed to base points B = S + E + I + X (0-11). Severity classes: Critical (9-11 or E=3 & I=3, -40), "
    "High (7-8, -20), Medium (5-6, -8), Low (1-4, -3), Info (0, 0). Score = max(0, 100 - sum(deductions)), "
    "capped at 59 (F) for Critical findings or SSL 2.0/3.0, and at 89 (B) for other S=3 violations. "
    "Grades: A 90+, B 80+, C 70+, D 60+, F below 60."
)


class Weights(BaseModel):
    S: float = 1.0
    E: float = 1.0
    I: float = 1.0  # noqa: E741 - Impact factor in S/E/I/X severity model
    X: float = 1.0


DEFAULT_WEIGHTS = Weights()


@dataclass(frozen=True)
class SensitivityRow:
    factor: str
    weight: float
    class_changes: int
    grade_changes: int
    tau_b: float


def compute_base_points(factors: Factors, weights: Weights = DEFAULT_WEIGHTS) -> int:
    total_weight = weights.S + weights.E + weights.I + weights.X
    if total_weight <= 0:
        raise ValueError("Sum of factor weights must be positive.")
    weighted = (
        weights.S * factors.S
        + weights.E * factors.E
        + weights.I * factors.I
        + weights.X * factors.X
    )
    rescaled = round(weighted * 4.0 / total_weight)
    return max(0, min(11, rescaled))


def classify(factors: Factors, base_points: int) -> tuple[Severity, int]:
    if (factors.E == 3 and factors.I == 3) or base_points >= 9:
        return Severity.CRITICAL, 40
    if base_points >= 7:
        return Severity.HIGH, 20
    if base_points >= 5:
        return Severity.MEDIUM, 8
    if base_points >= 1:
        return Severity.LOW, 3
    return Severity.INFO, 0


def cap_for(factors: Factors, severity: Severity, obsolete_ssl: bool) -> int | None:
    if severity == Severity.CRITICAL or obsolete_ssl:
        return 59
    if factors.S == 3:
        return 89
    return None


def grade_for(score_value: int) -> str:
    return next((grade for threshold, grade in GRADE_THRESHOLDS if score_value >= threshold), "F")


def prioritise(findings: list[Finding]) -> list[Finding]:
    ordered = sorted(findings, key=lambda f: (f.severity.rank, -f.base_points, f.effort, f.id))
    return [f.model_copy(update={"priority_rank": idx}) for idx, f in enumerate(ordered, start=1)]


def evidence_complete(scan: ScanResult) -> bool:
    if scan.source == "config":
        return scan.protocols is not None and scan.ciphers is not None
    return (
        scan.protocols is not None
        and all(v is not None for v in scan.protocols.supported.values())
        and scan.ciphers is not None
        and scan.certificate is not None
        and bool(scan.certificate.chains)
        and scan.server_config is not None
        and not scan.errors
    )


def score(findings: list[Finding], *, complete: bool = True) -> ScoreBreakdown:
    total = sum(f.deduct for f in findings)
    capped = [(f.cap, f.title) for f in findings if f.cap is not None]
    cap, reason = min(capped, key=lambda item: item[0]) if capped else (None, None)
    if not complete:
        return ScoreBreakdown(
            complete=False, total_deductions=total, cap=cap, cap_reason=reason, score=None, grade="Incomplete"
        )
    raw = max(0, 100 - total)
    if cap is None or cap >= raw:
        return ScoreBreakdown(
            complete=True, total_deductions=total, cap=None, cap_reason=None, score=raw, grade=grade_for(raw)
        )
    return ScoreBreakdown(
        complete=True, total_deductions=total, cap=cap, cap_reason=reason, score=cap, grade=grade_for(cap)
    )


def kendall_tau_b(x: Sequence[float], y: Sequence[float]) -> float:
    n = len(x)
    if n != len(y):
        raise ValueError("Sequences must have equal length.")
    if n < 2:
        return 1.0
    concordant = 0
    discordant = 0
    for i in range(n):
        for j in range(i + 1, n):
            dx = x[i] - x[j]
            dy = y[i] - y[j]
            if dx == 0 or dy == 0:
                continue
            if (dx > 0 and dy > 0) or (dx < 0 and dy < 0):
                concordant += 1
            else:
                discordant += 1
    n0 = n * (n - 1) / 2.0
    n1 = sum(c * (c - 1) / 2.0 for c in Counter(x).values())
    n2 = sum(c * (c - 1) / 2.0 for c in Counter(y).values())
    denom_sq = (n0 - n1) * (n0 - n2)
    if denom_sq <= 0:
        return 1.0 if list(x) == list(y) else 0.0
    return (concordant - discordant) / math.sqrt(denom_sq)


def sensitivity_analysis(
    scans: Mapping[str, ScanResult],
    evaluator: Callable[[ScanResult, Weights], list[Finding]] | None = None,
) -> list[SensitivityRow]:
    if evaluator is None:
        from cipheraudit.evaluation.rules import evaluate

        def _default_eval(scan: ScanResult, weights: Weights) -> list[Finding]:
            return evaluate(scan, weights=weights)

        evaluator = _default_eval

    names = sorted(scans.keys())
    base_findings = {name: evaluator(scans[name], DEFAULT_WEIGHTS) for name in names}
    base_scores: dict[str, int] = {}
    base_grades: dict[str, str] = {}
    base_classes: dict[tuple[str, str], Severity] = {}
    for name in names:
        bd = score(base_findings[name], complete=True)
        assert bd.score is not None
        base_scores[name] = bd.score
        base_grades[name] = bd.grade
        for f in base_findings[name]:
            base_classes[(name, f.id)] = f.severity

    rows: list[SensitivityRow] = []
    baseline_vec = [float(base_scores[name]) for name in names]
    for factor in ("S", "E", "I", "X"):
        for weight in (0.5, 0.75, 1.0, 1.25, 1.5):
            w = Weights(**{factor: weight})
            class_changes = 0
            grade_changes = 0
            perturbed_vec: list[float] = []
            for name in names:
                findings = evaluator(scans[name], w)
                bd = score(findings, complete=True)
                assert bd.score is not None
                perturbed_vec.append(float(bd.score))
                if bd.grade != base_grades[name]:
                    grade_changes += 1
                for f in findings:
                    if f.severity != base_classes[(name, f.id)]:
                        class_changes += 1
            tau = kendall_tau_b(baseline_vec, perturbed_vec)
            rows.append(SensitivityRow(
                factor=factor, weight=weight, class_changes=class_changes, grade_changes=grade_changes, tau_b=tau
            ))
    return rows
