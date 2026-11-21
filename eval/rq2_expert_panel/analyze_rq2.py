"""RQ2 Expert Panel statistical analysis and validation CLI (Thesis §3.5.2).

Usage:
    python -m eval.rq2_expert_panel.analyze_rq2 <responses.json> [--format json|markdown]
    python -m eval.rq2_expert_panel.analyze_rq2 --demo [--format json|markdown]
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Literal, TypeGuard

import yaml

from cipheraudit.evaluation.rules import catalog, make_finding, rule_pack_version
from cipheraudit.evaluation.scoring import kendall_tau_b, prioritise, score

SCORED_SCENARIOS: tuple[str, ...] = (
    "S03",
    "S04",
    "S05",
    "S06",
    "S07",
    "S08",
    "S09",
    "S10",
    "S11",
    "S12",
    "S13",
    "S14",
    "S15a",
    "S15b",
    "S17",
    "S18",
    "S19",
    "S20",
)

MULTI_FINDING_SCENARIOS: tuple[str, ...] = (
    "S03",
    "S04",
    "S05",
    "S06",
    "S08",
    "S18",
    "S19",
    "S20",
)

SEVERITY_TO_INT: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}
INT_TO_SEVERITY: dict[int, str] = {
    0: "Info",
    1: "Low",
    2: "Medium",
    3: "High",
    4: "Critical",
}
SEVERITY_CATEGORIES: tuple[int, ...] = (0, 1, 2, 3, 4)

GRADE_TO_INT: dict[str, int] = {"F": 0, "D": 1, "C": 2, "B": 3, "A": 4}
INT_TO_GRADE: dict[int, str] = {0: "F", 1: "D", 2: "C", 3: "B", 4: "A"}
GRADE_CATEGORIES: tuple[int, ...] = (0, 1, 2, 3, 4)

DEFAULT_MANIFESTS_DIR: Path = Path(__file__).resolve().parents[2] / "lab" / "manifests"


class RQ2ValidationError(ValueError):
    """Raised when an RQ2 response payload is incomplete, unfilled, or malformed."""


@dataclass(frozen=True)
class StandardCitation:
    std: str
    section: str


@dataclass(frozen=True)
class MappingDisagreement:
    rule_id: str
    status: Literal["same_pub_defensible", "alt_pub_defensible", "mismatch"]
    primary_ref_exact: bool
    any_ref_exact: bool
    same_publication_any_ref: bool
    cipheraudit_refs: list[StandardCitation]
    consensus_primary: StandardCitation
    defensible_alternatives: list[StandardCitation]


@dataclass(frozen=True)
class StandardsMappingSummary:
    total_rules: int
    primary_ref_exact_matches: int
    primary_ref_exact_rate: float
    any_ref_exact_matches: int
    any_ref_exact_rate: float
    primary_ref_same_pub_defensible_matches: int
    primary_ref_same_pub_defensible_rate: float
    any_ref_same_pub_defensible_matches: int
    any_ref_same_pub_defensible_rate: float
    any_ref_alt_pub_defensible_matches: int
    any_ref_exact_or_same_pub_defensible_rate: float
    mismatch_count: int
    mismatch_rules: list[str]
    primary_non_exact_rules: list[str]
    dissenting_rules: list[MappingDisagreement]


@dataclass(frozen=True)
class InterRaterAgreement:
    active_experts: list[str]
    num_experts: int
    part_a_severity_krippendorff_alpha: float
    part_b_grade_krippendorff_alpha: float
    part_b_rank_kendall_w: float


@dataclass(frozen=True)
class SeverityDisagreement:
    rule_id: str
    cipheraudit_severity: str
    consensus_severity: str
    level_diff: int


@dataclass(frozen=True)
class SeverityAgreementSummary:
    total_rules: int
    exact_matches: int
    exact_rate: float
    within_one_class_matches: int
    within_one_class_rate: float
    weighted_kappa_linear: float
    weighted_kappa_quadratic: float
    disagreements: list[SeverityDisagreement]


@dataclass(frozen=True)
class GradeDisagreement:
    scenario_id: str
    cipheraudit_score: int
    cipheraudit_grade: str
    consensus_grade: str
    grade_diff: int


@dataclass(frozen=True)
class GradeAgreementSummary:
    total_scenarios: int
    exact_matches: int
    exact_rate: float
    within_one_grade_matches: int
    within_one_grade_rate: float
    weighted_kappa_linear: float
    weighted_kappa_quadratic: float
    disagreements: list[GradeDisagreement]


@dataclass(frozen=True)
class ScenarioRankComparison:
    scenario_id: str
    cipheraudit_score: int
    cipheraudit_grade: str
    consensus_grade: str
    cipheraudit_rank: float
    consensus_rank: float
    rank_diff: float


@dataclass(frozen=True)
class ScenarioRankingSummary:
    total_scenarios: int
    kendall_tau_b: float
    per_scenario: list[ScenarioRankComparison]


@dataclass(frozen=True)
class PriorityComparison:
    scenario_id: str
    num_findings: int
    cipheraudit_order: list[str]
    consensus_order: list[str]
    exact_match: bool
    kendall_tau_b: float


@dataclass(frozen=True)
class WithinScenarioPrioritySummary:
    total_scenarios: int
    exact_order_matches: int
    exact_order_rate: float
    mean_kendall_tau_b: float
    per_scenario: list[PriorityComparison]


@dataclass(frozen=True)
class RQ2Report:
    rule_pack_version: str
    is_synthetic_demo: bool
    scored_scenarios: list[str]
    multi_finding_scenarios: list[str]
    inter_rater: InterRaterAgreement
    standards_mapping: StandardsMappingSummary
    severity_agreement: SeverityAgreementSummary
    grade_agreement: GradeAgreementSummary
    scenario_ranking: ScenarioRankingSummary
    within_scenario_priority: WithinScenarioPrioritySummary


def _midranks(values: Sequence[float]) -> tuple[list[float], float]:
    """Convert raw numeric values/ranks to 1-based midranks and return (ranks, tie_sum)."""
    n = len(values)
    indexed = sorted(enumerate(values), key=lambda item: item[1])
    ranks = [0.0] * n
    tie_sum = 0.0
    i = 0
    while i < n:
        j = i + 1
        while j < n and indexed[j][1] == indexed[i][1]:
            j += 1
        t = j - i
        avg_rank = (i + 1 + j) / 2.0
        for pos in range(i, j):
            ranks[indexed[pos][0]] = avg_rank
        if t > 1:
            tie_sum += float(t**3 - t)
        i = j
    return ranks, tie_sum


def krippendorff_alpha_ordinal(ratings: Sequence[Sequence[int | None]]) -> float:
    """Compute exact ordinal Krippendorff's alpha (1 - D_o / D_e) for 2+ raters.

    Args:
        ratings: Matrix shaped ``[num_raters][num_items]`` containing ordinal integer
            category codes or ``None`` for missing observations.

    Returns:
        Ordinal Krippendorff's alpha in ``[-inf, 1.0]``. Returns ``1.0`` when all
        pairable observations share a single category (zero expected disagreement).
    """
    if len(ratings) < 2:
        raise ValueError("Krippendorff's alpha requires at least 2 raters.")
    n_items = len(ratings[0])
    if n_items < 1:
        raise ValueError("Krippendorff's alpha requires at least 1 item.")
    if any(len(row) != n_items for row in ratings):
        raise ValueError("All rater sequences must have equal length.")

    pairable_units: list[list[int]] = []
    for item_idx in range(n_items):
        vals: list[int] = []
        for row in ratings:
            val = row[item_idx]
            if val is not None:
                vals.append(val)
        if len(vals) >= 2:
            pairable_units.append(vals)

    if not pairable_units:
        raise ValueError("At least one item with >= 2 non-missing ratings is required.")

    counts: Counter[int] = Counter()
    for vals in pairable_units:
        counts.update(vals)
    n_total = sum(counts.values())
    if n_total < 2:
        raise ValueError("At least 2 pairable observations are required.")

    categories = sorted(counts.keys())
    if len(categories) < 2:
        return 1.0

    # Precompute cumulative marginal counts so ordinal distance delta^2(c, k)
    # is exact even when observed categories are non-consecutive integers.
    cum_counts: list[int] = []
    running = 0
    for cat in categories:
        running += counts[cat]
        cum_counts.append(running)

    delta_sq: dict[tuple[int, int], float] = {}
    for i, c_cat in enumerate(categories):
        delta_sq[(c_cat, c_cat)] = 0.0
        prev_cum = cum_counts[i - 1] if i > 0 else 0
        for j in range(i + 1, len(categories)):
            k_cat = categories[j]
            span_sum = cum_counts[j] - prev_cum
            diff = span_sum - (counts[c_cat] + counts[k_cat]) / 2.0
            d2 = diff * diff
            delta_sq[(c_cat, k_cat)] = d2
            delta_sq[(k_cat, c_cat)] = d2

    obs_sum = 0.0
    for vals in pairable_units:
        m_u = len(vals)
        unit_sum = 0.0
        for idx_a in range(m_u):
            va = vals[idx_a]
            for idx_b in range(m_u):
                if idx_a != idx_b:
                    unit_sum += delta_sq[(va, vals[idx_b])]
        obs_sum += unit_sum / (m_u - 1)
    d_o = obs_sum / n_total

    exp_sum = 0.0
    for c_cat in categories:
        nc = counts[c_cat]
        for k_cat in categories:
            if c_cat != k_cat:
                exp_sum += nc * counts[k_cat] * delta_sq[(c_cat, k_cat)]
    d_e = exp_sum / (n_total * (n_total - 1))

    if d_e <= 0.0:
        return 1.0 if d_o == 0.0 else 0.0
    return 1.0 - (d_o / d_e)


def kendall_w(rankings: Sequence[Sequence[float]]) -> float:
    """Compute tie-corrected Kendall's coefficient of concordance W.

    Args:
        rankings: Matrix shaped ``[num_raters][num_items]`` of numeric ranks
            (1 = most severe). Raw tied competition/dense ranks are converted to
            average midranks per rater before applying the tie correction ``sum(T_j)``.
    """
    m = len(rankings)
    if m < 2:
        raise ValueError("Kendall's W requires at least 2 raters.")
    n = len(rankings[0])
    if n < 2:
        raise ValueError("Kendall's W requires at least 2 items.")
    if any(len(row) != n for row in rankings):
        raise ValueError("All rater ranking sequences must have equal length.")

    midranked: list[list[float]] = []
    tie_sums: list[float] = []
    for row in rankings:
        ranks, t_j = _midranks(row)
        midranked.append(ranks)
        tie_sums.append(t_j)

    item_rank_sums = [sum(midranked[j][i] for j in range(m)) for i in range(n)]
    mean_rank_sum = m * (n + 1) / 2.0
    s_stat = sum((r_sum - mean_rank_sum) ** 2 for r_sum in item_rank_sums)

    denom = float(m * m * (n**3 - n)) - float(m) * sum(tie_sums)
    if denom <= 0.0:
        return 1.0 if len({tuple(r) for r in midranked}) == 1 else 0.0
    return 12.0 * s_stat / denom


def weighted_cohen_kappa(
    y1: Sequence[int],
    y2: Sequence[int],
    categories: Sequence[int],
    weight_scheme: Literal["linear", "quadratic"] = "quadratic",
) -> float:
    """Compute linear or quadratic weighted Cohen's kappa over ordered categories."""
    if len(y1) != len(y2):
        raise ValueError("Rating sequences must have equal length.")
    if not y1:
        raise ValueError("Rating sequences cannot be empty.")
    if len(categories) < 2 or len(set(categories)) != len(categories):
        raise ValueError("categories must contain at least 2 distinct ordered values.")
    if weight_scheme not in ("linear", "quadratic"):
        raise ValueError(f"Unsupported weight_scheme: {weight_scheme!r}")

    idx_of = {cat: idx for idx, cat in enumerate(categories)}
    k = len(categories)
    obs = [[0] * k for _ in range(k)]
    row_sums = [0] * k
    col_sums = [0] * k

    for a, b in zip(y1, y2, strict=True):
        if a not in idx_of or b not in idx_of:
            raise ValueError(f"Observation ({a!r}, {b!r}) outside valid categories {list(categories)}.")
        ia, ib = idx_of[a], idx_of[b]
        obs[ia][ib] += 1
        row_sums[ia] += 1
        col_sums[ib] += 1

    n = len(y1)
    span = float(k - 1)
    num = 0.0
    den = 0.0
    for i in range(k):
        for j in range(k):
            if i == j:
                continue
            diff = abs(i - j) / span
            weight = diff if weight_scheme == "linear" else diff * diff
            num += weight * obs[i][j]
            den += weight * (row_sums[i] * col_sums[j] / n)

    if den <= 0.0:
        return 1.0 if list(y1) == list(y2) else 0.0
    return 1.0 - (num / den)


def _is_nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_finite_number(value: Any) -> TypeGuard[int | float]:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(float(value))


def _parse_severity(value: Any, *, allow_missing: bool, context: str) -> int | None:
    if value is None or (isinstance(value, str) and not value.strip()):
        if allow_missing:
            return None
        raise RQ2ValidationError(f"Missing severity value at {context}.")
    if not isinstance(value, str):
        raise RQ2ValidationError(f"Invalid severity {value!r} at {context}; expected Critical/High/Medium/Low/Info.")
    key = value.strip().lower()
    if key not in SEVERITY_TO_INT:
        raise RQ2ValidationError(f"Invalid severity {value!r} at {context}; expected Critical/High/Medium/Low/Info.")
    return SEVERITY_TO_INT[key]


def _parse_grade(value: Any, *, allow_missing: bool, context: str) -> int | None:
    if value is None or (isinstance(value, str) and not value.strip()):
        if allow_missing:
            return None
        raise RQ2ValidationError(f"Missing grade value at {context}.")
    if not isinstance(value, str):
        raise RQ2ValidationError(f"Invalid grade {value!r} at {context}; expected A/B/C/D/F.")
    key = value.strip().upper()
    if key not in GRADE_TO_INT:
        raise RQ2ValidationError(f"Invalid grade {value!r} at {context}; expected A/B/C/D/F.")
    return GRADE_TO_INT[key]


def _is_expert_blank(expert_data: Mapping[str, Any]) -> bool:
    part_a = expert_data.get("part_a")
    if isinstance(part_a, Mapping):
        for entry in part_a.values():
            if isinstance(entry, Mapping) and (
                _is_nonempty_str(entry.get("std"))
                or _is_nonempty_str(entry.get("section"))
                or _is_nonempty_str(entry.get("severity"))
            ):
                return False
    part_b_s = expert_data.get("part_b_scenarios")
    if isinstance(part_b_s, Mapping):
        for entry in part_b_s.values():
            if isinstance(entry, Mapping) and (
                _is_nonempty_str(entry.get("grade")) or entry.get("rank") is not None
            ):
                return False
    part_b_p = expert_data.get("part_b_priority")
    if isinstance(part_b_p, Mapping):
        for order in part_b_p.values():
            if isinstance(order, list) and len(order) > 0:
                return False
    return True


def _load_scored_manifests(manifests_dir: Path) -> dict[str, dict[str, Any]]:
    if not manifests_dir.is_dir():
        raise FileNotFoundError(f"Manifests directory does not exist: {manifests_dir}")
    manifests: dict[str, dict[str, Any]] = {}
    for sid in SCORED_SCENARIOS:
        path = manifests_dir / f"{sid}.yaml"
        if not path.is_file():
            raise FileNotFoundError(f"Missing scored scenario manifest: {path}")
        loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(loaded, dict):
            raise ValueError(f"Malformed manifest YAML in {path}")
        manifests[sid] = loaded
    return manifests


def evaluate_standards_mapping(
    consensus_part_a: Mapping[str, Mapping[str, Any]],
    rules_catalog: Mapping[str, Mapping[str, Any]] | None = None,
) -> StandardsMappingSummary:
    """Compare CipherAudit's ``rules.yaml`` refs against consensus standards mapping."""
    rules_map = catalog() if rules_catalog is None else rules_catalog
    rule_ids = sorted(rules_map.keys())
    total = len(rule_ids)
    if total == 0:
        raise ValueError("Rules catalog cannot be empty.")

    primary_exact = 0
    any_exact = 0
    primary_same_pub_def = 0
    any_same_pub_def = 0
    any_alt_pub_def = 0
    mismatch_rules: list[str] = []
    primary_non_exact_rules: list[str] = []
    dissenting: list[MappingDisagreement] = []

    for rid in rule_ids:
        if rid not in consensus_part_a:
            raise RQ2ValidationError(f"consensus.part_a is missing rule {rid!r}.")
        con_entry = consensus_part_a[rid]
        con_std = str(con_entry.get("std", "")).strip()
        con_sec = str(con_entry.get("section", "")).strip()
        if not con_std or not con_sec:
            raise RQ2ValidationError(f"consensus.part_a[{rid!r}] must specify non-empty 'std' and 'section'.")

        raw_alts = con_entry.get("defensible_alternatives", [])
        if raw_alts is None:
            raw_alts = []
        if not isinstance(raw_alts, list):
            raise RQ2ValidationError(f"consensus.part_a[{rid!r}].defensible_alternatives must be a list.")
        alts: list[tuple[str, str]] = []
        for idx, alt in enumerate(raw_alts):
            if not isinstance(alt, Mapping) or not _is_nonempty_str(alt.get("std")) or not _is_nonempty_str(
                alt.get("section")
            ):
                raise RQ2ValidationError(
                    f"consensus.part_a[{rid!r}].defensible_alternatives[{idx}] must have non-empty 'std' and 'section'."
                )
            alts.append((str(alt["std"]).strip(), str(alt["section"]).strip()))

        raw_refs = rules_map[rid]["refs"]
        ca_refs = [(str(r["std"]).strip(), str(r["section"]).strip()) for r in raw_refs]
        ca_primary = ca_refs[0]
        con_primary = (con_std, con_sec)

        is_primary_exact = ca_primary == con_primary
        is_any_exact = con_primary in ca_refs
        same_pub_any = any(std == con_std for std, _ in ca_refs)

        if is_primary_exact:
            primary_exact += 1
        else:
            primary_non_exact_rules.append(rid)
            if ca_primary[0] == con_std and ca_primary in alts:
                primary_same_pub_def += 1

        if is_any_exact:
            any_exact += 1
            continue

        if any(std == con_std and (std, sec) in alts for std, sec in ca_refs):
            status: Literal["same_pub_defensible", "alt_pub_defensible", "mismatch"] = "same_pub_defensible"
            any_same_pub_def += 1
        elif any((std, sec) in alts for std, sec in ca_refs):
            status = "alt_pub_defensible"
            any_alt_pub_def += 1
        else:
            status = "mismatch"
            mismatch_rules.append(rid)

        dissenting.append(
            MappingDisagreement(
                rule_id=rid,
                status=status,
                primary_ref_exact=is_primary_exact,
                any_ref_exact=is_any_exact,
                same_publication_any_ref=same_pub_any,
                cipheraudit_refs=[StandardCitation(std=s, section=sec) for s, sec in ca_refs],
                consensus_primary=StandardCitation(std=con_std, section=con_sec),
                defensible_alternatives=[StandardCitation(std=s, section=sec) for s, sec in alts],
            )
        )

    return StandardsMappingSummary(
        total_rules=total,
        primary_ref_exact_matches=primary_exact,
        primary_ref_exact_rate=primary_exact / total,
        any_ref_exact_matches=any_exact,
        any_ref_exact_rate=any_exact / total,
        primary_ref_same_pub_defensible_matches=primary_same_pub_def,
        primary_ref_same_pub_defensible_rate=primary_same_pub_def / total,
        any_ref_same_pub_defensible_matches=any_same_pub_def,
        any_ref_same_pub_defensible_rate=any_same_pub_def / total,
        any_ref_alt_pub_defensible_matches=any_alt_pub_def,
        any_ref_exact_or_same_pub_defensible_rate=(any_exact + any_same_pub_def) / total,
        mismatch_count=len(mismatch_rules),
        mismatch_rules=mismatch_rules,
        primary_non_exact_rules=primary_non_exact_rules,
        dissenting_rules=dissenting,
    )


def _validate_and_extract_inputs(
    data: dict[str, Any],
    rule_ids: list[str],
    manifests: Mapping[str, Mapping[str, Any]],
) -> tuple[
    list[str],
    list[list[int | None]],
    list[list[int | None]],
    list[list[float]],
    dict[str, Mapping[str, Any]],
    dict[str, int],
    dict[str, int],
    dict[str, float],
    dict[str, list[str]],
]:
    if not isinstance(data, Mapping):
        raise RQ2ValidationError("Response payload must be a JSON object.")

    metadata = data.get("metadata")
    if isinstance(metadata, Mapping):
        rpv = metadata.get("rule_pack_version")
        if _is_nonempty_str(rpv) and str(rpv).strip() != rule_pack_version():
            raise RQ2ValidationError(
                f"Rule pack version mismatch: response has {rpv!r}, codebase has {rule_pack_version()!r}."
            )

    experts_raw = data.get("experts")
    if not isinstance(experts_raw, Mapping) or not experts_raw:
        raise RQ2ValidationError("Response JSON must include a non-empty 'experts' mapping.")

    active_expert_ids: list[str] = []
    expert_part_a_rows: list[list[int | None]] = []
    expert_part_b_grade_rows: list[list[int | None]] = []
    expert_part_b_rank_rows: list[list[float]] = []

    for expert_id, expert_payload in experts_raw.items():
        if not isinstance(expert_payload, Mapping):
            raise RQ2ValidationError(f"experts[{expert_id!r}] must be an object.")
        if _is_expert_blank(expert_payload):
            continue
        active_expert_ids.append(str(expert_id))

        part_a = expert_payload.get("part_a")
        if not isinstance(part_a, Mapping):
            raise RQ2ValidationError(f"experts[{expert_id!r}].part_a must be an object.")
        sev_row: list[int | None] = []
        for rid in rule_ids:
            entry = part_a.get(rid)
            if entry is None:
                sev_row.append(None)
                continue
            if not isinstance(entry, Mapping):
                raise RQ2ValidationError(f"experts[{expert_id!r}].part_a[{rid!r}] must be an object.")
            sev_row.append(
                _parse_severity(
                    entry.get("severity"),
                    allow_missing=True,
                    context=f"experts.{expert_id}.part_a.{rid}.severity",
                )
            )
        if all(v is None for v in sev_row):
            raise RQ2ValidationError(f"experts[{expert_id!r}].part_a has no severity ratings.")
        expert_part_a_rows.append(sev_row)

        part_b_s = expert_payload.get("part_b_scenarios")
        if not isinstance(part_b_s, Mapping):
            raise RQ2ValidationError(f"experts[{expert_id!r}].part_b_scenarios must be an object.")
        grade_row: list[int | None] = []
        rank_row: list[float] = []
        for sid in SCORED_SCENARIOS:
            s_entry = part_b_s.get(sid)
            if not isinstance(s_entry, Mapping):
                raise RQ2ValidationError(f"experts[{expert_id!r}].part_b_scenarios[{sid!r}] must be an object.")
            grade_row.append(
                _parse_grade(
                    s_entry.get("grade"),
                    allow_missing=True,
                    context=f"experts.{expert_id}.part_b_scenarios.{sid}.grade",
                )
            )
            rank_val = s_entry.get("rank")
            if not _is_finite_number(rank_val):
                raise RQ2ValidationError(
                    f"Missing or non-numeric rank at experts.{expert_id}.part_b_scenarios.{sid}.rank."
                )
            rank_row.append(float(rank_val))
        if all(v is None for v in grade_row):
            raise RQ2ValidationError(f"experts[{expert_id!r}].part_b_scenarios has no letter grades.")
        expert_part_b_grade_rows.append(grade_row)
        expert_part_b_rank_rows.append(rank_row)

    if len(active_expert_ids) < 2:
        raise RQ2ValidationError(
            "Response file appears unfilled or incomplete: at least 2 populated experts are required "
            f"(found {len(active_expert_ids)}). Tip: run with --demo to test on synthetic data."
        )

    consensus = data.get("consensus")
    if not isinstance(consensus, Mapping):
        raise RQ2ValidationError("Response JSON must include a 'consensus' object.")

    con_part_a = consensus.get("part_a")
    if not isinstance(con_part_a, Mapping):
        raise RQ2ValidationError("consensus.part_a must be an object.")
    validated_con_part_a: dict[str, Mapping[str, Any]] = {}
    con_severities: dict[str, int] = {}
    for rid in rule_ids:
        entry = con_part_a.get(rid)
        if not isinstance(entry, Mapping):
            raise RQ2ValidationError(f"consensus.part_a is missing rule {rid!r}.")
        sev = _parse_severity(
            entry.get("severity"),
            allow_missing=False,
            context=f"consensus.part_a.{rid}.severity",
        )
        assert sev is not None
        validated_con_part_a[rid] = entry
        con_severities[rid] = sev

    con_part_b_s = consensus.get("part_b_scenarios")
    if not isinstance(con_part_b_s, Mapping):
        raise RQ2ValidationError("consensus.part_b_scenarios must be an object.")
    con_grades: dict[str, int] = {}
    con_ranks: dict[str, float] = {}
    for sid in SCORED_SCENARIOS:
        s_entry = con_part_b_s.get(sid)
        if not isinstance(s_entry, Mapping):
            raise RQ2ValidationError(f"consensus.part_b_scenarios is missing scenario {sid!r}.")
        grade = _parse_grade(
            s_entry.get("grade"),
            allow_missing=False,
            context=f"consensus.part_b_scenarios.{sid}.grade",
        )
        assert grade is not None
        con_grades[sid] = grade
        rank_val = s_entry.get("rank")
        if not _is_finite_number(rank_val):
            raise RQ2ValidationError(f"Missing or non-numeric rank at consensus.part_b_scenarios.{sid}.rank.")
        con_ranks[sid] = float(rank_val)

    con_part_b_p = consensus.get("part_b_priority")
    if not isinstance(con_part_b_p, Mapping):
        raise RQ2ValidationError("consensus.part_b_priority must be an object.")
    con_priorities: dict[str, list[str]] = {}
    for sid in MULTI_FINDING_SCENARIOS:
        order = con_part_b_p.get(sid)
        expected_set = {str(x) for x in manifests[sid]["expected_findings"]}
        if not isinstance(order, list) or not all(isinstance(x, str) for x in order):
            raise RQ2ValidationError(f"consensus.part_b_priority[{sid!r}] must be a list of rule IDs.")
        if len(order) != len(expected_set) or set(order) != expected_set:
            raise RQ2ValidationError(
                f"consensus.part_b_priority[{sid!r}] must be an exact permutation of {sorted(expected_set)}, "
                f"got {order!r}."
            )
        con_priorities[sid] = list(order)

    return (
        active_expert_ids,
        expert_part_a_rows,
        expert_part_b_grade_rows,
        expert_part_b_rank_rows,
        validated_con_part_a,
        con_severities,
        con_grades,
        con_ranks,
        con_priorities,
    )


def evaluate_rq2(data: dict[str, Any], manifests_dir: Path | None = None) -> RQ2Report:
    """Compute all RQ2 inter-rater and CipherAudit-vs-consensus validation metrics."""
    resolved_manifests_dir = DEFAULT_MANIFESTS_DIR if manifests_dir is None else manifests_dir
    manifests = _load_scored_manifests(resolved_manifests_dir)
    rules_map = catalog()
    rule_ids = sorted(rules_map.keys())

    (
        active_expert_ids,
        expert_part_a_rows,
        expert_part_b_grade_rows,
        expert_part_b_rank_rows,
        con_part_a,
        con_severities,
        con_grades,
        con_ranks,
        con_priorities,
    ) = _validate_and_extract_inputs(data, rule_ids, manifests)

    # Inter-rater agreement among experts
    inter_rater = InterRaterAgreement(
        active_experts=active_expert_ids,
        num_experts=len(active_expert_ids),
        part_a_severity_krippendorff_alpha=krippendorff_alpha_ordinal(expert_part_a_rows),
        part_b_grade_krippendorff_alpha=krippendorff_alpha_ordinal(expert_part_b_grade_rows),
        part_b_rank_kendall_w=kendall_w(expert_part_b_rank_rows),
    )

    # Standards mapping accuracy
    mapping_summary = evaluate_standards_mapping(con_part_a, rules_map)

    # CipherAudit rule severities vs consensus
    ca_severities: dict[str, int] = {}
    for rid in rule_ids:
        finding = make_finding(rid, {})
        ca_severities[rid] = SEVERITY_TO_INT[finding.severity.value]

    ca_sev_vec = [ca_severities[rid] for rid in rule_ids]
    con_sev_vec = [con_severities[rid] for rid in rule_ids]
    sev_exact = sum(1 for a, b in zip(ca_sev_vec, con_sev_vec, strict=True) if a == b)
    sev_within_1 = sum(1 for a, b in zip(ca_sev_vec, con_sev_vec, strict=True) if abs(a - b) <= 1)
    sev_disagreements = [
        SeverityDisagreement(
            rule_id=rid,
            cipheraudit_severity=INT_TO_SEVERITY[ca_severities[rid]],
            consensus_severity=INT_TO_SEVERITY[con_severities[rid]],
            level_diff=ca_severities[rid] - con_severities[rid],
        )
        for rid in rule_ids
        if ca_severities[rid] != con_severities[rid]
    ]
    severity_summary = SeverityAgreementSummary(
        total_rules=len(rule_ids),
        exact_matches=sev_exact,
        exact_rate=sev_exact / len(rule_ids),
        within_one_class_matches=sev_within_1,
        within_one_class_rate=sev_within_1 / len(rule_ids),
        weighted_kappa_linear=weighted_cohen_kappa(
            ca_sev_vec, con_sev_vec, SEVERITY_CATEGORIES, weight_scheme="linear"
        ),
        weighted_kappa_quadratic=weighted_cohen_kappa(
            ca_sev_vec, con_sev_vec, SEVERITY_CATEGORIES, weight_scheme="quadratic"
        ),
        disagreements=sev_disagreements,
    )

    # CipherAudit scenario scores, grades, severity ranks, and priorities
    ca_scores: dict[str, int] = {}
    ca_grades: dict[str, int] = {}
    ca_priorities: dict[str, list[str]] = {}
    for sid in SCORED_SCENARIOS:
        expected_ids = [str(x) for x in manifests[sid]["expected_findings"]]
        ordered_findings = prioritise([make_finding(rid, {}) for rid in expected_ids])
        bd = score(ordered_findings, complete=True)
        assert bd.score is not None
        ca_scores[sid] = bd.score
        ca_grades[sid] = GRADE_TO_INT[bd.grade]
        if sid in MULTI_FINDING_SCENARIOS:
            ca_priorities[sid] = [f.id for f in ordered_findings]

    ca_grade_vec = [ca_grades[sid] for sid in SCORED_SCENARIOS]
    con_grade_vec = [con_grades[sid] for sid in SCORED_SCENARIOS]
    grade_exact = sum(1 for a, b in zip(ca_grade_vec, con_grade_vec, strict=True) if a == b)
    grade_within_1 = sum(1 for a, b in zip(ca_grade_vec, con_grade_vec, strict=True) if abs(a - b) <= 1)
    grade_disagreements = [
        GradeDisagreement(
            scenario_id=sid,
            cipheraudit_score=ca_scores[sid],
            cipheraudit_grade=INT_TO_GRADE[ca_grades[sid]],
            consensus_grade=INT_TO_GRADE[con_grades[sid]],
            grade_diff=ca_grades[sid] - con_grades[sid],
        )
        for sid in SCORED_SCENARIOS
        if ca_grades[sid] != con_grades[sid]
    ]
    grade_summary = GradeAgreementSummary(
        total_scenarios=len(SCORED_SCENARIOS),
        exact_matches=grade_exact,
        exact_rate=grade_exact / len(SCORED_SCENARIOS),
        within_one_grade_matches=grade_within_1,
        within_one_grade_rate=grade_within_1 / len(SCORED_SCENARIOS),
        weighted_kappa_linear=weighted_cohen_kappa(
            ca_grade_vec, con_grade_vec, GRADE_CATEGORIES, weight_scheme="linear"
        ),
        weighted_kappa_quadratic=weighted_cohen_kappa(
            ca_grade_vec, con_grade_vec, GRADE_CATEGORIES, weight_scheme="quadratic"
        ),
        disagreements=grade_disagreements,
    )

    # Lower score = more severe = rank 1 (midranks for ties)
    ca_rank_list, _ = _midranks([float(ca_scores[sid]) for sid in SCORED_SCENARIOS])
    con_rank_list, _ = _midranks([con_ranks[sid] for sid in SCORED_SCENARIOS])
    rank_comparisons = [
        ScenarioRankComparison(
            scenario_id=sid,
            cipheraudit_score=ca_scores[sid],
            cipheraudit_grade=INT_TO_GRADE[ca_grades[sid]],
            consensus_grade=INT_TO_GRADE[con_grades[sid]],
            cipheraudit_rank=ca_rank_list[idx],
            consensus_rank=con_rank_list[idx],
            rank_diff=ca_rank_list[idx] - con_rank_list[idx],
        )
        for idx, sid in enumerate(SCORED_SCENARIOS)
    ]
    ranking_summary = ScenarioRankingSummary(
        total_scenarios=len(SCORED_SCENARIOS),
        kendall_tau_b=kendall_tau_b(ca_rank_list, con_rank_list),
        per_scenario=rank_comparisons,
    )

    # Within-scenario fix-first priority agreement
    priority_rows: list[PriorityComparison] = []
    for sid in MULTI_FINDING_SCENARIOS:
        ca_order = ca_priorities[sid]
        con_order = con_priorities[sid]
        sorted_ids = sorted(ca_order)
        ca_pos = [float(ca_order.index(fid) + 1) for fid in sorted_ids]
        con_pos = [float(con_order.index(fid) + 1) for fid in sorted_ids]
        priority_rows.append(
            PriorityComparison(
                scenario_id=sid,
                num_findings=len(sorted_ids),
                cipheraudit_order=ca_order,
                consensus_order=con_order,
                exact_match=ca_order == con_order,
                kendall_tau_b=kendall_tau_b(ca_pos, con_pos),
            )
        )
    exact_prios = sum(1 for row in priority_rows if row.exact_match)
    mean_prio_tau = sum(row.kendall_tau_b for row in priority_rows) / len(priority_rows)
    priority_summary = WithinScenarioPrioritySummary(
        total_scenarios=len(priority_rows),
        exact_order_matches=exact_prios,
        exact_order_rate=exact_prios / len(priority_rows),
        mean_kendall_tau_b=mean_prio_tau,
        per_scenario=priority_rows,
    )

    metadata = data.get("metadata")
    is_demo = bool(metadata.get("is_synthetic_demo", False)) if isinstance(metadata, Mapping) else False

    return RQ2Report(
        rule_pack_version=rule_pack_version(),
        is_synthetic_demo=is_demo,
        scored_scenarios=list(SCORED_SCENARIOS),
        multi_finding_scenarios=list(MULTI_FINDING_SCENARIOS),
        inter_rater=inter_rater,
        standards_mapping=mapping_summary,
        severity_agreement=severity_summary,
        grade_agreement=grade_summary,
        scenario_ranking=ranking_summary,
        within_scenario_priority=priority_summary,
    )


def generate_demo_responses(manifests_dir: Path | None = None) -> dict[str, Any]:
    """Generate a deterministic synthetic populated response payload for testing and CLI ``--demo``."""
    resolved_manifests_dir = DEFAULT_MANIFESTS_DIR if manifests_dir is None else manifests_dir
    manifests = _load_scored_manifests(resolved_manifests_dir)
    rules_map = catalog()
    rule_ids = sorted(rules_map.keys())

    # Derive CipherAudit baselines, then introduce realistic controlled variations
    # so every disagreement / defensible-alternative / tie code path is exercised.
    ca_sev: dict[str, int] = {}
    ca_refs: dict[str, list[tuple[str, str]]] = {}
    for rid in rule_ids:
        finding = make_finding(rid, {})
        ca_sev[rid] = SEVERITY_TO_INT[finding.severity.value]
        ca_refs[rid] = [(str(r["std"]), str(r["section"])) for r in rules_map[rid]["refs"]]

    ca_scores: dict[str, int] = {}
    ca_grades: dict[str, int] = {}
    ca_priorities: dict[str, list[str]] = {}
    for sid in SCORED_SCENARIOS:
        expected_ids = [str(x) for x in manifests[sid]["expected_findings"]]
        ordered = prioritise([make_finding(rid, {}) for rid in expected_ids])
        bd = score(ordered, complete=True)
        assert bd.score is not None
        ca_scores[sid] = bd.score
        ca_grades[sid] = GRADE_TO_INT[bd.grade]
        if sid in MULTI_FINDING_SCENARIOS:
            ca_priorities[sid] = [f.id for f in ordered]

    base_ranks, _ = _midranks([float(ca_scores[sid]) for sid in SCORED_SCENARIOS])
    ca_rank_by_sid = {sid: base_ranks[i] for i, sid in enumerate(SCORED_SCENARIOS)}

    # Controlled synthetic differences in consensus:
    # - CIPHER_CBC: secondary ref matches consensus primary (any-ref exact, primary non-exact)
    # - HSTS_MISSING: same-publication defensible section (NIST-SP-800-52r2 4.1 primary, 4.5.2 defensible)
    # - VULN_HEARTBLEED: consensus selects RFC-9325 3.1.1 (mismatch against NIST-SP-800-52r2 3.1)
    # - PROTO_TLS13_MISSING & CIPHER_CBC severity shifted by 1 level
    # - S08 & S19 grade shifted by 1 letter; S05 priority order swapped in last two items
    con_part_a: dict[str, Any] = {}
    for rid in rule_ids:
        refs = ca_refs[rid]
        std, sec = refs[0]
        alts: list[dict[str, str]] = []
        if rid == "CIPHER_CBC" and len(refs) > 1:
            std, sec = refs[1]
        elif rid == "HSTS_MISSING":
            std, sec = ("NIST-SP-800-52r2", "4.1")
            alts = [{"std": "NIST-SP-800-52r2", "section": "4.5.2"}]
        elif rid == "VULN_HEARTBLEED":
            std, sec = ("RFC-9325", "3.1.1")

        sev_code = ca_sev[rid]
        if rid == "PROTO_TLS13_MISSING":
            sev_code = max(0, sev_code - 1)
        elif rid == "CIPHER_CBC":
            sev_code = min(4, sev_code + 1)

        con_part_a[rid] = {
            "std": std,
            "section": sec,
            "severity": INT_TO_SEVERITY[sev_code],
            "defensible_alternatives": alts,
        }

    con_part_b_s: dict[str, Any] = {}
    for sid in SCORED_SCENARIOS:
        g_code = ca_grades[sid]
        r_val = ca_rank_by_sid[sid]
        if sid == "S08":
            g_code = max(0, g_code - 1)
            r_val = max(1.0, r_val - 1.0)
        elif sid == "S19":
            g_code = min(4, g_code + 1)
        con_part_b_s[sid] = {"grade": INT_TO_GRADE[g_code], "rank": r_val}

    con_part_b_p: dict[str, list[str]] = {}
    for sid in MULTI_FINDING_SCENARIOS:
        order = list(ca_priorities[sid])
        if sid == "S05" and len(order) >= 3:
            order[1], order[2] = order[2], order[1]
        con_part_b_p[sid] = order

    def make_expert(
        sev_nudges: dict[str, int],
        grade_nudges: dict[str, int],
        rank_nudges: dict[str, float],
        swap_sids: set[str],
    ) -> dict[str, Any]:
        part_a: dict[str, Any] = {}
        for rid in rule_ids:
            base_s = SEVERITY_TO_INT[con_part_a[rid]["severity"].lower()]
            s_code = max(0, min(4, base_s + sev_nudges.get(rid, 0)))
            part_a[rid] = {
                "std": con_part_a[rid]["std"],
                "section": con_part_a[rid]["section"],
                "severity": INT_TO_SEVERITY[s_code],
            }
        part_b_s: dict[str, Any] = {}
        for sid in SCORED_SCENARIOS:
            base_g = GRADE_TO_INT[con_part_b_s[sid]["grade"]]
            g_code = max(0, min(4, base_g + grade_nudges.get(sid, 0)))
            part_b_s[sid] = {
                "grade": INT_TO_GRADE[g_code],
                "rank": con_part_b_s[sid]["rank"] + rank_nudges.get(sid, 0.0),
            }
        part_b_p: dict[str, list[str]] = {}
        for sid in MULTI_FINDING_SCENARIOS:
            order = list(con_part_b_p[sid])
            if sid in swap_sids and len(order) >= 2:
                order[0], order[1] = order[1], order[0]
            part_b_p[sid] = order
        return {
            "part_a": part_a,
            "part_b_scenarios": part_b_s,
            "part_b_priority": part_b_p,
        }

    experts = {
        "expert_1": make_expert(
            sev_nudges={"DH_WEAK": -1, "CERT_EXPIRING_SOON": 1},
            grade_nudges={"S07": -1},
            rank_nudges={"S07": -1.5, "S12": 0.5},
            swap_sids=set(),
        ),
        "expert_2": make_expert(
            sev_nudges={"CIPHER_CBC": -1, "VULN_CRIME": 1},
            grade_nudges={"S04": -1, "S17": -1},
            rank_nudges={"S04": -1.0, "S17": -0.5},
            swap_sids={"S08"},
        ),
        "expert_3": make_expert(
            sev_nudges={"PROTO_TLS13_MISSING": 1},
            grade_nudges={"S03": -1},
            rank_nudges={"S03": -0.5, "S15a": 0.5},
            swap_sids=set(),
        ),
    }

    return {
        "metadata": {
            "study": "CipherAudit RQ2 Expert Panel Validation (SYNTHETIC DEMO)",
            "is_synthetic_demo": True,
            "rule_pack_version": rule_pack_version(),
            "scored_scenarios": list(SCORED_SCENARIOS),
            "multi_finding_scenarios": list(MULTI_FINDING_SCENARIOS),
            "panel": [
                {"id": "expert_1", "role": "Synthetic Reviewer 1", "years_experience": 8},
                {"id": "expert_2", "role": "Synthetic Reviewer 2", "years_experience": 10},
                {"id": "expert_3", "role": "Synthetic Reviewer 3", "years_experience": 6},
            ],
            "completed_at": "2026-01-01T00:00:00Z",
            "notes": "Synthetic demo dataset for verifying RQ2 analysis pipeline; not real panel data.",
        },
        "experts": experts,
        "consensus": {
            "part_a": con_part_a,
            "part_b_scenarios": con_part_b_s,
            "part_b_priority": con_part_b_p,
        },
    }


def format_markdown_report(report: RQ2Report) -> str:
    """Format an ``RQ2Report`` into a Markdown summary report."""
    lines: list[str] = ["# RQ2 Expert Panel Validation Report", ""]
    if report.is_synthetic_demo:
        lines.extend([
            "> **SYNTHETIC DEMO OUTPUT:** Generated from synthetic demo responses, not empirical panel data.",
            "",
        ])
    lines.extend([
        f"- **Rule Pack Version:** `{report.rule_pack_version}`",
        f"- **Active Panelists:** {report.inter_rater.num_experts} ({', '.join(report.inter_rater.active_experts)})",
        f"- **Scored Scenarios:** {len(report.scored_scenarios)} (`S03`–`S15b`, `S17`–`S20`)",
        f"- **Multi-Finding Priority Scenarios:** {len(report.multi_finding_scenarios)}",
        "",
        "## 1. Inter-Rater Agreement (Independent Panelists)",
        "",
        "| Metric | Scope | Value |",
        "|---|---|---|",
        (
            f"| Ordinal Krippendorff's alpha | Part A: 29 Rule Severities | "
            f"{report.inter_rater.part_a_severity_krippendorff_alpha:.4f} |"
        ),
        (
            f"| Ordinal Krippendorff's alpha | Part B1: 18 Scenario Grades | "
            f"{report.inter_rater.part_b_grade_krippendorff_alpha:.4f} |"
        ),
        (
            f"| Kendall's W (tie-corrected) | Part B1: 18 Scenario Ranks | "
            f"{report.inter_rater.part_b_rank_kendall_w:.4f} |"
        ),
        "",
        "## 2. CipherAudit vs. Expert Consensus Summary",
        "",
        "| Dimension | Metric | Value |",
        "|---|---|---|",
        (
            f"| Standards Mapping (29 rules) | Primary-ref exact match | "
            f"{report.standards_mapping.primary_ref_exact_matches}/{report.standards_mapping.total_rules} "
            f"({report.standards_mapping.primary_ref_exact_rate:.1%}) |"
        ),
        (
            f"| Standards Mapping (29 rules) | Any-ref exact match | "
            f"{report.standards_mapping.any_ref_exact_matches}/{report.standards_mapping.total_rules} "
            f"({report.standards_mapping.any_ref_exact_rate:.1%}) |"
        ),
        (
            f"| Standards Mapping (29 rules) | Same-pub defensible section (any-ref) | "
            f"{report.standards_mapping.any_ref_same_pub_defensible_matches}/{report.standards_mapping.total_rules} "
            f"({report.standards_mapping.any_ref_same_pub_defensible_rate:.1%}) |"
        ),
        (
            f"| Standards Mapping (29 rules) | Exact + same-pub defensible (any-ref) | "
            f"{report.standards_mapping.any_ref_exact_or_same_pub_defensible_rate:.1%} |"
        ),
        (
            f"| Rule Severity Classes (29 rules) | Exact / Within +-1 class | "
            f"{report.severity_agreement.exact_matches}/{report.severity_agreement.total_rules} "
            f"({report.severity_agreement.exact_rate:.1%}) / "
            f"{report.severity_agreement.within_one_class_rate:.1%} |"
        ),
        (
            f"| Rule Severity Classes (29 rules) | Weighted Cohen's kappa (linear / quadratic) | "
            f"{report.severity_agreement.weighted_kappa_linear:.4f} / "
            f"{report.severity_agreement.weighted_kappa_quadratic:.4f} |"
        ),
        (
            f"| Scenario Letter Grades (18 scenarios) | Exact / Within +-1 grade | "
            f"{report.grade_agreement.exact_matches}/{report.grade_agreement.total_scenarios} "
            f"({report.grade_agreement.exact_rate:.1%}) / "
            f"{report.grade_agreement.within_one_grade_rate:.1%} |"
        ),
        (
            f"| Scenario Letter Grades (18 scenarios) | Weighted Cohen's kappa (linear / quadratic) | "
            f"{report.grade_agreement.weighted_kappa_linear:.4f} / "
            f"{report.grade_agreement.weighted_kappa_quadratic:.4f} |"
        ),
        f"| Scenario Severity Ranking (18 scenarios) | Kendall's tau-b | {report.scenario_ranking.kendall_tau_b:.4f} |",
        (
            f"| Within-Scenario Priority (8 scenarios) | Mean Kendall's tau-b / Exact order | "
            f"{report.within_scenario_priority.mean_kendall_tau_b:.4f} / "
            f"{report.within_scenario_priority.exact_order_matches}/"
            f"{report.within_scenario_priority.total_scenarios} |"
        ),
        "",
        "## 3. Standards Mapping Dissents",
        "",
    ])

    if not report.standards_mapping.dissenting_rules:
        lines.append("All 29 rules matched the consensus primary standard and section via CipherAudit's refs.")
    else:
        lines.extend([
            "| Rule ID | Status | CipherAudit Refs | Consensus Primary | Defensible Alternatives |",
            "|---|---|---|---|---|",
        ])
        for d in report.standards_mapping.dissenting_rules:
            ca_str = "; ".join(f"{r.std} {r.section}" for r in d.cipheraudit_refs)
            con_str = f"{d.consensus_primary.std} {d.consensus_primary.section}"
            alt_str = "; ".join(f"{a.std} {a.section}" for a in d.defensible_alternatives) or "-"
            lines.append(f"| `{d.rule_id}` | `{d.status}` | {ca_str} | {con_str} | {alt_str} |")

    lines.extend(["", "## 4. Rule Severity Disagreements", ""])
    if not report.severity_agreement.disagreements:
        lines.append("No severity class disagreements across the 29 rules.")
    else:
        lines.extend([
            "| Rule ID | CipherAudit | Consensus | Level Diff |",
            "|---|---|---|---|",
        ])
        for sd in report.severity_agreement.disagreements:
            lines.append(
                f"| `{sd.rule_id}` | {sd.cipheraudit_severity} | {sd.consensus_severity} | {sd.level_diff:+d} |"
            )

    lines.extend([
        "",
        "## 5. Scenario Grading & Severity Ranking (18 Scored Scenarios)",
        "",
        "| Scenario | CA Score | CA Grade | Consensus Grade | CA Rank | Consensus Rank | Rank Diff |",
        "|---|---|---|---|---|---|---|",
    ])
    for sr in report.scenario_ranking.per_scenario:
        lines.append(
            f"| `{sr.scenario_id}` | {sr.cipheraudit_score} | {sr.cipheraudit_grade} | "
            f"{sr.consensus_grade} | {sr.cipheraudit_rank:.1f} | {sr.consensus_rank:.1f} | {sr.rank_diff:+.1f} |"
        )

    lines.extend([
        "",
        "## 6. Within-Scenario Fix-First Priority (8 Multi-Finding Scenarios)",
        "",
        "| Scenario | Findings | Exact Match | Kendall's tau-b | CipherAudit Order | Consensus Order |",
        "|---|---|---|---|---|---|",
    ])
    for pr in report.within_scenario_priority.per_scenario:
        lines.append(
            f"| `{pr.scenario_id}` | {pr.num_findings} | {'Yes' if pr.exact_match else 'No'} | "
            f"{pr.kendall_tau_b:.4f} | {', '.join(pr.cipheraudit_order)} | {', '.join(pr.consensus_order)} |"
        )
    lines.append("")
    return "\n".join(lines)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m eval.rq2_expert_panel.analyze_rq2",
        description="Compute RQ2 expert panel inter-rater and CipherAudit-vs-consensus agreement metrics.",
    )
    parser.add_argument(
        "responses",
        nargs="?",
        type=Path,
        help="Path to populated RQ2 expert panel responses JSON file.",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run analysis against a deterministic synthetic demo response dataset.",
    )
    parser.add_argument(
        "--format",
        dest="output_format",
        choices=("json", "markdown"),
        default="json",
        help="Output format (default: json).",
    )
    parser.add_argument(
        "--manifests-dir",
        type=Path,
        default=None,
        help="Optional override path to scenario manifests directory (defaults to lab/manifests).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.demo and args.responses is not None:
        print("Error: provide either <responses.json> or --demo, not both.", file=sys.stderr)
        return 2
    if not args.demo and args.responses is None:
        parser.print_usage(sys.stderr)
        print("Error: <responses.json> is required unless --demo is specified.", file=sys.stderr)
        return 2

    try:
        if args.demo:
            payload = generate_demo_responses(manifests_dir=args.manifests_dir)
        else:
            response_path: Path = args.responses
            if not response_path.is_file():
                print(f"Error: response file not found: {response_path}", file=sys.stderr)
                return 2
            raw = json.loads(response_path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                raise RQ2ValidationError("Top-level JSON value must be an object.")
            payload = raw
        report = evaluate_rq2(payload, manifests_dir=args.manifests_dir)
    except (OSError, json.JSONDecodeError, RQ2ValidationError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.output_format == "markdown":
        print(format_markdown_report(report))
    else:
        print(json.dumps(asdict(report), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
