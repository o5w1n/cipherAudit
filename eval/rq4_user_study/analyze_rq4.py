"""Statistical analysis pipeline for the RQ4 exploratory user study (Thesis §3.5.4).

Usage:
    python -m eval.rq4_user_study.analyze_rq4 <study_data.csv> [--format markdown|json]

Uses Python's standard library plus ``cipheraudit.evaluation.scoring.kendall_tau_b``.
No external statistical dependencies (SciPy / NumPy) are required.
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import statistics
import sys
from collections import Counter
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Literal

from cipheraudit.evaluation.scoring import kendall_tau_b

Z_95 = 1.959963984540054
EXACT_WILCOXON_MAX_N = 20

REQUIRED_COLUMNS: tuple[str, ...] = (
    "participant_id",
    "group",
    "server_type",
    "session_number",
    "condition",
    "scenario",
    "comprehension_score",
    "rank_1",
    "rank_2",
    "rank_3",
    "rank_4",
    "findings_fixed_cipheraudit",
    "findings_fixed_testssl",
    "config_valid",
    "regressions",
    "task_time_sec",
    "confidence",
    "sus_q1",
    "sus_q2",
    "sus_q3",
    "sus_q4",
    "sus_q5",
    "sus_q6",
    "sus_q7",
    "sus_q8",
    "sus_q9",
    "sus_q10",
    "docs_opened_count",
)

REFERENCE_PRIORITIES: dict[str, tuple[str, str, str, str]] = {
    "A": ("DH_WEAK", "PROTO_LEGACY_TLS", "CIPHER_64BIT_BLOCK", "CIPHER_CBC"),
    "B": ("CIPHER_RC4", "HSTS_MISSING", "CIPHER_NO_FORWARD_SECRECY", "CIPHER_NO_SERVER_ORDER"),
}

EXPECTED_TABLE_3_8: dict[tuple[str, int], tuple[str, str]] = {
    ("G1", 1): ("conventional", "A"),
    ("G1", 2): ("cipheraudit", "B"),
    ("G2", 1): ("cipheraudit", "A"),
    ("G2", 2): ("conventional", "B"),
    ("G3", 1): ("conventional", "B"),
    ("G3", 2): ("cipheraudit", "A"),
    ("G4", 1): ("cipheraudit", "B"),
    ("G4", 2): ("conventional", "A"),
}


@dataclass(frozen=True)
class StudyObservation:
    participant_id: str
    group: str
    server_type: str
    session_number: int
    condition: str
    scenario: str
    comprehension_score: float
    ranks: tuple[str, str, str, str]
    task2_tau_b: float
    findings_fixed_cipheraudit: int
    findings_fixed_testssl: int
    config_valid: int
    regressions: int
    full_pass_cipheraudit: bool
    full_pass_testssl: bool
    task_time_sec: float
    confidence: float
    sus_items: tuple[int, ...]
    sus_score: float
    docs_opened_count: int


@dataclass(frozen=True)
class DescriptiveStats:
    n: int
    mean: float
    sd: float
    median: float
    iqr: float
    q1: float
    q3: float
    minimum: float
    maximum: float


@dataclass(frozen=True)
class WilcoxonResult:
    n_pairs: int
    n_nonzero: int
    w_plus: float
    w_minus: float
    median_diff: float
    p_value: float
    method: Literal["exact", "normal_approx", "degenerate"]
    rank_biserial: float
    ci_low: float
    ci_high: float


@dataclass(frozen=True)
class PrimaryOutcomeResult:
    hypothesis: str
    metric: str
    cipheraudit: DescriptiveStats
    conventional: DescriptiveStats
    wilcoxon: WilcoxonResult
    holm_adjusted_p: float


@dataclass(frozen=True)
class ExploratoryOutcomeResult:
    metric: str
    cipheraudit: DescriptiveStats
    conventional: DescriptiveStats
    wilcoxon: WilcoxonResult


@dataclass(frozen=True)
class McNemarResult:
    label: str
    n_pairs: int
    a_both_pass: int
    b_cipheraudit_only: int
    c_conventional_only: int
    d_both_fail: int
    cipheraudit_pass_rate: float
    conventional_pass_rate: float
    odds_ratio: float | None
    p_value: float


@dataclass(frozen=True)
class MannWhitneyResult:
    metric: str
    n_cipheraudit_first: int
    n_conventional_first: int
    u_cipheraudit: float
    u_conventional: float
    z_stat: float
    p_value: float
    rank_biserial: float


@dataclass(frozen=True)
class ServerConditionBreakdown:
    server_type: str
    condition: str
    n: int
    comprehension_score: DescriptiveStats
    task2_tau_b: DescriptiveStats
    findings_fixed_cipheraudit: DescriptiveStats
    findings_fixed_testssl: DescriptiveStats
    full_pass_rate_cipheraudit: float
    full_pass_rate_testssl: float
    task_time_sec: DescriptiveStats
    confidence: DescriptiveStats
    sus_score: DescriptiveStats
    docs_opened_count: DescriptiveStats


@dataclass(frozen=True)
class Rq4AnalysisReport:
    n_participants: int
    n_observations: int
    group_counts: dict[str, int]
    server_counts: dict[str, int]
    primary_outcomes_cipheraudit: list[PrimaryOutcomeResult]
    primary_outcomes_testssl: list[PrimaryOutcomeResult]
    mcnemar_cipheraudit: McNemarResult
    mcnemar_testssl: McNemarResult
    exploratory_paired: list[ExploratoryOutcomeResult]
    order_effect_checks: list[MannWhitneyResult]
    server_breakdown: list[ServerConditionBreakdown]


def compute_sus_score(responses: Sequence[int]) -> float:
    """Compute System Usability Scale score (0-100) using Brooke (1996) scoring."""
    if len(responses) != 10:
        raise ValueError(f"SUS requires exactly 10 items; got {len(responses)}.")
    total = 0
    for idx, val in enumerate(responses, start=1):
        if not 1 <= val <= 5:
            raise ValueError(f"SUS item q{idx} must be between 1 and 5; got {val}.")
        total += (val - 1) if idx % 2 == 1 else (5 - val)
    return 2.5 * float(total)


def normalize_scenario(raw: str) -> str:
    """Normalize scenario strings ('A', 'B', 'study_A', 'study_B') to 'A' or 'B'."""
    cleaned = raw.strip().upper()
    if cleaned in ("A", "STUDY_A"):
        return "A"
    if cleaned in ("B", "STUDY_B"):
        return "B"
    raise ValueError(f"Unknown scenario '{raw}'; expected 'A' or 'B'.")


def task2_kendall_tau_b(participant_ranks: Sequence[str], scenario: str) -> float:
    """Compute Kendall's tau-b between participant's Task 2 ranking and reference priority order."""
    scen = normalize_scenario(scenario)
    ref = REFERENCE_PRIORITIES[scen]
    cleaned = [r.strip() for r in participant_ranks]
    if len(cleaned) != len(ref) or set(cleaned) != set(ref):
        raise ValueError(
            f"Scenario {scen} ranks must be a permutation of {list(ref)}; got {cleaned}."
        )
    ref_positions = [float(i) for i in range(1, len(ref) + 1)]
    part_positions = [float(cleaned.index(fid) + 1) for fid in ref]
    return kendall_tau_b(ref_positions, part_positions)


def _average_ranks(values: Sequence[float], tol: float = 1e-12) -> tuple[list[float], list[int]]:
    """Assign 1-based average ranks handling ties and return (ranks, tie_group_sizes)."""
    n = len(values)
    if n == 0:
        return [], []
    order = sorted(range(n), key=lambda idx: values[idx])
    ranks = [0.0] * n
    tie_sizes: list[int] = []
    i = 0
    while i < n:
        j = i + 1
        while j < n and abs(values[order[j]] - values[order[i]]) <= tol:
            j += 1
        t = j - i
        avg_rank = (i + 1 + j) / 2.0
        for k in range(i, j):
            ranks[order[k]] = avg_rank
        if t > 1:
            tie_sizes.append(t)
        i = j
    return ranks, tie_sizes


def _exact_wilcoxon_two_sided_p(ranks: Sequence[float], w_plus: float, w_minus: float) -> float:
    """Exact two-sided p-value via dynamic programming over doubled ranks (handles ties)."""
    n = len(ranks)
    doubled_ranks = [round(2.0 * r) for r in ranks]
    total_doubled = sum(doubled_ranks)
    w_plus_doubled = round(2.0 * w_plus)
    w_minus_doubled = total_doubled - w_plus_doubled
    min_doubled = min(w_plus_doubled, w_minus_doubled)
    if 2 * min_doubled >= total_doubled:
        return 1.0

    counts = [0] * (total_doubled + 1)
    counts[0] = 1
    running_max = 0
    for r2 in doubled_ranks:
        for s in range(running_max, -1, -1):
            c = counts[s]
            if c:
                counts[s + r2] += c
        running_max += r2

    lower_tail = sum(counts[: min_doubled + 1])
    return min(1.0, (2.0 * float(lower_tail)) / float(1 << n))


def _rank_biserial_ci(rank_biserial: float, n_nonzero: int) -> tuple[float, float]:
    """95% CI for matched-pairs rank-biserial correlation via Fisher z-transform."""
    if n_nonzero <= 3:
        return (-1.0, 1.0)
    se = 1.0 / math.sqrt(float(n_nonzero - 3))
    s_total = float(n_nonzero * (n_nonzero + 1)) / 2.0
    if rank_biserial >= 1.0:
        adj = max(-0.999999, min(0.999999, 1.0 - 0.5 / s_total))
        z = math.atanh(adj)
        return (max(-1.0, math.tanh(z - Z_95 * se)), 1.0)
    if rank_biserial <= -1.0:
        adj = max(-0.999999, min(0.999999, -1.0 + 0.5 / s_total))
        z = math.atanh(adj)
        return (-1.0, min(1.0, math.tanh(z + Z_95 * se)))
    z = math.atanh(rank_biserial)
    return (
        max(-1.0, math.tanh(z - Z_95 * se)),
        min(1.0, math.tanh(z + Z_95 * se)),
    )


def wilcoxon_signed_rank(
    x: Sequence[float],
    y: Sequence[float],
    *,
    exact_max_n: int = EXACT_WILCOXON_MAX_N,
) -> WilcoxonResult:
    """Paired two-sided Wilcoxon signed-rank test with rank-biserial effect size and 95% CI."""
    if len(x) != len(y):
        raise ValueError(f"Paired sequences must have equal length ({len(x)} vs {len(y)}).")
    n_pairs = len(x)
    diffs = [float(a) - float(b) for a, b in zip(x, y, strict=True)]
    median_diff = statistics.median(diffs) if diffs else 0.0

    nonzero_diffs = [d for d in diffs if abs(d) > 1e-12]
    n_nz = len(nonzero_diffs)
    if n_nz == 0:
        return WilcoxonResult(
            n_pairs=n_pairs,
            n_nonzero=0,
            w_plus=0.0,
            w_minus=0.0,
            median_diff=median_diff,
            p_value=1.0,
            method="degenerate",
            rank_biserial=0.0,
            ci_low=0.0,
            ci_high=0.0,
        )

    abs_diffs = [abs(d) for d in nonzero_diffs]
    ranks, tie_sizes = _average_ranks(abs_diffs)
    w_plus = sum(r for r, d in zip(ranks, nonzero_diffs, strict=True) if d > 0.0)
    w_minus = sum(r for r, d in zip(ranks, nonzero_diffs, strict=True) if d < 0.0)
    s_total = float(n_nz * (n_nz + 1)) / 2.0
    rank_biserial = (w_plus - w_minus) / s_total

    if n_nz <= exact_max_n:
        p_value = _exact_wilcoxon_two_sided_p(ranks, w_plus, w_minus)
        method: Literal["exact", "normal_approx", "degenerate"] = "exact"
    else:
        mean_w = float(n_nz * (n_nz + 1)) / 4.0
        tie_adj = sum(float(t * t * t - t) for t in tie_sizes) / 48.0
        var_w = (float(n_nz * (n_nz + 1) * (2 * n_nz + 1)) / 24.0) - tie_adj
        if var_w <= 0.0:
            p_value = 1.0
        else:
            diff_w = abs(w_plus - mean_w)
            z = max(0.0, diff_w - 0.5) / math.sqrt(var_w)
            p_value = min(1.0, math.erfc(z / math.sqrt(2.0)))
        method = "normal_approx"

    ci_low, ci_high = _rank_biserial_ci(rank_biserial, n_nz)
    return WilcoxonResult(
        n_pairs=n_pairs,
        n_nonzero=n_nz,
        w_plus=w_plus,
        w_minus=w_minus,
        median_diff=median_diff,
        p_value=p_value,
        method=method,
        rank_biserial=rank_biserial,
        ci_low=ci_low,
        ci_high=ci_high,
    )


def holm_bonferroni(p_values: Sequence[float]) -> list[float]:
    """Apply step-down Holm-Bonferroni family-wise error correction (Holm, 1979)."""
    m = len(p_values)
    if m == 0:
        return []
    for p in p_values:
        if not 0.0 <= p <= 1.0:
            raise ValueError(f"p-value must be in [0, 1]; got {p}.")

    indexed = sorted(enumerate(p_values), key=lambda item: item[1])
    adjusted = [0.0] * m
    running_max = 0.0
    for step, (orig_idx, p) in enumerate(indexed):
        scaled = float(m - step) * p
        running_max = max(running_max, scaled)
        adjusted[orig_idx] = min(1.0, running_max)
    return adjusted


def _binomial_two_sided_exact(k_min: int, n: int) -> float:
    """Compute exact two-sided Binomial(n, 0.5) tail probability 2 * P(X <= k_min)."""
    if n <= 0 or 2 * k_min >= n:
        return 1.0
    if n <= 1000:
        tail = sum(math.comb(n, k) for k in range(k_min + 1))
        return min(1.0, math.ldexp(float(tail), 1 - n))
    log_half_n = float(n) * math.log(2.0)
    log_n_fact = math.lgamma(float(n + 1))
    prob_sum = sum(
        math.exp(log_n_fact - math.lgamma(float(k + 1)) - math.lgamma(float(n - k + 1)) - log_half_n)
        for k in range(k_min + 1)
    )
    return min(1.0, 2.0 * prob_sum)


def mcnemar_exact(b: int, c: int) -> tuple[float | None, float]:
    """Exact two-sided binomial McNemar test on discordant pair counts (b, c).

    Returns (odds_ratio, p_value), where odds_ratio is b / c (inf if c == 0 and b > 0,
    or None if b == c == 0).
    """
    if b < 0 or c < 0:
        raise ValueError(f"Discordant counts must be non-negative; got b={b}, c={c}.")
    n_disc = b + c
    if n_disc == 0:
        return None, 1.0
    odds_ratio = (float(b) / float(c)) if c > 0 else math.inf
    p_value = _binomial_two_sided_exact(min(b, c), n_disc)
    return odds_ratio, p_value


def mann_whitney_u(group_a: Sequence[float], group_b: Sequence[float], metric: str = "") -> MannWhitneyResult:
    """Two-sided Mann-Whitney U test (tie-corrected normal approximation) between independent groups."""
    na = len(group_a)
    nb = len(group_b)
    if na == 0 or nb == 0:
        return MannWhitneyResult(
            metric=metric,
            n_cipheraudit_first=na,
            n_conventional_first=nb,
            u_cipheraudit=0.0,
            u_conventional=0.0,
            z_stat=0.0,
            p_value=1.0,
            rank_biserial=0.0,
        )

    pooled = [(float(v), 0) for v in group_a] + [(float(v), 1) for v in group_b]
    ranks, tie_sizes = _average_ranks([v for v, _ in pooled])
    rank_sum_a = sum(r for r, (_, grp) in zip(ranks, pooled, strict=True) if grp == 0)
    u_a = rank_sum_a - float(na * (na + 1)) / 2.0
    u_b = float(na * nb) - u_a

    n_tot = na + nb
    tie_term = sum(float(t * t * t - t) for t in tie_sizes) / float(n_tot * (n_tot - 1)) if n_tot > 1 else 0.0
    var_u = (float(na * nb) / 12.0) * (float(n_tot + 1) - tie_term)
    if var_u <= 0.0:
        z_stat = 0.0
        p_value = 1.0
    else:
        mean_u = float(na * nb) / 2.0
        z_stat = max(0.0, abs(u_a - mean_u) - 0.5) / math.sqrt(var_u)
        p_value = min(1.0, math.erfc(z_stat / math.sqrt(2.0)))

    rank_biserial = (2.0 * u_a / float(na * nb)) - 1.0
    return MannWhitneyResult(
        metric=metric,
        n_cipheraudit_first=na,
        n_conventional_first=nb,
        u_cipheraudit=u_a,
        u_conventional=u_b,
        z_stat=z_stat,
        p_value=p_value,
        rank_biserial=rank_biserial,
    )


def summarize_numeric(values: Sequence[float]) -> DescriptiveStats:
    """Compute mean, sample SD, median, Q1, Q3, IQR, min, max for a numeric sample."""
    n = len(values)
    if n == 0:
        return DescriptiveStats(n=0, mean=0.0, sd=0.0, median=0.0, iqr=0.0, q1=0.0, q3=0.0, minimum=0.0, maximum=0.0)
    nums = [float(v) for v in values]
    mean_v = statistics.mean(nums)
    sd_v = statistics.stdev(nums) if n >= 2 else 0.0
    med_v = statistics.median(nums)
    if n >= 2:
        q1, _, q3 = statistics.quantiles(nums, n=4, method="inclusive")
    else:
        q1 = q3 = nums[0]
    return DescriptiveStats(
        n=n,
        mean=mean_v,
        sd=sd_v,
        median=med_v,
        iqr=q3 - q1,
        q1=q1,
        q3=q3,
        minimum=min(nums),
        maximum=max(nums),
    )


def _parse_int(raw: str, col: str, row_num: int) -> int:
    try:
        return int(raw.strip())
    except ValueError as exc:
        raise ValueError(f"Row {row_num}: column '{col}' must be an integer; got {raw!r}.") from exc


def load_study_csv(csv_path: Path) -> list[StudyObservation]:
    """Load and validate participant session rows from a study CSV file."""
    with csv_path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames is None:
            raise ValueError(f"CSV file '{csv_path}' is empty or missing a header row.")
        missing = [c for c in REQUIRED_COLUMNS if c not in reader.fieldnames]
        if missing:
            raise ValueError(f"CSV file '{csv_path}' is missing required columns: {missing}.")

        observations: list[StudyObservation] = []
        for row_num, row in enumerate(reader, start=2):
            pid = row["participant_id"].strip()
            group = row["group"].strip().upper()
            server = row["server_type"].strip().lower()
            session = _parse_int(row["session_number"], "session_number", row_num)
            condition = row["condition"].strip().lower()
            scenario = normalize_scenario(row["scenario"])

            if group not in ("G1", "G2", "G3", "G4"):
                raise ValueError(f"Row {row_num}: invalid group {group!r}.")
            if server not in ("nginx", "apache"):
                raise ValueError(f"Row {row_num}: invalid server_type {server!r}.")
            if session not in (1, 2):
                raise ValueError(f"Row {row_num}: session_number must be 1 or 2; got {session}.")
            if condition not in ("cipheraudit", "conventional"):
                raise ValueError(f"Row {row_num}: invalid condition {condition!r}.")
            expected_pair = EXPECTED_TABLE_3_8[(group, session)]
            if (condition, scenario) != expected_pair:
                raise ValueError(
                    f"Row {row_num} ({pid}): ({group}, session {session}) violates Table 3.8: "
                    f"expected {expected_pair}, got {(condition, scenario)}."
                )

            comp_score = float(row["comprehension_score"].strip())
            ranks = (
                row["rank_1"].strip(),
                row["rank_2"].strip(),
                row["rank_3"].strip(),
                row["rank_4"].strip(),
            )
            tau_b = task2_kendall_tau_b(ranks, scenario)
            fixed_ca = _parse_int(row["findings_fixed_cipheraudit"], "findings_fixed_cipheraudit", row_num)
            fixed_ts = _parse_int(row["findings_fixed_testssl"], "findings_fixed_testssl", row_num)
            cfg_valid = _parse_int(row["config_valid"], "config_valid", row_num)
            regressions = _parse_int(row["regressions"], "regressions", row_num)
            task_time = float(row["task_time_sec"].strip())
            confidence = float(row["confidence"].strip())
            sus_items = tuple(_parse_int(row[f"sus_q{i}"], f"sus_q{i}", row_num) for i in range(1, 11))
            sus = compute_sus_score(sus_items)
            docs_count = _parse_int(row["docs_opened_count"], "docs_opened_count", row_num)

            observations.append(
                StudyObservation(
                    participant_id=pid,
                    group=group,
                    server_type=server,
                    session_number=session,
                    condition=condition,
                    scenario=scenario,
                    comprehension_score=comp_score,
                    ranks=ranks,
                    task2_tau_b=tau_b,
                    findings_fixed_cipheraudit=fixed_ca,
                    findings_fixed_testssl=fixed_ts,
                    config_valid=cfg_valid,
                    regressions=regressions,
                    full_pass_cipheraudit=(fixed_ca == 4 and cfg_valid == 1 and regressions == 0),
                    full_pass_testssl=(fixed_ts == 4 and cfg_valid == 1 and regressions == 0),
                    task_time_sec=task_time,
                    confidence=confidence,
                    sus_items=sus_items,
                    sus_score=sus,
                    docs_opened_count=docs_count,
                )
            )
    return observations


def _pair_observations(observations: Sequence[StudyObservation]) -> list[tuple[StudyObservation, StudyObservation]]:
    """Pair each participant's CipherAudit observation with their Conventional observation."""
    by_pid: dict[str, dict[str, StudyObservation]] = {}
    meta: dict[str, tuple[str, str]] = {}
    for obs in observations:
        pid_map = by_pid.setdefault(obs.participant_id, {})
        if obs.condition in pid_map:
            raise ValueError(f"Duplicate condition {obs.condition!r} for participant {obs.participant_id!r}.")
        if obs.participant_id in meta and meta[obs.participant_id] != (obs.group, obs.server_type):
            raise ValueError(f"Inconsistent group/server_type across sessions for {obs.participant_id!r}.")
        meta[obs.participant_id] = (obs.group, obs.server_type)
        pid_map[obs.condition] = obs

    pairs: list[tuple[StudyObservation, StudyObservation]] = []
    for pid in sorted(by_pid):
        sessions = by_pid[pid]
        if set(sessions.keys()) != {"cipheraudit", "conventional"}:
            raise ValueError(f"Participant {pid!r} must have both 'cipheraudit' and 'conventional' rows.")
        ca = sessions["cipheraudit"]
        conv = sessions["conventional"]
        if {ca.session_number, conv.session_number} != {1, 2}:
            raise ValueError(f"Participant {pid!r} must have sessions 1 and 2.")
        if {ca.scenario, conv.scenario} != {"A", "B"}:
            raise ValueError(f"Participant {pid!r} must complete both scenarios A and B.")
        pairs.append((ca, conv))
    return pairs


def _build_mcnemar(
    pairs: Sequence[tuple[StudyObservation, StudyObservation]],
    *,
    use_testssl: bool,
    label: str,
) -> McNemarResult:
    a = b = c = d = 0
    for ca, conv in pairs:
        ca_pass = ca.full_pass_testssl if use_testssl else ca.full_pass_cipheraudit
        conv_pass = conv.full_pass_testssl if use_testssl else conv.full_pass_cipheraudit
        if ca_pass and conv_pass:
            a += 1
        elif ca_pass and not conv_pass:
            b += 1
        elif not ca_pass and conv_pass:
            c += 1
        else:
            d += 1
    n_pairs = len(pairs)
    odds_ratio, p_value = mcnemar_exact(b, c)
    return McNemarResult(
        label=label,
        n_pairs=n_pairs,
        a_both_pass=a,
        b_cipheraudit_only=b,
        c_conventional_only=c,
        d_both_fail=d,
        cipheraudit_pass_rate=((a + b) / n_pairs) if n_pairs else 0.0,
        conventional_pass_rate=((a + c) / n_pairs) if n_pairs else 0.0,
        odds_ratio=odds_ratio,
        p_value=p_value,
    )


def analyze_observations(observations: Sequence[StudyObservation]) -> Rq4AnalysisReport:
    """Run the full RQ4 statistical analysis over validated StudyObservation records."""
    if not observations:
        raise ValueError("Cannot analyze an empty dataset.")
    pairs = _pair_observations(observations)
    n_participants = len(pairs)

    group_counts = dict(sorted(Counter(ca.group for ca, _ in pairs).items()))
    server_counts = dict(sorted(Counter(ca.server_type for ca, _ in pairs).items()))

    ca_comp = [ca.comprehension_score for ca, _ in pairs]
    conv_comp = [conv.comprehension_score for _, conv in pairs]
    ca_tau = [ca.task2_tau_b for ca, _ in pairs]
    conv_tau = [conv.task2_tau_b for _, conv in pairs]
    ca_fix_ca = [float(ca.findings_fixed_cipheraudit) for ca, _ in pairs]
    conv_fix_ca = [float(conv.findings_fixed_cipheraudit) for _, conv in pairs]
    ca_fix_ts = [float(ca.findings_fixed_testssl) for ca, _ in pairs]
    conv_fix_ts = [float(conv.findings_fixed_testssl) for _, conv in pairs]

    w_h1 = wilcoxon_signed_rank(ca_comp, conv_comp)
    w_h2 = wilcoxon_signed_rank(ca_tau, conv_tau)
    w_h3_ca = wilcoxon_signed_rank(ca_fix_ca, conv_fix_ca)
    w_h3_ts = wilcoxon_signed_rank(ca_fix_ts, conv_fix_ts)

    holm_ca = holm_bonferroni([w_h1.p_value, w_h2.p_value, w_h3_ca.p_value])
    holm_ts = holm_bonferroni([w_h1.p_value, w_h2.p_value, w_h3_ts.p_value])

    h1_ca = PrimaryOutcomeResult(
        hypothesis="H1",
        metric="comprehension_score",
        cipheraudit=summarize_numeric(ca_comp),
        conventional=summarize_numeric(conv_comp),
        wilcoxon=w_h1,
        holm_adjusted_p=holm_ca[0],
    )
    h2_ca = PrimaryOutcomeResult(
        hypothesis="H2",
        metric="task2_kendall_tau_b",
        cipheraudit=summarize_numeric(ca_tau),
        conventional=summarize_numeric(conv_tau),
        wilcoxon=w_h2,
        holm_adjusted_p=holm_ca[1],
    )
    h3_ca = PrimaryOutcomeResult(
        hypothesis="H3",
        metric="findings_fixed_cipheraudit",
        cipheraudit=summarize_numeric(ca_fix_ca),
        conventional=summarize_numeric(conv_fix_ca),
        wilcoxon=w_h3_ca,
        holm_adjusted_p=holm_ca[2],
    )

    h1_ts = PrimaryOutcomeResult(
        hypothesis="H1",
        metric="comprehension_score",
        cipheraudit=h1_ca.cipheraudit,
        conventional=h1_ca.conventional,
        wilcoxon=w_h1,
        holm_adjusted_p=holm_ts[0],
    )
    h2_ts = PrimaryOutcomeResult(
        hypothesis="H2",
        metric="task2_kendall_tau_b",
        cipheraudit=h2_ca.cipheraudit,
        conventional=h2_ca.conventional,
        wilcoxon=w_h2,
        holm_adjusted_p=holm_ts[1],
    )
    h3_ts = PrimaryOutcomeResult(
        hypothesis="H3",
        metric="findings_fixed_testssl",
        cipheraudit=summarize_numeric(ca_fix_ts),
        conventional=summarize_numeric(conv_fix_ts),
        wilcoxon=w_h3_ts,
        holm_adjusted_p=holm_ts[2],
    )

    exploratory_specs: list[tuple[str, list[float], list[float]]] = [
        (
            "task_time_sec",
            [ca.task_time_sec for ca, _ in pairs],
            [conv.task_time_sec for _, conv in pairs],
        ),
        (
            "confidence",
            [ca.confidence for ca, _ in pairs],
            [conv.confidence for _, conv in pairs],
        ),
        (
            "sus_score",
            [ca.sus_score for ca, _ in pairs],
            [conv.sus_score for _, conv in pairs],
        ),
        (
            "docs_opened_count",
            [float(ca.docs_opened_count) for ca, _ in pairs],
            [float(conv.docs_opened_count) for _, conv in pairs],
        ),
    ]
    exploratory_paired = [
        ExploratoryOutcomeResult(
            metric=name,
            cipheraudit=summarize_numeric(xs),
            conventional=summarize_numeric(ys),
            wilcoxon=wilcoxon_signed_rank(xs, ys),
        )
        for name, xs, ys in exploratory_specs
    ]

    sess1_ca = [o for o in observations if o.session_number == 1 and o.condition == "cipheraudit"]
    sess1_conv = [o for o in observations if o.session_number == 1 and o.condition == "conventional"]
    order_effect_checks = [
        mann_whitney_u(
            [o.comprehension_score for o in sess1_ca],
            [o.comprehension_score for o in sess1_conv],
            metric="session1_comprehension_score",
        ),
        mann_whitney_u(
            [o.task2_tau_b for o in sess1_ca],
            [o.task2_tau_b for o in sess1_conv],
            metric="session1_task2_kendall_tau_b",
        ),
        mann_whitney_u(
            [float(o.findings_fixed_cipheraudit) for o in sess1_ca],
            [float(o.findings_fixed_cipheraudit) for o in sess1_conv],
            metric="session1_findings_fixed_cipheraudit",
        ),
        mann_whitney_u(
            [float(o.findings_fixed_testssl) for o in sess1_ca],
            [float(o.findings_fixed_testssl) for o in sess1_conv],
            metric="session1_findings_fixed_testssl",
        ),
        mann_whitney_u(
            [o.sus_score for o in sess1_ca],
            [o.sus_score for o in sess1_conv],
            metric="session1_sus_score",
        ),
    ]

    server_breakdown: list[ServerConditionBreakdown] = []
    for srv in ("nginx", "apache"):
        for cond in ("cipheraudit", "conventional"):
            subset = [o for o in observations if o.server_type == srv and o.condition == cond]
            if not subset:
                continue
            n_sub = len(subset)
            server_breakdown.append(
                ServerConditionBreakdown(
                    server_type=srv,
                    condition=cond,
                    n=n_sub,
                    comprehension_score=summarize_numeric([o.comprehension_score for o in subset]),
                    task2_tau_b=summarize_numeric([o.task2_tau_b for o in subset]),
                    findings_fixed_cipheraudit=summarize_numeric(
                        [float(o.findings_fixed_cipheraudit) for o in subset]
                    ),
                    findings_fixed_testssl=summarize_numeric(
                        [float(o.findings_fixed_testssl) for o in subset]
                    ),
                    full_pass_rate_cipheraudit=sum(1 for o in subset if o.full_pass_cipheraudit) / n_sub,
                    full_pass_rate_testssl=sum(1 for o in subset if o.full_pass_testssl) / n_sub,
                    task_time_sec=summarize_numeric([o.task_time_sec for o in subset]),
                    confidence=summarize_numeric([o.confidence for o in subset]),
                    sus_score=summarize_numeric([o.sus_score for o in subset]),
                    docs_opened_count=summarize_numeric([float(o.docs_opened_count) for o in subset]),
                )
            )

    return Rq4AnalysisReport(
        n_participants=n_participants,
        n_observations=len(observations),
        group_counts=group_counts,
        server_counts=server_counts,
        primary_outcomes_cipheraudit=[h1_ca, h2_ca, h3_ca],
        primary_outcomes_testssl=[h1_ts, h2_ts, h3_ts],
        mcnemar_cipheraudit=_build_mcnemar(pairs, use_testssl=False, label="full_remediation_cipheraudit"),
        mcnemar_testssl=_build_mcnemar(pairs, use_testssl=True, label="full_remediation_testssl"),
        exploratory_paired=exploratory_paired,
        order_effect_checks=order_effect_checks,
        server_breakdown=server_breakdown,
    )


def analyze_study_csv(csv_path: Path) -> Rq4AnalysisReport:
    """Load CSV data from ``csv_path`` and execute the complete RQ4 statistical pipeline."""
    observations = load_study_csv(csv_path)
    return analyze_observations(observations)


def _fmt_or(odds_ratio: float | None) -> str:
    if odds_ratio is None:
        return "N/A"
    if math.isinf(odds_ratio):
        return "inf"
    return f"{odds_ratio:.2f}"


def render_markdown_report(report: Rq4AnalysisReport) -> str:
    """Format an Rq4AnalysisReport as a thesis-ready Markdown summary."""
    lines: list[str] = [
        "# RQ4 Exploratory User Study Statistical Report",
        "",
        f"* **Participants (paired):** $N = {report.n_participants}$ ({report.n_observations} observations)",
        f"* **Counterbalancing Groups:** {report.group_counts}",
        f"* **Server Strata:** {report.server_counts}",
        "",
        "## 1. Primary Outcome Family (Holm-Bonferroni Adjusted across 3 Tests)",
        "",
        "### 1A. Primary Family Using `findings_fixed_cipheraudit` for H3",
        "",
        "| Hypothesis | Metric | CipherAudit Med (IQR) | Conventional Med (IQR) | "
        "$W^+$ / $W^-$ ($n_{nz}$) | Raw $p$ | Holm $p_{\\text{adj}}$ | $r_{rb}$ [95% CI] |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for row in report.primary_outcomes_cipheraudit:
        w = row.wilcoxon
        lines.append(
            f"| {row.hypothesis} | `{row.metric}` | "
            f"{row.cipheraudit.median:.2f} ({row.cipheraudit.iqr:.2f}) | "
            f"{row.conventional.median:.2f} ({row.conventional.iqr:.2f}) | "
            f"{w.w_plus:.1f} / {w.w_minus:.1f} ({w.n_nonzero}, {w.method}) | "
            f"{w.p_value:.4f} | {row.holm_adjusted_p:.4f} | "
            f"{w.rank_biserial:+.3f} [{w.ci_low:+.3f}, {w.ci_high:+.3f}] |"
        )

    lines.extend([
        "",
        "### 1B. Primary Family Cross-Check Using `findings_fixed_testssl` for H3",
        "",
        "| Hypothesis | Metric | CipherAudit Med (IQR) | Conventional Med (IQR) | "
        "$W^+$ / $W^-$ ($n_{nz}$) | Raw $p$ | Holm $p_{\\text{adj}}$ | $r_{rb}$ [95% CI] |",
        "|---|---|---|---|---|---|---|---|",
    ])
    for row in report.primary_outcomes_testssl:
        w = row.wilcoxon
        lines.append(
            f"| {row.hypothesis} | `{row.metric}` | "
            f"{row.cipheraudit.median:.2f} ({row.cipheraudit.iqr:.2f}) | "
            f"{row.conventional.median:.2f} ({row.conventional.iqr:.2f}) | "
            f"{w.w_plus:.1f} / {w.w_minus:.1f} ({w.n_nonzero}, {w.method}) | "
            f"{w.p_value:.4f} | {row.holm_adjusted_p:.4f} | "
            f"{w.rank_biserial:+.3f} [{w.ci_low:+.3f}, {w.ci_high:+.3f}] |"
        )

    lines.extend([
        "",
        "## 2. Exploratory Outcomes (Unadjusted)",
        "",
        "### 2A. Binary Full-Remediation Pass Rate (McNemar Exact Binomial Test)",
        "",
        "| Verifier | CipherAudit Pass | Conventional Pass | Both Pass ($a$) | CA Only ($b$) | "
        "Conv Only ($c$) | Both Fail ($d$) | Odds Ratio | Exact $p$ |",
        "|---|---|---|---|---|---|---|---|---|",
    ])
    for mc in (report.mcnemar_cipheraudit, report.mcnemar_testssl):
        lines.append(
            f"| `{mc.label}` | {mc.cipheraudit_pass_rate:.1%} | {mc.conventional_pass_rate:.1%} | "
            f"{mc.a_both_pass} | {mc.b_cipheraudit_only} | {mc.c_conventional_only} | "
            f"{mc.d_both_fail} | {_fmt_or(mc.odds_ratio)} | {mc.p_value:.4f} |"
        )

    lines.extend([
        "",
        "### 2B. Paired Exploratory Measures (Wilcoxon Signed-Rank)",
        "",
        "| Metric | CipherAudit Mean (SD) / Med (IQR) | Conventional Mean (SD) / Med (IQR) | "
        "$W^+$ / $W^-$ ($n_{nz}$) | Raw $p$ | $r_{rb}$ [95% CI] |",
        "|---|---|---|---|---|---|",
    ])
    for exp in report.exploratory_paired:
        w = exp.wilcoxon
        lines.append(
            f"| `{exp.metric}` | "
            f"{exp.cipheraudit.mean:.2f} ({exp.cipheraudit.sd:.2f}) / "
            f"{exp.cipheraudit.median:.2f} ({exp.cipheraudit.iqr:.2f}) | "
            f"{exp.conventional.mean:.2f} ({exp.conventional.sd:.2f}) / "
            f"{exp.conventional.median:.2f} ({exp.conventional.iqr:.2f}) | "
            f"{w.w_plus:.1f} / {w.w_minus:.1f} ({w.n_nonzero}) | "
            f"{w.p_value:.4f} | {w.rank_biserial:+.3f} [{w.ci_low:+.3f}, {w.ci_high:+.3f}] |"
        )

    lines.extend([
        "",
        "## 3. Order-Effect Check (Session 1 Between-Subjects Mann-Whitney U)",
        "",
        "| Metric | $n_{\\text{CA-1st}}$ | $n_{\\text{Conv-1st}}$ | $U_{\\text{CA}}$ | $U_{\\text{Conv}}$ | "
        "$z$ | $p$ | $r$ |",
        "|---|---|---|---|---|---|---|---|",
    ])
    for mw in report.order_effect_checks:
        lines.append(
            f"| `{mw.metric}` | {mw.n_cipheraudit_first} | {mw.n_conventional_first} | "
            f"{mw.u_cipheraudit:.1f} | {mw.u_conventional:.1f} | "
            f"{mw.z_stat:.3f} | {mw.p_value:.4f} | {mw.rank_biserial:+.3f} |"
        )

    lines.extend([
        "",
        "## 4. Descriptive Breakdown by Server Type",
        "",
        "| Server | Condition | $n$ | Comp. Mean (SD) | $\\tau_b$ Med (IQR) | "
        "Fixed CA Mean (SD) | Fixed testssl Mean (SD) | Pass Rate (CA/TS) | Time s Med | SUS Mean (SD) |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ])
    for sb in report.server_breakdown:
        lines.append(
            f"| {sb.server_type} | {sb.condition} | {sb.n} | "
            f"{sb.comprehension_score.mean:.2f} ({sb.comprehension_score.sd:.2f}) | "
            f"{sb.task2_tau_b.median:.2f} ({sb.task2_tau_b.iqr:.2f}) | "
            f"{sb.findings_fixed_cipheraudit.mean:.2f} ({sb.findings_fixed_cipheraudit.sd:.2f}) | "
            f"{sb.findings_fixed_testssl.mean:.2f} ({sb.findings_fixed_testssl.sd:.2f}) | "
            f"{sb.full_pass_rate_cipheraudit:.0%} / {sb.full_pass_rate_testssl:.0%} | "
            f"{sb.task_time_sec.median:.0f} | "
            f"{sb.sus_score.mean:.1f} ({sb.sus_score.sd:.1f}) |"
        )
    return "\n".join(lines)


def _json_default(obj: object) -> object:
    if isinstance(obj, float) and math.isinf(obj):
        return "inf" if obj > 0 else "-inf"
    raise TypeError(f"Object of type {type(obj).__name__} is not JSON serializable")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m eval.rq4_user_study.analyze_rq4",
        description="Analyze RQ4 exploratory user study CSV data.",
    )
    parser.add_argument("csv_path", type=Path, help="Path to the completed study CSV file.")
    parser.add_argument(
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="Output format (default: markdown).",
    )
    args = parser.parse_args(argv)
    try:
        report = analyze_study_csv(args.csv_path)
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if args.format == "json":
        print(json.dumps(asdict(report), indent=2, default=_json_default))
    else:
        print(render_markdown_report(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
