"""Unit and end-to-end tests for RQ2 (expert panel) and RQ4 (user study) evaluation scripts."""

from __future__ import annotations

import csv
import json
import math
from pathlib import Path
from typing import Any

import pytest
import yaml

from cipheraudit.evaluation.rules import catalog, make_finding, rule_pack_version
from cipheraudit.evaluation.scoring import prioritise, score
from eval.rq2_expert_panel.analyze_rq2 import (
    INT_TO_GRADE,
    INT_TO_SEVERITY,
    MULTI_FINDING_SCENARIOS,
    SCORED_SCENARIOS,
    SEVERITY_TO_INT,
    evaluate_rq2,
    generate_demo_responses,
    kendall_w,
    krippendorff_alpha_ordinal,
    weighted_cohen_kappa,
)
from eval.rq4_user_study.analyze_rq4 import (
    EXPECTED_TABLE_3_8,
    REFERENCE_PRIORITIES,
    REQUIRED_COLUMNS,
    analyze_study_csv,
    compute_sus_score,
    holm_bonferroni,
    mcnemar_exact,
    render_markdown_report,
    task2_kendall_tau_b,
    wilcoxon_signed_rank,
)
from eval.rq4_user_study.analyze_rq4 import (
    main as rq4_main,
)

MANIFESTS_DIR = Path(__file__).parents[2] / "lab" / "manifests"
TEMPLATE_CSV = Path(__file__).parents[2] / "eval" / "rq4_user_study" / "study_data_template.csv"


# ---------------------------------------------------------------------------
# RQ2 tests
# ---------------------------------------------------------------------------


def test_krippendorff_alpha_ordinal_agreement_and_missing_values() -> None:
    perfect = [
        [0, 1, 2, 3, 4],
        [0, 1, 2, 3, 4],
        [0, 1, 2, 3, 4],
    ]
    assert krippendorff_alpha_ordinal(perfect) == pytest.approx(1.0)

    single_category = [[2, 2, 2], [2, 2, 2]]
    assert krippendorff_alpha_ordinal(single_category) == pytest.approx(1.0)

    # Missing observations (None) and unpairable column (only 1 rating) handled cleanly
    with_missing: list[list[int | None]] = [
        [0, 1, None, 3, 4, 2],
        [0, 1, 2, 3, None, None],
        [None, 1, 2, 3, 4, None],
    ]
    assert krippendorff_alpha_ordinal(with_missing) == pytest.approx(1.0)

    # Adjacent ordinal disagreement (|2-3|=1) yields higher alpha than extreme disagreement (|0-4|=4)
    near_miss = [
        [0, 1, 2, 3, 4],
        [0, 1, 3, 3, 4],
    ]
    far_miss = [
        [0, 1, 0, 3, 4],
        [0, 1, 4, 3, 4],
    ]
    alpha_near = krippendorff_alpha_ordinal(near_miss)
    alpha_far = krippendorff_alpha_ordinal(far_miss)
    assert 0.0 < alpha_far < alpha_near < 1.0


def test_kendall_w_agreement_and_ties() -> None:
    perfect = [
        [1.0, 2.0, 3.0, 4.0],
        [1.0, 2.0, 3.0, 4.0],
        [1.0, 2.0, 3.0, 4.0],
    ]
    assert kendall_w(perfect) == pytest.approx(1.0)

    perfect_tied = [
        [1.0, 1.0, 3.0, 4.0],
        [1.0, 1.0, 3.0, 4.0],
    ]
    assert kendall_w(perfect_tied) == pytest.approx(1.0)

    reversed_two = [
        [1.0, 2.0, 3.0],
        [3.0, 2.0, 1.0],
    ]
    assert kendall_w(reversed_two) == pytest.approx(0.0)

    partial_tied = [
        [1.0, 1.0, 3.0, 4.0],
        [1.0, 2.0, 3.0, 4.0],
    ]
    w_partial = kendall_w(partial_tied)
    assert 0.8 < w_partial < 1.0


def test_weighted_cohen_kappa_linear_and_quadratic() -> None:
    cats = [0, 1, 2, 3, 4]
    y = [0, 1, 2, 3, 4, 2, 1]
    assert weighted_cohen_kappa(y, y, cats, "linear") == pytest.approx(1.0)
    assert weighted_cohen_kappa(y, y, cats, "quadratic") == pytest.approx(1.0)

    # Off-by-one ordinal disagreements are penalized less under quadratic weights than linear weights
    y1 = [0, 1, 2, 3, 4, 1, 2, 3]
    y2 = [0, 2, 2, 3, 4, 1, 3, 3]
    k_lin = weighted_cohen_kappa(y1, y2, cats, "linear")
    k_quad = weighted_cohen_kappa(y1, y2, cats, "quadratic")
    assert 0.5 < k_lin < k_quad < 1.0


def _build_cipheraudit_matching_rq2_payload() -> dict[str, Any]:
    """Construct a synthetic 2-expert + consensus payload matching CipherAudit across all 29 rules & 18 scenarios."""
    rules_map = catalog()
    rule_ids = sorted(rules_map.keys())

    part_a_con: dict[str, Any] = {}
    part_a_exp: dict[str, Any] = {}
    for rid in rule_ids:
        ref0 = rules_map[rid]["refs"][0]
        sev = INT_TO_SEVERITY[SEVERITY_TO_INT[make_finding(rid, {}).severity.value]]
        part_a_con[rid] = {
            "std": str(ref0["std"]),
            "section": str(ref0["section"]),
            "severity": sev,
            "defensible_alternatives": [],
        }
        part_a_exp[rid] = {
            "std": str(ref0["std"]),
            "section": str(ref0["section"]),
            "severity": sev,
        }

    part_b_s_con: dict[str, Any] = {}
    part_b_p_con: dict[str, list[str]] = {}
    for sid in SCORED_SCENARIOS:
        manifest = yaml.safe_load((MANIFESTS_DIR / f"{sid}.yaml").read_text(encoding="utf-8"))
        expected_ids = [str(x) for x in manifest["expected_findings"]]
        ordered = prioritise([make_finding(rid, {}) for rid in expected_ids])
        bd = score(ordered, complete=True)
        assert bd.score is not None
        part_b_s_con[sid] = {"grade": bd.grade, "rank": float(bd.score)}
        if sid in MULTI_FINDING_SCENARIOS:
            part_b_p_con[sid] = [f.id for f in ordered]

    expert_block = {
        "part_a": part_a_exp,
        "part_b_scenarios": part_b_s_con,
        "part_b_priority": part_b_p_con,
    }
    return {
        "metadata": {
            "rule_pack_version": rule_pack_version(),
            "is_synthetic_demo": True,
        },
        "experts": {
            "expert_1": expert_block,
            "expert_2": json.loads(json.dumps(expert_block)),
        },
        "consensus": {
            "part_a": part_a_con,
            "part_b_scenarios": json.loads(json.dumps(part_b_s_con)),
            "part_b_priority": json.loads(json.dumps(part_b_p_con)),
        },
    }


def test_evaluate_rq2_perfect_match_and_perturbations() -> None:
    exact_payload = _build_cipheraudit_matching_rq2_payload()
    rep = evaluate_rq2(exact_payload, manifests_dir=MANIFESTS_DIR)

    assert rep.inter_rater.num_experts == 2
    assert rep.inter_rater.part_a_severity_krippendorff_alpha == pytest.approx(1.0)
    assert rep.inter_rater.part_b_grade_krippendorff_alpha == pytest.approx(1.0)
    assert rep.inter_rater.part_b_rank_kendall_w == pytest.approx(1.0)

    assert rep.standards_mapping.total_rules == 29
    assert rep.standards_mapping.primary_ref_exact_rate == pytest.approx(1.0)
    assert rep.standards_mapping.any_ref_exact_rate == pytest.approx(1.0)
    assert rep.standards_mapping.mismatch_count == 0

    assert rep.severity_agreement.exact_rate == pytest.approx(1.0)
    assert rep.severity_agreement.weighted_kappa_linear == pytest.approx(1.0)
    assert rep.severity_agreement.weighted_kappa_quadratic == pytest.approx(1.0)

    assert rep.grade_agreement.total_scenarios == 18
    assert rep.grade_agreement.exact_rate == pytest.approx(1.0)
    assert rep.grade_agreement.weighted_kappa_linear == pytest.approx(1.0)
    assert rep.grade_agreement.weighted_kappa_quadratic == pytest.approx(1.0)

    assert rep.scenario_ranking.kendall_tau_b == pytest.approx(1.0)
    assert rep.within_scenario_priority.total_scenarios == 8
    assert rep.within_scenario_priority.exact_order_rate == pytest.approx(1.0)
    assert rep.within_scenario_priority.mean_kendall_tau_b == pytest.approx(1.0)

    # Perturbed payload: exercise mismatch, same-pub defensible, severity/grade disagreement, priority swap
    perturbed = json.loads(json.dumps(exact_payload))
    perturbed["consensus"]["part_a"]["VULN_HEARTBLEED"]["std"] = "RFC-9325"
    perturbed["consensus"]["part_a"]["VULN_HEARTBLEED"]["section"] = "4.2"
    perturbed["consensus"]["part_a"]["HSTS_MISSING"]["section"] = "4.1"
    perturbed["consensus"]["part_a"]["HSTS_MISSING"]["defensible_alternatives"] = [
        {"std": "NIST-SP-800-52r2", "section": "4.5.2"}
    ]
    perturbed["consensus"]["part_a"]["CIPHER_CBC"]["severity"] = "Medium"
    perturbed["consensus"]["part_b_scenarios"]["S08"]["grade"] = INT_TO_GRADE[0]  # F instead of actual grade
    s05_order = perturbed["consensus"]["part_b_priority"]["S05"]
    s05_order[0], s05_order[1] = s05_order[1], s05_order[0]

    rep_pert = evaluate_rq2(perturbed, manifests_dir=MANIFESTS_DIR)
    assert rep_pert.standards_mapping.mismatch_count == 1
    assert rep_pert.standards_mapping.mismatch_rules == ["VULN_HEARTBLEED"]
    assert rep_pert.standards_mapping.any_ref_same_pub_defensible_matches == 1
    assert len(rep_pert.severity_agreement.disagreements) == 1
    assert rep_pert.severity_agreement.weighted_kappa_quadratic < 1.0
    assert len(rep_pert.grade_agreement.disagreements) == 1
    assert rep_pert.grade_agreement.weighted_kappa_quadratic < 1.0
    assert rep_pert.within_scenario_priority.exact_order_matches == 7
    assert rep_pert.within_scenario_priority.mean_kendall_tau_b < 1.0

    # Built-in synthetic demo generator also evaluates cleanly
    demo_report = evaluate_rq2(generate_demo_responses(manifests_dir=MANIFESTS_DIR), manifests_dir=MANIFESTS_DIR)
    assert demo_report.is_synthetic_demo is True
    assert demo_report.standards_mapping.total_rules == 29


# ---------------------------------------------------------------------------
# RQ4 tests
# ---------------------------------------------------------------------------


def test_compute_sus_score_extremes_neutral_and_validation() -> None:
    assert compute_sus_score([5, 1, 5, 1, 5, 1, 5, 1, 5, 1]) == pytest.approx(100.0)
    assert compute_sus_score([1, 5, 1, 5, 1, 5, 1, 5, 1, 5]) == pytest.approx(0.0)
    assert compute_sus_score([3] * 10) == pytest.approx(50.0)
    assert compute_sus_score([4, 2, 5, 2, 4, 1, 5, 2, 4, 2]) == pytest.approx(82.5)

    with pytest.raises(ValueError):
        compute_sus_score([3] * 9)
    with pytest.raises(ValueError):
        compute_sus_score([6, 3, 3, 3, 3, 3, 3, 3, 3, 3])


def test_task2_kendall_tau_b_scenarios_a_and_b() -> None:
    ref_a = list(REFERENCE_PRIORITIES["A"])
    assert task2_kendall_tau_b(ref_a, "A") == pytest.approx(1.0)
    assert task2_kendall_tau_b(list(reversed(ref_a)), "study_A") == pytest.approx(-1.0)

    swapped_a = [ref_a[1], ref_a[0], ref_a[2], ref_a[3]]
    assert task2_kendall_tau_b(swapped_a, "A") == pytest.approx(4.0 / 6.0)

    ref_b = list(REFERENCE_PRIORITIES["B"])
    assert task2_kendall_tau_b(ref_b, "B") == pytest.approx(1.0)

    with pytest.raises(ValueError):
        task2_kendall_tau_b(["DH_WEAK", "DH_WEAK", "CIPHER_CBC", "PROTO_LEGACY_TLS"], "A")


def test_wilcoxon_signed_rank_exact_ties_zero_drop_and_normal_approx() -> None:
    # Textbook n=6 all positive -> 2 * (1 / 2^6) = 0.03125
    res = wilcoxon_signed_rank([10, 12, 13, 14, 15, 16], [9, 10, 10, 10, 10, 10])
    assert res.n_pairs == 6
    assert res.n_nonzero == 6
    assert res.w_plus == pytest.approx(21.0)
    assert res.w_minus == pytest.approx(0.0)
    assert res.method == "exact"
    assert res.p_value == pytest.approx(0.03125)
    assert res.rank_biserial == pytest.approx(1.0)
    assert 0.0 < res.ci_low < res.ci_high == pytest.approx(1.0)

    # Zero differences dropped
    res_zeros = wilcoxon_signed_rank([5, 5, 7, 10], [5, 5, 6, 8])
    assert res_zeros.n_pairs == 4
    assert res_zeros.n_nonzero == 2
    assert res_zeros.w_plus == pytest.approx(3.0)
    assert res_zeros.w_minus == pytest.approx(0.0)
    assert res_zeros.ci_low == -1.0 and res_zeros.ci_high == 1.0  # n <= 3 fallback

    # Exact tied-difference permutation DP: diffs [+1, +1, -1, +2] -> p = 0.5
    res_ties = wilcoxon_signed_rank([1, 1, 0, 2], [0, 0, 1, 0])
    assert res_ties.method == "exact"
    assert res_ties.w_plus == pytest.approx(8.0)
    assert res_ties.w_minus == pytest.approx(2.0)
    assert res_ties.p_value == pytest.approx(0.5)
    assert res_ties.rank_biserial == pytest.approx(0.6)

    # Large n (> 20) exercises normal approximation with tie correction
    x_large = [10.0 + (i % 5) for i in range(24)]
    y_large = [8.0 + (i % 3) for i in range(24)]
    res_large = wilcoxon_signed_rank(x_large, y_large)
    assert res_large.method == "normal_approx"
    assert 0.0 <= res_large.p_value <= 1.0
    assert -1.0 <= res_large.ci_low <= res_large.rank_biserial <= res_large.ci_high <= 1.0

    # All identical pairs
    res_deg = wilcoxon_signed_rank([3, 3, 3], [3, 3, 3])
    assert res_deg.method == "degenerate"
    assert res_deg.p_value == pytest.approx(1.0)
    assert res_deg.rank_biserial == pytest.approx(0.0)


def test_holm_bonferroni_and_mcnemar_exact() -> None:
    adjusted = holm_bonferroni([0.01, 0.04, 0.03])
    assert adjusted == pytest.approx([0.03, 0.06, 0.06])

    adjusted_capped = holm_bonferroni([0.4, 0.6, 0.8])
    assert adjusted_capped == pytest.approx([1.0, 1.0, 1.0])

    or_inf, p_8_0 = mcnemar_exact(8, 0)
    assert or_inf == math.inf
    assert p_8_0 == pytest.approx(2.0 * (0.5**8))

    or_even, p_5_5 = mcnemar_exact(5, 5)
    assert or_even == pytest.approx(1.0)
    assert p_5_5 == pytest.approx(1.0)

    or_none, p_0_0 = mcnemar_exact(0, 0)
    assert or_none is None
    assert p_0_0 == pytest.approx(1.0)

    or_7_1, p_7_1 = mcnemar_exact(7, 1)
    assert or_7_1 == pytest.approx(7.0)
    assert p_7_1 == pytest.approx(2.0 * (1 + 8) * (0.5**8))


def test_analyze_study_csv_end_to_end_synthetic_n12(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    csv_path = tmp_path / "study_n12.csv"
    groups = ["G1", "G2", "G3", "G4"] * 3  # 12 participants, 3 per group

    rows: list[list[object]] = []
    for idx in range(12):
        pid = f"P{idx + 1:02d}"
        group = groups[idx]
        # Balance nginx (6) vs apache (6) across G1..G4
        server = "nginx" if idx % 2 == 0 else "apache"
        for session in (1, 2):
            condition, scenario = EXPECTED_TABLE_3_8[(group, session)]
            ref = list(REFERENCE_PRIORITIES[scenario])
            if condition == "cipheraudit":
                comp = 10 + (idx % 3)  # 10..12
                ranks = ref  # tau_b = 1.0
                fixed_ca = 4
                fixed_ts = 4 if idx != 11 else 3
                cfg_valid = 1
                regressions = 0
                time_sec = 460 + idx * 15
                conf = 4 if idx % 2 == 0 else 5
                sus = [4, 2, 5, 2, 4, 1, 5, 2, 4, 2]  # SUS = 82.5
                docs = 2 + (idx % 2)
            else:
                comp = 6 + (idx % 3)  # 6..8
                # Scrambled order: swap 1st & 2nd and 3rd & 4th -> tau_b = 0.333...
                ranks = [ref[1], ref[0], ref[3], ref[2]]
                fixed_ca = 2 if idx < 9 else 3
                fixed_ts = fixed_ca
                cfg_valid = 1
                regressions = 0 if idx < 10 else 1
                time_sec = 780 + idx * 10
                conf = 2 if idx % 2 == 0 else 3
                sus = [3, 3, 2, 4, 3, 3, 3, 4, 2, 4]  # SUS = 37.5
                docs = 6 + (idx % 3)

            rows.append([
                pid,
                group,
                server,
                session,
                condition,
                scenario,
                comp,
                ranks[0],
                ranks[1],
                ranks[2],
                ranks[3],
                fixed_ca,
                fixed_ts,
                cfg_valid,
                regressions,
                time_sec,
                conf,
                *sus,
                docs,
            ])

    with csv_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(REQUIRED_COLUMNS)
        writer.writerows(rows)

    report = analyze_study_csv(csv_path)
    assert report.n_participants == 12
    assert report.n_observations == 24
    assert report.group_counts == {"G1": 3, "G2": 3, "G3": 3, "G4": 3}
    assert report.server_counts == {"apache": 6, "nginx": 6}

    assert [r.hypothesis for r in report.primary_outcomes_cipheraudit] == ["H1", "H2", "H3"]
    assert [r.hypothesis for r in report.primary_outcomes_testssl] == ["H1", "H2", "H3"]
    for primary in report.primary_outcomes_cipheraudit + report.primary_outcomes_testssl:
        assert primary.wilcoxon.p_value < 0.01
        assert primary.holm_adjusted_p >= primary.wilcoxon.p_value
        assert primary.holm_adjusted_p < 0.05
        assert primary.wilcoxon.rank_biserial == pytest.approx(1.0)

    mc_ca = report.mcnemar_cipheraudit
    assert mc_ca.a_both_pass == 0
    assert mc_ca.b_cipheraudit_only == 12
    assert mc_ca.c_conventional_only == 0
    assert mc_ca.d_both_fail == 0
    assert mc_ca.p_value < 0.001

    mc_ts = report.mcnemar_testssl
    assert mc_ts.b_cipheraudit_only == 11
    assert mc_ts.d_both_fail == 1

    exp_metrics = {e.metric for e in report.exploratory_paired}
    assert exp_metrics == {"task_time_sec", "confidence", "sus_score", "docs_opened_count"}
    sus_row = next(e for e in report.exploratory_paired if e.metric == "sus_score")
    assert sus_row.cipheraudit.mean == pytest.approx(82.5)
    assert sus_row.conventional.mean == pytest.approx(37.5)

    assert len(report.order_effect_checks) == 5
    for mw in report.order_effect_checks:
        assert mw.n_cipheraudit_first == 6
        assert mw.n_conventional_first == 6

    assert len(report.server_breakdown) == 4
    assert {(b.server_type, b.condition) for b in report.server_breakdown} == {
        ("nginx", "cipheraudit"),
        ("nginx", "conventional"),
        ("apache", "cipheraudit"),
        ("apache", "conventional"),
    }

    md = render_markdown_report(report)
    assert "# RQ4 Exploratory User Study Statistical Report" in md
    assert "Holm-Bonferroni Adjusted across 3 Tests" in md
    assert "McNemar Exact Binomial Test" in md

    exit_code = rq4_main([str(csv_path), "--format", "json"])
    assert exit_code == 0
    parsed_json = json.loads(capsys.readouterr().out)
    assert parsed_json["n_participants"] == 12


def test_study_data_template_csv_schema_and_empty_parse() -> None:
    with TEMPLATE_CSV.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        assert reader.fieldnames == list(REQUIRED_COLUMNS)
        assert list(reader) == []
    with pytest.raises(ValueError, match="empty dataset"):
        analyze_study_csv(TEMPLATE_CSV)
