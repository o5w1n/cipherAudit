"""Detection accuracy evaluation against pre-registered scenario manifests (M3, RQ1)."""

from __future__ import annotations

import json
import math
import sys
from collections.abc import Mapping
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path

import yaml

from cipheraudit.config import ScanOptions
from cipheraudit.evaluation.scoring import sensitivity_analysis
from cipheraudit.evidence.target_guard import resolve_target
from cipheraudit.models.findings import Authorization, Report
from cipheraudit.orchestrator import build_report, run_scan


@dataclass(frozen=True)
class DetectionMetrics:
    per_scenario_exact_match: dict[str, bool]
    exact_match_rate: float
    tp: int
    fp: int
    fn: int
    tn: int
    precision: float
    precision_ci: tuple[float, float]
    recall: float
    recall_ci: tuple[float, float]
    f1: float
    inconclusive_count: int


def wilson_ci(successes: int, total: int, z: float = 1.959963984540054) -> tuple[float, float]:
    """95% Wilson score confidence interval (Wilson, 1927)."""
    if total <= 0:
        return (0.0, 0.0)
    p = successes / total
    z2 = z * z
    denom = 1.0 + z2 / total
    center = (p + z2 / (2.0 * total)) / denom
    half = (z * math.sqrt((p * (1.0 - p) / total) + (z2 / (4.0 * total * total)))) / denom
    return (max(0.0, center - half), min(1.0, center + half))


def _count_inconclusive(report: Report) -> int:
    scan = report.scan
    count = 0
    if scan.protocols is not None:
        count += sum(1 for v in scan.protocols.supported.values() if v is None)
    count += sum(1 for v in scan.vulns if v.status == "inconclusive")
    if scan.pq_groups is not None:
        count += sum(1 for g in scan.pq_groups if g.status == "inconclusive")
    return count


def evaluate_detection(reports: Mapping[str, Report], manifests_dir: Path) -> DetectionMetrics:
    exact_map: dict[str, bool] = {}
    tp = fp = fn = tn = inconclusive = 0

    for manifest_path in sorted(manifests_dir.glob("*.yaml")):
        manifest = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
        scenario_id = str(manifest["id"])
        if scenario_id not in reports:
            continue
        report = reports[scenario_id]
        found = {f.id for f in report.findings}
        expected = {str(x) for x in manifest["expected_findings"]}
        forbidden = {str(x) for x in manifest["must_not_find"]}

        pq_match = report.pq_ready == manifest["pq_ready"]
        exact_map[scenario_id] = (found == expected) and pq_match and (not report.scan.errors)

        tp += len(found & expected)
        fp += len(found & forbidden)
        fn += len(expected - found)
        tn += len(forbidden - found)
        inconclusive += _count_inconclusive(report)

    n_scenarios = len(exact_map)
    exact_rate = sum(1 for ok in exact_map.values() if ok) / n_scenarios if n_scenarios else 0.0
    prec_denom = tp + fp
    rec_denom = tp + fn
    precision = tp / prec_denom if prec_denom else 0.0
    recall = tp / rec_denom if rec_denom else 0.0
    f1 = (2.0 * precision * recall / (precision + recall)) if (precision + recall) else 0.0

    return DetectionMetrics(
        per_scenario_exact_match=exact_map,
        exact_match_rate=exact_rate,
        tp=tp,
        fp=fp,
        fn=fn,
        tn=tn,
        precision=precision,
        precision_ci=wilson_ci(tp, prec_denom),
        recall=recall,
        recall_ci=wilson_ci(tp, rec_denom),
        f1=f1,
        inconclusive_count=inconclusive,
    )


def scan_live_lab(manifests_dir: Path, ca_bundle: Path = Path("/pki/ca.pem")) -> dict[str, Report]:
    """Scan every manifest endpoint in a running lab network and return keyed Report objects."""
    reports: dict[str, Report] = {}
    auth = Authorization(method="flag", operator="eval.detect", confirmed_at=datetime.now(UTC).isoformat())
    for manifest_path in sorted(manifests_dir.glob("*.yaml")):
        manifest = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
        scenario_id = str(manifest["id"])
        endpoint = manifest["endpoint"]
        host = str(endpoint["host"])
        port = int(endpoint["port"])
        options = ScanOptions(
            host=host,
            port=port,
            timeout=5.0,
            rate=4.0,
            ca_bundle=ca_bundle,
            allow_private=True,
        )
        target = resolve_target(host, port, allow_private=True)
        scan_result = run_scan(options, target)
        reports[scenario_id] = build_report(scan_result, auth)
    return reports


def load_reports_dir(reports_dir: Path) -> dict[str, Report]:
    loaded: dict[str, Report] = {}
    for json_file in sorted(reports_dir.glob("*.json")):
        loaded[json_file.stem] = Report.model_validate_json(json_file.read_text(encoding="utf-8"))
    return loaded


def main() -> int:
    args = sys.argv[1:]
    if len(args) >= 2 and args[0] == "--live":
        manifests_dir = Path(args[1])
        out_dir: Path | None = None
        if len(args) == 4 and args[2] == "--out-dir":
            out_dir = Path(args[3])
        elif len(args) != 2:
            print("Usage: python -m eval.detect --live <manifests-dir> [--out-dir <reports-dir>]")
            return 2
        reports = scan_live_lab(manifests_dir)
        if out_dir is not None:
            out_dir.mkdir(parents=True, exist_ok=True)
            for sid, report in reports.items():
                (out_dir / f"{sid}.json").write_text(report.model_dump_json(indent=2), encoding="utf-8")
        metrics = evaluate_detection(reports, manifests_dir)
        sens_rows = sensitivity_analysis({sid: r.scan for sid, r in reports.items()})
        output = {
            "detection": asdict(metrics),
            "per_scenario": {
                sid: {
                    "score": r.score,
                    "grade": r.grade,
                    "findings": [f.id for f in r.findings],
                    "pq_ready": r.pq_ready,
                }
                for sid, r in sorted(reports.items())
            },
            "sensitivity": {
                "min_kendall_tau_b": min((row.tau_b for row in sens_rows), default=1.0),
                "max_class_changes": max((row.class_changes for row in sens_rows), default=0),
                "max_grade_changes": max((row.grade_changes for row in sens_rows), default=0),
                "rows": [asdict(row) for row in sens_rows],
            },
        }
        print(json.dumps(output, indent=2))
        return 0
    if len(args) != 2:
        print("Usage: python -m eval.detect <reports-dir> <manifests-dir>")
        print("       python -m eval.detect --live <manifests-dir> [--out-dir <reports-dir>]")
        return 2
    reports = load_reports_dir(Path(args[0]))
    metrics = evaluate_detection(reports, Path(args[1]))
    print(json.dumps(asdict(metrics), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
