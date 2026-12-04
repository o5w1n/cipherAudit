"""Remediation verification harness (M4, Thesis §3.5.3): fix rate, regression rate, and config validity."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Literal

import yaml

from cipheraudit.evaluation.rules import evaluate
from cipheraudit.evidence.config_parser import parse_config_file
from cipheraudit.remediation.diff import apply_remediation_to_config

CONFIG_FIXABLE_SCENARIOS = (
    "S03",
    "S04",
    "S05",
    "S06",
    "S07",
    "S08",
    "S15a",
    "S15b",
    "S17",
    "S19",
    "S20",
)
CERT_SCENARIOS = ("S09", "S10", "S11", "S12", "S13", "S14")


@dataclass(frozen=True)
class RemediationMetrics:
    total_scenarios: int
    config_valid_rate: float
    snippet_fix_rate: float
    regression_rate: float
    verify_agreement_rate: float
    cert_scenarios_fixed: int


def _config_file_for(scenario_dir: Path) -> tuple[Path, Literal["nginx", "apache"]]:
    nginx = scenario_dir / "nginx.conf"
    if nginx.exists():
        return nginx, "nginx"
    apache = scenario_dir / "httpd.conf"
    if apache.exists():
        return apache, "apache"
    raise FileNotFoundError(f"No nginx.conf or httpd.conf in {scenario_dir}")


def _syntax_balanced(text: str, server: Literal["nginx", "apache"]) -> bool:
    if not text.strip():
        return False
    if server == "nginx":
        return text.count("{") == text.count("}") and "ssl_protocols" in text
    return text.count("<VirtualHost") == text.count("</VirtualHost>") and "SSLProtocol" in text


def evaluate_config_remediation(scenarios_dir: Path, manifests_dir: Path) -> RemediationMetrics:
    """Evaluate offline config-snippet remediation across all config-fixable scenarios."""
    total_targeted = 0
    total_fixed = 0
    valid_configs = 0
    regressions = 0
    verify_agreements = 0

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        for scenario_id in CONFIG_FIXABLE_SCENARIOS:
            manifest = yaml.safe_load((manifests_dir / f"{scenario_id}.yaml").read_text(encoding="utf-8"))
            cfg_path, server = _config_file_for(scenarios_dir / scenario_id)
            scan_before, orig_text, server_type = parse_config_file(cfg_path, server=server)
            orig_findings = evaluate(scan_before)
            orig_ids = {f.id for f in orig_findings}
            expected_ids = {str(x) for x in manifest["expected_findings"]}
            targeted = orig_ids & expected_ids
            total_targeted += len(targeted)

            remediated_text = apply_remediation_to_config(orig_text, server_type, orig_findings)
            if _syntax_balanced(remediated_text, server_type):
                valid_configs += 1

            remediated_path = tmp_dir / f"{scenario_id}_{cfg_path.name}"
            remediated_path.write_text(remediated_text, encoding="utf-8")
            scan_after, _, _ = parse_config_file(remediated_path, server=server_type)
            after_ids = {f.id for f in evaluate(scan_after)}

            resolved = targeted - after_ids
            total_fixed += len(resolved)
            newly_introduced = after_ids - orig_ids
            if newly_introduced or after_ids:
                regressions += len(newly_introduced)
            if after_ids == set() and len(resolved) == len(targeted):
                verify_agreements += 1

    n = len(CONFIG_FIXABLE_SCENARIOS)
    return RemediationMetrics(
        total_scenarios=n,
        config_valid_rate=valid_configs / n if n else 0.0,
        snippet_fix_rate=total_fixed / total_targeted if total_targeted else 1.0,
        regression_rate=regressions / n if n else 0.0,
        verify_agreement_rate=verify_agreements / n if n else 0.0,
        cert_scenarios_fixed=0,
    )


def test_live_container_syntax(
    compose_file: Path,
    service: str,
    server: Literal["nginx", "apache"],
) -> bool:
    """Run nginx -t or httpd -t inside a running lab container."""
    cmd_inner = ["nginx", "-t"] if server == "nginx" else ["/usr/local/apache2/bin/httpd", "-t"]
    res = subprocess.run(
        ["docker", "compose", "-f", str(compose_file), "exec", "-T", service, *cmd_inner],
        capture_output=True,
        text=True,
        check=False,
    )
    return res.returncode == 0


def verify_live_remediated_syntax(
    compose_file: Path,
    scenarios_dir: Path,
    manifests_dir: Path,
) -> dict[str, bool]:
    """Write remediated configs into running containers as /tmp/remediated.conf and syntax-check each."""
    results: dict[str, bool] = {}
    for scenario_id in CONFIG_FIXABLE_SCENARIOS:
        manifest = yaml.safe_load((manifests_dir / f"{scenario_id}.yaml").read_text(encoding="utf-8"))
        openssl_ver = str(manifest.get("openssl", ""))
        cfg_path, server = _config_file_for(scenarios_dir / scenario_id)
        scan_before, orig_text, server_type = parse_config_file(cfg_path, server=server)
        orig_findings = evaluate(scan_before)
        remediated_text = apply_remediation_to_config(
            orig_text,
            server_type,
            orig_findings,
            tls13_capable=not openssl_ver.startswith("1.0."),
        )
        service = scenario_id.lower()
        write_cmd = [
            "docker",
            "compose",
            "-f",
            str(compose_file),
            "exec",
            "-T",
            service,
            "sh",
            "-c",
            "cat > /tmp/remediated.conf",
        ]
        write_res = subprocess.run(
            write_cmd,
            input=remediated_text,
            capture_output=True,
            text=True,
            check=False,
        )
        if write_res.returncode != 0:
            results[scenario_id] = False
            continue
        cmd_inner = (
            ["nginx", "-t", "-c", "/tmp/remediated.conf"]
            if server_type == "nginx"
            else ["/usr/local/apache2/bin/httpd", "-t", "-f", "/tmp/remediated.conf"]
        )
        syntax_res = subprocess.run(
            ["docker", "compose", "-f", str(compose_file), "exec", "-T", service, *cmd_inner],
            capture_output=True,
            text=True,
            check=False,
        )
        results[scenario_id] = syntax_res.returncode == 0
    return results


def main() -> int:
    args = sys.argv[1:]
    if len(args) == 4 and args[2] == "--live-compose":
        scenarios_dir = Path(args[0])
        manifests_dir = Path(args[1])
        compose_file = Path(args[3])
        metrics = evaluate_config_remediation(scenarios_dir, manifests_dir)
        live_syntax = verify_live_remediated_syntax(compose_file, scenarios_dir, manifests_dir)
        print(json.dumps({"metrics": asdict(metrics), "live_syntax": live_syntax}, indent=2))
        return 0 if all(live_syntax.values()) else 1
    if len(args) != 2:
        print("Usage: python -m eval.remediate <scenarios-dir> <manifests-dir> [--live-compose <compose-file>]")
        return 2
    metrics = evaluate_config_remediation(Path(args[0]), Path(args[1]))
    print(json.dumps(asdict(metrics), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
