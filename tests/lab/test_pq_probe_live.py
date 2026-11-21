"""Live hybrid-group probe against the lab. Run inside the lab network:
docker compose -f lab/docker-compose.yml run --rm labtest
"""

import pytest

from cipheraudit.config import ScanOptions
from cipheraudit.evaluation.rules import pq_readiness
from cipheraudit.evidence.pq_probe import probe_groups
from cipheraudit.evidence.ratelimit import RateLimiter
from cipheraudit.evidence.target_guard import resolve_target
from cipheraudit.orchestrator import run_scan

pytestmark = pytest.mark.lab


def statuses(host: str) -> dict[str, str]:
    target = resolve_target(host, 443, allow_private=True)
    return {r.name: r.status for r in probe_groups(target, host, 5.0, RateLimiter(4))}


def test_s16_accepts_only_x25519mlkem768() -> None:
    assert statuses("s16") == {
        "X25519MLKEM768": "supported",
        "SecP256r1MLKEM768": "not_supported",
        "SecP384r1MLKEM1024": "not_supported",
    }


def test_s01_control_accepts_no_hybrid_group() -> None:
    assert set(statuses("s01").values()) == {"not_supported"}


def test_s05_skips_probe_when_tls13_refused() -> None:
    target = resolve_target("s05", 443, allow_private=True)
    scan = run_scan(ScanOptions(host="s05", port=443, allow_private=True), target)
    assert scan.pq_groups is None
    assert pq_readiness(scan).ready is False
