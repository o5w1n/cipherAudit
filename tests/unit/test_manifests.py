from pathlib import Path
from typing import Any

import pytest
import yaml

from cipheraudit.data import RFC10024_GROUPS, named_groups
from cipheraudit.evaluation.rules import catalog

MANIFESTS = sorted((Path(__file__).parents[2] / "lab" / "manifests").glob("*.yaml"))
REQUIRED = {"id", "scenario", "title", "server", "endpoint", "expected_findings", "must_not_find", "pq_ready"}


def load(path: Path) -> dict[str, Any]:
    data: dict[str, Any] = yaml.safe_load(path.read_text(encoding="utf-8"))
    return data


def test_every_table_3_7_scenario_has_a_manifest() -> None:
    scenarios = {load(p)["scenario"] for p in MANIFESTS}
    assert scenarios == {f"S{n:02d}" for n in range(1, 21)}


@pytest.mark.parametrize("path", MANIFESTS, ids=lambda p: p.stem)
def test_manifest_shape(path: Path) -> None:
    m = load(path)
    assert m.keys() >= REQUIRED
    assert m["id"] == path.stem and m["server"] in ("nginx", "apache")
    expected, forbidden = set(m["expected_findings"]), set(m["must_not_find"])
    assert not expected & forbidden
    assert len(expected) == len(m["expected_findings"]) and len(forbidden) == len(m["must_not_find"])


def test_all_manifests_classify_the_same_rule_ids() -> None:
    vocabularies = {p.stem: frozenset(load(p)["expected_findings"] + load(p)["must_not_find"]) for p in MANIFESTS}
    assert len(set(vocabularies.values())) == 1, vocabularies


def test_manifest_vocabulary_matches_rule_pack() -> None:
    manifest_ids = frozenset(load(MANIFESTS[0])["expected_findings"] + load(MANIFESTS[0])["must_not_find"])
    assert manifest_ids == frozenset(catalog().keys())


def test_pq_expectations() -> None:
    names = {named_groups()[g].name for g in RFC10024_GROUPS}
    for path in MANIFESTS:
        m = load(path)
        if "pq_groups" in m:
            assert set(m["pq_groups"]) == names
            assert set(m["pq_groups"].values()) <= {"supported", "not_supported", "inconclusive"}
            assert m["pq_ready"] == ("supported" in m["pq_groups"].values())
    assert [p.stem for p in MANIFESTS if load(p)["pq_ready"]] == ["S16"]
