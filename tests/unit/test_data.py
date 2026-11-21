import re

from cipheraudit.data import RFC10024_GROUPS, cipher_suites, named_groups
from cipheraudit.evaluation.rules import catalog, rule_pack_version, standards_registry
from cipheraudit.models.results import ProtocolVersion

CATEGORIES = {"NULL", "ANON", "EXPORT", "RC4", "DES", "3DES", "CBC", "AEAD", "OTHER"}


def _syllables(word: str) -> int:
    cleaned = re.sub(r"[^a-z]", "", word.lower())
    if not cleaned:
        return 1
    groups = re.findall(r"[aeiouy]+", cleaned)
    count = len(groups)
    if cleaned.endswith("e") and not cleaned.endswith(("le", "ye")) and count > 1:
        count -= 1
    return max(1, count)


def flesch_kincaid_grade(text: str) -> float:
    sentences = [s for s in re.split(r"[.!?]+", text.strip()) if s.strip()]
    words = re.findall(r"[A-Za-z0-9]+(?:[-'.][A-Za-z0-9]+)*", text)
    if not sentences or not words:
        return 0.0
    syllables = sum(_syllables(w) for w in words)
    return 0.39 * (len(words) / len(sentences)) + 11.8 * (syllables / len(words)) - 15.59


def test_cipher_registry_integrity() -> None:
    suites = cipher_suites()
    assert len(suites) > 300
    for code, s in suites.items():
        assert code == s.code and 0 <= code <= 0xFFFF
        assert s.category in CATEGORIES
        assert s.protocols, s.iana
        assert s.iana.startswith("TLS_")


def test_known_suites_classified() -> None:
    s = cipher_suites()
    assert s[0x000A].category == "3DES" and s[0x000A].block_bits == 64 and not s[0x000A].fs
    assert s[0xC02F].category == "AEAD" and s[0xC02F].fs and s[0xC02F].openssl == "ECDHE-RSA-AES128-GCM-SHA256"
    assert s[0x0005].category == "RC4"
    assert s[0x0003].category == "EXPORT" and s[0x0003].kx == "RSA_EXPORT"
    assert s[0x1301].protocols == (ProtocolVersion.TLS13,)
    assert s[0xC013].category == "CBC" and ProtocolVersion.SSL3 in s[0xC013].protocols
    assert s[0x0034].category == "ANON"


def test_groups_include_hybrid_pq() -> None:
    groups = named_groups()
    assert groups[0x11EC].name == "X25519MLKEM768" and groups[0x11EC].kind == "pq_hybrid"
    assert groups[0x001D].kind == "ec"


def test_rfc10024_groups() -> None:
    groups = named_groups()
    names = [groups[g].name for g in RFC10024_GROUPS]
    assert names == ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"]
    assert all(groups[g].kind == "pq_hybrid" for g in RFC10024_GROUPS)


def test_rule_pack_complete() -> None:
    assert rule_pack_version() == "1.0.0"
    rules = catalog()
    assert len(rules) == 29
    for rule_id, entry in rules.items():
        for key in ("id", "title", "factors", "effort", "justification", "refs",
                    "plain", "technical", "remediation", "side_effects", "verify"):
            assert entry.get(key), f"{rule_id} missing {key}"
        factors = entry["factors"]
        assert set(factors) == {"S", "E", "I", "X"}
        assert 0 <= factors["S"] <= 3 and 0 <= factors["E"] <= 3 and 0 <= factors["I"] <= 3
        assert 0 <= factors["X"] <= 2
        assert entry["effort"] in (1, 2, 3)
        rem = entry["remediation"]
        assert rem.get("nginx") and rem.get("apache"), f"{rule_id} missing nginx/apache remediation"
        assert rule_id in entry["verify"], f"{rule_id} verify step must name the rule id"


def test_standards_registry_and_rule_refs() -> None:
    registry = standards_registry()
    assert "NIST-SP-800-52r2" in registry
    assert registry["NIST-SP-800-131Ar3-ipd"]["role"] == "advisory"
    for rule_id, entry in catalog().items():
        for ref in entry["refs"]:
            std_id = ref["std"]
            section = ref["section"]
            assert std_id in registry, f"{rule_id} cites unknown standard {std_id}"
            std = registry[std_id]
            assert std["status"] != "draft" and std["role"] != "advisory", (
                f"{rule_id} scoring rule cites draft/advisory standard {std_id}"
            )
            assert section in std["sections"], f"{rule_id} cites unrecorded section {section!r} of {std_id}"


def test_plain_language_readability_at_most_grade_10() -> None:
    for rule_id, entry in catalog().items():
        plain = " ".join(str(entry["plain"]).split())
        grade = flesch_kincaid_grade(plain)
        assert grade <= 10.0, f"{rule_id} Flesch-Kincaid grade {grade:.2f} > 10.0: {plain}"
