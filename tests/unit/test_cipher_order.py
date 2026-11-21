from cipheraudit.evidence.cipher_order import decide, offer_set, server_order
from cipheraudit.models.results import ProtocolVersion as P

SUITES = ["ECDHE-RSA-AES128-SHA", "ECDHE-RSA-AES128-GCM-SHA256", "ECDHE-RSA-AES256-GCM-SHA384"]
LEGACY_ONLY = {"RC4-SHA", "DES-CBC3-SHA"}


def requires_legacy(name: str) -> bool:
    return name in LEGACY_ONLY


def test_same_choice_both_ways_is_server_order() -> None:
    assert decide(SUITES, SUITES[1], SUITES[1]) is True


def test_client_first_choice_both_ways_is_client_order() -> None:
    assert decide(SUITES, SUITES[0], SUITES[-1]) is False


def test_other_patterns_are_undetermined() -> None:
    assert decide(SUITES, SUITES[1], SUITES[2]) is None
    assert decide(SUITES, None, SUITES[0]) is None
    assert decide(SUITES, SUITES[0], None) is None


def test_tls12_prefers_modern_client_suites() -> None:
    assert offer_set(P.TLS12, ["RC4-SHA", *SUITES], requires_legacy) == (False, SUITES)
    assert offer_set(P.TLS12, ["RC4-SHA", "DES-CBC3-SHA", SUITES[0]], requires_legacy) == (
        True, ["RC4-SHA", "DES-CBC3-SHA"])


def test_older_versions_use_legacy_client() -> None:
    assert offer_set(P.TLS10, SUITES, requires_legacy) == (True, SUITES)


def test_server_order_offers_reversed_list_and_needs_two_suites() -> None:
    calls: list[tuple[P, bool, list[str]]] = []

    def server_prefers_gcm(protocol: P, legacy: bool, offered: list[str]) -> str:
        calls.append((protocol, legacy, offered))
        return "ECDHE-RSA-AES256-GCM-SHA384"

    assert server_order(P.TLS12, SUITES, server_prefers_gcm, requires_legacy) is True
    assert [c[2] for c in calls] == [SUITES, SUITES[::-1]]
    assert server_order(P.TLS12, SUITES[:1], server_prefers_gcm, requires_legacy) is None
    assert len(calls) == 2  # no handshake when fewer than two suites can be offered


def test_client_order_server() -> None:
    def follows_client(protocol: P, legacy: bool, offered: list[str]) -> str:
        return offered[0]
    assert server_order(P.TLS12, SUITES, follows_client, requires_legacy) is False


def test_failed_handshake_is_undetermined() -> None:
    def fails(protocol: P, legacy: bool, offered: list[str]) -> None:
        return None
    assert server_order(P.TLS12, SUITES, fails, requires_legacy) is None
