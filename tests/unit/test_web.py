from __future__ import annotations

import http.client
import json
import socket
import threading
from collections.abc import Iterator
from typing import Any
from urllib.parse import urlparse

import pytest

from cipheraudit.evidence.target_guard import PinnedTarget
from cipheraudit.models.findings import Report
from cipheraudit.models.results import ProtocolVersion as P
from cipheraudit.web.presets import PRESETS
from cipheraudit.web.server import CipherAuditHTTPServer, create_server

from .factories import modern_scan, protocols


@pytest.fixture()
def web_base_url() -> Iterator[str]:
    server: CipherAuditHTTPServer = create_server("127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _request(
    url: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    parsed = urlparse(url)
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req_headers = dict(headers or {})
    if data is not None:
        req_headers.setdefault("Content-Type", "application/json")
    path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
    conn = http.client.HTTPConnection(parsed.hostname or "127.0.0.1", parsed.port or 80, timeout=10)
    try:
        conn.request(method, path, body=data, headers=req_headers)
        resp = conn.getresponse()
        return resp.status, dict(resp.getheaders()), resp.read()
    finally:
        conn.close()


def test_index_and_static_assets_security_headers(web_base_url: str) -> None:
    status, headers, body = _request(f"{web_base_url}/")
    assert status == 200
    html = body.decode("utf-8")
    assert "CipherAudit" in html
    assert headers.get("X-Content-Type-Options") == "nosniff"
    assert headers.get("X-Frame-Options") == "DENY"
    assert "default-src 'self'" in headers.get("Content-Security-Policy", "")

    for asset in ("/static/app.css", "/static/app.js"):
        st, _, asset_body = _request(f"{web_base_url}{asset}")
        assert st == 200
        assert len(asset_body) > 100

    st_traversal, _, _ = _request(f"{web_base_url}/static/../server.py")
    assert st_traversal == 404


def test_meta_presets_and_rules_endpoints(web_base_url: str) -> None:
    st_meta, _, raw_meta = _request(f"{web_base_url}/api/meta")
    assert st_meta == 200
    meta = json.loads(raw_meta)
    assert meta["rule_count"] == 29
    assert meta["standards_count"] == 13
    assert len(meta["presets"]) == len(PRESETS)

    st_presets, _, raw_presets = _request(f"{web_base_url}/api/presets")
    assert st_presets == 200
    presets = json.loads(raw_presets)
    assert len(presets) == 7

    st_rules, _, raw_rules = _request(f"{web_base_url}/api/rules")
    assert st_rules == 200
    rules_payload = json.loads(raw_rules)
    assert len(rules_payload["rules"]) == 29
    assert len(rules_payload["standards"]) == 13


def test_all_presets_scan_cleanly_and_s20_remediates_to_grade_a(web_base_url: str) -> None:
    results_by_id: dict[str, dict[str, Any]] = {}
    for preset in PRESETS:
        st, _, raw = _request(
            f"{web_base_url}/api/scan/config",
            method="POST",
            payload={
                "filename": preset.filename,
                "server": preset.server_type,
                "content": preset.content,
                "redact": False,
            },
        )
        assert st == 200, f"Preset {preset.id} failed: {raw.decode('utf-8', errors='replace')}"
        results_by_id[preset.id] = json.loads(raw)

    s20 = results_by_id["s20_legacy_nginx"]
    assert s20["report"]["score"] == 73
    assert s20["report"]["grade"] == "C"
    assert s20["report"]["suggested_diff"]

    # Apply suggested remediation and re-audit -> Grade A (100/100), 0 findings
    st_fixed, _, raw_fixed = _request(
        f"{web_base_url}/api/scan/config",
        method="POST",
        payload={
            "filename": "s20-nginx.conf",
            "server": "nginx",
            "content": s20["remediated_config"],
            "redact": False,
        },
    )
    assert st_fixed == 200
    fixed = json.loads(raw_fixed)
    assert fixed["report"]["score"] == 100
    assert fixed["report"]["grade"] == "A"
    assert fixed["report"]["findings"] == []

    # Obsolete SSL 3.0 cap on S06
    s06 = results_by_id["s06_ssl3_apache"]
    assert s06["report"]["grade"] == "F"
    assert s06["report"]["score"] <= 59

    # S16 Post-Quantum ready
    s16 = results_by_id["s16_pq_nginx"]
    assert s16["report"]["pq_ready"] is True
    assert s16["report"]["score"] == 100

    # S01 Control
    s01 = results_by_id["s01_modern_nginx"]
    assert s01["report"]["score"] == 100
    assert s01["report"]["pq_ready"] is False


def test_config_t3_rejects_private_key_and_origin_guard(web_base_url: str) -> None:
    st_key, _, raw_key = _request(
        f"{web_base_url}/api/scan/config",
        method="POST",
        payload={
            "filename": "leak.conf",
            "server": "nginx",
            "content": "ssl_protocols TLSv1.2;\n-----BEGIN PRIVATE KEY-----\nMII...\n",
        },
    )
    assert st_key == 422
    assert "private key" in json.loads(raw_key)["error"].lower()

    st_origin, _, raw_origin = _request(
        f"{web_base_url}/api/scan/config",
        method="POST",
        payload={"filename": "a.conf", "server": "nginx", "content": "ssl_protocols TLSv1.2;"},
        headers={"Origin": "https://evil.example"},
    )
    assert st_origin == 403
    assert json.loads(raw_origin)["code"] == "ORIGIN_FORBIDDEN"


def test_live_scan_safeguards_and_mocked_happy_path_with_exports(
    web_base_url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # T1: missing authorization -> 403
    st_unauth, _, raw_unauth = _request(
        f"{web_base_url}/api/scan/live",
        method="POST",
        payload={"target": "example.com", "authorized": False},
    )
    assert st_unauth == 403
    assert json.loads(raw_unauth)["code"] == "UNAUTHORIZED"

    # T2: private IP without allow_private -> 403
    st_priv, _, raw_priv = _request(
        f"{web_base_url}/api/scan/live",
        method="POST",
        payload={"target": "127.0.0.1", "authorized": True, "allow_private": False},
    )
    assert st_priv == 403
    assert json.loads(raw_priv)["code"] == "TARGET_REJECTED"

    # Mocked live scan happy path
    scan = modern_scan()
    scan.protocols = protocols(P.TLS10, P.TLS12, P.TLS13)
    monkeypatch.setattr(
        "cipheraudit.web.server.resolve_target",
        lambda host, port, allow_private: PinnedTarget(host=host, port=port, ip="192.0.2.10", private=False),
    )
    monkeypatch.setattr("cipheraudit.web.server.run_scan", lambda options, target: scan)

    st_ok, _, raw_ok = _request(
        f"{web_base_url}/api/scan/live",
        method="POST",
        payload={"target": "example.com", "authorized": True},
    )
    assert st_ok == 200
    payload = json.loads(raw_ok)
    report_id = payload["report_id"]
    assert payload["report"]["content_sha256"]
    assert any(f["id"] == "PROTO_LEGACY_TLS" for f in payload["report"]["findings"])

    # Export HTML & JSON
    st_html, html_hdrs, html_bytes = _request(f"{web_base_url}/api/export/{report_id}.html")
    assert st_html == 200
    assert "TLS security report" in html_bytes.decode("utf-8")
    assert "style-src 'unsafe-inline'" in html_hdrs.get("Content-Security-Policy", "")

    st_json, _, json_bytes = _request(f"{web_base_url}/api/export/{report_id}.json")
    assert st_json == 200
    loaded = Report.model_validate_json(json_bytes.decode("utf-8"))
    assert loaded.content_sha256 == payload["report"]["content_sha256"]

    st_missing, _, _ = _request(f"{web_base_url}/api/export/nonexistent123.html")
    assert st_missing == 404


def test_verify_endpoint_states(web_base_url: str, monkeypatch: pytest.MonkeyPatch) -> None:
    st_bad_rule, _, _ = _request(
        f"{web_base_url}/api/verify",
        method="POST",
        payload={"rule_id": "NO_SUCH_RULE", "target": "example.com", "authorized": True},
    )
    assert st_bad_rule == 400

    st_unauth, _, _ = _request(
        f"{web_base_url}/api/verify",
        method="POST",
        payload={"rule_id": "PROTO_LEGACY_TLS", "target": "example.com", "authorized": False},
    )
    assert st_unauth == 403

    monkeypatch.setattr(
        "cipheraudit.web.server.resolve_target",
        lambda host, port, allow_private: PinnedTarget(host=host, port=port, ip="192.0.2.10", private=False),
    )

    legacy_scan = modern_scan()
    legacy_scan.protocols = protocols(P.TLS10, P.TLS12, P.TLS13)
    monkeypatch.setattr("cipheraudit.web.server.run_scan", lambda options, target: legacy_scan)
    st_present, _, raw_present = _request(
        f"{web_base_url}/api/verify",
        method="POST",
        payload={"rule_id": "PROTO_LEGACY_TLS", "target": "example.com", "authorized": True},
    )
    assert st_present == 200
    assert json.loads(raw_present)["status"] == "STILL_PRESENT"

    clean_scan = modern_scan()
    monkeypatch.setattr("cipheraudit.web.server.run_scan", lambda options, target: clean_scan)
    st_resolved, _, raw_resolved = _request(
        f"{web_base_url}/api/verify",
        method="POST",
        payload={"rule_id": "PROTO_LEGACY_TLS", "target": "example.com", "authorized": True},
    )
    assert st_resolved == 200
    assert json.loads(raw_resolved)["status"] == "RESOLVED"


def test_create_server_binds_ephemeral_port() -> None:
    srv = create_server("127.0.0.1", 0)
    try:
        assert srv.server_port > 0
        assert srv.socket.family in (socket.AF_INET, socket.AF_INET6)
    finally:
        srv.server_close()
