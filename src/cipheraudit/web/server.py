"""Zero-dependency local HTTP server and JSON API wrapping the CipherAudit engine."""

from __future__ import annotations

import getpass
import json
import re
import secrets
import tempfile
import threading
from collections import OrderedDict
from datetime import UTC, datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from pathlib import Path
from typing import Any, Literal, cast
from urllib.parse import parse_qs, urlparse

from jinja2 import Environment, PackageLoader, select_autoescape

from cipheraudit import __version__
from cipheraudit.config import ScanOptions
from cipheraudit.evaluation.rules import catalog, rule_pack_version, standards_registry
from cipheraudit.evaluation.scoring import DISCLAIMER, METHOD, classify, compute_base_points
from cipheraudit.evidence.config_parser import ConfigError, ConfigRejected
from cipheraudit.evidence.sslyze_adapter import NoTLS, TargetUnreachable
from cipheraudit.evidence.target_guard import (
    InvalidTarget,
    ResolutionFailed,
    TargetRejected,
    parse_target,
    resolve_target,
)
from cipheraudit.models.findings import Authorization, Factors, Report
from cipheraudit.orchestrator import build_report, run_config_scan, run_scan, verify_finding_status
from cipheraudit.remediation.diff import apply_remediation_to_config
from cipheraudit.report.html.render import render_html
from cipheraudit.web.presets import PRESETS

MAX_BODY_BYTES = 600 * 1024
MAX_CACHED_REPORTS = 30
_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_EXPORT_HTML_RE = re.compile(r"^/api/export/([A-Za-z0-9_-]+)\.html$")
_EXPORT_JSON_RE = re.compile(r"^/api/export/([A-Za-z0-9_-]+)\.json$")

_UI_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "frame-ancestors 'none'"
)
_EXPORT_HTML_CSP = (
    "default-src 'none'; "
    "script-src 'none'; "
    "style-src 'unsafe-inline'; "
    "img-src 'self' data:; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "frame-ancestors 'none'"
)


def _operator() -> str:
    try:
        return getpass.getuser()
    except OSError:
        return "unknown"


def _sanitize_filename(name: str | None) -> str:
    if not name:
        return "config.conf"
    base = Path(name).name
    cleaned = _SAFE_NAME_RE.sub("_", base).strip("._")
    return cleaned[:80] or "config.conf"


def _as_bool(value: object, default: bool = False) -> bool:
    return value if isinstance(value, bool) else default


def _as_float(value: object, default: float) -> float:
    if isinstance(value, bool):
        raise ValueError("expected number")
    if isinstance(value, (int, float)):
        return float(value)
    return default


class ReportStore:
    """Thread-safe bounded LRU cache for exported HTML/JSON reports."""

    def __init__(self, max_items: int = MAX_CACHED_REPORTS) -> None:
        self._max_items = max_items
        self._lock = threading.Lock()
        self._items: OrderedDict[str, Report] = OrderedDict()

    def put(self, report: Report) -> str:
        report_id = secrets.token_urlsafe(12)
        with self._lock:
            self._items[report_id] = report
            self._items.move_to_end(report_id)
            while len(self._items) > self._max_items:
                self._items.popitem(last=False)
        return report_id

    def get(self, report_id: str) -> Report | None:
        with self._lock:
            report = self._items.get(report_id)
            if report is not None:
                self._items.move_to_end(report_id)
            return report


class CipherAuditHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer carrying shared state and allowed origins."""

    daemon_threads = True

    def __init__(self, server_address: tuple[str, int], RequestHandlerClass: type[BaseHTTPRequestHandler]) -> None:
        self.report_store = ReportStore()
        self.bind_host = server_address[0]
        super().__init__(server_address, RequestHandlerClass)

    def allowed_origins(self) -> set[str]:
        port = self.server_port
        origins = {
            f"http://127.0.0.1:{port}",
            f"http://localhost:{port}",
            f"http://[::1]:{port}",
        }
        host = self.bind_host
        if host and host not in ("0.0.0.0", "::"):
            display = f"[{host}]" if ":" in host and not host.startswith("[") else host
            origins.add(f"http://{display}:{port}")
        return origins


def _render_ui_html() -> str:
    env = Environment(loader=PackageLoader("cipheraudit.web", "templates"), autoescape=select_autoescape(["j2"]))
    rules = catalog()
    standards = standards_registry()
    return env.get_template("index.html.j2").render(
        tool_version=__version__,
        rule_pack_version=rule_pack_version(),
        rule_count=len(rules),
        standards_count=len(standards),
        disclaimer=DISCLAIMER,
    )


def _rules_payload() -> dict[str, Any]:
    rules_map = catalog()
    standards = standards_registry()
    rules_out: list[dict[str, Any]] = []
    for rule_id, rule in rules_map.items():
        resolved_refs: list[dict[str, str]] = []
        for raw_ref in rule.get("refs", []):
            std_id = str(raw_ref["std"])
            std = standards[std_id]
            resolved_refs.append(
                {
                    "std": std_id,
                    "title": str(std["title"]),
                    "version": str(std["version"]),
                    "date": str(std["date"]),
                    "section": str(raw_ref["section"]),
                    "status": str(std["status"]),
                    "role": str(std["role"]),
                }
            )
        factors = Factors(**rule["factors"])
        base_points = compute_base_points(factors)
        severity, deduct = classify(factors, base_points)
        rules_out.append(
            {
                "id": rule_id,
                "title": str(rule["title"]),
                "severity": severity.value,
                "base_points": base_points,
                "deduct": deduct,
                "factors": rule["factors"],
                "effort": int(rule["effort"]),
                "obsolete_ssl": bool(rule.get("obsolete_ssl", False)),
                "plain": str(rule["plain"]),
                "side_effects": str(rule["side_effects"]),
                "verify": str(rule["verify"]),
                "remediation": rule["remediation"],
                "refs": resolved_refs,
            }
        )
    return {
        "version": rule_pack_version(),
        "rules": rules_out,
        "standards": list(standards.values()),
    }


def _meta_payload() -> dict[str, Any]:
    return {
        "tool_version": __version__,
        "rule_pack_version": rule_pack_version(),
        "rule_count": len(catalog()),
        "standards_count": len(standards_registry()),
        "disclaimer": DISCLAIMER,
        "method": METHOD,
        "presets": [
            {
                "id": p.id,
                "label": p.label,
                "badge": p.badge,
                "server_type": p.server_type,
                "filename": p.filename,
                "summary": p.summary,
            }
            for p in PRESETS
        ],
    }


class CipherAuditRequestHandler(BaseHTTPRequestHandler):
    """Serves the CipherAudit Web UI and JSON API endpoints."""

    server_version = f"CipherAudit/{__version__}"

    @property
    def app_server(self) -> CipherAuditHTTPServer:
        return cast(CipherAuditHTTPServer, self.server)

    def log_message(self, format: str, *args: object) -> None:
        return

    def _send_security_headers(self, *, csp: str = _UI_CSP, extra: dict[str, str] | None = None) -> None:
        self.send_header("Content-Security-Policy", csp)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cache-Control", "no-store")
        if extra:
            for k, v in extra.items():
                self.send_header(k, v)

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        content_type: str,
        *,
        csp: str = _UI_CSP,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self._send_security_headers(csp=csp, extra=extra_headers)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, status: int, payload: Any) -> None:
        body = json.dumps(payload, indent=2).encode("utf-8")
        self._send_bytes(status, body, "application/json; charset=utf-8")

    def _send_error_json(self, status: int, message: str, code: str) -> None:
        self._send_json(status, {"error": message, "code": code})

    def _read_json_body(self) -> dict[str, Any] | None:
        origin = self.headers.get("Origin")
        if origin is not None and origin not in self.app_server.allowed_origins():
            self._send_error_json(HTTPStatus.FORBIDDEN, "Request origin is not permitted.", "ORIGIN_FORBIDDEN")
            return None

        length_header = self.headers.get("Content-Length")
        if length_header is None:
            self._send_error_json(HTTPStatus.BAD_REQUEST, "Missing Content-Length header.", "INVALID_REQUEST")
            return None
        try:
            length = int(length_header)
        except ValueError:
            self._send_error_json(HTTPStatus.BAD_REQUEST, "Invalid Content-Length header.", "INVALID_REQUEST")
            return None
        if length < 0 or length > MAX_BODY_BYTES:
            self._send_error_json(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                f"Request body exceeds {MAX_BODY_BYTES} byte limit.",
                "PAYLOAD_TOO_LARGE",
            )
            return None

        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_error_json(HTTPStatus.BAD_REQUEST, "Malformed JSON payload.", "INVALID_JSON")
            return None
        if not isinstance(data, dict):
            self._send_error_json(HTTPStatus.BAD_REQUEST, "JSON payload must be an object.", "INVALID_JSON")
            return None
        return data

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/":
            html = _render_ui_html().encode("utf-8")
            self._send_bytes(HTTPStatus.OK, html, "text/html; charset=utf-8")
            return

        if path in ("/static/app.css", "/static/app.js"):
            filename = path.rsplit("/", 1)[-1]
            ctype = "text/css; charset=utf-8" if filename.endswith(".css") else "application/javascript; charset=utf-8"
            asset = resources.files("cipheraudit.web").joinpath("static", filename).read_bytes()
            self._send_bytes(HTTPStatus.OK, asset, ctype)
            return

        if path == "/api/meta":
            self._send_json(HTTPStatus.OK, _meta_payload())
            return

        if path == "/api/presets":
            self._send_json(HTTPStatus.OK, [p.to_dict() for p in PRESETS])
            return

        if path == "/api/rules":
            self._send_json(HTTPStatus.OK, _rules_payload())
            return

        html_match = _EXPORT_HTML_RE.match(path)
        if html_match:
            report_id = html_match.group(1)
            report = self.app_server.report_store.get(report_id)
            if report is None:
                self._send_error_json(HTTPStatus.NOT_FOUND, "Report not found or expired.", "NOT_FOUND")
                return
            query = parse_qs(parsed.query)
            disposition = "attachment" if query.get("download") == ["1"] else "inline"
            html_bytes = render_html(report).encode("utf-8")
            self._send_bytes(
                HTTPStatus.OK,
                html_bytes,
                "text/html; charset=utf-8",
                csp=_EXPORT_HTML_CSP,
                extra_headers={"Content-Disposition": f'{disposition}; filename="cipheraudit-{report_id}.html"'},
            )
            return

        json_match = _EXPORT_JSON_RE.match(path)
        if json_match:
            report_id = json_match.group(1)
            report = self.app_server.report_store.get(report_id)
            if report is None:
                self._send_error_json(HTTPStatus.NOT_FOUND, "Report not found or expired.", "NOT_FOUND")
                return
            json_bytes = report.model_dump_json(indent=2).encode("utf-8")
            self._send_bytes(
                HTTPStatus.OK,
                json_bytes,
                "application/json; charset=utf-8",
                extra_headers={"Content-Disposition": f'attachment; filename="cipheraudit-{report_id}.json"'},
            )
            return

        self._send_error_json(HTTPStatus.NOT_FOUND, "Endpoint not found.", "NOT_FOUND")

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        data = self._read_json_body()
        if data is None:
            return

        if path == "/api/scan/config":
            self._handle_config_scan(data)
            return
        if path == "/api/scan/live":
            self._handle_live_scan(data)
            return
        if path == "/api/verify":
            self._handle_verify(data)
            return

        self._send_error_json(HTTPStatus.NOT_FOUND, "Endpoint not found.", "NOT_FOUND")

    def _handle_config_scan(self, data: dict[str, Any]) -> None:
        content = data.get("content")
        if not isinstance(content, str) or not content.strip():
            self._send_error_json(HTTPStatus.BAD_REQUEST, "Configuration content must not be empty.", "EMPTY_CONFIG")
            return

        raw_server = data.get("server", "auto")
        if not isinstance(raw_server, str):
            self._send_error_json(HTTPStatus.BAD_REQUEST, "Invalid server selector.", "INVALID_SERVER")
            return
        low_server = raw_server.strip().lower()
        server_override: Literal["nginx", "apache"] | None = None
        if low_server in ("nginx", "apache"):
            server_override = cast(Literal["nginx", "apache"], low_server)
        elif low_server not in ("auto", ""):
            self._send_error_json(
                HTTPStatus.BAD_REQUEST, "server must be 'auto', 'nginx', or 'apache'.", "INVALID_SERVER"
            )
            return

        safe_name = _sanitize_filename(data.get("filename") if isinstance(data.get("filename"), str) else None)
        redact = _as_bool(data.get("redact"), False)

        with tempfile.TemporaryDirectory(prefix="cipheraudit-web-") as tmp_dir:
            cfg_file = Path(tmp_dir) / safe_name
            cfg_file.write_text(content, encoding="utf-8")
            try:
                scan_result, config_text, server_type = run_config_scan(cfg_file, server=server_override)
            except ConfigRejected as exc:
                self._send_error_json(HTTPStatus.UNPROCESSABLE_ENTITY, str(exc), "CONFIG_REJECTED")
                return
            except ConfigError as exc:
                self._send_error_json(HTTPStatus.BAD_REQUEST, str(exc), "CONFIG_ERROR")
                return

        now = datetime.now(UTC).isoformat(timespec="seconds")
        auth = Authorization(method="interactive_prompt", operator=_operator(), confirmed_at=now, allow_private=False)
        report = build_report(
            scan_result,
            auth,
            redact=redact,
            config_text=config_text,
            server_type=server_type,
            config_name=safe_name,
        )
        remediated = (
            apply_remediation_to_config(config_text, server_type, report.findings) if report.findings else config_text
        )
        report_id = self.app_server.report_store.put(report)
        self._send_json(
            HTTPStatus.OK,
            {
                "report_id": report_id,
                "server_type": server_type,
                "report": report.model_dump(mode="json"),
                "remediated_config": remediated,
            },
        )

    def _prepare_live_target(
        self, data: dict[str, Any]
    ) -> tuple[ScanOptions, Authorization, Any] | None:
        if data.get("authorized") is not True:
            self._send_error_json(
                HTTPStatus.FORBIDDEN,
                "Explicit authorization is required before scanning any host (T1).",
                "UNAUTHORIZED",
            )
            return None

        target_raw = data.get("target")
        if not isinstance(target_raw, str) or not target_raw.strip():
            self._send_error_json(HTTPStatus.BAD_REQUEST, "Enter a single target host or host:port.", "INVALID_TARGET")
            return None

        allow_private = _as_bool(data.get("allow_private"), False)
        sni_raw = data.get("sni")
        sni = sni_raw.strip() if isinstance(sni_raw, str) and sni_raw.strip() else None

        try:
            timeout = _as_float(data.get("timeout"), 5.0)
            rate = _as_float(data.get("rate"), 4.0)
        except ValueError:
            self._send_error_json(HTTPStatus.BAD_REQUEST, "timeout and rate must be numbers.", "INVALID_OPTION")
            return None
        if not 1.0 <= timeout <= 30.0:
            self._send_error_json(HTTPStatus.BAD_REQUEST, "timeout must be between 1 and 30 seconds.", "INVALID_OPTION")
            return None
        if not 0.5 <= rate <= 10.0:
            self._send_error_json(
                HTTPStatus.BAD_REQUEST, "rate must be between 0.5 and 10 connections/sec.", "INVALID_OPTION"
            )
            return None

        try:
            host, port = parse_target(target_raw.strip())
            pinned = resolve_target(host, port, allow_private)
        except InvalidTarget as exc:
            self._send_error_json(HTTPStatus.BAD_REQUEST, str(exc), "INVALID_TARGET")
            return None
        except TargetRejected as exc:
            self._send_error_json(HTTPStatus.FORBIDDEN, str(exc), "TARGET_REJECTED")
            return None
        except ResolutionFailed as exc:
            self._send_error_json(HTTPStatus.BAD_GATEWAY, f"Target unreachable: {exc}", "RESOLUTION_FAILED")
            return None

        now = datetime.now(UTC).isoformat(timespec="seconds")
        auth = Authorization(
            method="interactive_prompt",
            operator=_operator(),
            confirmed_at=now,
            allow_private=allow_private,
        )
        options = ScanOptions(
            host=host,
            port=port,
            sni=sni,
            timeout=timeout,
            rate=rate,
            allow_private=allow_private,
        )
        return options, auth, pinned

    def _handle_live_scan(self, data: dict[str, Any]) -> None:
        prepared = self._prepare_live_target(data)
        if prepared is None:
            return
        options, auth, pinned = prepared
        redact = _as_bool(data.get("redact"), False)

        try:
            scan_result = run_scan(options, pinned)
        except TargetUnreachable as exc:
            self._send_error_json(HTTPStatus.BAD_GATEWAY, f"Target unreachable: {exc}", "TARGET_UNREACHABLE")
            return
        except NoTLS as exc:
            self._send_error_json(HTTPStatus.BAD_GATEWAY, f"No TLS service found: {exc}", "NO_TLS")
            return

        report = build_report(scan_result, auth, redact=redact)
        report_id = self.app_server.report_store.put(report)
        self._send_json(
            HTTPStatus.OK,
            {
                "report_id": report_id,
                "report": report.model_dump(mode="json"),
            },
        )

    def _handle_verify(self, data: dict[str, Any]) -> None:
        rule_raw = data.get("rule_id")
        if not isinstance(rule_raw, str) or not rule_raw.strip():
            self._send_error_json(HTTPStatus.BAD_REQUEST, "rule_id is required.", "INVALID_RULE")
            return
        normalized = rule_raw.strip().upper()
        if normalized not in catalog():
            self._send_error_json(HTTPStatus.BAD_REQUEST, f"Unknown rule ID: {rule_raw}", "UNKNOWN_RULE")
            return

        prepared = self._prepare_live_target(data)
        if prepared is None:
            return
        options, auth, pinned = prepared

        try:
            scan_result = run_scan(options, pinned)
        except TargetUnreachable as exc:
            self._send_error_json(HTTPStatus.BAD_GATEWAY, f"Target unreachable: {exc}", "TARGET_UNREACHABLE")
            return
        except NoTLS as exc:
            self._send_error_json(HTTPStatus.BAD_GATEWAY, f"No TLS service found: {exc}", "NO_TLS")
            return

        report = build_report(scan_result, auth)
        status, reason = verify_finding_status(normalized, scan_result, report)
        target_finding = next((f.model_dump(mode="json") for f in report.findings if f.id == normalized), None)
        other_findings = [f.model_dump(mode="json") for f in report.findings if f.id != normalized]
        report_id = self.app_server.report_store.put(report)
        self._send_json(
            HTTPStatus.OK,
            {
                "rule_id": normalized,
                "status": status,
                "reason": reason,
                "target_finding": target_finding,
                "other_findings": other_findings,
                "report_id": report_id,
                "report": report.model_dump(mode="json"),
            },
        )


def create_server(host: str = "127.0.0.1", port: int = 8765) -> CipherAuditHTTPServer:
    """Create a configured CipherAuditHTTPServer bound to host:port (port=0 picks an ephemeral port)."""
    return CipherAuditHTTPServer((host, port), CipherAuditRequestHandler)
