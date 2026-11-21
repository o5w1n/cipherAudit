"""Report safeguards (T4/T5): content_sha256 integrity checksum, owner-only permissions, and target redaction."""

from __future__ import annotations

import getpass
import hashlib
import json
import os
import stat
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

from cipheraudit.models.findings import Report

_SKIP_REDACT_KEYS = frozenset({
    "schema_version",
    "tool_version",
    "engine_version",
    "rule_pack_version",
    "disclaimer",
    "method",
    "source",
    "severity",
    "status",
    "grade",
    "id",
    "std",
    "role",
    "category",
    "key_family",
    "key_type",
})


def compute_content_sha256(report: Report) -> str:
    unsigned = report.model_copy(update={"content_sha256": ""})
    payload = json.dumps(unsigned.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def verify_content_sha256(report: Report) -> bool:
    return bool(report.content_sha256) and report.content_sha256 == compute_content_sha256(report)


def _scrub_value(value: Any, hosts: list[str], ip: str | None, key: str | None = None) -> Any:
    if key in _SKIP_REDACT_KEYS:
        return value
    if isinstance(value, str):
        text = value
        if ip:
            text = text.replace(ip, "[REDACTED-IP]")
        for h in hosts:
            text = text.replace(h, "[REDACTED-HOST]")
        return text
    if isinstance(value, list):
        return [_scrub_value(item, hosts, ip) for item in value]
    if isinstance(value, dict):
        return {k: _scrub_value(v, hosts, ip, k) for k, v in value.items()}
    return value


def redact_report(report: Report) -> Report:
    hosts = sorted(
        {h for h in (report.scan.target.host, report.scan.target.sni) if h},
        key=len,
        reverse=True,
    )
    ip = report.scan.target.ip or None
    raw: dict[str, Any] = report.model_dump(mode="json")
    scrubbed: dict[str, Any] = _scrub_value(raw, hosts, ip)
    scrubbed["scan"]["target"]["host"] = "[REDACTED-HOST]"
    if scrubbed["scan"]["target"].get("sni") is not None:
        scrubbed["scan"]["target"]["sni"] = "[REDACTED-HOST]"
    if scrubbed["scan"]["target"].get("ip") is not None:
        scrubbed["scan"]["target"]["ip"] = "[REDACTED-IP]"
    scrubbed["redacted"] = True
    scrubbed["content_sha256"] = ""
    redacted_report = Report.model_validate(scrubbed)
    return redacted_report.model_copy(update={"content_sha256": compute_content_sha256(redacted_report)})


def restrict_windows_acl(
    path: Path,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> bool:
    user = getpass.getuser()
    res = runner(
        ["icacls", str(path), "/inheritance:r", "/grant:r", f"{user}:(R,W)"],
        capture_output=True,
        text=True,
        check=False,
    )
    return res.returncode == 0


def write_owner_only(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    if os.name == "nt":
        restrict_windows_acl(path)
    else:
        os.chmod(path, 0o600)


def is_owner_only(
    path: Path,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> bool:
    if os.name != "nt":
        return stat.S_IMODE(path.stat().st_mode) == 0o600
    res = runner(["icacls", str(path)], capture_output=True, text=True, check=False)
    if res.returncode != 0:
        return False
    broad_principals = ("BUILTIN\\Users:", "Everyone:", "NT AUTHORITY\\Authenticated Users:")
    return not any(principal in res.stdout for principal in broad_principals)
