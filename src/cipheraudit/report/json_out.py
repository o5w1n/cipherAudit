"""JSON report (PRD RE-3, T4/T5): complete Report model with content_sha256 and owner-only permissions."""

from __future__ import annotations

from pathlib import Path

from cipheraudit.models.findings import Report
from cipheraudit.report.security import write_owner_only


def write_json(report: Report, path: Path) -> None:
    write_owner_only(path, report.model_dump_json(indent=2))
