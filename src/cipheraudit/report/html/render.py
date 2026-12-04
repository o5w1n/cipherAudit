"""Standalone HTML report (Thesis §3.4.6, T4/T5): one file, inline CSS, no external assets."""

from __future__ import annotations

from pathlib import Path

from jinja2 import Environment, PackageLoader, select_autoescape

from cipheraudit.evaluation.rules import standards_registry
from cipheraudit.evaluation.scoring import METHOD
from cipheraudit.models.findings import Report, Severity
from cipheraudit.report.security import write_owner_only

TOP_ISSUES = 4


def render_html(report: Report) -> str:
    env = Environment(loader=PackageLoader("cipheraudit.report", "html"), autoescape=select_autoescape(["j2"]))
    top = [f for f in report.findings if f.severity != Severity.INFO][:TOP_ISSUES]
    standards = list(standards_registry().values())
    return env.get_template("report.html.j2").render(
        report=report,
        scan=report.scan,
        top=top,
        method=METHOD,
        standards=standards,
    )


def write_html(report: Report, path: Path) -> None:
    write_owner_only(path, render_html(report))
