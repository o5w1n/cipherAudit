"""Terminal summary (Thesis §3.4.6): score banner, priority findings, PQ readiness, and footer."""

from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from cipheraudit.models.findings import Report, Severity

SEVERITY_STYLE = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "bold yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}
GRADE_STYLE = {
    "A": "bold green",
    "B": "green",
    "C": "yellow",
    "D": "yellow",
    "F": "bold red",
    "Incomplete": "bold yellow",
}


def render(report: Report, console: Console, verbose: bool = False) -> None:
    scan = report.scan
    if report.score is None:
        banner = Text.assemble(
            ("Overall: ", "bold"),
            ("Incomplete ", "bold yellow"),
            ("(no numeric grade; scan had missing or errored checks)", "dim"),
        )
    else:
        banner = Text.assemble(
            ("Overall: ", "bold"),
            (f"{report.score}/100 ", "bold"),
            (f"(Grade {report.grade})", GRADE_STYLE.get(report.grade, "bold")),
        )
    if report.scoring.cap_reason:
        banner.append(f"\nCapped at {report.scoring.cap} by: {report.scoring.cap_reason}", style="dim")
    banner.append(f"\n{report.disclaimer}", style="dim")
    host_ip = scan.target.ip or "config"
    console.print(Panel(banner, title=f"{scan.target.host}:{scan.target.port} ({host_ip})", expand=False))

    if scan.protocols:
        offered = ", ".join(v.value for v in scan.protocols.offered()) or "none"
        console.print(f"[bold]Protocols:[/bold] {offered}")
        if scan.protocols.alpn_selected:
            console.print(f"[bold]ALPN:[/bold] {scan.protocols.alpn_selected}")

    if not report.findings:
        console.print("\n[green]No issues found.[/green]")
    for finding in report.findings:
        console.print()
        label = Text(
            f" #{finding.priority_rank} {finding.severity.value.upper():<8}",
            style=SEVERITY_STYLE[finding.severity],
        )
        source_tag = " [configured]" if finding.source == "config" else ""
        factors = finding.factors
        meta = (
            f"(B={finding.base_points}: S={factors.S} E={factors.E} "
            f"I={factors.I} X={factors.X}, effort={finding.effort}){source_tag}"
        )
        console.print(Text.assemble(label, " ", (finding.title, "bold"), " ", (meta, "dim")))
        console.print(f"   {finding.plain}", highlight=False)
        refs_text = "; ".join(f"{r.std} ({r.version}), s. {r.section}" for r in finding.refs)
        console.print(f"   [dim]Standards: {refs_text}[/dim]", highlight=False)
        console.print(f"   [bold]nginx fix:[/bold] {finding.remediation.nginx}", highlight=False)
        console.print(f"   [bold]Apache fix:[/bold] {finding.remediation.apache}", highlight=False)
        console.print(f"   [dim]Side effects: {finding.side_effects}[/dim]", highlight=False)
        console.print(f"   [dim]Verify: {finding.verify}[/dim]", highlight=False)
        if verbose:
            console.print(f"   [dim]Detail: {finding.technical}[/dim]", highlight=False)

    _render_pq_readiness(report, console)

    if report.suggested_diff:
        console.print()
        console.print("[bold]Suggested configuration diff:[/bold]")
        console.print(report.suggested_diff, highlight=False)

    if verbose:
        _render_details(report, console)
    if scan.errors:
        console.print()
        for error in scan.errors:
            console.print(f"[yellow]Scan error:[/yellow] {error}", highlight=False)

    console.print()
    console.print(
        f"[dim]cipherAudit {report.tool_version} | engine {report.engine_version} | "
        f"rule pack {report.rule_pack_version} | sha256 {report.content_sha256[:16]}...[/dim]",
        highlight=False,
    )


def _render_pq_readiness(report: Report, console: Console) -> None:
    pq = report.pq_readiness
    console.print()
    console.print(f"[bold]Post-quantum key exchange readiness (unscored):[/bold] {pq.summary}", highlight=False)
    if pq.groups:
        for g in pq.groups:
            console.print(f"   - {g.name}: {g.status} ({g.evidence})", highlight=False)
    cites = "; ".join(f"{r.std} ({r.version}), s. {r.section}" for r in pq.citations)
    console.print(f"   [dim]Citations: {cites}[/dim]", highlight=False)
    console.print(f"   [dim]Limits: {pq.limitations}[/dim]", highlight=False)


def _render_details(report: Report, console: Console) -> None:
    scan = report.scan
    if scan.ciphers:
        for pc in scan.ciphers.per_protocol:
            order = {True: "server order", False: "client order", None: "order unknown"}[pc.server_order]
            table = Table(title=f"{pc.protocol.value} cipher suites ({order})", title_justify="left")
            table.add_column("IANA name", overflow="fold")
            table.add_column("OpenSSL name", overflow="fold")
            table.add_column("Category")
            table.add_column("Bits", justify="right")
            for c in pc.ciphers:
                table.add_row(c.iana, c.openssl or "-", c.category, str(c.bits))
            console.print(table)
        for g in scan.ciphers.groups:
            note = "" if g.complete else " (may be incomplete)"
            console.print(f"[bold]{g.protocol.value} groups{note}:[/bold] {', '.join(g.names) or 'none'}")
    if scan.vulns:
        table = Table(title="Vulnerability checks", title_justify="left")
        table.add_column("Check")
        table.add_column("Result")
        table.add_column("Evidence")
        for v in scan.vulns:
            table.add_row(v.id, v.status, v.evidence)
        console.print(table)
