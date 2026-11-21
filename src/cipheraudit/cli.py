"""Command-line interface. Exit codes: 0 done, 1 error/unresolved, 2 not authorized, 3 unreachable/no TLS, 4 refused."""

from __future__ import annotations

import getpass
import io
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal, cast

import typer
from rich.console import Console

from cipheraudit import __version__
from cipheraudit.config import ScanOptions
from cipheraudit.evaluation.rules import catalog
from cipheraudit.evidence.config_parser import ConfigError, ConfigRejected
from cipheraudit.evidence.sslyze_adapter import NoTLS, TargetUnreachable
from cipheraudit.evidence.target_guard import (
    InvalidTarget,
    PinnedTarget,
    ResolutionFailed,
    TargetRejected,
    parse_target,
    resolve_target,
)
from cipheraudit.models.findings import Authorization
from cipheraudit.models.results import ScanResult
from cipheraudit.orchestrator import build_report, run_config_scan, run_scan
from cipheraudit.report.html.render import write_html
from cipheraudit.report.json_out import write_json
from cipheraudit.report.terminal import render

EXIT_OK, EXIT_ERROR, EXIT_UNAUTHORIZED, EXIT_UNREACHABLE, EXIT_REFUSED = 0, 1, 2, 3, 4

app = typer.Typer(add_completion=False, no_args_is_help=True, help="Audit the TLS configuration of a server.")
# A cp1252 stream (Windows NUL, legacy console) cannot encode the spinner or box glyphs; a crash there
# would abort the scan before the JSON/HTML report is written.
for _stream in (sys.stdout, sys.stderr):
    if isinstance(_stream, io.TextIOWrapper):
        _stream.reconfigure(errors="replace")
console = Console()
err = Console(stderr=True)


def operator() -> str:
    try:
        return getpass.getuser()
    except OSError:
        return "unknown"


def authorize(target: PinnedTarget, flag: bool, allow_private: bool) -> Authorization:
    """T1: no scan without explicit confirmation of permission; method, operator and time go in the report."""
    now = datetime.now(UTC).isoformat(timespec="seconds")
    if flag:
        return Authorization(method="flag", operator=operator(), confirmed_at=now, allow_private=allow_private)
    console.print("\n  [bold yellow]Only scan systems you own or have written permission to test.[/bold yellow]")
    answer = typer.prompt(
        f"  Do you have permission to scan {target.host} ({target.ip})? [y/N]",
        default="",
        show_default=False,
    )
    if answer.strip().lower() != "y":
        err.print("Not authorized; nothing was scanned.")
        raise typer.Exit(EXIT_UNAUTHORIZED)
    return Authorization(
        method="interactive_prompt",
        operator=operator(),
        confirmed_at=now,
        allow_private=allow_private,
    )


def _prepare_scan(
    target: str,
    i_have_permission: bool,
    allow_private: bool,
    sni: str | None,
    timeout: float,
    rate: float,
    ca_bundle: Path | None,
) -> tuple[PinnedTarget, ScanOptions, Authorization]:
    if rate <= 0 or timeout <= 0:
        err.print("--rate and --timeout must be positive")
        raise typer.Exit(EXIT_ERROR)
    try:
        host, port = parse_target(target)
        pinned = resolve_target(host, port, allow_private)
    except InvalidTarget as exc:
        err.print(str(exc))
        raise typer.Exit(EXIT_ERROR) from None
    except ResolutionFailed as exc:
        err.print(f"Target unreachable: {exc}")
        raise typer.Exit(EXIT_UNREACHABLE) from None
    except TargetRejected as exc:
        err.print(f"Refused: {exc}")
        raise typer.Exit(EXIT_REFUSED) from None
    if pinned.private:
        err.print(f"  --allow-private: scanning internal address {pinned.ip}")

    authorization = authorize(pinned, i_have_permission, allow_private)
    options = ScanOptions(
        host=host,
        port=port,
        sni=sni,
        timeout=timeout,
        rate=rate,
        ca_bundle=ca_bundle,
        allow_private=allow_private,
    )
    return pinned, options, authorization


def _execute_scan(options: ScanOptions, pinned: PinnedTarget) -> ScanResult:
    try:
        with console.status("  Scanning"):
            return run_scan(options, pinned)
    except TargetUnreachable as exc:
        err.print(f"Target unreachable: {exc}")
        raise typer.Exit(EXIT_UNREACHABLE) from None
    except NoTLS as exc:
        err.print(f"No TLS service found: {exc}")
        raise typer.Exit(EXIT_UNREACHABLE) from None


def _rule_inconclusive(rule_id: str, scan_result: ScanResult) -> str | None:
    if rule_id.startswith("PROTO_"):
        if scan_result.protocols is None or any(v is None for v in scan_result.protocols.supported.values()):
            return "protocol scan did not complete cleanly"
    elif rule_id.startswith(("CIPHER_", "DH_")):
        if scan_result.ciphers is None:
            return "cipher scan did not complete"
        if any(not pc.complete for pc in scan_result.ciphers.per_protocol):
            return "cipher enumeration was incomplete"
    elif rule_id.startswith("CERT_"):
        if scan_result.certificate is None or not scan_result.certificate.chains:
            return "certificate information was not collected"
    elif rule_id.startswith("HSTS_"):
        cfg = scan_result.server_config
        if cfg is None or cfg.http is None or cfg.http.error is not None:
            return "HTTP headers check failed or was unavailable"
    elif rule_id.startswith("CONFIG_"):
        cfg = scan_result.server_config
        if cfg is None:
            return "server configuration checks did not complete"
        if rule_id == "CONFIG_NO_SECURE_RENEGOTIATION" and cfg.secure_renegotiation is None:
            return "session renegotiation check was inconclusive"
        if rule_id == "CONFIG_NO_FALLBACK_SCSV" and cfg.fallback_scsv is None:
            return "fallback SCSV check was inconclusive"
    elif rule_id.startswith("VULN_"):
        vuln_id = rule_id.removeprefix("VULN_").lower()
        match = next((v for v in scan_result.vulns if v.id == vuln_id), None)
        if match is None or match.status == "inconclusive":
            return f"vulnerability check {vuln_id} was inconclusive"
    return None


@app.command()
def scan(
    target: Annotated[str | None, typer.Argument(
        help="One host or host:port (omit when using --config).")] = None,
    config_path: Annotated[Path | None, typer.Option(
        "--config", help="Analyse an offline nginx or Apache TLS configuration file.",
        dir_okay=False)] = None,
    server: Annotated[str | None, typer.Option(
        "--server", help="Server type for --config (nginx or apache); auto-detected if omitted.")] = None,
    i_have_permission: Annotated[bool, typer.Option(
        "--i-have-permission", help="Confirm authorization non-interactively (recorded in the report).")] = False,
    allow_private: Annotated[bool, typer.Option(
        "--allow-private", help="Allow private, loopback and link-local targets (recorded in the report).")] = False,
    sni: Annotated[str | None, typer.Option(help="Override the server name sent in SNI.")] = None,
    timeout: Annotated[float, typer.Option(help="Connect/read timeout in seconds.")] = 5.0,
    rate: Annotated[float, typer.Option(help="Max new connections per second.")] = 4.0,
    ca_bundle: Annotated[Path | None, typer.Option(
        "--ca-bundle", help="Extra trusted CA certificates (PEM), e.g. a lab or internal CA.",
        exists=True, dir_okay=False)] = None,
    json_path: Annotated[Path | None, typer.Option("--json", help="Write the JSON report here.")] = None,
    html_path: Annotated[Path | None, typer.Option("--html", help="Write the HTML report here.")] = None,
    redact: Annotated[bool, typer.Option(
        "--redact", help="Mask target hostnames and IP addresses in the report.")] = False,
    verbose: Annotated[bool, typer.Option("--verbose", "-v", help="Show technical detail.")] = False,
) -> None:
    """Scan one TLS server or analyse an offline nginx/Apache configuration file."""
    if config_path is not None and target is not None:
        err.print("Pass either a target host or --config, not both.")
        raise typer.Exit(EXIT_ERROR)
    if config_path is None and target is None:
        err.print("Missing target host (or pass --config <file>).")
        raise typer.Exit(EXIT_ERROR)

    if config_path is not None:
        server_override: Literal["nginx", "apache"] | None = None
        if server is not None:
            low = server.strip().lower()
            if low not in ("nginx", "apache"):
                err.print("--server must be 'nginx' or 'apache'")
                raise typer.Exit(EXIT_ERROR)
            server_override = cast(Literal["nginx", "apache"], low)
        try:
            scan_result, config_text, server_type = run_config_scan(config_path, server=server_override)
        except ConfigRejected as exc:
            err.print(f"Refused: {exc}")
            raise typer.Exit(EXIT_REFUSED) from None
        except ConfigError as exc:
            err.print(str(exc))
            raise typer.Exit(EXIT_ERROR) from None
        now = datetime.now(UTC).isoformat(timespec="seconds")
        auth = Authorization(method="flag", operator=operator(), confirmed_at=now, allow_private=False)
        report = build_report(
            scan_result,
            auth,
            redact=redact,
            config_text=config_text,
            server_type=server_type,
            config_name=config_path.name,
        )
    else:
        assert target is not None
        pinned, options, authorization = _prepare_scan(
            target, i_have_permission, allow_private, sni, timeout, rate, ca_bundle
        )
        console.print(f"\n  Scanning {options.host}:{options.port} ({pinned.ip}) ...")
        scan_result = _execute_scan(options, pinned)
        report = build_report(scan_result, authorization, redact=redact)

    console.print()
    render(report, console, verbose)
    if json_path:
        write_json(report, json_path)
        console.print(f"\n  JSON report: {json_path}")
    if html_path:
        write_html(report, html_path)
        console.print(f"  HTML report: {html_path}")
    raise typer.Exit(EXIT_OK)


@app.command()
def verify(
    rule_id: Annotated[str, typer.Argument(help="Rule ID to verify (e.g. PROTO_LEGACY_TLS).")],
    target: Annotated[str, typer.Argument(help="One host or host:port. Lists and CIDR ranges are not accepted.")],
    i_have_permission: Annotated[bool, typer.Option(
        "--i-have-permission", help="Confirm authorization non-interactively (recorded in the report).")] = False,
    allow_private: Annotated[bool, typer.Option(
        "--allow-private", help="Allow private, loopback and link-local targets (recorded in the report).")] = False,
    sni: Annotated[str | None, typer.Option(help="Override the server name sent in SNI.")] = None,
    timeout: Annotated[float, typer.Option(help="Connect/read timeout in seconds.")] = 5.0,
    rate: Annotated[float, typer.Option(help="Max new connections per second.")] = 4.0,
    ca_bundle: Annotated[Path | None, typer.Option(
        "--ca-bundle", help="Extra trusted CA certificates (PEM), e.g. a lab or internal CA.",
        exists=True, dir_okay=False)] = None,
    json_path: Annotated[
        Path | None,
        typer.Option("--json", help="Write the full verification JSON report here."),
    ] = None,
) -> None:
    """Re-scan a target to verify whether a finding has been resolved without regressions."""
    normalized = rule_id.strip().upper()
    if normalized not in catalog():
        err.print(f"Unknown rule ID: {rule_id}")
        raise typer.Exit(EXIT_ERROR)

    pinned, options, authorization = _prepare_scan(
        target, i_have_permission, allow_private, sni, timeout, rate, ca_bundle
    )
    console.print(f"\n  Verifying {normalized} on {options.host}:{options.port} ({pinned.ip}) ...")
    scan_result = _execute_scan(options, pinned)
    report = build_report(scan_result, authorization)

    if json_path:
        write_json(report, json_path)

    active_ids = {f.id for f in report.findings}
    inconclusive_reason = _rule_inconclusive(normalized, scan_result)
    other_findings = [f for f in report.findings if f.id != normalized]

    if normalized in active_ids:
        finding = next(f for f in report.findings if f.id == normalized)
        console.print(f"\n  [bold red]STILL PRESENT:[/bold red] {normalized} — {finding.title}")
        console.print(f"  Detail: {finding.technical}", highlight=False)
        exit_code = EXIT_ERROR
    elif inconclusive_reason is not None:
        console.print(f"\n  [bold yellow]INCONCLUSIVE:[/bold yellow] {normalized} ({inconclusive_reason})")
        exit_code = EXIT_ERROR
    else:
        console.print(f"\n  [bold green]RESOLVED:[/bold green] {normalized} is no longer triggered.")
        exit_code = EXIT_OK

    if other_findings:
        console.print(f"\n  Other active findings ({len(other_findings)}):")
        for f in other_findings:
            console.print(f"   - #{f.priority_rank} [{f.severity.value.upper()}] {f.id}: {f.title}")
    elif exit_code == EXIT_OK:
        console.print("  No other active findings or regressions detected.")

    raise typer.Exit(exit_code)


@app.command()
def version() -> None:
    """Print the cipherAudit version."""
    console.print(__version__)


if __name__ == "__main__":
    app()
