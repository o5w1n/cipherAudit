"""Apply stack-specific remediations in memory and emit unified diffs (never edits files in place)."""

from __future__ import annotations

import difflib
import re
from typing import Literal

from cipheraudit.models.findings import Finding

_MODERN_CIPHERS = (
    "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
    "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
    "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305"
)

_PROTOCOL_FINDINGS = {
    "PROTO_SSL2_ENABLED",
    "PROTO_SSL3_ENABLED",
    "PROTO_LEGACY_TLS",
    "PROTO_TLS13_MISSING",
}
_CIPHER_FINDINGS = {
    "CIPHER_NULL",
    "CIPHER_ANON",
    "CIPHER_EXPORT",
    "CIPHER_RC4",
    "CIPHER_64BIT_BLOCK",
    "CIPHER_NO_FORWARD_SECRECY",
    "CIPHER_CBC",
    "VULN_ROBOT",
}


def _replace_directive_nginx(text: str, directive: str, replacement: str) -> str:
    pattern = re.compile(rf"(?m)^([ \t]*){re.escape(directive)}\b[^;\n]*;")
    if pattern.search(text):
        return pattern.sub(rf"\1{replacement}", text)
    return text


def _insert_nginx_server_directive(text: str, line: str) -> str:
    match = re.search(r"(?m)^([ \t]*)ssl_protocols\b[^;\n]*;", text)
    if match:
        indent = match.group(1)
        pos = match.end()
        return text[:pos] + f"\n{indent}{line}" + text[pos:]
    return text


def _remove_nginx_directive(text: str, directive: str) -> str:
    return re.sub(rf"(?m)^[ \t]*{re.escape(directive)}\b[^;\n]*;\r?\n?", "", text)


def _replace_directive_apache(text: str, directive: str, replacement: str) -> str:
    pattern = re.compile(rf"(?mi)^([ \t]*){re.escape(directive)}\b[^\r\n]*")
    if pattern.search(text):
        return pattern.sub(rf"\1{replacement}", text)
    return text


def _insert_apache_vhost_directive(text: str, line: str) -> str:
    match = re.search(r"(?mi)^([ \t]*)SSLProtocol\b[^\r\n]*", text)
    if match:
        indent = match.group(1)
        pos = match.end()
        return text[:pos] + f"\n{indent}{line}" + text[pos:]
    return text


def _remove_apache_conf_cmd(text: str, subcmd: str) -> str:
    return re.sub(rf"(?mi)^[ \t]*SSLOpenSSLConfCmd\s+{re.escape(subcmd)}\b[^\r\n]*\r?\n?", "", text)


def apply_remediation_to_config(
    config_text: str,
    server: Literal["nginx", "apache"],
    findings: list[Finding],
    *,
    tls13_capable: bool = True,
) -> str:
    ids = {f.id for f in findings}
    updated = config_text

    if server == "nginx":
        if ids & _PROTOCOL_FINDINGS:
            updated = _replace_directive_nginx(updated, "ssl_protocols", "ssl_protocols TLSv1.2 TLSv1.3;")
        if ids & _CIPHER_FINDINGS:
            updated = _replace_directive_nginx(updated, "ssl_ciphers", f"ssl_ciphers {_MODERN_CIPHERS};")
        if "CIPHER_NO_SERVER_ORDER" in ids:
            updated = _replace_directive_nginx(updated, "ssl_prefer_server_ciphers", "ssl_prefer_server_ciphers on;")
        if "DH_WEAK" in ids:
            if not (ids & _CIPHER_FINDINGS):
                updated = _replace_directive_nginx(updated, "ssl_ciphers", f"ssl_ciphers {_MODERN_CIPHERS};")
            updated = _remove_nginx_directive(updated, "ssl_dhparam")
        if "HSTS_MISSING" in ids:
            updated = _insert_nginx_server_directive(
                updated, 'add_header Strict-Transport-Security "max-age=63072000" always;'
            )
        elif "HSTS_SHORT" in ids:
            updated = re.sub(
                r'(?mi)^([ \t]*)add_header\s+Strict-Transport-Security\b[^;\n]*;',
                r'\1add_header Strict-Transport-Security "max-age=63072000" always;',
                updated,
            )
        return updated

    # Apache
    if ids & _PROTOCOL_FINDINGS:
        proto_line = "SSLProtocol -all +TLSv1.2 +TLSv1.3" if tls13_capable else "SSLProtocol -all +TLSv1.2"
        updated = _replace_directive_apache(updated, "SSLProtocol", proto_line)
    if ids & _CIPHER_FINDINGS:
        updated = _replace_directive_apache(updated, "SSLCipherSuite", f"SSLCipherSuite {_MODERN_CIPHERS}")
    if "CIPHER_NO_SERVER_ORDER" in ids:
        updated = _replace_directive_apache(updated, "SSLHonorCipherOrder", "SSLHonorCipherOrder on")
    if "DH_WEAK" in ids:
        if not (ids & _CIPHER_FINDINGS):
            updated = _replace_directive_apache(updated, "SSLCipherSuite", f"SSLCipherSuite {_MODERN_CIPHERS}")
        updated = _remove_apache_conf_cmd(updated, "DHParameters")
    if "VULN_CRIME" in ids:
        updated = _replace_directive_apache(updated, "SSLCompression", "SSLCompression off")
        updated = _remove_apache_conf_cmd(updated, "Options")
    if "HSTS_MISSING" in ids:
        updated = _insert_apache_vhost_directive(
            updated, 'Header always set Strict-Transport-Security "max-age=63072000"'
        )
    elif "HSTS_SHORT" in ids:
        updated = re.sub(
            r'(?mi)^([ \t]*)Header\s+(?:always\s+)?set\s+Strict-Transport-Security\b[^\r\n]*',
            r'\1Header always set Strict-Transport-Security "max-age=63072000"',
            updated,
        )
    return updated


def suggest_config_diff(
    config_text: str,
    server: Literal["nginx", "apache"],
    findings: list[Finding],
    filename: str = "config",
) -> str:
    remediated = apply_remediation_to_config(config_text, server, findings)
    diff_lines = difflib.unified_diff(
        config_text.splitlines(keepends=True),
        remediated.splitlines(keepends=True),
        fromfile=f"a/{filename}",
        tofile=f"b/{filename}",
    )
    return "".join(diff_lines)
