"""Curated offline TLS configuration presets for live demonstration."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Literal


@dataclass(frozen=True)
class Preset:
    id: str
    label: str
    badge: str
    server_type: Literal["nginx", "apache"]
    filename: str
    summary: str
    content: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


_MODERN_CIPHERS = (
    "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
    "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
    "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305"
)


PRESETS: tuple[Preset, ...] = (
    Preset(
        id="s20_legacy_nginx",
        label="S20 — Legacy nginx (Worked Example)",
        badge="Grade C · 73",
        server_type="nginx",
        filename="s20-nginx.conf",
        summary="Thesis Table 3.6 worked example: TLS 1.0/1.1 enabled, 3DES, static RSA, and CBC suites.",
        content="""\
# S20 Mixed default install (nginx, OpenSSL 1.1.1w): matches S19 and Table 3.6 worked example (score 73, Grade C).
events {}

http {
    server {
        listen 443 ssl;
        server_name s20;

        ssl_certificate     /pki/s20.crt;
        ssl_certificate_key /pki/s20.key;

        ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3;
        ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-SHA:AES128-SHA:DES-CBC3-SHA;
        ssl_prefer_server_ciphers on;
        ssl_session_tickets off;

        add_header Strict-Transport-Security "max-age=63072000" always;

        location / {
            return 200 "S20\\n";
        }
    }
}
""",
    ),
    Preset(
        id="s06_ssl3_apache",
        label="S06 — Obsolete SSL 3.0 Apache",
        badge="Grade F · Cap 59",
        server_type="apache",
        filename="s06-httpd.conf",
        summary="Demonstrates the obsolete-SSL cap: SSLv3 enabled alongside TLS 1.2 without TLS 1.3 or ECDHE.",
        content="""\
# S06 SSL 3.0 (OpenSSL 1.0.2u) next to TLS 1.2 only.
ServerRoot "/usr/local/apache2"
Listen 443

<VirtualHost *:443>
    ServerName s06
    SSLEngine on
    SSLCertificateFile /pki/s06.crt
    SSLCertificateKeyFile /pki/s06.key

    SSLProtocol -all +SSLv3 +TLSv1.2
    SSLCipherSuite DHE-RSA-AES128-SHA
    SSLHonorCipherOrder on
    SSLOpenSSLConfCmd DHParameters /pki/dh2048.pem

    Header always set Strict-Transport-Security "max-age=63072000"
</VirtualHost>
""",
    ),
    Preset(
        id="s05_rc4_nginx",
        label="S05 — RC4 & Missing TLS 1.3",
        badge="Critical · RC4",
        server_type="nginx",
        filename="s05-nginx.conf",
        summary="Accepts broken RC4 stream cipher, static RSA without forward secrecy, and omits TLS 1.3.",
        content="""\
# S05 RC4 and static RSA: TLS 1.2 only with broken RC4-SHA and static RSA fallback.
events {}

http {
    server {
        listen 443 ssl;
        server_name s05;

        ssl_certificate     /pki/s05.crt;
        ssl_certificate_key /pki/s05.key;

        ssl_protocols TLSv1.2;

        ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:AES128-GCM-SHA256:RC4-SHA;
        ssl_prefer_server_ciphers on;
        ssl_session_tickets off;

        add_header Strict-Transport-Security "max-age=63072000" always;

        location / {
            return 200 "S05\\n";
        }
    }
}
""",
    ),
    Preset(
        id="s17_crime_apache",
        label="S17 — CRIME TLS Compression",
        badge="Medium · CRIME",
        server_type="apache",
        filename="s17-httpd.conf",
        summary="Modern ciphers and protocols, but vulnerable to CRIME due to TLS-level compression enabled.",
        content=f"""\
# S17 TLS compression enabled (CRIME): Apache with SSLCompression on.
ServerRoot "/usr/local/apache2"
Listen 443

<VirtualHost *:443>
    ServerName s17
    SSLEngine on
    SSLCertificateFile /pki/s17.crt
    SSLCertificateKeyFile /pki/s17.key

    SSLProtocol -all +TLSv1.2 +TLSv1.3
    SSLCipherSuite {_MODERN_CIPHERS}
    SSLOpenSSLConfCmd Curves X25519:prime256v1:secp384r1
    SSLHonorCipherOrder off
    SSLCompression on
    SSLOpenSSLConfCmd Options Compression

    Header always set Strict-Transport-Security "max-age=63072000"
</VirtualHost>
""",
    ),
    Preset(
        id="s16_pq_nginx",
        label="S16 — Post-Quantum Hybrid Ready",
        badge="Grade A · PQ Ready",
        server_type="nginx",
        filename="s16-nginx.conf",
        summary="Hardened TLS 1.2/1.3 server advertising RFC 10024 hybrid ML-KEM group X25519MLKEM768.",
        content=f"""\
# S16 post-quantum: S01 plus the RFC 10024 hybrid group X25519MLKEM768.
events {{}}

http {{
    server {{
        listen 443 ssl;
        server_name s16;

        ssl_certificate     /pki/s16.crt;
        ssl_certificate_key /pki/s16.key;

        ssl_protocols TLSv1.2 TLSv1.3;
        ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;
        ssl_ciphers {_MODERN_CIPHERS};
        ssl_prefer_server_ciphers off;
        ssl_session_tickets off;

        add_header Strict-Transport-Security "max-age=63072000" always;

        location / {{
            return 200 "S16\\n";
        }}
    }}
}}
""",
    ),
    Preset(
        id="s01_modern_nginx",
        label="S01 — Hardened Modern Baseline",
        badge="Grade A · 100",
        server_type="nginx",
        filename="s01-nginx.conf",
        summary="Clean TLS 1.2 + TLS 1.3 configuration with AEAD ECDHE suites and 2-year HSTS (classical groups).",
        content=f"""\
# S01 control: TLS 1.2 + 1.3, ECDHE with AEAD only, 2-year HSTS.
events {{}}

http {{
    server {{
        listen 443 ssl;
        server_name s01;

        ssl_certificate     /pki/s01.crt;
        ssl_certificate_key /pki/s01.key;

        ssl_protocols TLSv1.2 TLSv1.3;
        ssl_ecdh_curve X25519:prime256v1:secp384r1;
        ssl_ciphers {_MODERN_CIPHERS};
        ssl_prefer_server_ciphers off;
        ssl_session_tickets off;

        add_header Strict-Transport-Security "max-age=63072000" always;

        location / {{
            return 200 "S01\\n";
        }}
    }}
}}
""",
    ),
    Preset(
        id="demo_hsts_weak_dh",
        label="Multi-Issue Production Config",
        badge="Missing HSTS + DH 1024",
        server_type="nginx",
        filename="prod-legacy-nginx.conf",
        summary="Combines TLS 1.0, client cipher order, 1024-bit DH params, CBC suites, and missing HSTS.",
        content="""\
# Production-style misconfiguration: TLS 1.0, weak 1024-bit DH, CBC ciphers, client order, no HSTS.
events {}

http {
    server {
        listen 443 ssl;
        server_name portal.example.org;

        ssl_certificate     /etc/ssl/certs/portal.crt;
        ssl_certificate_key /etc/ssl/private/portal.key;

        ssl_protocols TLSv1 TLSv1.2;
        ssl_dhparam /etc/ssl/dh1024.pem;
        ssl_ciphers DHE-RSA-AES128-SHA:ECDHE-RSA-AES128-GCM-SHA256:AES128-SHA;
        ssl_prefer_server_ciphers off;

        location / {
            return 200 "Portal\\n";
        }
    }
}
""",
    ),
)
