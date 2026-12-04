# CipherAudit Pre-Freeze Technical Audit Report (Checklist 1A–1D)

**Audit Date:** 2026-11-19  
**Audited Repository Path:** `c:\Users\O M E N\Desktop\projects\cipherAudit`  
**Rule Pack Version:** `1.0.0` (`src/cipheraudit/data/rules.yaml`)  
**Standards Registry:** 12 pinned publications (`src/cipheraudit/data/standards.yaml`)  
**Controlled Lab Scope:** 21 scenario containers across 20 scenario families (`S01`–`S20`, with `S15` split into `S15a` and `S15b`), plus user-study containers `study_A` / `study_B` (`profiles: [study]`)  

---

## Executive Summary

| Audit Track | Scope Verified | Automated Result | Human Pre-Freeze Gate |
|---|---|---|---|
| **1A. Manifest & Scenario Parity** | 21 manifests (`lab/manifests/*.yaml`), 21 scenario configs (`lab/scenarios/S01`–`S20`), `lab/docker-compose.yml`, `lab/pki/gen_certs.py`, legacy `Dockerfile`s | **PASS** — `21/21` manifests partition the exact 29-rule vocabulary (`33` expected positives, `576` expected negatives, `0` overlaps/gaps); `pq_ready: true` only on `S16` | Second-member manual parity sign-off pending (Table 1D) |
| **1B. Standards Section Cross-Check** | 12 entries in `standards.yaml`, 57 `(std, section)` citations across 29 rules in `rules.yaml` | **PASS** — `57/57` citations resolve to recorded sections; `0` draft/advisory citations (`NIST-SP-800-131Ar3-ipd` uncited in scoring rules) | Manual spot-check against primary PDFs/RFCs pending (Table 1D) |
| **1C. Plain-Language Readability & Comprehension** | All 29 `plain:` entries in `rules.yaml` using `tests/unit/test_data.py::flesch_kincaid_grade` | **PASS (Readability)** — `29/29` rules `<= 10.0` (range `3.67`–`8.73`); **1 minor comprehension note** on `HSTS_MISSING` (action is in `remediation` rather than an explicit sentence in `plain:`) | Non-security teammate review pending (Table 1D) |
| **Unit Test Baseline** | `.\.venv\Scripts\python.exe -m pytest -q tests/unit` | **PASS** — `173 passed in 2.42s` | Ready for freeze commit & tag after Table 1D sign-offs |

**Overall Readiness Verdict:** **PASS (Technical & Automated Verification Complete; Awaiting Human Sign-Offs in Section 1D Before Freeze Tagging).**  
No repository data files (`rules.yaml`, `standards.yaml`, `lab/manifests/*`) were modified during this audit, and no `git commit` or `git tag` commands were executed.

> [!NOTE]
> **Advisory Note on `study_a` Docker Image:** While `study_A` and `study_B` pass offline config-mode parity tests in `tests/unit/test_config_mode.py` (`1 High, 2 Medium, 1 Low` matched profiles on both `nginx.conf` and `httpd.conf`), `lab/docker-compose.yml` currently assigns `image: nginx:1.28.3-alpine` (OpenSSL `3.5`) to `study_a` even though `lab/scenarios/study_A/nginx.conf` configures `ECDHE-RSA-DES-CBC3-SHA` and `/pki/dh1024.pem` without `@SECLEVEL=1`. Confirm or adjust `study_a`'s compose image (e.g., `cipheraudit-lab-nginx-openssl:1.1.1w`) separately when executing the live RQ3 user study; this does not affect the `S01`–`S20` RQ1/RQ2 benchmark freeze.

---

## Section 1A — Second-Member Manifest & Scenario Parity Audit (21 Containers)

### Programmatic Manifest Parity Summary

Verification executed against `lab/manifests/*.yaml` and `src/cipheraudit/data/rules.yaml`:
- **Manifest count & family coverage:** `21` manifests covering all `20` scenario families `S01`–`S20` (`S15a` and `S15b` share `scenario: S15`).
- **Rule vocabulary parity:** `21/21` manifests have zero vocabulary mismatches (`vocab_mismatch = []`) against the `29` rule IDs in `rules.yaml`.
- **Clean binary partitioning:** `21/21` manifests partition all 29 rules with zero duplicates and zero overlap between `expected_findings` and `must_not_find` (`partition_errors = []`). Across the 21 containers there are `33` expected positive rule-scenario pairs and `576` expected negative pairs (`33 + 576 = 609 = 21 × 29`).
- **Post-quantum readiness ground truth:** `pq_ready` is `true` exclusively on `S16` (`pq_true_ids = ['S16']`), where `pq_groups` specifies `X25519MLKEM768: supported` (positive control) alongside `SecP256r1MLKEM768: not_supported` and `SecP384r1MLKEM1024: not_supported` (negative controls).

### Side-by-Side Scenario, Container, PKI, and Manifest Parity Table

| ID | Server | OpenSSL Build (Compose Service / Image) | Key Config Directives (`nginx.conf` / `httpd.conf`) & PKI Setup (`gen_certs.py`) | `expected_findings` | `must_not_find` | `pq_ready` | Parity & Build Side-Effect Notes |
|---|---|---|---|---:|---:|---|---|
| **S01** | `nginx` | `3.5` (`nginx:1.28.3-alpine`) | `ssl_protocols TLSv1.2 TLSv1.3;`, 6 ECDHE AEAD suites, `ssl_ecdh_curve X25519:prime256v1:secp384r1;`, `ssl_prefer_server_ciphers off;`, HSTS `max-age=63072000`; `Leaf("s01")` (lab CA, SAN `s01`, RSA-2048, SHA-256) | *(none)* (0) | 29 | `false` | Modern control. Client preference (`off`) does **not** fire `CIPHER_NO_SERVER_ORDER` because only AEAD+FS suites are enabled. |
| **S02** | `nginx` | `3.5` (`nginx:1.28.3-alpine`) | `ssl_protocols TLSv1.3;`, `ssl_ecdh_curve X25519:prime256v1:secp384r1;`, HSTS `max-age=63072000`; `Leaf("s02")` (valid lab CA) | *(none)* (0) | 29 | `false` | TLS 1.3-only control. Rules `CONFIG_NO_SECURE_RENEGOTIATION` and `CONFIG_NO_FALLBACK_SCSV` are gated out when no pre-TLS 1.3 protocol is offered. |
| **S03** | `nginx` | `3.5` (`nginx:1.28.3-alpine`) | `ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3;`, AEAD + `ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:@SECLEVEL=0`, `ssl_prefer_server_ciphers on;`, HSTS `63072000`; `Leaf("s03")` | `PROTO_LEGACY_TLS`, `CIPHER_CBC` (2) | 27 | `false` | `@SECLEVEL=0` allows TLS 1.0/1.1 on OpenSSL 3.5. `CIPHER_CBC` is forced because OpenSSL cannot restrict `ECDHE-RSA-AES*-SHA` solely to TLS `< 1.2`. Server order `on` isolates `S08`. |
| **S04** | `apache` | `1.1.1w` (`cipheraudit-lab-httpd-openssl:1.1.1w`, `enable-ssl3 enable-ssl3-method enable-weak-ssl-ciphers`, httpd `2.4.69`) | `SSLProtocol -all +TLSv1 +TLSv1.1 +TLSv1.2 +TLSv1.3`, `SSLCipherSuite ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-DES-CBC3-SHA`, `SSLHonorCipherOrder on`, HSTS `63072000`; `Leaf("s04")` | `PROTO_LEGACY_TLS`, `CIPHER_64BIT_BLOCK` (2) | 27 | `false` | Built with OpenSSL `1.1.1w` because OpenSSL `3.5` omits 3DES. Contiguous protocol list prevents Apache from raising minimum to TLS 1.2. `CIPHER_CBC` excludes 64-bit (`3DES`) ciphers. |
| **S05** | `nginx` | `1.0.2u` (`cipheraudit-lab-nginx-openssl:1.0.2u`, nginx `1.28.3`) | `ssl_protocols TLSv1.2;`, `ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:AES128-GCM-SHA256:RC4-SHA;`, `ssl_prefer_server_ciphers on;`, HSTS `63072000`; `Leaf("s05")` | `CIPHER_RC4`, `CIPHER_NO_FORWARD_SECRECY`, `PROTO_TLS13_MISSING` (3) | 26 | `false` | **OpenSSL `1.0.2u` build side-effect:** `PROTO_TLS13_MISSING` is forced (1.0.2u lacks TLS 1.3). Static RSA (`AES128-GCM-SHA256`, `RC4-SHA`) triggers `CIPHER_NO_FORWARD_SECRECY`. PQ probe skipped (`pq_groups=None`, `pq_ready=false`). |
| **S06** | `apache` | `1.0.2u` (`cipheraudit-lab-httpd-openssl:1.0.2u`, httpd `2.4.69`) | `SSLProtocol -all +SSLv3 +TLSv1.2`, `SSLCipherSuite DHE-RSA-AES128-SHA`, `SSLHonorCipherOrder on`, `SSLOpenSSLConfCmd DHParameters /pki/dh2048.pem` (RFC 3526 group 14), HSTS `63072000`; `Leaf("s06")` | `PROTO_SSL3_ENABLED`, `CIPHER_CBC`, `PROTO_TLS13_MISSING` (3) | 26 | `false` | **OpenSSL `1.0.2u` build side-effects:** `PROTO_TLS13_MISSING` is forced (no TLS 1.3 in 1.0.2u) and `CIPHER_CBC` is forced (SSL 3.0 cannot negotiate ECDHE/AEAD, and OpenSSL offers `DHE-RSA-AES128-SHA` on TLS 1.2 too). `dh2048.pem` avoids `DH_WEAK`. |
| **S07** | `nginx` | `3.5` (`nginx:1.28.3-alpine`) | `ssl_protocols TLSv1.2 TLSv1.3;`, AEAD + `DHE-RSA-AES128-GCM-SHA256:@SECLEVEL=1`, `ssl_dhparam /pki/dh1024.pem;` (RFC 2409 group 2), `ssl_prefer_server_ciphers on;`, HSTS `63072000`; `Leaf("s07")` | `DH_WEAK` (1) | 28 | `false` | `@SECLEVEL=1` allows OpenSSL 3.5 to negotiate 1024-bit DHE; `ssl_prefer_server_ciphers on` avoids coupling with `S08`. |
| **S08** | `nginx` | `3.5` (`nginx:1.28.3-alpine`) | `ssl_protocols TLSv1.2 TLSv1.3;`, `ECDHE-RSA-AES128-SHA256:ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384`, `ssl_prefer_server_ciphers off;`, HSTS `63072000`; `Leaf("s08")` | `CIPHER_CBC`, `CIPHER_NO_SERVER_ORDER` (2) | 27 | `false` | CBC suites alongside AEAD with `ssl_prefer_server_ciphers off` triggers both `CIPHER_CBC` and `CIPHER_NO_SERVER_ORDER`. |
| **S09** | `nginx` | `3.5` (`nginx:1.28.3-alpine`) | `S01` baseline TLS 1.2 + 1.3, AEAD, HSTS `63072000`, `/pki/s09.crt`; `Leaf("s09", NOW-400d, NOW-30d)` (expired 30 days pre-generation) | `CERT_EXPIRED` (1) | 28 | `false` | `certificate.py` re-validates chain inside validity window so expired leaf is not misreported as `CERT_UNTRUSTED`. |
| **S10** | `nginx` | `3.5` (`nginx:1.28.3-alpine`) | `S01` baseline TLS 1.2 + 1.3, AEAD, HSTS `63072000`, `/pki/s10.crt`; `Leaf("s10", self_signed=True)` (issuer = subject = `s10`) | `CERT_UNTRUSTED` (1) | 28 | `false` | Self-signed certificate not issued by lab CA. |
| **S11** | `apache` | `3.5` (`httpd:2.4` / `2.4.69`) | `SSLProtocol -all +TLSv1.2 +TLSv1.3`, 6 ECDHE AEAD suites, `Curves X25519:prime256v1:secp384r1`, `SSLHonorCipherOrder off`, HSTS `63072000`, `ServerName s11`; `Leaf("s11", san="other.lab")` | `CERT_HOSTNAME_MISMATCH` (1) | 28 | `false` | Valid lab-CA chain for SAN `other.lab` served on `s11`; `certificate.py` separates hostname mismatch from trust failure. |
| **S12** | `nginx` | `3.5` (`nginx:1.28.3-alpine`) | `S01` baseline TLS 1.2 + 1.3, AEAD, HSTS `63072000`, `/pki/s12.crt` (leaf only); `Leaf("s12", use_intermediate=True)` (signed by `CipherAudit Lab Intermediate CA`, intermediate omitted from `s12.crt`) | `CERT_INCOMPLETE_CHAIN` (1) | 28 | `false` | `gen_certs.py` writes leaf-only `s12.crt` (and `s12_fullchain.crt`), so serving `s12.crt` exercises `incomplete_chain_or_untrusted`. |
| **S13** | `nginx` | `3.5` (`nginx:1.28.3-alpine`) | `S01` baseline + `@SECLEVEL=1` in `ssl_ciphers` (allows OpenSSL 3.5 to load 1024-bit leaf), `/pki/s13.crt`; `Leaf("s13", key_bits=1024)` | `CERT_WEAK_KEY` (1) | 28 | `false` | `certificate.py` sets `trust.reason="weak_key"` (`trusted=None`) so key-size rejection does not trigger `CERT_UNTRUSTED`. |
| **S14** | `nginx` | `3.5` (`nginx:1.28.3-alpine`) | `S01` baseline + `@SECLEVEL=0` in `ssl_ciphers` (allows OpenSSL 3.5 to serve SHA-1 cert), `/pki/s14.crt`; `Leaf("s14", sha1=True)` (`_sign_sha1_rsa` DER builder) | `CERT_WEAK_SIGNATURE` (1) | 28 | `false` | `certificate.py` sets `trust.reason="unverifiable_signature"` (`trusted=None`) so SHA-1 rejection does not trigger `CERT_UNTRUSTED`. |
| **S15a** | `apache` | `3.5` (`httpd:2.4` / `2.4.69`) | `SSLProtocol -all +TLSv1.2 +TLSv1.3`, 6 ECDHE AEAD suites, `Curves X25519:prime256v1:secp384r1`, `SSLHonorCipherOrder off`, no `Strict-Transport-Security` header; `Leaf("s15a")` | `HSTS_MISSING` (1) | 28 | `false` | Sub-case `a` of Thesis Table 3.7 `S15` (`scenario: S15`). |
| **S15b** | `apache` | `3.5` (`httpd:2.4` / `2.4.69`) | Same TLS settings as `S15a`, plus `Header always set Strict-Transport-Security "max-age=300"`; `Leaf("s15b")` | `HSTS_SHORT` (1) | 28 | `false` | Sub-case `b` of Thesis Table 3.7 `S15` (`scenario: S15`), `300s < 15,552,000s` (180 days). |
| **S16** | `nginx` | `3.5` (`nginx:1.28.3-alpine`) | `S01` baseline with `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;`; `Leaf("s16")` | *(none)* (0) | 29 | `true` | **PQ Controls:** `X25519MLKEM768: supported` (positive control); `SecP256r1MLKEM768: not_supported` & `SecP384r1MLKEM1024: not_supported` (negative controls on the same target). Refined from Thesis Table 3.7 text ("positive for all three groups") so both positive and negative `pq_probe` branches are tested live. |
| **S17** | `apache` | `1.1.1w + zlib` (`cipheraudit-lab-httpd-openssl:1.1.1w-zlib`, `enable-ssl3 ... zlib`, httpd `2.4.69`) | `SSLProtocol -all +TLSv1.2 +TLSv1.3`, 6 ECDHE AEAD suites, `SSLCompression on`, `SSLOpenSSLConfCmd Options Compression`, HSTS `63072000`; `Leaf("s17")` | `VULN_CRIME` (1) | 28 | `false` | Built on Apache + OpenSSL `1.1.1w` with `zlib` because `nginx` forces `SSL_OP_NO_COMPRESSION`. |
| **S18** | `nginx` | `1.0.1f` (`cipheraudit-lab-nginx-openssl:1.0.1f`, nginx `1.28.3`) | `ssl_protocols TLSv1.2;`, `ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256;`, `ssl_prefer_server_ciphers on;`, HSTS `63072000`; `Leaf("s18")` | `VULN_HEARTBLEED`, `VULN_CCS_INJECTION`, `PROTO_TLS13_MISSING` (3) | 26 | `false` | **OpenSSL `1.0.1f` build side-effects:** `VULN_CCS_INJECTION` (`1.0.1f` predates CVE-2014-0224 fix in `1.0.1h`) and `PROTO_TLS13_MISSING` (`1.0.1f` lacks TLS 1.3) are both forced. Single protocol (`TLSv1.2`) gates `CONFIG_NO_FALLBACK_SCSV` to `None`. |
| **S19** | `apache` | `1.1.1w` (`cipheraudit-lab-httpd-openssl:1.1.1w`, httpd `2.4.69`) | `SSLProtocol -all +TLSv1 +TLSv1.1 +TLSv1.2 +TLSv1.3`, `ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-SHA:AES128-SHA:DES-CBC3-SHA`, `SSLHonorCipherOrder on`, HSTS `63072000`; `Leaf("s19")` | `PROTO_LEGACY_TLS`, `CIPHER_64BIT_BLOCK`, `CIPHER_NO_FORWARD_SECRECY`, `CIPHER_CBC` (4) | 25 | `false` | Mirrors Thesis Table 3.6 worked example (expected deductions `8+8+8+3=27`, score `73`, Grade `C`). Uses `1.1.1w` for 3DES support. |
| **S20** | `nginx` | `1.1.1w` (`cipheraudit-lab-nginx-openssl:1.1.1w`, nginx `1.28.3`) | `ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3;`, `ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-SHA:AES128-SHA:DES-CBC3-SHA`, `ssl_prefer_server_ciphers on;`, HSTS `63072000`; `Leaf("s20")` | `PROTO_LEGACY_TLS`, `CIPHER_64BIT_BLOCK`, `CIPHER_NO_FORWARD_SECRECY`, `CIPHER_CBC` (4) | 25 | `false` | nginx parity counterpart to `S19` (expected score `73`, Grade `C`). |

### Key Implementation Deviations / Refinements vs. Thesis Table 3.7 Draft

For full pre-freeze transparency (to be documented in Thesis Ch. 4), all intentional refinements between the initial Table 3.7 text and the frozen container definitions are explicitly verified:
1. **`S15` split (`S15a`, `S15b`):** Instantiated as two dedicated Apache containers so `HSTS_MISSING` (`S15a`) and `HSTS_SHORT` (`S15b`) run simultaneously without container edits.
2. **Legacy OpenSSL source builds (`S04`, `S05`, `S06`, `S17`, `S18`, `S19`, `S20`):** Source archives in `lab/images/nginx-openssl/Dockerfile` and `lab/images/httpd-openssl/Dockerfile` are pinned by SHA-256 (`1.0.1f`, `1.0.2u`, `1.1.1w` / `1.1.1w-zlib`) because OpenSSL `3.5` removed 3DES, RC4, SSL 3.0, and Heartbleed.
3. **Forced build side-effects captured in manifests:** `PROTO_TLS13_MISSING` on `S05`/`S06`/`S18`; `VULN_CCS_INJECTION` on `S18`; `CIPHER_CBC` on `S03`/`S06`.
4. **`S16` hybrid PQ scope:** Configured with `X25519MLKEM768` enabled and `SecP256r1MLKEM768` / `SecP384r1MLKEM1024` disabled so a single live container tests both positive (`supported`) and negative (`not_supported`) `pq_probe` paths (`S05`/`S06`/`S18` exercise `pq_groups=None` / `pq_ready=false`).
5. **Server cipher order isolation:** `S03` and `S07` set `ssl_prefer_server_ciphers on;` so only `S08` fires `CIPHER_NO_SERVER_ORDER`.

---

## Section 1B — Standards Section Spot-Check (12 Standards, 29 Rules)

### Table 1B.1 — Pinned Baseline Standards Registry (`src/cipheraudit/data/standards.yaml`)

| Standard ID | Title | Version | Date | Status | Role | Recorded Sections | `rules.yaml` Citations |
|---|---|---|---|---|---|---|---|
| `NIST-SP-800-52r2` | Guidelines for the Selection, Configuration, and Use of Transport Layer Security (TLS) Implementations | Rev. 2 | 2019-08 | `final` | `primary` | `3.1`, `3.1.1`, `3.1.2`, `3.2`, `3.3.1`, `3.3.2`, `3.4.1.1`, `3.4.2.2`, `3.4.2.3`, `3.5`, `3.6`, `4.1`, `4.2`, `4.4`, `4.5.2`, `Appendix C` | 25 |
| `NIST-SP-800-131Ar2` | Transitioning the Use of Cryptographic Algorithms and Key Lengths | Rev. 2 | 2019-03 | `final` | `primary` | `2`, `3`, `6`, `9`, `Table 1`, `Table 2`, `Table 6`, `Table 8` | 5 |
| `NIST-SP-800-131Ar3-ipd` | Transitioning the Use of Cryptographic Algorithms and Key Lengths | Rev. 3 initial public draft | 2024-10 | `draft` | `advisory` | `1`, `2`, `3`, `9` | **0** *(enforced)* |
| `NIST-SP-800-57p1r5` | Recommendation for Key Management: Part 1 - General | Rev. 5 | 2020-05 | `final` | `primary` | `5.6.1`, `Table 2` | 1 |
| `FIPS-203` | Module-Lattice-Based Key-Encapsulation Mechanism Standard | Final | 2024-08 | `final` | `primary` | `1`, `6`, `Table 2` | 0 *(used in `pq_readiness`)* |
| `RFC-8996` | Deprecating TLS 1.0 and TLS 1.1 | BCP 195 | 2021-03 | `bcp` | `primary` | `Abstract, Section 1`, `Section 3`, `Section 4` | 1 |
| `RFC-9325` | Recommendations for Secure Use of Transport Layer Security (TLS) and Datagram Transport Layer Security (DTLS) | BCP 195 | 2022-11 | `bcp` | `primary` | `3.1.1`, `3.1.2`, `3.2`, `3.3`, `3.4`, `3.5`, `4.1`, `4.2`, `4.2.1`, `4.3`, `6.1`, `7.1`, `7.4` | 19 |
| `RFC-9846` | The Transport Layer Security (TLS) Protocol Version 1.3 | Proposed Standard | 2026-07 | `proposed-standard` | `primary` | `1.2`, `4.1.2`, `4.2.7`, `4.2.8`, `Appendix B.4` | 1 |
| `RFC-9954` | Hybrid Key Exchange in TLS 1.3 | Informational | 2026-07 | `informational` | `secondary` | `1`, `3` | 0 |
| `RFC-10024` | Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3 | Proposed Standard | 2026-08 | `proposed-standard` | `primary` | `1`, `3`, `4` | 0 *(used in `pq_readiness`)* |
| `MOZILLA-TLS-v6` | Mozilla Server Side TLS Guidelines | v6.0 (pinned historical baseline; moved to TLSRef May 2026) | 2025-05 | `guidance` | `secondary` | `Intermediate configuration`, `Modern configuration`, `Recommended configurations` | 5 |
| `NCSC-NL-TLS-2025` | ICT Security Guidelines for Transport Layer Security (TLS) | 2025-05 | 2025-05 | `guidance` | `comparison` | `2.2`, `2.3`, `2.4`, `2.5` | 0 |

*Note:* `pq_readiness()` in `src/cipheraudit/evaluation/rules.py` cites `("RFC-10024", "3")` and `("FIPS-203", "1")` for unscored post-quantum key-exchange readiness reporting. Zero scoring rules in `rules.yaml` cite any `draft` or `advisory` standard (`draft_advisory_violations = []`).

### Table 1B.2 — All 29 Rules Cross-Check & Manual PDF Spot-Check Guide

| # | Rule ID | `S` | Cited `(std, section)` Pairs | Registry Cross-Check | Topic Alignment Verification Note (for Manual PDF / RFC Spot-Check) |
|---:|---|---:|---|---|---|
| 1 | `PROTO_SSL2_ENABLED` | 3 | `NIST-SP-800-52r2 §3.1`, `RFC-9325 §3.1.1` | **PASS** (no draft) | Confirm SP 800-52r2 §3.1 forbids SSL 2.0 and RFC 9325 §3.1.1 prohibits SSL 2.0/3.0 ("MUST NOT negotiate"). |
| 2 | `PROTO_SSL3_ENABLED` | 3 | `NIST-SP-800-52r2 §3.1`, `RFC-9325 §3.1.1` | **PASS** (no draft) | Confirm SP 800-52r2 §3.1 prohibits SSL 3.0 and RFC 9325 §3.1.1 cites RFC 7568 deprecation of SSL 3.0. |
| 3 | `PROTO_LEGACY_TLS` | 3 | `RFC-8996 Abstract, Section 1`, `NIST-SP-800-52r2 §3.1` | **PASS** (no draft) | Confirm RFC 8996 Abstract/§1 deprecates TLS 1.0/1.1 ("MUST NOT be used") and SP 800-52r2 §3.1 covers TLS 1.0/1.1 limits. |
| 4 | `PROTO_TLS13_MISSING` | 2 | `NIST-SP-800-52r2 §3.1.2`, `RFC-9846 §1.2` | **PASS** (no draft) | Confirm SP 800-52r2 §3.1.2 mandates TLS 1.3 support by Jan 1, 2024; confirm RFC 9846 §1.2 outlines TLS 1.3 improvements (obsoleting RFC 8446). |
| 5 | `CIPHER_NULL` | 3 | `NIST-SP-800-52r2 §3.3.1`, `RFC-9325 §4.2` | **PASS** (no draft) | Confirm SP 800-52r2 §3.3.1 forbids unencrypted/NULL cipher suites and RFC 9325 §4.2 prohibits `NULL` encryption. |
| 6 | `CIPHER_ANON` | 3 | `NIST-SP-800-52r2 §3.3.1`, `RFC-9325 §4.2` | **PASS** (no draft) | Confirm SP 800-52r2 §3.3.1 requires server authentication (excludes `aNULL`/ADH/AECDH) and RFC 9325 §4.2 forbids anonymous key exchange. |
| 7 | `CIPHER_EXPORT` | 3 | `NIST-SP-800-131Ar2 §2`, `RFC-9325 §4.2` | **PASS** (no draft) | Confirm SP 800-131Ar2 §2 sets 112-bit minimum security strength (disallowing 40/56-bit export suites) and RFC 9325 §4.2 prohibits export suites. |
| 8 | `CIPHER_RC4` | 3 | `NIST-SP-800-52r2 §3.3.1`, `RFC-9325 §4.2.1` | **PASS** (no draft) | Confirm SP 800-52r2 §3.3.1 excludes RC4 and RFC 9325 §4.2.1 prohibits RC4 per RFC 7465. |
| 9 | `CIPHER_64BIT_BLOCK` | 3 | `NIST-SP-800-131Ar2 §2`, `RFC-9325 §4.2.1` | **PASS** (no draft) | Confirm SP 800-131Ar2 §2 disallows 3DES/64-bit block encryption after 2023 and RFC 9325 §4.2.1 covers 3DES/SWEET32 deprecation. |
| 10 | `CIPHER_NO_FORWARD_SECRECY` | 2 | `NIST-SP-800-52r2 §3.3.1`, `RFC-9325 §4.2` | **PASS** (no draft) | Confirm SP 800-52r2 §3.3.1 prefers ephemeral key exchange (ECDHE/DHE) and RFC 9325 §4.2 recommends forward-secret suites over static RSA/DH. |
| 11 | `CIPHER_CBC` | 1 | `MOZILLA-TLS-v6 Intermediate configuration`, `NIST-SP-800-52r2 §3.3.1` | **PASS** (no draft) | Confirm Mozilla v6.0 Intermediate recommends AEAD-only on TLS 1.2 while SP 800-52r2 §3.3.1 still permits CBC on TLS 1.2 (supporting `S=1`). |
| 12 | `CIPHER_NO_SERVER_ORDER` | 1 | `MOZILLA-TLS-v6 Intermediate configuration`, `NIST-SP-800-52r2 §3.3.1` | **PASS** (no draft) | **Spot-check advisory:** Mozilla v6.0 Intermediate recommends `ssl_prefer_server_ciphers off` when only strong AEAD suites exist; confirm SP 800-52r2 §3.3.1 guidance on server cipher preference when weaker suites remain enabled (matching `rules.py` gating on non-AEAD/non-FS suites). |
| 13 | `DH_WEAK` | 3 | `NIST-SP-800-131Ar2 Table 2`, `RFC-9325 §4.2` | **PASS** (no draft) | Confirm SP 800-131Ar2 Table 2 requires `>= 2048`-bit finite-field DH for 112-bit security and RFC 9325 §4.2 requires `>= 2048`-bit DH groups. |
| 14 | `CERT_EXPIRED` | 3 | `NIST-SP-800-52r2 §3.4.1.1`, `RFC-9325 §6.1` | **PASS** (no draft) | Confirm SP 800-52r2 §3.4.1.1 and RFC 9325 §6.1 require RFC 5280 certificate validity period checks. |
| 15 | `CERT_NOT_YET_VALID` | 3 | `NIST-SP-800-52r2 §3.4.1.1`, `RFC-9325 §6.1` | **PASS** (no draft) | Confirm SP 800-52r2 §3.4.1.1 and RFC 9325 §6.1 require `notBefore <= now` path validation per RFC 5280. |
| 16 | `CERT_UNTRUSTED` | 3 | `NIST-SP-800-52r2 §3.4.1.1`, `RFC-9325 §6.1` | **PASS** (no draft) | Confirm SP 800-52r2 §3.4.1.1 and RFC 9325 §6.1 require validation to a trusted CA root anchor. |
| 17 | `CERT_INCOMPLETE_CHAIN` | 3 | `NIST-SP-800-52r2 §3.4.1.1`, `RFC-9325 §6.1` | **PASS** (no draft) | Confirm SP 800-52r2 §3.4.1.1 and RFC 9325 §6.1 require sending the full certification path (excluding root). |
| 18 | `CERT_HOSTNAME_MISMATCH` | 3 | `NIST-SP-800-52r2 §3.4.1.1`, `RFC-9325 §6.1` | **PASS** (no draft) | Confirm SP 800-52r2 §3.4.1.1 and RFC 9325 §6.1 require server identity / SAN verification against the requested hostname. |
| 19 | `CERT_EXPIRING_SOON` | 1 | `NIST-SP-800-52r2 §3.4.1.1`, `MOZILLA-TLS-v6 Recommended configurations` | **PASS** (no draft) | **Spot-check advisory:** Confirm SP 800-52r2 §3.4.1.1 covers validity requirements while the 30-day renewal threshold is an operational secondary warning (`S=1`) anchored to Mozilla operational guidance. |
| 20 | `CERT_WEAK_KEY` | 3 | `NIST-SP-800-131Ar2 Table 1`, `NIST-SP-800-57p1r5 §5.6.1` | **PASS** (no draft) | Confirm SP 800-131Ar2 Table 1 and SP 800-57p1r5 §5.6.1 require `>= 2048`-bit RSA/DSA and `>= 224`-bit ECC keys for 112-bit security. |
| 21 | `CERT_WEAK_SIGNATURE` | 3 | `NIST-SP-800-131Ar2 Table 8`, `NIST-SP-800-52r2 §3.4.1.1` | **PASS** (no draft) | Confirm SP 800-131Ar2 Table 8 disallows SHA-1 for digital signature generation on certificates and SP 800-52r2 §3.4.1.1 enforces SHA-256+ signatures. |
| 22 | `CONFIG_NO_SECURE_RENEGOTIATION` | 3 | `NIST-SP-800-52r2 §3.6`, `RFC-9325 §3.5` | **PASS** (no draft) | Confirm SP 800-52r2 §3.6 and RFC 9325 §3.5 require RFC 5746 secure renegotiation indication on TLS `<= 1.2`. |
| 23 | `CONFIG_NO_FALLBACK_SCSV` | 2 | `NIST-SP-800-52r2 §3.1.1`, `RFC-9325 §3.1.2` | **PASS** (no draft) | Confirm SP 800-52r2 §3.1.1 and RFC 9325 §3.1.2 discuss RFC 7507 `TLS_FALLBACK_SCSV` downgrade protection across multi-version TLS servers. |
| 24 | `HSTS_MISSING` | 2 | `NIST-SP-800-52r2 §4.5.2`, `MOZILLA-TLS-v6 Recommended configurations` | **PASS** (no draft) | Confirm SP 800-52r2 §4.5.2 recommends HTTP Strict Transport Security (RFC 6797) and Mozilla v6.0 specifies HSTS deployment. |
| 25 | `HSTS_SHORT` | 1 | `MOZILLA-TLS-v6 Recommended configurations`, `NIST-SP-800-52r2 §4.5.2` | **PASS** (no draft) | Confirm Mozilla v6.0 specifies HSTS `max-age` (`63072000` / 2 years; CipherAudit warns `< 15552000` / 180 days, `S=1`) and SP 800-52r2 §4.5.2 covers HSTS lifetimes. |
| 26 | `VULN_HEARTBLEED` | 0 | `NIST-SP-800-52r2 §3.1` | **PASS** (no draft) | **Spot-check advisory:** Implementation CVE-2014-0160 (`S=0`, Critical floor via `E=3, I=3`); confirm SP 800-52r2 §3.1 serves strictly as the TLS protocol/implementation selection anchor rather than citing CVE-2014-0160 directly. |
| 27 | `VULN_CCS_INJECTION` | 2 | `RFC-9325 §3.1.1`, `NIST-SP-800-52r2 §3.1` | **PASS** (no draft) | **Spot-check advisory:** Confirm whether `S=2` (referencing secure TLS protocol/handshake state in RFC 9325 §3.1.1 and SP 800-52r2 §3.1) is acceptable to domain reviewers for an implementation state-machine bug (CVE-2014-0224). |
| 28 | `VULN_CRIME` | 3 | `NIST-SP-800-52r2 §3.6`, `RFC-9325 §3.3` | **PASS** (no draft) | Confirm SP 800-52r2 §3.6 and RFC 9325 §3.3 forbid TLS-level compression due to CRIME side-channel leakage. |
| 29 | `VULN_ROBOT` | 3 | `RFC-9325 §4.2`, `NIST-SP-800-52r2 §3.3.1` | **PASS** (no draft) | Confirm RFC 9325 §4.2 deprecates static RSA key transport (Bleichenbacher oracle motivation) and SP 800-52r2 §3.3.1 covers suite restrictions. |

---

## Section 1C — Non-Security Plain-Language Review (29 Rules)

### Automated Readability Summary (`tests/unit/test_data.py::flesch_kincaid_grade`)

- **Computed using `tests/unit/test_data.py`'s exact `flesch_kincaid_grade` logic:** All `29/29` rules pass the `<= 10.0` Flesch-Kincaid Grade Level gate (`min = 3.67`, `max = 8.73`).
- **Sentence-splitting method note:** `test_data.py` splits sentences via `re.split(r"[.!?]+", text.strip())`, which treats internal dots inside TLS/SSL version numbers (`2.0`, `3.0`, `1.0`, `1.1`, `1.3`, `1.2`) as sentence breaks on 5 rules (`PROTO_SSL2_ENABLED`, `PROTO_SSL3_ENABLED`, `PROTO_LEGACY_TLS`, `PROTO_TLS13_MISSING`, `CIPHER_CBC`). Recomputing with true prose sentence boundaries (`(?<=[.!?])(?:\s+|$)`) yields `4.81`, `5.51`, `5.49`, `5.86`, and `5.15` respectively — **all `29/29` rules remain well below `10.0` under both methods (max `8.73`).**
- **Comprehension check note:** Every rule clearly explains **(1) What is wrong** and **(2) Why it matters**. For **(3) What action fixes it**, `28/29` rules include an explicit imperative action sentence inside `plain:`. On `HSTS_MISSING`, `plain:` states what is missing (`does not send the HSTS header`) and why it matters (`public Wi-Fi ... first plain HTTP request`), leaving the explicit configuration action (`add_header` / `Header always set`) to the adjacent `remediation` block. Flagged below for the non-security reviewer.

### Complete 29-Rule Plain-Language & Comprehension Table

| # | Rule ID | Words | Sentences (`test_data.py`) | FK Grade (`<= 10.0`) | (1) What Is Wrong | (2) Why It Matters | (3) What Action Fixes It |
|---:|---|---:|---:|---:|---|---|---|
| 1 | `PROTO_SSL2_ENABLED` | 35 | 4 *(3 prose)* | **3.67** *(4.81)* | Server accepts SSL 2.0, a broken 1995 protocol. | Attackers can read traffic on modern links sharing the server key. | Turn it off right away. |
| 2 | `PROTO_SSL3_ENABLED` | 33 | 4 *(3 prose)* | **4.43** *(5.51)* | Server accepts SSL 3.0, retired in 2015. | POODLE attack can leak login cookies. | Turn it off. |
| 3 | `PROTO_LEGACY_TLS` | 34 | 5 *(3 prose)* | **3.72** *(5.49)* | Server still accepts TLS 1.0 or 1.1. | Lets attackers push visitors onto a weaker link. | Turn them off *(phrased as "standards say to turn them off")*. |
| 4 | `PROTO_TLS13_MISSING` | 33 | 5 *(3 prose)* | **4.15** *(5.86)* | Server does not offer TLS 1.3. | Sites miss faster connections and drop fewer weak choices by default. | Turn it on (usually a quick one-line change). |
| 5 | `CIPHER_NULL` | 32 | 3 | **5.53** | Server can agree to send data with no encryption. | Anyone watching the network can read every page and password. | Remove NULL cipher suites right away. |
| 6 | `CIPHER_ANON` | 31 | 3 | **6.71** | Server allows connections where it never proves who it is. | Attackers can pretend to be your server and read or change all traffic. | Remove anonymous cipher suites at once. |
| 7 | `CIPHER_EXPORT` | 29 | 3 | **6.90** | Server allows weak 1990s export encryption. | Attackers can break tiny keys in hours on ordinary PCs and read traffic. | Remove all export suites. |
| 8 | `CIPHER_RC4` | 33 | 3 | **4.79** | Server allows RC4, an old cipher banned in 2015. | Flaws leak parts of hidden text like login cookies. | Turn it off. |
| 9 | `CIPHER_64BIT_BLOCK` | 30 | 3 | **7.98** | Server allows 3DES or similar small-block ciphers. | SWEET32 flaw lets attackers capturing gigabytes recover secret cookies. | Remove these suites. |
| 10 | `CIPHER_NO_FORWARD_SECRECY` | 31 | 3 | **7.09** | Server accepts cipher suites without forward secrecy. | Stealing the server key later unlocks past saved traffic. | Use ECDHE suites and drop static RSA suites. |
| 11 | `CIPHER_CBC` | 33 | 4 *(3 prose)* | **4.08** *(5.15)* | Server accepts older CBC encryption suites on TLS 1.2. | CBC suites faced timing flaws; modern AEAD (AES-GCM) is safer and faster. | Switch to modern AEAD suites when you can. |
| 12 | `CIPHER_NO_SERVER_ORDER` | 34 | 3 | **4.45** | Server accepts weak suites and lets visitors pick the suite. | Old or tricked clients can choose a weak option over a strong one. | Enforce server suite order. |
| 13 | `DH_WEAK` | 30 | 3 | **6.01** | Server uses a Diffie-Hellman key group under 2048 bits. | Well-funded attackers can break small DH groups and read encrypted links. | Switch to 2048-bit parameters or drop DHE for ECDHE. |
| 14 | `CERT_EXPIRED` | 35 | 3 | **5.14** | Server certificate is past its end date. | Browsers block the page; users clicking past cannot spot a fake site. | Renew your certificate right away. |
| 15 | `CERT_NOT_YET_VALID` | 35 | 3 | **5.14** | Certificate has a start date in the future (bad clock or dates). | Browsers reject the certificate right now. | Check the clock or renew it. |
| 16 | `CERT_UNTRUSTED` | 32 | 3 | **7.75** | Browsers do not trust the certificate signer (e.g., self-signed). | Visitors see a security warning; a fake certificate looks the same. | Use a trusted CA. |
| 17 | `CERT_INCOMPLETE_CHAIN` | 32 | 3 | **6.27** | Server omits middle certificates linking to a trusted root. | Many phones and tools refuse to connect. | Send the full chain file from your CA. |
| 18 | `CERT_HOSTNAME_MISMATCH` | 31 | 3 | **6.71** | Certificate was issued for a different site name. | Browsers block connection because server name cannot be verified. | Get a certificate that lists this host. |
| 19 | `CERT_EXPIRING_SOON` | 29 | 3 | **6.49** | Certificate expires in less than 30 days. | When it expires, browsers will block visitors with a warning screen. | Renew soon and turn on auto-renewal. |
| 20 | `CERT_WEAK_KEY` | 32 | 3 | **5.90** | Certificate public key is shorter than modern standards allow. | Attackers with enough compute can break short keys and fake your site. | Issue a new 2048-bit or ECDSA key. |
| 21 | `CERT_WEAK_SIGNATURE` | 31 | 3 | **7.09** | Certificate uses an old signature hash (SHA-1 or MD5). | Forged SHA-1 signatures are feasible, so browsers block them. | Replace with a SHA-256 signed certificate. |
| 22 | `CONFIG_NO_SECURE_RENEGOTIATION` | 33 | 3 | **8.01** | Server lacks the 2009 secure renegotiation fix. | Attackers can inject data at the start of a user request. | Update your TLS library to a maintained version. |
| 23 | `CONFIG_NO_FALLBACK_SCSV` | 31 | 2 | **8.73** | Server does not block attackers forcing older TLS versions. | Enables downgrade attacks to older TLS versions. | Update server software or keep only modern TLS versions on. |
| 24 | `HSTS_MISSING` | 34 | 2 | **8.39** | Server does not send the HSTS header forcing HTTPS. | Public Wi-Fi attackers can catch the first plain HTTP request before redirect. | *Implicit in `plain:`* ("does not send the HSTS header"); concrete fix given in `remediation`. |
| 25 | `HSTS_SHORT` | 33 | 3 | **4.08** | HSTS header expires in under 180 days. | Browsers forget to force HTTPS, reopening a downgrade window. | Raise `max-age` to at least one or two years. |
| 26 | `VULN_HEARTBLEED` | 32 | 3 | **7.75** | Server is vulnerable to Heartbleed. | Remote attackers can read server memory, private keys, and passwords. | Upgrade OpenSSL and replace keys. |
| 27 | `VULN_CCS_INJECTION` | 31 | 3 | **7.47** | TLS library allows early handshake messages to weaken session keys. | Active MITM attackers can read or alter traffic. | Upgrade OpenSSL to fix this bug. |
| 28 | `VULN_CRIME` | 28 | 3 | **7.86** | Server compresses TLS traffic before encrypting it. | Watching encrypted sizes lets attackers guess secrets like login cookies. | Turn TLS compression off. |
| 29 | `VULN_ROBOT` | 30 | 3 | **8.37** | Server leaks small clues when decrypting static RSA handshakes. | Probe attacks can decrypt recorded traffic or forge signatures. | Remove static RSA suites and update TLS software. |

---

## Section 1D — Pre-Freeze Sign-Off Checklist & Git Freeze Commands

### Pre-Freeze Human Review Sign-Off Table

| Checklist Gate | Owner / Reviewer | Verification Scope | Automated Pre-Check | Sign-Off Status & Date |
|---|---|---|---|---|
| **1A. Second-Member Manifest & Scenario Parity** | **David Owusu Appiah** / **Emmanuel** *(second reviewer)* | Confirm `lab/manifests/S01.yaml`–`S20.yaml` (`S15a`, `S15b`) match `lab/scenarios/*`, `gen_certs.py`, `docker-compose.yml`, and documented OpenSSL build side-effects | **PASS** (21/21 vocabulary & partition parity; 173 unit tests passing) | `[ ] Pending sign-off (Name / Date)` |
| **1B. Standards Section Spot-Check** | **Shaun Nana Adams** / **David Owusu Appiah** / **Emmanuel** | Spot-check cited `(std, section)` mappings in Table 1B.2 against primary PDFs/RFCs (paying close attention to advisory rows `#12`, `#19`, `#26`, `#27`) | **PASS** (57/57 citations resolved; 0 draft/advisory rules cited) | `[ ] Pending sign-off (Name / Date)` |
| **1C. Non-Security Plain-Language Review** | **Non-Security Reviewer** *(PRD §7.3)* | Review all 29 `plain:` explanations in Table 1C for clarity without security jargon; confirm whether `HSTS_MISSING` needs a third explicit action sentence or passes with `remediation` adjacent | **PASS** (29/29 FK `<= 10.0`, max `8.73`; 28/29 explicit 3-criteria in `plain:`) | `[ ] Pending sign-off (Name / Date)` |
| **1D. Lead Release Sign-Off** | **Shaun Nana Adams** | Confirm all three reviews above are signed, working tree is clean of unintended artifacts, and freeze baseline may be tagged | Ready once above boxes are checked | `[ ] Pending sign-off (Date)` |

### Evaluation Freeze Git Commands

Execute the following commands from `c:\Users\O M E N\Desktop\projects\cipherAudit` **only after** all four sign-offs in the table above are completed (and after deciding whether to stage `eval/pre_freeze_audit_report.md` in the freeze commit):

```powershell
git add -A
git commit -m "feat: complete M0-M7 post-pivot implementation and freeze evaluation baseline"
git tag v1.0.0-eval-freeze
```
