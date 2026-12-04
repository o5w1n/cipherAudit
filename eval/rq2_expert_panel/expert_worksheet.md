# RQ2 Expert Panel Validation Worksheet (Blinded)

**Study Reference:** Thesis Section 3.5.2 — Standards Mapping, Severity Classification, and Prioritisation Evaluation  
**Target Rule Pack Version:** `1.0.0` (29 rules)  
**Scenario Scope:** 18 instantiated scored containers (`S03`–`S15b`, `S17`–`S20`) across the 17 Table 3.7 scenario families (`S03`–`S15`, `S17`–`S20`), excluding the non-vulnerable baseline controls (`S01`, `S02`) and the unscored post-quantum-only control (`S16`).

---

## 1. Blinded Reviewer Instructions

Thank you for serving on the independent TLS / security auditing review panel. Two to three practitioners with professional TLS or security auditing experience complete this worksheet independently before a facilitated consensus discussion.

### Strict Blinding Rules

1. **Do NOT consult CipherAudit** — do not run the tool, inspect its source code or rule pack, or read any CipherAudit scan reports, scores, grades, or priority lists before submitting your independent responses.
2. **Work independently first** — do not compare ratings or citations with other panelists during Phase 1 (independent review).
3. **Use only the pinned baseline** — in Part A, select standard IDs and section identifiers strictly from the **Standards Reference Sheet** below.

### How to Complete Each Part

- **Part A (29 Finding Rules):** For each TLS finding rule, independently record:
  1. **Primary Standard ID & Section:** The single publication ID and exact section identifier from Section 2 that best supports flagging this condition.
  2. **Alternative Defensible Standard / Section (optional):** Another pinned publication and/or section that an auditor could reasonably cite as equally defensible.
  3. **Severity Class (`Critical` / `High` / `Medium` / `Low` / `Info`):** Assign a technical configuration severity class using the neutral definitions below:
     - `Critical`: Fundamental cryptographic breakdown, unauthenticated/unencrypted transport, or remotely exploitable vulnerability allowing direct key/session compromise or complete loss of identity assurance; requires immediate remediation.
     - `High`: Serious protocol, cipher, key-exchange, or certificate trust weakness that exposes sessions to practical attack or breaks mandatory baseline controls.
     - `Medium`: Deprecated protocol or cryptographic primitive with meaningful security degradation under specific attack conditions or older client negotiations.
     - `Low`: Hardening gap, operational warning, or defence-in-depth weakness with limited standalone exploitability.
     - `Info`: Informational observation with negligible standalone security impact.
  4. **Brief Rationale:** One-line technical justification for your standard citation and severity choice.

- **Part B1 (18 Scored Scenarios — Holistic Grade & Overall Severity Rank):** Each row describes an isolated lab HTTPS server configuration and its active findings (listed strictly alphabetically). For each scenario, assign:
  1. **Overall Letter Grade (`A` / `B` / `C` / `D` / `F`):**
     - `A`: Strong modern TLS posture with no substantive weaknesses or only minor hardening opportunities.
     - `B`: Generally sound configuration with isolated hardening gaps or non-critical weaknesses.
     - `C`: Moderate security degradation due to deprecated protocols, weak ciphers, or multiple configuration gaps.
     - `D`: Significant cryptographic or configuration exposure requiring prompt remediation.
     - `F`: Severe or critical compromise (e.g., broken/obsolete protocol, untrusted/expired/mismatched identity, or critical software flaw).
  2. **Overall Severity Rank (`1` to `18`):** Rank all 18 scenarios from **`1` = most severe** configuration overall to **`18` = least severe** configuration overall. Ties are permitted when two scenarios have equivalent overall severity (use repeated rank numbers or average midranks consistently; e.g., if two scenarios tie for 2nd/3rd most severe, rank both `2` or `2.5`).

- **Part B2 (Within-Scenario Fix-First Prioritisation — 8 Multi-Finding Scenarios):** For each of the 8 scenarios with multiple findings (`S03`, `S04`, `S05`, `S06`, `S08`, `S18`, `S19`, `S20`), findings are listed alphabetically. Number them **`1` to `k`** in the order an administrator should fix them (`1` = **fix first**, `k` = **fix last**), considering both technical severity and practical remediation sequence.

### Submission & Consensus Workflow

1. **Phase 1 (Independent):** Record your responses in `response_template.json` under your assigned panelist key (`expert_1`, `expert_2`, or `expert_3`).
2. **Phase 2 (Consensus):** After all independent worksheets are collected, panelists meet to resolve disagreements and record the agreed reference under the `"consensus"` key in `response_template.json` (including any alternative sections within the same publication judged defensible).

---

## 2. Standards Reference Sheet (13 Pinned Baseline Publications)

> **Note:** Each publication is pinned to a specific version and date. `NIST-SP-800-131Ar3-ipd` has status `draft` (`advisory` role); `NCSC-NL-TLS-2025` has role `comparison`. Use the exact **ID** and **Valid Sections** strings below when filling Part A and `response_template.json`.

| Standard ID | Title | Version / Date | Status / Role | Valid Sections |
|---|---|---|---|---|
| `NIST-SP-800-52r2` | Guidelines for the Selection, Configuration, and Use of Transport Layer Security (TLS) Implementations | Rev. 2 (`2019-08`) | `final` / `primary` | `3.1`, `3.2`, `3.2.1`, `3.3.1`, `3.3.1.1`, `3.3.2`, `3.3.2.1`, `3.4`, `3.4.1.1`, `3.4.2.1`, `3.4.2.2`, `3.4.2.3`, `3.5`, `3.6`, `3.7`, `4.1`, `4.2`, `4.4`, `4.5`, `4.5.1`, `4.5.2`, `Appendix C` |
| `NIST-SP-800-131Ar2` | Transitioning the Use of Cryptographic Algorithms and Key Lengths | Rev. 2 (`2019-03`) | `final` / `primary` | `1.2.1`, `2`, `3`, `5`, `6`, `9`, `Table 1`, `Table 2`, `Table 4`, `Table 6`, `Table 8` |
| `NIST-SP-800-131Ar3-ipd` | Transitioning the Use of Cryptographic Algorithms and Key Lengths | Rev. 3 initial public draft (`2024-10`) | `draft` / `advisory` | `1`, `2`, `3`, `9` |
| `NIST-SP-800-57p1r5` | Recommendation for Key Management: Part 1 - General | Rev. 5 (`2020-05`) | `final` / `primary` | `5.6.1`, `Table 2` |
| `FIPS-203` | Module-Lattice-Based Key-Encapsulation Mechanism Standard | Final (`2024-08`) | `final` / `primary` | `1`, `6`, `Table 2` |
| `RFC-8996` | Deprecating TLS 1.0 and TLS 1.1 | BCP 195 (`2021-03`) | `bcp` / `primary` | `Abstract, Section 1`, `Section 3`, `Section 4`, `Section 5` |
| `RFC-9325` | Recommendations for Secure Use of Transport Layer Security (TLS) and Datagram Transport Layer Security (DTLS) | BCP 195 (`2022-11`) | `bcp` / `primary` | `3.1.1`, `3.1.2`, `3.1.3`, `3.2`, `3.3`, `3.4`, `3.5`, `4.1`, `4.2`, `4.2.1`, `4.3`, `4.5`, `7.1`, `7.4` |
| `RFC-9846` | The Transport Layer Security (TLS) Protocol Version 1.3 | Proposed Standard (`2026-07`) | `proposed-standard` / `primary` | `1.2`, `1.3`, `4.2.2`, `4.3.7`, `4.3.8`, `4.5.1`, `Appendix B.4` |
| `RFC-9954` | Hybrid Key Exchange in TLS 1.3 | Informational (`2026-07`) | `informational` / `secondary` | `1`, `3` |
| `RFC-10024` | Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3 | Proposed Standard (`2026-08`) | `proposed-standard` / `primary` | `1`, `3`, `4` |
| `RFC-6797` | HTTP Strict Transport Security (HSTS) | Proposed Standard (`2012-11`) | `proposed-standard` / `primary` | `2.3.1`, `6.1`, `6.1.1`, `11.2` |
| `MOZILLA-TLS-v6` | Mozilla Server Side TLS Guidelines | v6.0 (pinned historical baseline; moved to TLSRef June 2026) (`2026-04`) | `guidance` / `secondary` | `Intermediate configuration`, `Modern configuration`, `Recommended configurations` |
| `NCSC-NL-TLS-2025` | Security Guidelines for Transport Layer Security (TLS) | 2025-05 (`2025-05`) | `guidance` / `comparison` | `2.2`, `2.3`, `2.4`, `2.5` |

---

## 3. Part A — Rule Mapping & Severity Classification (29 Items)

Rules are listed in neutral alphabetical order by Rule ID.

| # | Rule ID | Rule Title | Neutral Technical Trigger Condition | Primary Standard ID | Section | Alternative Defensible Standard/Section (optional) | Severity Class (`Critical`/`High`/`Medium`/`Low`/`Info`) | Brief Rationale |
|---|---|---|---|---|---|---|---|---|
| 1 | `CERT_EXPIRED` | Certificate has expired | Presented certificate chain fails trust validation with reason `expired` (`not_after` timestamp is in the past). | | | | | |
| 2 | `CERT_EXPIRING_SOON` | Certificate expires within 30 days | Leaf certificate is currently valid (`0 <= days_until_expiry < 30`) and expires in fewer than 30 days. | | | | | |
| 3 | `CERT_HOSTNAME_MISMATCH` | Certificate does not match the server name | Leaf certificate Subject Alternative Name (`DNS` / `IP`) entries do not match the target hostname (SNI / host). | | | | | |
| 4 | `CERT_INCOMPLETE_CHAIN` | Certificate chain is incomplete | Chain validation fails against the trust store with `incomplete_chain_or_untrusted` because one or more intermediate CA certificates are omitted. | | | | | |
| 5 | `CERT_NOT_YET_VALID` | Certificate is not yet valid | Presented certificate chain fails trust validation with reason `not_yet_valid` (`not_before` timestamp is in the future). | | | | | |
| 6 | `CERT_UNTRUSTED` | Certificate is not trusted | Chain validation fails against the configured trust store with reason `self_signed` or `untrusted_root`. | | | | | |
| 7 | `CERT_WEAK_KEY` | Certificate key is too short | Any non-root certificate in the served chain uses an RSA or DSA public key under 2048 bits, or an EC public key under 224 bits. | | | | | |
| 8 | `CERT_WEAK_SIGNATURE` | Certificate uses a weak signature algorithm | Any non-root certificate in the served chain is signed using `sha1`, `md5`, or `md2`. | | | | | |
| 9 | `CIPHER_64BIT_BLOCK` | Server accepts 3DES or other 64-bit block ciphers | Server accepts one or more cipher suites using a 64-bit block cipher (e.g., `3DES`, `DES`, or `block_bits == 64`). | | | | | |
| 10 | `CIPHER_ANON` | Server accepts anonymous cipher suites | Server accepts one or more anonymous (`aNULL`) cipher suites with unauthenticated key exchange. | | | | | |
| 11 | `CIPHER_CBC` | Server accepts CBC-mode cipher suites | Server accepts one or more non-64-bit CBC-mode cipher suites on TLS 1.2 or earlier. | | | | | |
| 12 | `CIPHER_EXPORT` | Server accepts export-grade cipher suites | Server accepts one or more export-grade (`EXP`) cipher suites. | | | | | |
| 13 | `CIPHER_NO_FORWARD_SECRECY` | Some connections lack forward secrecy | Server accepts one or more authenticated cipher suites using static key exchange (`RSA`, `DH`, or `ECDH` without `DHE`/`ECDHE`). | | | | | |
| 14 | `CIPHER_NO_SERVER_ORDER` | Server lets clients pick weaker cipher suites | On at least one protocol, the server does not enforce server cipher suite preference (`server_order == false`) and also accepts at least one suite that is not an AEAD suite with forward secrecy. | | | | | |
| 15 | `CIPHER_NULL` | Server accepts unencrypted (NULL) cipher suites | Server accepts one or more NULL-encryption (`eNULL`) cipher suites. | | | | | |
| 16 | `CIPHER_RC4` | Server accepts RC4 cipher suites | Server accepts one or more RC4 cipher suites. | | | | | |
| 17 | `CONFIG_NO_FALLBACK_SCSV` | No downgrade protection (`TLS_FALLBACK_SCSV`) | Server supports at least one pre-TLS 1.3 protocol (`SSLv2`–`TLSv1.2`), offers two or more protocol versions overall, and accepts a downgraded handshake containing `TLS_FALLBACK_SCSV`. | | | | | |
| 18 | `CONFIG_NO_SECURE_RENEGOTIATION` | Secure renegotiation is not supported | Server supports at least one pre-TLS 1.3 protocol (`SSLv2`–`TLSv1.2`) and does not echo RFC 5746 `renegotiation_info` (`secure_renegotiation == false`). | | | | | |
| 19 | `DH_WEAK` | Weak Diffie-Hellman parameters | Server negotiates finite-field Diffie-Hellman (`DHE`) parameters with prime size `< 2048` bits. | | | | | |
| 20 | `HSTS_MISSING` | HTTP Strict Transport Security (HSTS) is not set | HTTPS response is received without an HTTP `Strict-Transport-Security` header. | | | | | |
| 21 | `HSTS_SHORT` | HSTS max-age is short | HTTPS response includes `Strict-Transport-Security`, but `max-age` is below 15,552,000 seconds (180 days). | | | | | |
| 22 | `PROTO_LEGACY_TLS` | Server accepts legacy TLS (1.0 or 1.1) | Server accepts TLS 1.0 and/or TLS 1.1 connections. | | | | | |
| 23 | `PROTO_SSL2_ENABLED` | Server accepts SSL 2.0 | Server accepts SSL 2.0 connections (returns an SSLv2 `SERVER-HELLO`). | | | | | |
| 24 | `PROTO_SSL3_ENABLED` | Server accepts SSL 3.0 | Server accepts SSL 3.0 connections. | | | | | |
| 25 | `PROTO_TLS13_MISSING` | TLS 1.3 is not enabled | Server accepts at least one older SSL/TLS protocol (`SSLv2`–`TLSv1.2`) and does not accept TLS 1.3. | | | | | |
| 26 | `VULN_CCS_INJECTION` | Vulnerable to OpenSSL CCS injection (CVE-2014-0224) | Active handshake probe confirms the server accepts an early `ChangeCipherSpec` injection (CVE-2014-0224). | | | | | |
| 27 | `VULN_CRIME` | TLS compression enabled (CRIME) | Server accepts TLS-level compression (CRIME, CVE-2012-4929). | | | | | |
| 28 | `VULN_HEARTBLEED` | Vulnerable to Heartbleed (CVE-2014-0160) | Active TLS heartbeat probe confirms out-of-bounds server memory disclosure (CVE-2014-0160). | | | | | |
| 29 | `VULN_ROBOT` | Vulnerable to RSA padding oracle (ROBOT) | Active RSA padding oracle probe confirms Bleichenbacher / ROBOT oracle behaviour. | | | | | |

---

## 4. Part B — Scenario Grading, Ranking & Within-Report Prioritisation

### Part B1: Overall Grade and Severity Rank (18 Scored Scenarios)

All active findings below are listed **alphabetically** by Rule ID.

| Scenario ID | Server Software | OpenSSL Build | Configuration Summary | Active Findings (Alphabetical) | Overall Letter Grade (`A`–`F`) | Overall Severity Rank (`1` = most severe to `18` = least severe; ties allowed) |
|---|---|---|---|---|---|---|
| `S03` | nginx | `3.5 (nginx:1.28.3-alpine)` | TLS 1.0–1.3; ECDHE AEAD plus `ECDHE-RSA-AES128-SHA`/`AES256-SHA` (`@SECLEVEL=0`); HSTS | `CIPHER_CBC`, `PROTO_LEGACY_TLS` | | |
| `S04` | Apache | `1.1.1w (source build; OpenSSL 3.5 has no 3DES)` | TLS 1.0–1.3; ECDHE AEAD plus `ECDHE-RSA-DES-CBC3-SHA` as the only TLS 1.0/1.1 suite; HSTS | `CIPHER_64BIT_BLOCK`, `PROTO_LEGACY_TLS` | | |
| `S05` | nginx | `1.0.2u (source build)` | TLS 1.2 only; `ECDHE-RSA-AES128-GCM-SHA256:AES128-GCM-SHA256:RC4-SHA`; HSTS | `CIPHER_NO_FORWARD_SECRECY`, `CIPHER_RC4`, `PROTO_TLS13_MISSING` | | |
| `S06` | Apache | `1.0.2u (source build)` | SSLv3 + TLS 1.2 only; `DHE-RSA-AES128-SHA` with 2048-bit RFC 3526 group 14 (SSL 3.0 cannot do ECDHE); HSTS | `CIPHER_CBC`, `PROTO_SSL3_ENABLED`, `PROTO_TLS13_MISSING` | | |
| `S07` | nginx | `3.5 (nginx:1.28.3-alpine)` | TLS 1.2 + 1.3; ECDHE AEAD plus `DHE-RSA-AES128-GCM-SHA256`; 1024-bit RFC 2409 group 2 (`@SECLEVEL=1`); HSTS | `DH_WEAK` | | |
| `S08` | nginx | `3.5 (nginx:1.28.3-alpine)` | TLS 1.2 + 1.3; `ECDHE-RSA-AES128-SHA256:ECDHE-RSA-AES128-SHA` listed before ECDHE AEAD; `ssl_prefer_server_ciphers off`; HSTS | `CIPHER_CBC`, `CIPHER_NO_SERVER_ORDER` | | |
| `S09` | nginx | `3.5 (nginx:1.28.3-alpine)` | TLS 1.2 + 1.3, ECDHE with AEAD only, groups `X25519:prime256v1:secp384r1`, HSTS `max-age=63072000`; leaf certificate expired 30 days before PKI generation | `CERT_EXPIRED` | | |
| `S10` | nginx | `3.5 (nginx:1.28.3-alpine)` | TLS 1.2 + 1.3, ECDHE with AEAD only, groups `X25519:prime256v1:secp384r1`, HSTS `max-age=63072000`; self-signed leaf certificate not issued by the trusted CA | `CERT_UNTRUSTED` | | |
| `S11` | Apache | `3.5 (httpd:2.4.69)` | TLS 1.2 + 1.3, ECDHE AEAD, HSTS; CA-issued leaf with SAN `other.lab`, served as `s11` | `CERT_HOSTNAME_MISMATCH` | | |
| `S12` | nginx | `3.5 (nginx:1.28.3-alpine)` | TLS 1.2 + 1.3, ECDHE with AEAD only, groups `X25519:prime256v1:secp384r1`, HSTS `max-age=63072000`; leaf issued by intermediate CA, intermediate not served (bundle holds root only) | `CERT_INCOMPLETE_CHAIN` | | |
| `S13` | nginx | `3.5 (nginx:1.28.3-alpine)` | TLS 1.2 + 1.3, ECDHE with AEAD only, groups `X25519:prime256v1:secp384r1`, HSTS `max-age=63072000`; RSA-1024 leaf from trusted CA (`@SECLEVEL=1`) | `CERT_WEAK_KEY` | | |
| `S14` | nginx | `3.5 (nginx:1.28.3-alpine)` | TLS 1.2 + 1.3, ECDHE with AEAD only, groups `X25519:prime256v1:secp384r1`, HSTS `max-age=63072000`; leaf signed by trusted CA with `sha1WithRSAEncryption` | `CERT_WEAK_SIGNATURE` | | |
| `S15a` | Apache | `3.5 (httpd:2.4.69)` | TLS 1.2 + 1.3, ECDHE AEAD; no `Strict-Transport-Security` header | `HSTS_MISSING` | | |
| `S15b` | Apache | `3.5 (httpd:2.4.69)` | TLS 1.2 + 1.3, ECDHE AEAD; `Strict-Transport-Security: max-age=300` | `HSTS_SHORT` | | |
| `S17` | Apache | `1.1.1w (source build with zlib)` | TLS 1.2 + 1.3; ECDHE AEAD; `SSLCompression on`; HSTS | `VULN_CRIME` | | |
| `S18` | nginx | `1.0.1f` | TLS 1.2 only; `ECDHE-RSA-AES128-GCM-SHA256` only; HSTS | `PROTO_TLS13_MISSING`, `VULN_CCS_INJECTION`, `VULN_HEARTBLEED` | | |
| `S19` | Apache | `1.1.1w (source build; OpenSSL 3.5 has no 3DES)` | TLS 1.0–1.3; `ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-SHA:AES128-SHA:DES-CBC3-SHA`; HSTS | `CIPHER_64BIT_BLOCK`, `CIPHER_CBC`, `CIPHER_NO_FORWARD_SECRECY`, `PROTO_LEGACY_TLS` | | |
| `S20` | nginx | `1.1.1w (source build; OpenSSL 3.5 has no 3DES)` | TLS 1.0–1.3; `ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-SHA:AES128-SHA:DES-CBC3-SHA`; HSTS (same protocols and suites as `S19`) | `CIPHER_64BIT_BLOCK`, `CIPHER_CBC`, `CIPHER_NO_FORWARD_SECRECY`, `PROTO_LEGACY_TLS` | | |

---

### Part B2: Within-Scenario Fix-First Prioritisation (8 Multi-Finding Scenarios)

For each multi-finding scenario below, findings are listed in **alphabetical order**. Assign integer ranks `1..k` where **`1` = fix first** and **`k` = fix last**. When encoding into `response_template.json`, list each scenario's finding IDs in priority order `[rank_1_id, ..., rank_k_id]`.

| Scenario ID | Server | Candidate Findings (Alphabetical Order) | Fix-First Priority Rank (`1..k`) |
|---|---|---|---|
| `S03` | nginx | 1. `CIPHER_CBC`<br>2. `PROTO_LEGACY_TLS` | `CIPHER_CBC`: ___<br>`PROTO_LEGACY_TLS`: ___ |
| `S04` | Apache | 1. `CIPHER_64BIT_BLOCK`<br>2. `PROTO_LEGACY_TLS` | `CIPHER_64BIT_BLOCK`: ___<br>`PROTO_LEGACY_TLS`: ___ |
| `S05` | nginx | 1. `CIPHER_NO_FORWARD_SECRECY`<br>2. `CIPHER_RC4`<br>3. `PROTO_TLS13_MISSING` | `CIPHER_NO_FORWARD_SECRECY`: ___<br>`CIPHER_RC4`: ___<br>`PROTO_TLS13_MISSING`: ___ |
| `S06` | Apache | 1. `CIPHER_CBC`<br>2. `PROTO_SSL3_ENABLED`<br>3. `PROTO_TLS13_MISSING` | `CIPHER_CBC`: ___<br>`PROTO_SSL3_ENABLED`: ___<br>`PROTO_TLS13_MISSING`: ___ |
| `S08` | nginx | 1. `CIPHER_CBC`<br>2. `CIPHER_NO_SERVER_ORDER` | `CIPHER_CBC`: ___<br>`CIPHER_NO_SERVER_ORDER`: ___ |
| `S18` | nginx | 1. `PROTO_TLS13_MISSING`<br>2. `VULN_CCS_INJECTION`<br>3. `VULN_HEARTBLEED` | `PROTO_TLS13_MISSING`: ___<br>`VULN_CCS_INJECTION`: ___<br>`VULN_HEARTBLEED`: ___ |
| `S19` | Apache | 1. `CIPHER_64BIT_BLOCK`<br>2. `CIPHER_CBC`<br>3. `CIPHER_NO_FORWARD_SECRECY`<br>4. `PROTO_LEGACY_TLS` | `CIPHER_64BIT_BLOCK`: ___<br>`CIPHER_CBC`: ___<br>`CIPHER_NO_FORWARD_SECRECY`: ___<br>`PROTO_LEGACY_TLS`: ___ |
| `S20` | nginx | 1. `CIPHER_64BIT_BLOCK`<br>2. `CIPHER_CBC`<br>3. `CIPHER_NO_FORWARD_SECRECY`<br>4. `PROTO_LEGACY_TLS` | `CIPHER_64BIT_BLOCK`: ___<br>`CIPHER_CBC`: ___<br>`CIPHER_NO_FORWARD_SECRECY`: ___<br>`PROTO_LEGACY_TLS`: ___ |
