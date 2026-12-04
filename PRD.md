# CipherAudit — Product Requirements Document (PRD)

**Version:** 1.0 (Implementation & Live Lab Verified)
**Status:** Complete
**Companion doc:** [TRD.md](TRD.md) (technical architecture & verification)

---

## 1. Summary

CipherAudit is a cross-platform CLI TLS/HTTPS configuration auditor for SMEs, startups, and generalist engineers. Rather than emitting raw cryptographer jargon alone, it pairs standards-grade evidence collection with:

1. A deterministic, standards-mapped rule pack (`standards.yaml` + `rules.yaml`, 29 rules).
2. An explainable **S/E/I/X** severity and prioritization heuristic (`0–100` score, `A–F` or `Incomplete` grade).
3. Plain-language explanations verified at $\le 10.0$ Flesch–Kincaid grade level.
4. Stack-specific remediation snippets (`nginx` and Apache `httpd`), side effects, and `cipheraudit verify` regression checking.
5. An offline configuration analysis mode (`--config`) emitting non-destructive unified diffs.
6. An unscored RFC 10024 / FIPS 203 post-quantum hybrid ML-KEM key-exchange readiness probe.

---

## 2. Problem

SMEs and engineering teams routinely ship outdated TLS configurations (TLS 1.0/1.1, 3DES, RC4, static RSA, weak DH groups, missing HSTS, or broken chains) while still seeing a valid HTTPS padlock in browsers. Existing tools such as `testssl.sh` excel at deep probing, but their specialist output (`TLS_RSA_WITH_3DES_EDE_CBC_SHA — SWEET32`) rarely explains business impact, standards provenance, priority order, or copy-pasteable nginx/Apache fixes.

---

## 3. Goals & Scope

### Implemented Goals
- **G1 — Evidence Accuracy:** Match `testssl.sh` protocol and per-protocol cipher enumeration with zero mismatches, including legacy SSLv3, TLS 1.0/1.1, RC4, 3DES, and Heartbleed without local OS OpenSSL bias.
- **G2 — Standards Traceability & Severity Heuristic:** Map every finding to pinned standards (`standards.yaml`), compute deterministic S/E/I/X severity classes, enforce safety caps (grade `F` cap at 59 for Critical findings or SSL 2.0/3.0; cap at 89 for `S=3`), and prioritize fixes by `(severity, -base_points, effort, id)`.
- **G3 — Plain-Language & Stack Remediation:** Deliver readable findings (Flesch–Kincaid $\le 10.0$) with exact nginx/Apache snippets, operational side effects, and `cipheraudit verify <rule-id> <target>`.
- **G4 — Non-Destructive & Offline Safety (STRIDE T1–T7):** Explicit permission gating, DNS pinning + private IP blocking unless `--allow-private`, safe memory-disclosure checks (status only, never captured bytes), owner-only report file permissions (`0600` / Windows DACLs), `--redact`, `content_sha256` integrity checksums, and sandboxed offline `--config` parsing that refuses private-key paths.
- **G5 — PQ Transition Visibility:** Probe RFC 10024 hybrid ML-KEM key exchange (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) clearly labeled as key-exchange-only and unscored.

### Non-Goals
- Active exploitation or extraction of server memory contents.
- CIDR / subnet / mass scanning.
- Non-TLS protocols (SSH, IPSec) or STARTTLS in v1.0.
- Client simulation matrices (deferred).

---

## 4. Target Users

| User | Primary Question | Output Used |
|---|---|---|
| SME owner / manager | "How bad is our TLS posture and what matters first?" | Grade banner, top issues, PQ readiness (HTML / terminal) |
| Generalist IT / DevOps | "Which config directive fixes each issue without breaking traffic?" | Plain-language card, nginx/Apache fix, `--config` diff, `verify` |
| Security auditor / CI | "Which standard clauses failed, and can we reproduce it?" | JSON report with `content_sha256`, ruleset version, raw `ScanResult` |

---

## 5. Functional Requirements Status

| Group | Capability | Status |
|---|---|---|
| **Protocols (`PR`)** | SSLv2, SSLv3, TLS 1.0–1.3 detection, ALPN, unreachable/non-TLS exit code `3` | Implemented (`sslyze` 6.3.1) |
| **Ciphers & Groups (`CI`)** | IANA mapping (`ciphers.json`), suite strength classes, forward secrecy, server preference order via opposite-order `nassl` handshakes, DH prime bit size, classical curves + RFC 10024 hybrid ML-KEM PQ groups | Implemented (`sslyze` + `cipher_order.py` + `pq_probe.py`) |
| **Certificates & Config (`CE`)** | Full X.509 chain retrieval, SAN/CN hostname validation, chain completeness/order, separated expiry vs trust reason, key bit length, SHA-1 signature check, custom `--ca-bundle`, secure renegotiation, fallback SCSV gating, HTTP `HSTS` inspection | Implemented (`sslyze` + `certificate.py`) |
| **Vulnerabilities (`VU`)** | Derived weak-protocol/cipher rules + active Heartbleed, CCS injection, CRIME compression, ROBOT oracle (`vulnerable`/`not_vulnerable`/`inconclusive`) | Implemented (`sslyze` + `rules.py`) |
| **Evaluation & Reporting (`RE`)** | 29-rule `rules.yaml` + 12-standard `standards.yaml`, S/E/I/X scoring, `Incomplete` grade on missing evidence, terminal, JSON (`content_sha256`, `--redact`), standalone Thesis §3.4.6 HTML report, `cipheraudit verify`, offline `--config` nginx/Apache parser + unified diff | Implemented |
| **Cross-Cutting (`X` / STRIDE T1–T7)** | Authorization gate (`T1`), DNS pinning + private IP guard (`T2`), config parser containment + key refusal (`T3`), `0600`/Windows ACLs + `--redact` (`T4`), `content_sha256` (`T5`), rate limiting (`T6`), hash-pinned `requirements*.lock` (`T7`), Windows/macOS/Linux CI | Implemented |

---

## 6. CLI Summary

```text
cipheraudit scan <host>[:port] [--i-have-permission] [--allow-private] [--sni <name>]
                               [--timeout 5.0] [--rate 4.0] [--ca-bundle <pem>]
                               [--json <path>] [--html <path>] [--redact] [--verbose]
cipheraudit scan --config <file> [--server nginx|apache] [--json <path>] [--html <path>] [--redact]
cipheraudit verify <rule-id> <host>[:port] [--i-have-permission] [--allow-private] [--ca-bundle <pem>] [--json <path>]
cipheraudit version
```

Exit codes: `0` success/resolved, `1` error or `verify` unresolved/inconclusive, `2` not authorized, `3` target unreachable / not TLS, `4` target or config path refused (`T2`/`T3`).

---

## 7. Verification Summary

- **Unit suite:** 173 passed (`tests/unit/`), `ruff` clean, `mypy --strict` across `cipheraudit.*` and typed `eval/`/`tests/unit/` (45 files, 0 issues).
- **Live 21-scenario Docker lab (`S01`–`S20`):** 76 passed (`tests/lab/`), `eval.detect --live` achieves `21/21` exact scenario matches (`TP=33, FP=0, FN=0, TN=576`, `precision=1.0`, `recall=1.0`, `F1=1.0`, `inconclusive=0`).
- **Remediation harness (`eval.remediate --live-compose`):** `1.0` config validity, `1.0` snippet fix rate, `0.0` regressions, `1.0` verify agreement, and `11/11` live container syntax checks (`nginx -t` / `httpd -t`) passing.
- **Cross-tool agreement (`eval.compare_testssl`):** `0` protocol or cipher mismatches against `drwetter/testssl.sh:3.2` on tested scenarios (`s01`, `s02`, `s05`, `s20`).

---

## 8. Remaining Open Items

- Pre-freeze human reviews (manifest sign-off by second team member, standards PDF section spot-check, non-security teammate review of plain-language text).
- Formative user study (`study_A` and `study_B` scenarios ready under `lab/docker-compose.yml --profile study`).
- Ghana Cyber Security Act 2020 compliance mapping (deferred beyond v1.0).
