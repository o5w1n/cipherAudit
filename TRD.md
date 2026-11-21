# CipherAudit — Technical Requirements Document (TRD)

**Version:** 1.0 (Post-Pivot Architecture & Live Lab Verified)
**Status:** Complete
**Companion doc:** [PRD.md](PRD.md)

---

## 1. Architectural Decisions (Post-Pivot)

Following the October 19, 2026 design pivot, CipherAudit delegates commodity TLS wire enumeration and standard vulnerability probes to **SSLyze 6.3.1** (`nassl`), reserving custom protocol code strictly for evidence that existing engines lack or conflate:

| Layer / Choice | Choice | Rationale |
|---|---|---|
| Language & Runtime | **Python 3.13+** | Modern typing, `cryptography` X.509 verification, cross-platform CLI execution |
| Commodity TLS Probing | **SSLyze 6.3.1** (`sslyze_adapter.py`) | Enumerates SSLv2–TLS 1.3, ciphers, DH prime bits, X.509 chains, renegotiation, fallback SCSV, HTTP headers, Heartbleed, CCS injection, CRIME, ROBOT cleanly without local OS OpenSSL bias |
| Custom Probes (`evidence/`) | `pq_probe.py`, `cipher_order.py`, `certificate.py`, `config_parser.py` | Minimal TLS 1.3 ClientHello HRR probe for RFC 10024 hybrid ML-KEM groups; opposite-order `nassl` handshakes for server cipher preference; separated expiry vs trust validation; pure-Python offline nginx/Apache parser + `nassl` cipher expansion |
| Evaluation (`evaluation/`) | `rules.py`, `scoring.py`, `rules.yaml`, `standards.yaml` | Complete separation of facts (`ScanResult`) from judgments (`Finding`, `Report`); versioned rule pack (`1.0.0`) with pinned standards (`standards.yaml`) and S/E/I/X scoring |
| Remediation (`remediation/`) | `diff.py` | In-memory stack-aware remediation (`apply_remediation_to_config`, `suggest_config_diff`) emitting unified diffs without mutating user configs |
| Reporting (`report/`) | `terminal.py`, `json_out.py`, `html/render.py`, `security.py` | Rich terminal output, JSON with `content_sha256` integrity checksum and `--redact`, single-file HTML in Thesis §3.4.6 section order, POSIX `0600` / Windows ACLs |
| Lab & Benchmarks (`lab/`, `eval/`) | 21 Docker containers (`S01`–`S20`) + `study_A`/`study_B` | Isolated internal Docker network (`internal: true`) with custom SHA-256-pinned OpenSSL builds (`1.0.1f`, `1.0.2u`, `1.1.1w`, `1.1.1w+zlib`) |

---

## 2. Package Architecture & Data Flow

```text
CLI (cli.py: scan / verify / version)
  ├── Live path: target_guard.py (T1/T2 DNS pinning, IP blocking)
  │     └── orchestrator.run_scan()
  │           ├── sslyze_adapter.py (+ cipher_order.py + certificate.py + ratelimit.py)
  │           └── pq_probe.py (RFC 10024 HRR probe, only if TLS 1.3 supported)
  │                 └── ScanResult (facts only)
  └── Offline path: --config -> config_parser.py (T3 symlink/size/key guards + nassl cipher expansion)
        └── ScanResult (source="config", partial facts)
              │
              ▼
      orchestrator.build_report()
        ├── evaluation/rules.py  (ScanResult -> Finding[], pq_readiness)
        ├── evaluation/scoring.py (S/E/I/X deductions, floors, caps, Incomplete gate)
        ├── remediation/diff.py   (unified diff for --config)
        └── report/security.py    (content_sha256, optional --redact)
              │
              ├── report/terminal.py
              ├── report/json_out.py (owner-only permissions)
              └── report/html/render.py + report.html.j2
```

---

## 3. Repository Layout

```text
cipherAudit/
├── .github/workflows/ci.yml      # lint-type-unit (3 OS matrix) + Docker lab job
├── pyproject.toml                # hatchling build, ruff (120 cols), mypy strict on cipheraudit.*
├── requirements.lock             # hash-pinned runtime deps
├── requirements-dev.lock         # hash-pinned dev + runtime deps
├── CHANGELOG.md                  # rule-pack & standard-pack changelog
├── PRD.md / TRD.md
├── src/cipheraudit/
│   ├── __init__.py / __main__.py / cli.py / config.py / orchestrator.py
│   ├── data/
│   │   ├── ciphers.json          # 353 IANA cipher suites + category/FS/AEAD metadata
│   │   ├── groups.json           # 57 named groups including RFC 10024 ML-KEM hybrids
│   │   ├── standards.yaml        # 12 pinned standards (NIST SP 800-52r2, RFC 8996/9325/9846/10024, FIPS 203, Mozilla v6.0)
│   │   └── rules.yaml            # v1.0.0 rule catalog (29 rules, S/E/I/X factors, <=10 FK plain text, nginx/apache fixes)
│   ├── evidence/                 # Fact collection ONLY (mypy --strict)
│   │   ├── target_guard.py       # One host, single DNS resolution, blocks private/loopback/CGNAT/link-local unless --allow-private
│   │   ├── ratelimit.py          # Shared per-target token/interval rate limiter
│   │   ├── sslyze_adapter.py     # SSLyze 6.3.1 runner, SCSV single-version/TLS 1.3 gating
│   │   ├── cipher_order.py       # Dual opposite-order nassl handshakes per protocol
│   │   ├── certificate.py        # Trust vs expiry/SAN separation (`trust` evaluated within validity window)
│   │   ├── pq_probe.py           # Raw TLS 1.3 empty-key-share ClientHello -> HRR check
│   │   └── config_parser.py      # nginx/Apache config parser + in-process nassl cipher expansion + T3 guards
│   ├── models/
│   │   ├── results.py            # ScanResult, ProtocolResult, CipherResult, CertificateResult, ServerConfigResult, VulnResult, PqGroupResult
│   │   └── findings.py           # Finding, Factors, StandardRef, StackRemediation, PqReadiness, ScoreBreakdown, Report
│   ├── evaluation/
│   │   ├── rules.py              # Pure ScanResult -> Finding[] rules + PQ readiness builder
│   │   └── scoring.py            # S/E/I/X weighting, Critical/obsolete/S=3 caps, priority sort, kendall_tau_b, sensitivity_analysis
│   ├── remediation/
│   │   └── diff.py               # apply_remediation_to_config(tls13_capable=...) + unified diff
│   └── report/
│       ├── security.py           # compute_content_sha256, verify_content_sha256, redact_report, owner-only ACLs
│       ├── terminal.py / json_out.py
│       └── html/{render.py, report.html.j2}
├── eval/
│   ├── detect.py                 # Live & offline manifest precision/recall/F1, Wilson CIs, sensitivity_analysis
│   ├── compare_testssl.py        # Protocol + per-protocol suite parity diff vs drwetter/testssl.sh
│   └── remediate.py              # Offline remediation fix/regression rates + live container nginx/httpd -t verification
├── lab/
│   ├── docker-compose.yml        # Isolated internal network s01-s20, study_a/study_b, pki, scanner, labtest
│   ├── manifests/S01.yaml..S20.yaml
│   ├── pki/gen_certs.py          # Root + intermediate CAs, RSA-1024, SHA-1 DER signing, expired/mismatched/valid certs, DH params
│   ├── images/{nginx-openssl,httpd-openssl}/Dockerfile  # SHA-256-pinned legacy OpenSSL 1.0.1f, 1.0.2u, 1.1.1w(+zlib)
│   └── scenarios/{S01..S20,study_A,study_B}/
└── tests/
    ├── unit/                     # 173 fast offline unit & property tests
    └── lab/                      # 76 live Docker tests (`-m lab`)
```

---

## 4. Key Algorithms & Safeguards

### 4.1 S/E/I/X Severity & Scoring (`evaluation/scoring.py`)
- Four ordinal factors per rule: `S` (standards status, 0–3), `E` (ease of exploit, 0–3), `I` (impact, 0–3), `X` (exposure, 0–2).
- Base points: $B = \text{round}\left((w_S S + w_E E + w_I I + w_X X) \cdot \frac{4}{w_S + w_E + w_I + w_X}\right)$, clamped to `[0, 11]`.
- Severity classes & deductions:
  - **Critical** (`-40`): `B >= 9` or `(E == 3 and I == 3)` (floor triggers on Heartbleed even with `S=0`).
  - **High** (`-20`): `B in {7, 8}`.
  - **Medium** (`-8`): `B in {5, 6}`.
  - **Low** (`-3`): `B in {1..4}`.
  - **Info** (`0`): `B == 0`.
- Score: `max(0, 100 - sum(deductions))`, capped at **59 (F)** for any Critical finding or SSL 2.0/3.0 (`obsolete_ssl=true`), and capped at **89 (B)** for any other `S=3` violation.
- If `evidence_complete(scan)` is `False`, returns `score=None, grade="Incomplete"`.
- Sensitivity perturbation (`0.5, 0.75, 1.0, 1.25, 1.5` per factor) across all 21 live lab scenarios yields `min_kendall_tau_b = 0.7789` (and `1.0` at `0.75`/`1.25`).

### 4.2 STRIDE Safeguards (T1–T7)
- **T1 (Authorization):** Interactive `[y/N]` prompt or `--i-have-permission`; records operator, method, timestamp, and `--allow-private` in `Report.authorization`.
- **T2 (SSRF / DNS Rebinding):** Single DNS resolution pinned in `PinnedTarget`; blocks private, loopback, link-local, carrier-grade NAT, and IPv4-mapped addresses unless `--allow-private` (exits `4`).
- **T3 (Config Parser Containment):** Resolves includes strictly inside config bundle root, enforces depth/file-size limits, rejects symlinks outside root and files containing private key PEM headers (`exits 4`).
- **T4 (Sensitive Artifacts):** POSIX `0600` / Windows owner-only DACL via `write_owner_only()`; `--redact` masks hostnames/IPs before serialization.
- **T5 (Report Integrity):** `compute_content_sha256()` hashes canonical JSON of `Report` with `content_sha256=None`, verified via `verify_content_sha256()`.
- **T6 (Non-Destructive Probing):** `RateLimiter` throttles connections per host; Heartbleed/CCS/ROBOT retain status only (never response memory bytes); PQ probe aborts on HRR without completing handshake.
- **T7 (Supply Chain):** All Python packages hash-pinned in `requirements.lock` / `requirements-dev.lock`; lab OpenSSL/nginx/httpd/apr tarballs verified by SHA-256 in Dockerfiles.

---

## 5. Verification Commands & Observed Results

```powershell
# Offline unit suite, linting, strict typing (sandbox)
.\.venv\Scripts\python.exe -m pytest -q                # 173 passed, 76 deselected
.\.venv\Scripts\ruff.exe check .                        # All checks passed
.\.venv\Scripts\mypy.exe src eval tests/unit            # 45 source files, 0 issues

# Isolated 21-scenario Docker lab (`BypassSandbox: true` / Linux CI)
docker compose -f lab/docker-compose.yml up -d --build
docker compose -f lab/docker-compose.yml run --rm labtest                                   # 76 passed
docker compose -f lab/docker-compose.yml run --rm --entrypoint python labtest -m eval.detect --live /app/lab/manifests
.\.venv\Scripts\python.exe -m eval.remediate lab/scenarios lab/manifests --live-compose lab/docker-compose.yml
```

- Live `eval.detect`: `21/21` (`exact_match_rate = 1.0`), `TP=33, FP=0, FN=0, TN=576`, `precision=1.0` (`[0.896, 1.0]`), `recall=1.0` (`[0.896, 1.0]`), `F1=1.0`, `inconclusive=0`.
- Live `eval.remediate`: `config_valid_rate=1.0`, `snippet_fix_rate=1.0`, `regression_rate=0.0`, `verify_agreement_rate=1.0`, `11/11` live `nginx -t` / `httpd -t` passing (`tls13_capable=False` on OpenSSL 1.0.2 Apache `S06`).
- `eval.compare_testssl` vs `drwetter/testssl.sh:3.2`: `0 mismatch(es)` on `s01`, `s02`, `s05`, `s20`.
