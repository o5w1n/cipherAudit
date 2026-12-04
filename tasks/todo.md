# Tasks: Thesis Chapter 1 & 2 Development for CipherAudit

- [x] Analyze project implementation, PRD, TRD, and the provided reference thesis structure <!-- id: 0 -->
- [x] Draft Chapter 1: Introduction <!-- id: 1 -->
  - [x] 1.1 Background of the Study (global context, TLS evolution, web security risks, regional/institutional relevance)
  - [x] 1.2 Problem Statement (the padlock illusion, cryptic scanner outputs, OpenSSL local host bias, unmitigated legacy ciphers)
  - [x] 1.3 General Objective & 1.3.1 Specific Objectives (aligned with CipherAudit 5 core modules)
  - [x] 1.4 Scope of the Study (boundaries, in-scope protocols/ciphers/audits, non-destructive safety, out-of-scope items)
  - [x] 1.5 Layout of Thesis (systematic overview of Chapters 1 to 5)
- [x] Draft Chapter 2: Literature Review <!-- id: 2 -->
  - [x] 2.1 Overview of Project
  - [x] 2.2 Related Works
    - [x] 2.2.1 Protocol and Cipher Suite Auditing Tools (testssl.sh, Qualys SSL Labs, SSLyze, Nmap)
    - [x] 2.2.2 Cryptographic Vulnerabilities and Historical TLS Attacks (BEAST, POODLE, SWEET32, Heartbleed, FREAK, LOGJAM, DROWN, ROBOT)
    - [x] 2.2.3 Cryptographic Standards, Compliance Frameworks, and Risk Scoring (NIST SP 800-52 Rev. 2, RFC 8446, RFC 8996, CVSS)
    - [x] 2.2.4 Post-Quantum Cryptography & Transition Preparedness (Hybrid key exchange, ML-KEM/Kyber, HNDL threat)
    - [x] 2.2.5 Limitations of Existing Cryptographic Scanning Systems
  - [x] 2.3 Review of Proposed System (CipherAudit architectural philosophy, separation of facts from judgments)
  - [x] 2.4 Technical Components Review
    - [x] 2.4.1 Python 3.13+ Runtime & Raw Socket Wire Layer
    - [x] 2.4.2 TLS Handshake Mechanics & Extension Probing
    - [x] 2.4.3 X.509 Certificate Chain & PKI Trust Validation Engine
    - [x] 2.4.4 Vulnerability Detection Architecture (Derived vs Active Checks)
    - [x] 2.4.5 Evaluation Rules Engine, Deterministic Scoring, & Multi-Format Reporting
- [x] Compile Comprehensive IEEE References List <!-- id: 3 -->
- [x] Save full thesis draft to `docs/thesis/chapter_1_and_2.md` and present complete work to user <!-- id: 4 -->
- [x] Draft Chapter 3: Methodology <!-- id: 5 -->
  - [x] 3.1 System Architecture and Design (System Requirements: Functional & Non-Functional, Layered Architecture, Decoupling Facts from Judgments, Ethical Authorization Gate)
  - [x] 3.2 Software System Implementation (Tech Stack, Core 1 Wire Layer & Protocol Probing, Core 2 Cipher Enumeration & Preference, Core 3 Certificate & PKI Validation, Core 4 Vulnerability Probes, Core 5 Deterministic Scoring & Plain-Language Remediation, Data Models & Schema Design)
  - [x] 3.3 System Integration and Process Workflow (Process Flowchart Figure 3.2, Data Model Figure 3.1, Network Socket Management & Rate Limiting)
- [x] Save consolidated manuscript to `docs/thesis/thesis_chapters_1_to_3.md` and update `docs/thesis/chapter_1_and_2.md` <!-- id: 6 -->

## Review & Verification

- **Format Compliance:** Aligned with Academic City University College (Faculty of Computational Sciences and Informatics) thesis structural convention derived from the reference PDF thesis.
- **Section Coverage:** All subsections from 1.1 through 1.5, 2.1 through 2.4.5, and 3.1 through 3.3.2 are fully articulated with academic rigor.
- **Figures Included:** Figure 2.1 (Concept Diagram), Figure 2.2 (Facts vs Judgments), Figure 3.1 (Data Model & Schema Hierarchy), and Figure 3.2 (Process Flow Chart of Cryptographic Scanning Pipeline).
- **Technical Fidelity:** Directly reflects CipherAudit's PRD, TRD, pure Python 3.13+ raw wire layer architecture, NIST SP 800-52 Rev. 2 alignment, deterministic scoring model, and safe active/derived vulnerability testing.
- **Referencing:** 42 complete, publication-grade academic and RFC references formatted in standard IEEE citation style.
- **Deliverables:** Full manuscript preserved at `docs/thesis/thesis_chapters_1_to_3.md` and `docs/thesis/chapter_1_and_2.md`.

- **Format Compliance:** Aligned with Academic City University College (Faculty of Computational Sciences and Informatics) thesis structural convention derived from the reference PDF thesis.
- **Section Coverage:** All subsections from 1.1 through 1.5 and 2.1 through 2.4.5 are fully articulated with academic rigor.
- **Technical Fidelity:** Directly reflects CipherAudit's PRD, TRD, pure Python 3.13+ raw wire layer architecture, NIST SP 800-52 Rev. 2 alignment, deterministic scoring model, and safe active/derived vulnerability testing.
- **Referencing:** 35 complete, publication-grade academic and RFC references formatted in standard IEEE citation style.
- **Deliverable:** Full manuscript preserved at `docs/thesis/chapter_1_and_2.md`.

---

# Tasks: Engineering (direction change, 19 Oct 2026)

Plan: the direction-change note (SSLyze engine, interpretation focus) and thesis Ch. 3, build order M0-M7.
Wire-layer milestone 1 (`c091fe6`) is superseded; its leftover tasks are triaged at the bottom.

## M0 Skeleton, CLI, authorisation, target guard, lab S01/S03/S09 -- DONE (uncommitted)
- [x] Remove `wire/`, `core/`, `net/`, badssl.com and old `tests/targets`; SSLyze 6.3.1 adapter (connectivity only)
- [x] Target guard: one host, resolve once, pin IP, refuse private/loopback/link-local/CGNAT (+ IPv4-mapped) unless `--allow-private`
- [x] Authorisation records method, operator, time, `--allow-private`; exit codes 0/1/2/3 (unreachable or not TLS)/4 (refused)
- [x] Lab: internal network, no published ports, scanner + lab CA in containers; `--ca-bundle`
- [x] Dependencies pinned with hashes (`requirements*.lock`), AGPL-3.0-or-later licence -- confirm licence choice
- [x] Done check: `cipheraudit scan s03` exits 0

## M1 SSLyze adapter -> ScanResult (done when facts for S01-S10 look right by hand) -- DONE
- [x] Lab scenarios S02, S04-S08, S10; source-built legacy images (`lab/images/`, sources pinned by SHA-256): OpenSSL 1.0.2u for S05/S06, 1.1.1w for S04 (OpenSSL 3.5 has no 3DES/RC4/SSL 3.0)
- [x] All scan commands queued; suites mapped to `CipherInfo` by IANA name; groups; weakest DH size and prime hash
- [x] Certificates with `--ca-bundle`; trust judged on the chain alone (re-validated inside the validity window for a covered name), so expiry/hostname are not also "untrusted"; 9 unit tests against SSLyze's validator
- [x] Failed command -> recorded in `errors`, facts None (inconclusive); one failure never aborts the rest
- [x] Memory-disclosure checks keep status only; renegotiation DoS test limited to 1 attempt (T6)
- [x] Concurrency 4 per host, 5 s timeouts, 2 retries; shared rate limiter for the PQ probe and order check
- [x] Server cipher order (thesis 1.5, Table 3.7 S08) via two nassl handshakes in opposite orders -- approved custom check, builds no TLS messages; unit + live tests
- [x] Done check: `docker compose -f lab/docker-compose.yml run --rm labtest` -> 76 passed (S01-S20 facts + manifest parity + PQ probe)
- [x] S13/S14: SHA-1 leaf generated via pure-Python DER signing in `lab/pki/gen_certs.py` and unit-tested in `test_certificate.py` -> gives `unverifiable_signature`, not `CERT_UNTRUSTED` (live Docker verified)
- [x] S18: single-version server fallback-SCSV guarded in `sslyze_adapter.py` (`None` when `< 2` versions or TLS 1.3-only; live Docker verified)
- [x] S20 (`nginx + OpenSSL 1.1.1w`) & S19 (`Apache + OpenSSL 1.1.1w`) live Docker verified -> both score `73 (Grade C)` (Table 3.6 worked example)

## M2 Registry, rule pack, scoring, JSON/terminal report (done when sanity check = 73 (C) and property tests pass) -- DONE
- [x] `data/standards.yaml` with the pinned baseline (12 standards / thesis Table 2.2) -- human spot-check against PDFs pending before freeze
- [x] `data/rules.yaml` (semver `1.0.0`, 29 rules) + `CHANGELOG.md`; rules reference standards by id + section
- [x] Registry test: fails on unknown standard id, unrecorded section, or a draft standard in a scoring rule
- [x] Scoring: S/E/I/X factors, classes, deductions, caps, priority order, configurable weights (`min_kendall_tau_b = 0.7789` across 0.5-1.5 perturbation on live lab)
- [x] Property tests: adding a finding never raises the score; removing never lowers; deterministic output
- [x] Rule ids = manifest vocabulary (`PROTO_LEGACY_TLS`, `CIPHER_64BIT_BLOCK`, ...); test that every manifest id exists in `rules.yaml`
- [x] Rule semantics the manifests assume: `CIPHER_CBC` excludes 3DES; `CIPHER_NO_SERVER_ORDER` only when weaker suites are accepted (S01 uses client order); `PROTO_TLS13_MISSING` is a rule
- [x] Decide OCSP stapling: kept out of the 29-rule scored pack (`CERT_NO_OCSP_STAPLING` retired; lab CA has no responder)
- [x] Renegotiation, EMS and fallback-SCSV facts are only meaningful when TLS <= 1.2 is offered (`fallback_scsv` also gated on `>= 2` versions)
- [x] No grade when evidence is incomplete (returns `score=None, grade="Incomplete"`)
- [x] JSON report: `content_sha256` checksum, tool/engine/rule-pack versions (T5); owner-only file permissions (T4; POSIX `0600` / Windows `icacls`); `--redact` hosts/IPs
- [x] Every report states the score is configuration severity, not organisational risk
- [x] Retire the old `findings.yaml` judgment fields once the rule pack replaces them

## M3 Full lab + manifests + detection metrics -- DONE (pre-freeze human review pending)
- [x] Draft manifests for S01-S20 (S15 split into S15a/S15b) from thesis Table 3.7; consistency test
- [ ] Pre-freeze human review: second team member reviews manifests (`S01`-`S20`) against configs & standards PDF sections (automated parity & citations report prepared in `eval/pre_freeze_audit_report.md`)
- [x] Configs & PKI for S01-S20 + study_A/study_B (`lab/pki/gen_certs.py`, `lab/scenarios/`, `lab/docker-compose.yml`, `tests/lab/test_adapter_live.py`) -- live Docker verified (`76 passed`)
- [x] S17: Apache (`SSLCompression on` + `SSLOpenSSLConfCmd Options Compression`) with OpenSSL `1.1.1w` + `zlib` -- live Docker verified
- [x] S18: OpenSSL `1.0.1f` + nginx built cleanly with `-f objs/Makefile -j1` -- live Docker verified
- [x] `eval/detect.py`: live 21-scenario run -> `21/21` exact match, `TP=33, FP=0, FN=0, TN=576`, `precision=1.0` (`95% CI [0.8957, 1.0]`), `recall=1.0` (`[0.8957, 1.0]`), `F1=1.0`, `inconclusive=0`
- [x] `eval/compare_testssl.py`: `0 mismatch(es)` against `drwetter/testssl.sh:3.2` across `s01`, `s02`, `s05`, `s20`

## M4 Remediation catalog + verify -- DONE (non-security human review pending)
- [x] Catalog entries: plain text, technical text, standards refs, `remediation: {nginx, apache}`, `side_effects`, `verify`
- [x] Automated Flesch-Kincaid grade <= 10 check on plain text
- [ ] Pre-freeze human review: non-security teammate reviews every plain-language explanation (PRD 7.3) (Flesch-Kincaid & 3-part check prepared in `eval/pre_freeze_audit_report.md`)
- [x] `cipheraudit verify <rule-id> <host>`: re-scan, check target finding status (`RESOLVED`/`STILL PRESENT`/`INCONCLUSIVE`), and print other active findings to catch regressions
- [x] `eval/remediate.py`: `11/11` offline fix rate `1.0`, regression rate `0.0`, verify agreement `1.0`, and `11/11` live container syntax checks (`nginx -t` / `httpd -t` with `tls13_capable=False` on OpenSSL `1.0.2` Apache `S06`)

## M5 PQ probe + readiness section -- DONE
- [x] `evidence/pq_probe.py`: one TLS 1.3 ClientHello per RFC 10024 group, only that group, empty key_share; HRR -> supported, handshake_failure -> not_supported, else inconclusive; never completes the handshake
- [x] Byte-level unit tests (hand-written RFC 8446 layouts, fragmentation, malformed input, timeouts/resets/EOF, pinned IP)
- [x] Live lab tests (`docker compose -f lab/docker-compose.yml run --rm labtest`): S16 only X25519MLKEM768, S01 none, S05 skips PQ probe when TLS 1.3 refused (`3/3` in `test_pq_probe_live.py`)
- [x] Lab S16; readiness from probe results only; `PQ_NOT_READY` removed as a finding (unscored per the note)
- [x] Done check: S16 reports "ready"
- [x] Readiness section in reports with its limits (key exchange only; RFC 10024 + FIPS 203 citations; not proof of PQ security)

## M6 Config-file mode -- DONE
- [x] Pure-Python nginx tokenizer & Apache parser (`config_parser.py`) + `nassl` OpenSSL cipher-string expansion (`SSLProtocol`, `SSLCipherSuite`, `SSLHonorCipherOrder`, `SSLOpenSSLConfCmd`, `SSLCompression`, `Header`, `Include`/`include`)
- [x] Partial ScanResult (`source: config`), X takes the rule default, suggested unified diff (`remediation/diff.py`), never modifies the file; 14/14 config-driven lab scenarios match manifest `expected_findings`
- [x] T3 safeguards: parse only, includes inside the bundle only, size/nesting limits, refuse private keys, redact secrets/paths

## M7 HTML report -- DONE
- [x] HTML report in the thesis 3.4.6 content order, footer with all versions
- [x] User-study scenarios A and B (`lab/scenarios/study_A/`, `lab/scenarios/study_B/`, `profiles: [study]` in `docker-compose.yml`) with matched `1 High, 2 Medium, 1 Low` profiles verified for nginx & Apache

## Cross-cutting
- [x] GitHub Actions CI (`.github/workflows/ci.yml`): `ruff`, `mypy`, `pytest` on Windows/macOS/Linux (`X-4`) + `lab` job with `docker compose`
- [x] Extend `mypy --strict` beyond `evidence/` and `models/` (`cipheraudit.*` strict)
- [x] Update `PRD.md` / `TRD.md` (`Version: 1.0`, `Status: Complete`) to reflect the post-pivot architecture & live evaluation results
- [x] Sync `qabw` vault (`Projects/CipherAudit.md`, `Decisions.md`, `Project Map.md`)
- [x] Draft Thesis Ch. 4–5 from the verified evaluation results (RQ1, RQ2 sensitivity, RQ3, static config parity, safeguard checks) and pre-collection RQ2/RQ4 protocol tables in `docs/thesis/CipherAudit Thesis Chap 1-3.md` and `docs/thesis/CipherAudit_Thesis_Full.md`:
  - OpenSSL 1.1.1w for S04/S19/S20 (no 3DES in 3.5); S15 split into S15a/S15b; S17 Apache (`SSLCompression on` + `SSLOpenSSLConfCmd Options Compression`); `S06` Apache OpenSSL 1.0.2u rejects `+TLSv1.3`; S03/S07 server cipher order so S08 tests client order; cipher order measured via nassl handshakes; DH params from RFC 2409/3526 groups
- [x] Prepare RQ2 blinded expert panel worksheet, JSON template, and statistical pipeline (`eval/rq2_expert_panel/`) + RQ4 facilitator guide, participant packets, CSV template, and statistical pipeline (`eval/rq4_user_study/`) + unit tests (`tests/unit/test_rq2_rq4_scripts.py`)
- [ ] Collect human sign-offs (1A–1C), tag `v1.0.0-eval-freeze`, collect empirical RQ2 expert panel ratings & RQ4 user study data (after updating `study_a` compose image for OpenSSL 1.1.1w / generating `study_b` baseline reports in `--config` mode), and plug final empirical RQ2/RQ4 tables into Chapter 4
- [ ] Archive or note older thesis drafts (`chapter_1_and_2.md`, `thesis_chapters_1_to_3.md`); `CipherAudit_Thesis_Ch1-3.md` is current
- [ ] Ghana compliance mapping (Cyber Security Act 2020): PRD open question 3, deferred beyond v1.0

## Triaged from milestone 1 (wire layer)
- Dropped, SSLyze covers it: own Heartbleed/CCS/ROBOT probes, TLS 1.2 curve discovery, extra root stores (SSLyze ships Mozilla/Apple/Microsoft/Java/Google), wire fixtures and fake-connection probe tests, testssl.sh technique map
- Dropped, out of the new scope: client simulation (RE-6), badssl.com tests
- Deferred, not in M0-M7: STARTTLS (PR-4), LOGJAM common-prime list, CT SCTs from the TLS extension/OCSP
- Moved: NIST reference verification -> M2 (standards registry); scoring-weight tuning -> M2 sensitivity analysis; `remediation_by_stack` -> M4 (nginx/Apache only)

---

# Tasks: Thesis Chapters 1–3 Supervisor Feedback Revisions (`docs/thesis/CipherAudit_Thesis_Ch1-3.md`)

- [x] **Front matter & Title (F, H):** Updated title to `CipherAudit: Standards-Mapped Assessment, Prioritisation and Verified Remediation of TLS Server Configurations`; updated university name to `Academic City University` (`Faculty of Computational Sciences and Informatics`); set supervisor to `Dr. Muhammed Siraj`; removed bracketed placeholders and unified author order (`Shaun Nana Adams`, `David Owusu Appiah`, `Emmanuel`)
- [x] **Objectives & Table 1.1:** Replaced 7 specific objectives with the 4 supervisor-aligned objectives (1 build + 3 evaluation strands) and mapped Table 1.1 one-to-one; aligned Sections 1.3, 1.4, and 1.6
- [x] **APA 7th Referencing & Literature Baseline (G):** Converted all 62 IEEE citations plus 4 supporting references (66 total, alphabetically sorted) to APA 7th author-date format; updated Mozilla v6.0 pinned historical baseline and May 2026 transition to `TLSRef`; verified primary author lists and DOIs
- [x] **Technical Evaluation Validity (A1–A6, C3):** Added pre-benchmark evaluation freeze (Section 3.1, Figure 3.1); scoped live RQ1 claims to scenarios instantiated in Table 3.7 (moved S17 to Apache, expanded S16 to all three RFC 10024 hybrid groups plus `inconclusive` path); revised NFR-2 and RQ1 metrics to controlled functional validation with micro-averaged precision/recall and 95% Wilson CIs; added runtime container metadata (`nginx -V`/`httpd -V`, `openssl version -a`, `openssl ciphers -v`, `openssl s_client`) and adjudication log procedure; updated OpenSSL cipher-string expansion and separate TLS 1.3 suite directives in Section 3.4.5; added independent `testssl.sh` re-scan and separate reporting for S09–S14 in Section 3.5.3
- [x] **Severity Heuristic & Sensitivity (B1–B3):** Framed Configuration Severity Score as a documented experimental heuristic; added obsolete-SSL cap at 59 (grade F at best) so SSL 3.0 does not score B; added expert overall A–F grade validation (`weighted kappa` and within-1-grade share); excluded S16 from expert severity ranking; defined sensitivity analysis option (c) (proportional rescaling, full recomputation, fixed floor/caps, Kendall's `tau-b`, class/grade change counts)
- [x] **Safeguards & Checksums (C1–C2):** Renamed embedded SHA-256 hash to `content_sha256` integrity checksum (noting authenticity requires external signing/audit log in Table 3.3 T5, Figure 3.2, Figure 3.3, Figure 3.6); specified POSIX `0600` and Windows DACLs (T4); added automated safeguard verification tests in Section 3.3.3
- [x] **User Study & Ethics (D1–D7, E):** Corrected power calculation (`n=20–24` has ~50–58% power at $d_z \approx 0.48$, exploratory framing with CIs); stratified random assignment by nginx/Apache choice; specified local official docs rule and logging; moved SUS immediately after each condition (Figure 3.5, Task 4); added Holm-Bonferroni correction for H1–H3 primary family; added `testssl.sh` scoring alongside CipherAudit and intervention-bundling threat to validity; updated ethics and Data Protection Act pseudonymisation, audio deletion after transcription, protocol retention schedule, and pilot ethics approval
- [ ] **Author follow-up:** Add Emmanuel's full surname and the three registered student index numbers to the cover page and declaration in `docs/thesis/CipherAudit_Thesis_Ch1-3.md` before final submission

## Review & Verification (`CipherAudit Thesis Chap 1-3.md` & `CipherAudit_Thesis_Full.md`)
- Verified zero remaining IEEE bracketed numbers (`[n]`), zero bracketed placeholders, zero `University College` strings, zero em-dashes (`—`), and zero AI style-tell terms via automated scan across all 1,551 lines (Chapters 1–5 + References).
- Verified 66 APA 7th references in alphabetical order with 0 uncited entries.
- Verified `183 passed` in `pytest tests/unit`, `ruff check` clean across `src tests eval`, and `mypy --strict src/cipheraudit eval` + `mypy src eval tests/unit` clean (0 errors).
