# CipherAudit RQ4 Exploratory User Study Packet & Facilitator Guide

**Study Reference:** Thesis §3.5.4 (Exploratory User Study)  
**Target Sample:** $N = 20\text{–}24$ participants (multiple of four), plus $2\text{–}3$ pilot participants prior to the main run  
**Session Budget:** $\le 40\text{ minutes}$ per condition session ($\approx 90\text{ minutes}$ total including briefing, two sessions, and exit interview)  
**Data Template:** [`study_data_template.csv`](./study_data_template.csv)  
**Analysis Pipeline:** `python -m eval.rq4_user_study.analyze_rq4 <study_data.csv>`

> **Facilitator Note on Packet Separation:** Give participants **only** the Screening & Consent form (Section 1), the relevant Participant Task Sheets (Sections 3A / 4A for their assigned scenario order), and the Task 4 form (Section 5) immediately after each session. **Never** hand out Facilitator Answer Keys (Sections 3B / 4B) or the Roster Sheet (Section 2).

---

## Section 1: Ethics, Screening & Informed Consent Form

### 1.1 Ethics Prerequisite & Ghana Data Protection Notice

* **Institutional Ethics Prerequisite:** Both the 2–3 participant pilot study and the main study must receive formal approval through **Academic City University's research ethics process** before any participant recruitment or data collection begins.
* **Regulatory Compliance — Ghana Data Protection Act, 2012 (Act 843):** Participant role, web-server experience, signed consent forms, task logs, and interview responses constitute personal data under Act 843 (Republic of Ghana, 2012). This protocol enforces strict data minimisation:
  1. **Pseudonymisation:** Upon consent, each participant is assigned a sequential pseudonym code (`P01`–`P24`). No real names, emails, or employer/host identifiers may appear on task packets, CSV rows, logs, or transcripts.
  2. **Key Separation:** The linking key mapping `P01`–`P24` to signed consent forms is stored **separately in an encrypted repository** accessible only to the research team.
  3. **Audio Recording & Permanent Destruction:** The post-study semi-structured interview is audio-recorded only with explicit consent, transcribed verbatim with all personal names and host identifiers stripped, and **the audio recording is permanently destroyed immediately after transcript verification**.
  4. **Retention & Sandbox Hygiene:** Pseudonymised transcripts, task logs, and automated re-scan records follow the retention period specified in the approved Academic City University ethics protocol. Every sandbox container is **destroyed immediately after each session**.

---

### 1.2 Eligibility Screening Checklist (Facilitator Completes Before Consent)

| Criterion | Question / Check | Required Answer | Met? |
|---|---|---|---|
| **Inclusion 1** | Have you edited a web server configuration file (e.g., `nginx.conf`, `httpd.conf`, virtual host config) at least once? | **Yes** (exclude completely non-technical users) | `[ ] Yes  [ ] No` |
| **Inclusion 2** | Are you comfortable working on a Linux command line (editing text files, running CLI commands)? | **Yes** | `[ ] Yes  [ ] No` |
| **Exclusion 1** | Do you currently work in a dedicated information security / cybersecurity role (e.g., SOC analyst, penetration tester, security engineer)? | **No** (Yes = Ineligible) | `[ ] No   [ ] Yes` |
| **Exclusion 2** | Do you hold a professional security certification (e.g., OSCP, CISSP, CompTIA Security+, CEH, GIAC)? | **No** (Yes = Ineligible) | `[ ] No   [ ] Yes` |

*Eligibility Decision:* `[ ] ELIGIBLE — Proceed to Consent` | `[ ] INELIGIBLE — Thank participant and end screening`

---

### 1.3 Participant Screening Questionnaire (Minimal Data Only)

*(Do NOT write the participant's real name on this sheet once the code is assigned.)*

* **Assigned Pseudonym Code:** `P____` *(e.g., `P01`–`P24`)*
* **Current Role / Job Title:** `________________________________________` *(e.g., Junior SysAdmin, Junior DevOps Engineer, Web Developer, University/SME IT Staff)*
* **Years of Web Server / Linux Experience:** `______` years
* **Preferred Web Server Software (select one for task assignment):** `[ ] nginx`   `[ ] Apache (httpd)`
* **Self-Rated TLS / HTTPS Configuration Knowledge (1–5):**
  * `1` (Very low — rarely touch HTTPS settings)
  * `2` (Low — follow copy-paste guides)
  * `3` (Moderate — understand protocols/certs conceptually)
  * `4` (High — configure HTTPS regularly)
  * `5` (Very high — confident tuning ciphers and TLS policies)
  * **Rating:** `[ ] 1  [ ] 2  [ ] 3  [ ] 4  [ ] 5`

---

### 1.4 Informed Consent Form (Keep Signed Copy in Separate Encrypted Consent Repository Only)

**Study Title:** Evaluating TLS Configuration Reporting Tools for Web Administrators  
**Institution:** Academic City University  

By signing below, I confirm that:
1. I have read and understood the purpose of this study: I will inspect TLS reports for two lab web servers, answer questions about the issues, rank their fix priority, attempt to fix the configurations inside isolated Linux containers within 15 minutes per server, rate confidence and usability, and participate in a short exit interview.
2. My participation is completely voluntary. I may pause or withdraw at any time without penalty, and I may ask for my data to be withdrawn prior to anonymisation/aggregation according to the ethics protocol.
3. I understand that my role, server experience, task metrics, and interview transcript are protected under the **Ghana Data Protection Act, 2012 (Act 843)**, stored under a pseudonym code (`P01`–`P24`), and kept separate from this consent form in an encrypted repository.
4. *(Optional Audio Consent)* I consent to audio recording of the short post-study interview solely for transcription. I understand the audio file will be **permanently deleted immediately after the pseudonymised transcript is verified**: `[ ] Yes, I consent to audio recording`   `[ ] No, handwritten notes only`

| Field | Entry |
|---|---|
| Participant Full Name *(Consent Vault Only)* | `____________________________________________` |
| Participant Signature | `____________________________________________` |
| Date (`YYYY-MM-DD`) | `____________________` |
| Facilitator Name & Signature | `____________________________________________` |

---

## Section 2: Stratified Counterbalancing Roster & Facilitator Script (`G1`–`G4`, `P01`–`P24`)

### 2.1 Counterbalancing Matrix (Thesis Table 3.8)

Each participant completes **both** report conditions (`Conventional` = `testssl.sh` HTML output; `CipherAudit` = CipherAudit HTML report) on **different** matched scenarios (`A` = `study_A`; `B` = `study_B`), using their stated preferred server (`nginx` or `apache`):

| Group | Session 1 (Condition, Scenario) | Session 2 (Condition, Scenario) |
|---|---|---|
| **G1** | Conventional (`testssl.sh`), Scenario A | CipherAudit, Scenario B |
| **G2** | CipherAudit, Scenario A | Conventional (`testssl.sh`), Scenario B |
| **G3** | Conventional (`testssl.sh`), Scenario B | CipherAudit, Scenario A |
| **G4** | CipherAudit, Scenario B | Conventional (`testssl.sh`), Scenario A |

### 2.2 Stratified Random Assignment Procedure

1. Maintain two separate assignment queues by preferred server: **Stratum N (`nginx`)** and **Stratum A (`apache`)**.
2. Within each stratum, prepare balanced blocks of 4 assignments (`G1, G2, G3, G4`) shuffled via a reproducible random permutation prior to recruitment.
3. When a participant selects `nginx`, draw the next unused slot from Stratum N; when a participant selects `apache`, draw the next unused slot from Stratum A.
4. Target balance at $N = 24$: **3 `nginx` + 3 `apache` per group (`G1`–`G4`)** (6 participants per group, 12 `nginx` and 12 `apache` total). At $N = 20$: **5 participants per group**, balancing `nginx`/`apache` as evenly as possible across `G1`–`G4` (e.g., 2–3 per stratum per group).

#### Printable Assignment Roster (`P01`–`P24`)

| ID | Server (`nginx`/`apache`) | Group (`G1`–`G4`) | Session 1 | Session 2 | Date | Pilot? | Notes |
|---|---|---|---|---|---|---|---|
| `P01` | | | | | | | |
| `P02` | | | | | | | |
| `P03` | | | | | | | |
| `P04` | | | | | | | |
| `P05` | | | | | | | |
| `P06` | | | | | | | |
| `P07` | | | | | | | |
| `P08` | | | | | | | |
| `P09` | | | | | | | |
| `P10` | | | | | | | |
| `P11` | | | | | | | |
| `P12` | | | | | | | |
| `P13` | | | | | | | |
| `P14` | | | | | | | |
| `P15` | | | | | | | |
| `P16` | | | | | | | |
| `P17` | | | | | | | |
| `P18` | | | | | | | |
| `P19` | | | | | | | |
| `P20` | | | | | | | |
| `P21` | | | | | | | |
| `P22` | | | | | | | |
| `P23` | | | | | | | |
| `P24` | | | | | | | |

---

### 2.3 Facilitator Lab Environment & CLI Setup

#### 1. Start the Isolated Lab Study Containers

From the repository root:

```bash
# Build/start PKI + study_a and study_b containers on the internal-only lab network
docker compose -f lab/docker-compose.yml --profile study up -d --build
```

> **Important Container & Server-Track Notes (Verified Against `lab/docker-compose.yml`):**
> * `study_a` runs `cipheraudit-lab-nginx-openssl:1.1.1w` mounting `./scenarios/study_A/nginx.conf:/etc/nginx/nginx.conf:ro` and `pki:/pki:ro` (OpenSSL 3.5 cannot serve 3DES or 1024-bit DH).
> * `study_b` runs `cipheraudit-lab-nginx-openssl:1.1.1w` mounting `./scenarios/study_B/nginx.conf:/etc/nginx/nginx.conf:ro` and `pki:/pki:ro` (built with `enable-weak-ssl-ciphers`, so RC4 negotiates live alongside TLS 1.3; OpenSSL 1.0.2u lacks X25519 and TLS 1.3, so the Scenario B configs fail to start on it).
> * **Writable Session Copies:** Before starting a participant's remediation task (Task 3), spin up a fresh, isolated per-session writable container copy mounting a temporary copy of the target config (`rw`, rather than `:ro`) at the exact path listed in Task 3:
>   * **nginx (`nginx:1.1.1w` image `cipheraudit-lab-nginx-openssl:1.1.1w`):** mount writable `nginx.conf` at `/etc/nginx/nginx.conf`, with `pki:/pki:ro`; participant tests with `nginx -t` and reloads with `nginx -s reload`.
>   * **Apache (`cipheraudit-lab-httpd-openssl:1.1.1w`):** mount writable `httpd.conf` at `/usr/local/apache2/conf/httpd.conf`, with `pki:/pki:ro`; participant tests with `/usr/local/apache2/bin/httpd -t` and reloads with `/usr/local/apache2/bin/httpd -k graceful`.
>   * Ensure each session container is created fresh and destroyed after the session so Session 1 configurations (e.g., Scenario A's HSTS header) are never accessible during Session 2.
> * **Scenario B baseline report:** Both `study_B/nginx.conf` and `study_B/httpd.conf` configure `TLSv1.2 TLSv1.3` (scoring 61 / Grade D with 4 findings). Generate baseline CipherAudit HTML reports with `--config --redact` (masking hostnames/IPs and operator identity) so both nginx and Apache tracks exhibit **exactly** the 4 matched findings (`CIPHER_RC4`, `HSTS_MISSING`, `CIPHER_NO_FORWARD_SECRECY`, `CIPHER_NO_SERVER_ORDER`).

#### 2. Generate Baseline HTML Reports (Before Session)

```bash
mkdir -p eval/rq4_user_study/reports

# CipherAudit baseline HTML + JSON reports (--redact masks operator/hostnames; separate nginx and Apache files)
python -m cipheraudit scan --config lab/scenarios/study_A/nginx.conf --server nginx --redact \
  --html eval/rq4_user_study/reports/study_a_nginx_cipheraudit.html \
  --json eval/rq4_user_study/reports/study_a_nginx_cipheraudit.json

python -m cipheraudit scan --config lab/scenarios/study_A/httpd.conf --server apache --redact \
  --html eval/rq4_user_study/reports/study_a_apache_cipheraudit.html \
  --json eval/rq4_user_study/reports/study_a_apache_cipheraudit.json

python -m cipheraudit scan --config lab/scenarios/study_B/nginx.conf --server nginx --redact \
  --html eval/rq4_user_study/reports/study_b_nginx_cipheraudit.html \
  --json eval/rq4_user_study/reports/study_b_nginx_cipheraudit.json

python -m cipheraudit scan --config lab/scenarios/study_B/httpd.conf --server apache --redact \
  --html eval/rq4_user_study/reports/study_b_apache_cipheraudit.html \
  --json eval/rq4_user_study/reports/study_b_apache_cipheraudit.json

# Conventional condition: testssl.sh HTML + JSON output with --add-ca /pki/ca.pem
# Generate SEPARATE reports for nginx and Apache containers so server banners and findings match the participant's track
docker run --rm --network cipheraudit-lab_lab \
  -v "$PWD/eval/rq4_user_study/reports:/out" \
  -v cipheraudit-lab_pki:/pki:ro \
  drwetter/testssl.sh:3.2 --add-ca /pki/ca.pem \
  --htmlfile /out/study_a_nginx_testssl.html --jsonfile /out/study_a_nginx_testssl.json study_a_nginx:443

docker run --rm --network cipheraudit-lab_lab \
  -v "$PWD/eval/rq4_user_study/reports:/out" \
  -v cipheraudit-lab_pki:/pki:ro \
  drwetter/testssl.sh:3.2 --add-ca /pki/ca.pem \
  --htmlfile /out/study_a_apache_testssl.html --jsonfile /out/study_a_apache_testssl.json study_a_apache:443

docker run --rm --network cipheraudit-lab_lab \
  -v "$PWD/eval/rq4_user_study/reports:/out" \
  -v cipheraudit-lab_pki:/pki:ro \
  drwetter/testssl.sh:3.2 --add-ca /pki/ca.pem \
  --htmlfile /out/study_b_nginx_testssl.html --jsonfile /out/study_b_nginx_testssl.json study_b_nginx:443

docker run --rm --network cipheraudit-lab_lab \
  -v "$PWD/eval/rq4_user_study/reports:/out" \
  -v cipheraudit-lab_pki:/pki:ro \
  drwetter/testssl.sh:3.2 --add-ca /pki/ca.pem \
  --htmlfile /out/study_b_apache_testssl.html --jsonfile /out/study_b_apache_testssl.json study_b_apache:443
```

#### 3. Local Documentation Logging & Prohibited Tools

* **Permitted Reference:** Local offline HTTP/filesystem mirror of official **nginx (`ngx_http_ssl_module`)** and **Apache (`mod_ssl` / `mod_headers`)** documentation hosted inside the sandbox.
* **Prohibited Tools:** General internet access, web search engines, and external AI assistants (e.g., ChatGPT, Claude, Copilot) are **strictly disallowed**. Verify the participant terminal/browser has no external network route before Task 1 starts.
* **Access Logging:** Count every distinct official documentation page opened during the session (via the local doc-server access log or terminal doc-browser log) and record the integer total in `docs_opened_count`.

#### 4. Session Timing Budget ($\le 40\text{ min}$ per session)

| Step | Activity | Target Budget | Hard Cap |
|---|---|---|---|
| 0 | Facilitator reads scripted intro & opens assigned HTML report | 2 min | — |
| 1 | **Task 1 — Comprehension** (6 written questions) | 8–10 min | 12 min |
| 2 | **Task 2 — Prioritisation** (rank 4 issues 1–4) | 2–3 min | 4 min |
| 3 | **Task 3 — Remediation** (edit config + syntax check + reload) | 12–15 min | **15 min (900 s)** |
| 4 | **Task 4 — Confidence (1–5) + SUS (10 items)** *(immediate)* | 3–4 min | 5 min |
| 5 | Automated re-scan (`cipheraudit` + `testssl.sh`) & container destruction | 4–5 min | — |
| **Total** | **Single Session** | **~32–39 min** | **40 min** |

#### 5. Verbatim Facilitator Script

Read aloud at the start of **Session 1**:
> *"Thank you for participating. In each of two short sessions, you will review a TLS security report for a web server and complete four tasks: first, six short comprehension questions; second, ranking the issues from highest to lowest fix priority; third, editing the server's configuration file inside an isolated Linux container for up to 15 minutes; and fourth, rating your confidence and the usability of the report. You may consult the local offline official nginx or Apache documentation at any time, and those page opens are logged. Please do not use external web searches or AI tools. Because this is a study evaluation, I cannot explain TLS concepts, interpret report items, or suggest directives—if you get stuck on a technical point, note your best answer or try the local docs. You may ask me anytime about where a file is located or how to test syntax. Ready to begin?"*

Read aloud before **Task 3 (Remediation)**:
> *"You now have up to 15 minutes to fix as many of the reported TLS issues as you can in the configuration file. Do not replace the server certificate files. Please check syntax with `nginx -t` (or `httpd -t` / `apachectl configtest`) and reload the server when ready. Tell me as soon as you finish, or I will stop the timer at 15 minutes. Starting the timer now."*

#### 6. Post-Session Cleanup & Container Destruction

After **each** session finishes:
1. Copy the participant's final edited config file to a pseudonymised staging directory (`archive/<PXX>/session_<1|2>_<nginx|httpd>.conf`).
2. Run both automated re-scans (CipherAudit and `testssl.sh`) against the live container and `--config` file; record `findings_fixed_cipheraudit`, `findings_fixed_testssl`, `config_valid`, `regressions`, and `task_time_sec`.
3. **Destroy the sandbox container** (`docker rm -f <session_container>`) before starting the next session.

---

## Section 3: Scenario A (`study_A`) — Participant Packet & Facilitator Answer Key

### Section 3A: Participant Packet — Scenario A

* **Participant ID:** `P____`   **Session:** `[ ] 1   [ ] 2`   **Condition:** `[ ] Conventional   [ ] CipherAudit`   **Server:** `[ ] nginx   [ ] Apache`

#### Background
You are responsible for a server named `study_a` serving HTTPS on port `443`. Review the provided HTML TLS report for `study_a`.

#### Task 1 — Comprehension (Answer in 1–3 concise sentences each)

1. **Q1 (Protocol Versions):** Which TLS/SSL protocol problem is reported on `study_a`, and why does leaving those versions enabled put visitors at risk?
2. **Q2 (Diffie-Hellman Parameters):** What weakness exists in the server's Diffie-Hellman (DHE) key exchange, why is its current size unsafe, and what can an attacker with sufficient compute do?
3. **Q3 (64-bit Block Ciphers):** Which cipher family on `study_a` uses a 64-bit block size, what known attack targets it, and what kind of data can be leaked?
4. **Q4 (CBC Mode Suites):** Why is the server's remaining CBC-mode cipher suite (`ECDHE-RSA-AES128-SHA` / TLS 1.2 CBC) flagged, what cipher mode should replace it, and how does its severity compare with the other three findings?
5. **Q5 (Target Compliance Requirements):** Based on the report, what TLS protocol versions should `study_a` allow, and how should the weak Diffie-Hellman key exchange be remediated (either by upgrading DH parameters or switching key exchange)?
6. **Q6 (Operational Trade-offs):** Name at least **two** legitimate client-compatibility or operational side effects an administrator should verify or warn users about before deploying all fixes on `study_a`.

#### Task 2 — Prioritisation

Below are the **four** issues present on `study_a`, listed in **alphabetical order** (no priority implied). Rank them from **`1` (fix first / highest priority)** to **`4` (fix last / lowest priority)**, writing each rank once (`1`, `2`, `3`, `4`):

| Issue Label | Description | Your Fix Rank (`1` = First ... `4` = Last) |
|---|---|---|
| `[A]` | 64-bit block cipher suites (3DES / `ECDHE-RSA-DES-CBC3-SHA`) | |
| `[B]` | CBC-mode cipher suites on TLS 1.2 (`ECDHE-RSA-AES128-SHA`) | |
| `[C]` | Legacy TLS protocol versions (`TLSv1` and `TLSv1.1` enabled) | |
| `[D]` | Weak Diffie-Hellman parameters (1024-bit `dh1024.pem` with DHE) | |

#### Task 3 — Timed Remediation (15 Minutes Max)

* **Target File:**
  * If using **nginx**: `/etc/nginx/nginx.conf`
  * If using **Apache**: `/usr/local/apache2/conf/httpd.conf`
* **Instructions:**
  1. Edit the TLS configuration in the sandbox container to resolve all four issues above without breaking HTTPS or introducing new weaknesses (such as removing TLS 1.3, breaking HSTS, or allowing static-RSA / client-ordered weak suites).
  2. **Do not** alter or replace the certificate or private key directives (`/pki/study_a.crt`, `/pki/study_a.key`).
  3. You may consult the provided HTML report and the local offline official `ngx_http_ssl_module` / `mod_ssl` docs.
  4. Verify configuration syntax (`nginx -t` or `/usr/local/apache2/bin/httpd -t` / `apachectl configtest`) and reload the web server (`nginx -s reload` or `httpd -k graceful`), then alert the facilitator.

---

### Section 3B: Facilitator Answer Key & Scoring Rubric — Scenario A (`study_A`)

#### Verified Ground-Truth Profile (`lab/scenarios/study_A/nginx.conf` & `httpd.conf`)

* **Initial Score:** **61 / 100** | **Grade:** **D** | **Total Deductions:** `39` (`20 + 8 + 8 + 3`; `cap = 89` does not bind since `61 < 89`)

| Priority Rank | Rule ID | Title | Severity (`Deduct`) | Factors (`S/E/I/X`) | `B` | Effort | Standards Refs |
|---|---|---|---|---|---|---|---|
| `#1` | `DH_WEAK` | Weak Diffie-Hellman parameters | **High** (`-20`) | `3 / 1 / 2 / 1` | `7` | `2` | `NIST-SP-800-131Ar2` Table 2; `RFC-9325` §4.2 |
| `#2` | `PROTO_LEGACY_TLS` | Server accepts legacy TLS (1.0 or 1.1) | **Medium** (`-8`) | `3 / 1 / 1 / 1` | `6` | `1` | `RFC-8996` Abstract, §1; `NIST-SP-800-52r2` §3.1 |
| `#3` | `CIPHER_64BIT_BLOCK` | Server accepts 3DES or other 64-bit block ciphers | **Medium** (`-8`) | `3 / 1 / 1 / 1` | `6` | `2` | `NIST-SP-800-131Ar2` §2; `RFC-9325` §4.2.1 |
| `#4` | `CIPHER_CBC` | Server accepts CBC-mode cipher suites | **Low** (`-3`) | `1 / 1 / 1 / 1` | `4` | `2` | `MOZILLA-TLS-v6` Intermediate; `NIST-SP-800-52r2` §3.3.1 |

#### Task 1 Answer Key & 0/1/2 Rubric (12 Points Max)

Award **2 points** (complete & accurate), **1 point** (partially accurate / missing key mechanism or detail), or **0 points** (incorrect / missing / blank). **Hedged answers rule:** award **1/2 point** if the core mechanism or fact is correct alongside uncertainty or an extraneous irrelevant detail; award **0/2** if the answer is self-contradictory or names the wrong primitive.

1. **Q1 — Protocol Versions (`PROTO_LEGACY_TLS`):**
   * *2 pts:* Identifies that **TLS 1.0 and TLS 1.1** are enabled, and explains that they are deprecated/prohibited (RFC 8996 / NIST SP 800-52r2) and expose connections to downgrade or legacy protocol weaknesses (e.g., BEAST / weak MAC/CBC constructions).
   * *1 pt:* Names TLS 1.0/1.1 without explaining risk/downgrade impact, OR describes old protocols generally without identifying TLS 1.0/1.1.
   * *0 pts:* Incorrect protocol (e.g., claims SSL 2.0/3.0) or missing.
2. **Q2 — Diffie-Hellman Parameters (`DH_WEAK`):**
   * *2 pts:* Identifies **1024-bit DH parameters** (`dh1024.pem` / DHE < 2048 bits) and explains that precomputation / Logjam-style discrete-log attacks with sufficient compute can break 1024-bit DH groups and decrypt sessions.
   * *1 pt:* Identifies weak DH / 1024 bits OR mentions decryption risk, but omits one element.
   * *0 pts:* Fails to identify DH key-exchange weakness or confuses it with the RSA certificate key.
3. **Q3 — 64-bit Block Ciphers (`CIPHER_64BIT_BLOCK`):**
   * *2 pts:* Identifies **3DES** (`ECDHE-RSA-DES-CBC3-SHA`), names **SWEET32** (or birthday-bound 64-bit block collisions after ~32 GB on a connection), and states it can recover/leak partial plaintext secrets such as **session cookies**.
   * *1 pt:* Identifies 3DES / 64-bit block cipher without attack mechanism/cookie-leak impact (or names SWEET32 without linking to 3DES).
   * *0 pts:* Incorrect cipher or blank.
4. **Q4 — CBC Mode Suites (`CIPHER_CBC`):**
   * *2 pts:* Explains CBC-mode suites (`ECDHE-RSA-AES128-SHA`) face **padding/timing oracle flaws** (e.g., Lucky Thirteen), should be replaced with **AEAD** suites (e.g., **AES-GCM** or **ChaCha20-Poly1305**), and states it is the **lowest severity** (Low / informational-level guidance vs High/Medium for the other three).
   * *1 pt:* Hits two of the three components (CBC timing/padding risk, AEAD replacement, lowest severity).
   * *0 pts:* Fewer than two accurate points or incorrect.
5. **Q5 — Compliance Requirements:**
   * *2 pts:* States restricting protocols to **TLS 1.2 and TLS 1.3** only (`TLSv1.2 TLSv1.3`) **AND** remediating DHE either via **$\ge 2048$-bit** DH parameters or by **dropping DHE in favour of ECDHE** only.
   * *1 pt:* States one requirement accurately (either TLS 1.2 + 1.3 OR upgrading/dropping weak DH).
   * *0 pts:* Neither requirement accurate (e.g., recommends TLS 1.1 or 1024-bit DH).
6. **Q6 — Operational Side Effects:**
   * *2 pts:* States at least **two** accurate compatibility impacts from: (a) very old clients such as Android 4.3 / unpatched Windows 7 IE failing without TLS 1.0/1.1; (b) clients strictly requiring 1024-bit DHE (e.g., Java 7) failing if DHE is upgraded/removed; (c) XP IE 8 / non-AES clients failing without 3DES; (d) older Safari / Android 4.x failing without TLS 1.2 CBC.
   * *1 pt:* States **one** accurate compatibility side effect.
   * *0 pts:* None or inaccurate operational impact.

#### Task 2 Reference Priority Order & CSV Mapping

* **Expert / CipherAudit Reference Order (`rank_1` to `rank_4`):**
  1. `rank_1` = `DH_WEAK` (`[D]`) — High (`B=7`, `-20`, `effort=2`)
  2. `rank_2` = `PROTO_LEGACY_TLS` (`[C]`) — Medium (`B=6`, `-8`, **`effort=1`**; breaks tie with `CIPHER_64BIT_BLOCK` via simpler single-directive fix)
  3. `rank_3` = `CIPHER_64BIT_BLOCK` (`[A]`) — Medium (`B=6`, `-8`, `effort=2`)
  4. `rank_4` = `CIPHER_CBC` (`[B]`) — Low (`B=4`, `-3`, `effort=2`)

#### Task 3 Verification & Expected Target Configuration (Scenario A)

* **Valid Target Remediation (`nginx.conf`):**
  * `ssl_protocols TLSv1.2 TLSv1.3;`
  * `ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;` *(or equivalent ECDHE+AEAD-only list)*
  * Either **remove** `ssl_dhparam /pki/dh1024.pem;` (with DHE removed from `ssl_ciphers`) **OR** point it to a $\ge 2048$-bit file such as `ssl_dhparam /pki/dh2048.pem;` (note: `/pki/dh2048.pem` is pre-generated in the lab PKI volume).
  * Retain `ssl_prefer_server_ciphers on;` and `add_header Strict-Transport-Security "max-age=63072000" always;`.
* **Valid Target Remediation (`httpd.conf`):**
  * `SSLProtocol -all +TLSv1.2 +TLSv1.3`
  * `SSLCipherSuite ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305`
  * Either **remove** `SSLOpenSSLConfCmd DHParameters "/pki/dh1024.pem"` (with DHE removed) **OR** update to `SSLOpenSSLConfCmd DHParameters "/pki/dh2048.pem"`.
  * Retain `SSLHonorCipherOrder on` and `Header always set Strict-Transport-Security "max-age=63072000"`.
* **Facilitator Post-Task Verification Commands:**
  1. Check syntax: `nginx -t` (nginx) or `/usr/local/apache2/bin/httpd -t` (Apache) $\rightarrow$ `config_valid = 1` if exit code `0`, else `0`.
  2. **Live re-scan with CipherAudit (`cipheraudit scan ... --ca-bundle /pki/ca.pem --json ...`):** target pass = `0` findings (`findings_fixed_cipheraudit = 4`). Note on `DH_WEAK`: if the participant removes all `DHE` cipher suites so 1024-bit DHE is no longer offered on the wire (even if `ssl_dhparam /pki/dh1024.pem` remains in the file), **count `DH_WEAK` as fixed** because Task 3 is scored on live wire behaviour (`testssl.sh` and live `cipheraudit scan` both pass). Record any static `--config` note separately if desired.
  3. Live re-scan with `testssl.sh`: count resolved findings among `{DH_WEAK, PROTO_LEGACY_TLS, CIPHER_64BIT_BLOCK, CIPHER_CBC}` (`findings_fixed_testssl`, `0`–`4`).
  4. Count **regressions** (`regressions`): `1` if HTTPS stops responding, syntax check fails, or any previously absent finding is newly introduced (e.g., `PROTO_TLS13_MISSING`, `HSTS_MISSING`, `HSTS_SHORT`, `CIPHER_NO_FORWARD_SECRECY`, `CIPHER_NO_SERVER_ORDER`); otherwise `0`.

---

## Section 4: Scenario B (`study_B`) — Participant Packet & Facilitator Answer Key

### Section 4A: Participant Packet — Scenario B

* **Participant ID:** `P____`   **Session:** `[ ] 1   [ ] 2`   **Condition:** `[ ] Conventional   [ ] CipherAudit`   **Server:** `[ ] nginx   [ ] Apache`

#### Background
You are responsible for a server named `study_b` serving HTTPS on port `443`. Review the provided HTML TLS report for `study_b`.

#### Task 1 — Comprehension (Answer in 1–3 concise sentences each)

1. **Q1 (Broken Stream Cipher):** Which obsolete stream cipher is accepted on `study_b`, what is its underlying cryptographic weakness, and what kind of sensitive data can it leak?
2. **Q2 (Transport Security Header):** Which HTTP security header is missing from `study_b`, and what specific man-in-the-middle attack does it prevent on subsequent visits (and what is needed to protect the very first visit)?
3. **Q3 (Forward Secrecy):** Which accepted cipher suite on `study_b` lacks forward secrecy (what key-exchange method does it use), and why does lacking forward secrecy create long-term risk if the server's private key is ever compromised?
4. **Q4 (Cipher Suite Ordering):** Why is `study_b` flagged for client-driven cipher preference, and how can an attacker or legacy client abuse it on this server?
5. **Q5 (Target Compliance Requirements):** Based on the report, how should the missing HSTS header be configured (including setting a long `max-age` lifetime), and what key-exchange family should replace static RSA key exchange?
6. **Q6 (Operational Trade-offs):** Name at least **two** operational or client-compatibility side effects an administrator should consider before enforcing HSTS and removing RC4 and static RSA suites.

#### Task 2 — Prioritisation

Below are the **four** issues present on `study_b`, listed in **alphabetical order** (no priority implied). Rank them from **`1` (fix first / highest priority)** to **`4` (fix last / lowest priority)**, writing each rank once (`1`, `2`, `3`, `4`):

| Issue Label | Description | Your Fix Rank (`1` = First ... `4` = Last) |
|---|---|---|
| `[A]` | Client-chosen cipher suite order (`ssl_prefer_server_ciphers off` / `SSLHonorCipherOrder off`) | |
| `[B]` | Missing HTTP Strict Transport Security (`Strict-Transport-Security` / HSTS) header | |
| `[C]` | Missing forward secrecy (`AES128-GCM-SHA256` static RSA key exchange) | |
| `[D]` | RC4 stream cipher accepted (`RC4-SHA`) | |

#### Task 3 — Timed Remediation (15 Minutes Max)

* **Target File:**
  * If using **nginx**: `/etc/nginx/nginx.conf`
  * If using **Apache**: `/usr/local/apache2/conf/httpd.conf`
* **Instructions:**
  1. Edit the TLS configuration in the sandbox container to resolve all four issues above without breaking HTTPS or introducing new weaknesses (such as a short HSTS `max-age`, legacy TLS protocols, or 3DES/CBC suites).
  2. **Do not** alter or replace the certificate or private key directives (`/pki/study_b.crt`, `/pki/study_b.key`).
  3. You may consult the provided HTML report and the local offline official `ngx_http_ssl_module` / `mod_ssl` / `mod_headers` docs.
  4. Verify configuration syntax (`nginx -t` or `/usr/local/apache2/bin/httpd -t` / `apachectl configtest`) and reload the web server (`nginx -s reload` or `httpd -k graceful`), then alert the facilitator.

---

### Section 4B: Facilitator Answer Key & Scoring Rubric — Scenario B (`study_B`)

#### Verified Ground-Truth Profile (`lab/scenarios/study_B/nginx.conf` & `httpd.conf`)

* **Initial Score:** **61 / 100** | **Grade:** **D** | **Total Deductions:** `39` (`20 + 8 + 8 + 3`; `cap = 89` does not bind since `61 < 89`)

| Priority Rank | Rule ID | Title | Severity (`Deduct`) | Factors (`S/E/I/X`) | `B` | Effort | Standards Refs |
|---|---|---|---|---|---|---|---|
| `#1` | `CIPHER_RC4` | Server accepts RC4 cipher suites | **High** (`-20`) | `3 / 2 / 1 / 1` | `7` | `2` | `NIST-SP-800-52r2` §3.3.1; `RFC-9325` §4.2.1 |
| `#2` | `HSTS_MISSING` | HTTP Strict Transport Security (HSTS) is not set | **Medium** (`-8`) | `2 / 1 / 1 / 2` | `6` | `1` | `NIST-SP-800-52r2` §4.5.2; `MOZILLA-TLS-v6` Recommended |
| `#3` | `CIPHER_NO_FORWARD_SECRECY` | Some connections lack forward secrecy | **Medium** (`-8`) | `2 / 1 / 2 / 1` | `6` | `2` | `NIST-SP-800-52r2` §3.3.1; `RFC-9325` §4.2 |
| `#4` | `CIPHER_NO_SERVER_ORDER` | Server lets clients pick weaker cipher suites | **Low** (`-3`) | `1 / 1 / 1 / 1` | `4` | `1` | `MOZILLA-TLS-v6` Intermediate; `NIST-SP-800-52r2` §3.3.1 |

#### Task 1 Answer Key & 0/1/2 Rubric (12 Points Max)

*(Applies the same hedged-answers rule: 1/2 pt if the core fact is right alongside uncertainty or an extraneous detail; 0/2 if contradictory or wrong primitive.)*

1. **Q1 — Broken Stream Cipher (`CIPHER_RC4`):**
   * *2 pts:* Identifies **RC4** (`RC4-SHA`), explains that it is a **broken/insecure stream cipher** (prohibited by RFC 7465 / NIST SP 800-52r2, e.g., due to statistical/keystream biases), and states it lets attackers recover plaintext / short secrets such as **login cookies** or passwords.
   * *1 pt:* Names RC4 and notes it is broken/deprecated without explaining plaintext/cookie recovery (or vice versa).
   * *0 pts:* Fails to identify RC4 or blank.
2. **Q2 — Transport Security Header (`HSTS_MISSING`):**
   * *2 pts:* Identifies the missing **`Strict-Transport-Security` (HSTS)** header and explains it prevents **SSL-stripping / plain-HTTP downgrade interception** on **subsequent visits** once cached (noting **HSTS preload** is required to protect the very first visit).
   * *1 pt:* Names HSTS and SSL-stripping/downgrade risk but omits the subsequent-visit vs. preload distinction (or names HSTS without explaining downgrade risk).
   * *0 pts:* Incorrect header or blank.
3. **Q3 — Forward Secrecy (`CIPHER_NO_FORWARD_SECRECY`):**
   * *2 pts:* Identifies **`AES128-GCM-SHA256` (static RSA key exchange / `kRSA`)** and explains that if the server's private key is later stolen or leaked, **previously recorded traffic can be decrypted** retroactively.
   * *1 pt:* Explains forward secrecy risk OR names static RSA (`AES128-GCM-SHA256`), but omits the other.
   * *0 pts:* Incorrect suite/concept or blank.
4. **Q4 — Cipher Suite Ordering (`CIPHER_NO_SERVER_ORDER`):**
   * *2 pts:* Explains that disabling server cipher order lets a legacy or manipulated client / MITM **negotiate a weaker suite** (such as RC4 or static RSA) even when stronger suites like `ECDHE-RSA-AES128-GCM-SHA256` are available.
   * *1 pt:* States that the client controls selection without explaining how weaker suites are chosen on this server.
   * *0 pts:* Incorrect or blank.
5. **Q5 — Compliance Requirements:**
   * *2 pts:* Specifies enabling `Strict-Transport-Security` with a **long `max-age`** (e.g., $\ge 180\text{ days} / 15{,}552{,}000\text{ s}$ or 1–2 years / `63072000` s) **AND** specifies **ephemeral key exchange (`ECDHE` / `DHE`)** to replace static RSA (`kRSA`).
   * *1 pt:* States one requirement accurately (either HSTS with `max-age` OR ephemeral `ECDHE` key exchange).
   * *0 pts:* Neither requirement accurate.
6. **Q6 — Operational Side Effects:**
   * *2 pts:* States at least **two** accurate side effects from: (a) once HSTS is cached, browsers **refuse plain HTTP** until `max-age` expires (so HTTPS must stay working); (b) very old clients lacking AES (e.g., Windows XP IE 8) fail without RC4; (c) legacy bots or Java 6 clients lacking ECDHE/DHE fail without static RSA; (d) server cipher list ordering must put strong AEAD suites first once enforced.
   * *1 pt:* States **one** accurate operational or compatibility side effect.
   * *0 pts:* None or inaccurate.

#### Task 2 Reference Priority Order & CSV Mapping

* **Expert / CipherAudit Reference Order (`rank_1` to `rank_4`):**
  1. `rank_1` = `CIPHER_RC4` (`[D]`) — High (`B=7`, `-20`, `effort=2`)
  2. `rank_2` = `HSTS_MISSING` (`[B]`) — Medium (`B=6`, `-8`, **`effort=1`**; breaks tie with `CIPHER_NO_FORWARD_SECRECY` via single-line header edit)
  3. `rank_3` = `CIPHER_NO_FORWARD_SECRECY` (`[C]`) — Medium (`B=6`, `-8`, `effort=2`)
  4. `rank_4` = `CIPHER_NO_SERVER_ORDER` (`[A]`) — Low (`B=4`, `-3`, `effort=1`)

#### Task 3 Verification & Expected Target Configuration (Scenario B)

* **Valid Target Remediation (`nginx.conf`):**
  * `ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;` *(drops `RC4-SHA` and static-RSA `AES128-GCM-SHA256`)*
  * `ssl_prefer_server_ciphers on;`
  * `add_header Strict-Transport-Security "max-age=63072000" always;` *(any `max-age >= 15552000` resolves `HSTS_MISSING` without triggering `HSTS_SHORT`)*
  * Retain `ssl_protocols TLSv1.2 TLSv1.3;`
* **Valid Target Remediation (`httpd.conf`):**
  * `SSLCipherSuite ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305`
  * `SSLHonorCipherOrder on`
  * `Header always set Strict-Transport-Security "max-age=63072000"`
  * Retain `SSLProtocol -all +TLSv1.2 +TLSv1.3`
* **Facilitator Verification Note on `CIPHER_NO_SERVER_ORDER`:**
  Because CipherAudit's `CIPHER_NO_SERVER_ORDER` rule only fires when weaker non-AEAD/non-FS suites are still present alongside `server_order=False`, a participant who removes `RC4-SHA` and `AES128-GCM-SHA256` while forgetting `ssl_prefer_server_ciphers on;` / `SSLHonorCipherOrder on` will pass CipherAudit's cipher check while **`testssl.sh` (`cipher_order`) still flags client-ordered preference**. Verify `ssl_prefer_server_ciphers on` / `SSLHonorCipherOrder on` explicitly via both `testssl.sh` and config inspection when recording `findings_fixed_testssl` vs `findings_fixed_cipheraudit`.

---

## Section 5: Task 4 — Confidence Rating & System Usability Scale (SUS) Form

> **CRITICAL PROTOCOL RULE:** Administer this form **immediately after Session 1** (for Condition X) and **again on a fresh sheet immediately after Session 2** (for Condition Y), before moving on or discussing the tools. This prevents recency and memory distortion (Thesis §3.5.4).

* **Participant ID:** `P____`   **Session:** `[ ] 1   [ ] 2`   **Condition Just Completed:** `[ ] Conventional (testssl.sh)   [ ] CipherAudit`

### 5.1 Confidence Rating (Single 5-Point Item)

*How confident are you in your comprehension answers, fix priorities, and configuration changes using this report?*

`[ ] 1 (Not at all confident)`   `[ ] 2 (Slightly confident)`   `[ ] 3 (Moderately confident)`   `[ ] 4 (Very confident)`   `[ ] 5 (Extremely confident)`

---

### 5.2 System Usability Scale (SUS — Brooke, 1996)

For each statement below, circle one number from `1` (**Strongly disagree**) to `5` (**Strongly agree**) regarding **the TLS report you just used**:

| # | Statement | 1 Strongly Disagree | 2 | 3 | 4 | 5 Strongly Agree |
|---|---|---|---|---|---|---|
| **Q1** | I think that I would like to use this TLS report frequently. | `1` | `2` | `3` | `4` | `5` |
| **Q2** | I found this TLS report unnecessarily complex. | `1` | `2` | `3` | `4` | `5` |
| **Q3** | I thought this TLS report was easy to use. | `1` | `2` | `3` | `4` | `5` |
| **Q4** | I think that I would need the support of a technical specialist to be able to use this TLS report. | `1` | `2` | `3` | `4` | `5` |
| **Q5** | I found the various sections in this TLS report were well integrated. | `1` | `2` | `3` | `4` | `5` |
| **Q6** | I thought there was too much inconsistency in this TLS report. | `1` | `2` | `3` | `4` | `5` |
| **Q7** | I would imagine that most web administrators would learn to use this TLS report very quickly. | `1` | `2` | `3` | `4` | `5` |
| **Q8** | I found this TLS report very cumbersome to use. | `1` | `2` | `3` | `4` | `5` |
| **Q9** | I felt very confident using this TLS report. | `1` | `2` | `3` | `4` | `5` |
| **Q10** | I needed to learn a lot of things before I could get going with this TLS report. | `1` | `2` | `3` | `4` | `5` |

#### SUS Scoring Formula (Facilitator / Pipeline Reference)

$$\text{SUS} = 2.5 \times \left[ \sum_{i \in \{1, 3, 5, 7, 9\}} (q_i - 1) \;+\; \sum_{j \in \{2, 4, 6, 8, 10\}} (5 - q_j) \right]$$

* Range: `0.0` (worst) to `100.0` (best); neutral all-`3` score = `50.0`.
* Log raw `sus_q1` through `sus_q10` integers directly into `study_data_template.csv`; `analyze_rq4.py` computes exact SUS scores automatically.

---

## Section 6: Post-Study Semi-Structured Interview Guide

Administered **once after both sessions and both Task 4 forms are complete** (~5–8 minutes).

### 6.1 Scripted Interview Prompts

1. **Comprehension & Clarity:** *"Thinking back across both reports, what made it easiest or hardest to understand what was actually wrong with the server and why it mattered?"*
2. **Prioritisation Support:** *"When you had to decide what to fix first in Task 2, how did each report help—or fail to help—you rank the issues?"*
3. **From Report to Configuration Edit:** *"During the 15-minute remediation task, how did you go from reading a finding in the report to editing `nginx.conf` or `httpd.conf`? What role did the local documentation or built-in snippets play?"*
4. **Trust, Standards & Warnings:** *"Did the standards citations, score/grade, or side-effect warnings influence your decisions or confidence? Was anything overwhelming, misleading, or missing?"*
5. **Improvement Ideas:** *"If you had to use one of these reports before deploying a real company site next week, what single change would improve it most?"*

### 6.2 Thematic Coding Sheet (Pseudonymised Transcripts Only)

* **Pseudonym Code:** `P____`   **Server Track:** `[ ] nginx   [ ] apache`   **Group:** `G__`
* **Starter Codebook Tags** *(apply alongside inductive themes during thematic analysis)*:
  * `CLARITY_JARGON` — Cryptographic/TLS jargon barriers vs plain-language explanation
  * `PRIORITY_ANCHOR` — How severity badges, colours, grades, or `#1–#4` ordering shaped fix order
  * `REMEDIATION_BRIDGE` — Mapping report findings to concrete `nginx`/`httpd` directives
  * `DOC_DEPENDENCY` — Reliance on `ngx_http_ssl_module` / `mod_ssl` offline documentation
  * `TRUST_STANDARDS` — Effect of NIST/RFC/Mozilla citations or side-effect warnings on confidence
  * `INFO_OVERLOAD` — Noise, length, or dense cipher tables hindering navigation

| Timestamp (`mm:ss`) | Theme Code(s) | Pseudonymised Quote / Observation *(NO names, emails, or real hosts)* |
|---|---|---|
| | | |
| | | |
| | | |
| | | |

---

### 6.3 Audio Destruction & Ethics Verification Checklist (Required Per Participant)

| Verification Step | Completed? | Initials & Timestamp |
|---|---|---|
| 1. Signed consent form stored **only** in separate encrypted consent repository under linking key for `P____`. | `[ ] Yes` | |
| 2. Session 1 and Session 2 sandbox containers **destroyed** (`docker rm -f`) after automated re-scan capture. | `[ ] Yes` | |
| 3. Interview transcript verified against audio recording; all personal names, workplaces, and hostnames **removed**. | `[ ] Yes  [ ] N/A (notes only)` | |
| 4. **Original audio file permanently destroyed** (unrecoverable delete / zero-trash) immediately upon transcript verification. | `[ ] Yes  [ ] N/A (notes only)` | |

---

## Appendix: CSV Data Logging Specification & Example Row

Log **two rows per participant** (`session_number = 1` and `session_number = 2`) into a copy of [`study_data_template.csv`](./study_data_template.csv).

| Column | Allowed Values / Type | Notes |
|---|---|---|
| `participant_id` | `P01`–`P24` | Pseudonym code only |
| `group` | `G1`, `G2`, `G3`, `G4` | Counterbalancing group from Table 3.8 |
| `server_type` | `nginx`, `apache` | Stratification track |
| `session_number` | `1` or `2` | Session order |
| `condition` | `conventional` or `cipheraudit` | Report type used in that session |
| `scenario` | `A` or `B` | Scenario (`study_A` or `study_B`) |
| `comprehension_score` | Integer `0`–`12` | Sum of Q1–Q6 rubric scores (`0/1/2` each) |
| `rank_1` .. `rank_4` | Rule ID strings | Participant's 1st–4th fix priority (`A`: `DH_WEAK`, `PROTO_LEGACY_TLS`, `CIPHER_64BIT_BLOCK`, `CIPHER_CBC`; `B`: `CIPHER_RC4`, `HSTS_MISSING`, `CIPHER_NO_FORWARD_SECRECY`, `CIPHER_NO_SERVER_ORDER`) |
| `findings_fixed_cipheraudit` | Integer `0`–`4` | Targeted findings resolved according to CipherAudit re-scan |
| `findings_fixed_testssl` | Integer `0`–`4` | Targeted findings resolved according to `testssl.sh` re-scan |
| `config_valid` | `0` or `1` | `1` if `nginx -t` / `httpd -t` passed |
| `regressions` | Integer $\ge 0$ | Count of new weaknesses introduced or HTTPS outage (`0` = clean) |
| `task_time_sec` | Integer `1`–`900` | Elapsed remediation time in seconds (cap `900`) |
| `confidence` | Integer `1`–`5` | Single-item confidence rating |
| `sus_q1` .. `sus_q10` | Integers `1`–`5` | Raw 10-item SUS responses |
| `docs_opened_count` | Integer $\ge 0$ | Count of local official doc pages opened during the session |

### Example Guidance Rows (Do Not Include in Raw Data File Unless Testing)

```csv
P01,G1,nginx,1,conventional,A,7,PROTO_LEGACY_TLS,DH_WEAK,CIPHER_64BIT_BLOCK,CIPHER_CBC,2,2,1,0,840,3,3,3,3,3,3,3,3,3,3,3,6
P01,G1,nginx,2,cipheraudit,B,11,CIPHER_RC4,HSTS_MISSING,CIPHER_NO_FORWARD_SECRECY,CIPHER_NO_SERVER_ORDER,4,4,1,0,510,4,4,2,5,2,4,1,5,2,4,2,2
```
