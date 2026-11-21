

# **ACADEMIC CITY UNIVERSITY**

**CIPHERAUDIT: STANDARDS-MAPPED ASSESSMENT, PRIORITISATION AND VERIFIED REMEDIATION OF TLS SERVER CONFIGURATIONS**

**Shaun Nana Adams**
**David Owusu Appiah**
**Emmanuel**

**A PROJECT SUBMITTED TO THE FACULTY OF COMPUTATIONAL SCIENCES AND INFORMATICS, ACADEMIC CITY UNIVERSITY, IN PARTIAL FULFILMENT OF THE REQUIREMENT FOR THE AWARD OF THE DEGREE OF BACHELOR OF SCIENCE IN COMPUTER SCIENCE**

**2026**

## **DECLARATION**

This is to declare that the research work documented in this thesis has been carried out by the under-mentioned students under the supervision of the under-mentioned supervisor. The students and supervisor certify that the work documented in this thesis is the output of research conducted by the students as part of final year project work in partial fulfilment of the requirements for the Bachelor of Science (BSc) in Computer Science degree.

................................................... ....................................
Shaun Nana Adams (Student) (Date)

................................................... ....................................
David Owusu Appiah (Student) (Date)

................................................... ....................................
Emmanuel (Student) (Date)

................................................... ....................................
Dr. Muhammed Siraj (Supervisor) (Date)

## **ABSTRACT**

Many web servers accept TLS settings that current guidance prohibits, such as TLS 1.0, 3DES or static RSA key exchange, while still showing a valid browser padlock. Mature scanners detect these weaknesses reliably, but their output is written for specialists, their grades are not linked to named standards, and little empirical evidence shows whether presentation format changes how generalist administrators remediate what a scan finds. This project designs, builds and evaluates CipherAudit, a TLS configuration assessment tool for non-security technical users. CipherAudit collects evidence through SSLyze, maps each finding to an exact section of a pinned, versioned publication (including NIST SP 800-52 Rev. 2, NIST SP 800-131A Rev. 2, RFC 8996, RFC 9325, RFC 9846 and RFC 10024), ranks findings with a documented Configuration Severity Score heuristic kept separate from organisational risk, and provides nginx and Apache remediation snippets with a targeted re-verification step. Post-quantum readiness is reported strictly as an assessment of hybrid key exchange support. The evaluation has two strands. First, a controlled test environment of twenty known server configurations forms a frozen ground-truth benchmark for measuring detection accuracy, agreement between CipherAudit and an independent expert panel on standards mappings, severity classes, priority order and overall scenario grades, and remediation correctness cross-checked independently with testssl.sh. Second, an exploratory counterbalanced within-subjects study compares CipherAudit reports with testssl.sh output among non-security administrators, developers and junior DevOps staff, measuring comprehension, prioritisation, remediation success, task time, confidence and perceived usability.

CipherAudit was implemented in Python 3.13 across a six-layer architecture with rule pack `1.0.0` (29 rules mapped to 12 pinned publications, plain-language readability verified between Flesch-Kincaid grades 3.67 and 8.73), and all automated security safeguards (T1 to T7) passed unit verification (`183` unit tests passing, comprising `173` core/safeguard/benchmark tests and `10` RQ2/RQ4 analysis-pipeline tests). Against the frozen 21-container isolated Docker lab spanning the 20 scenario families (`S01` to `S20`, with `S15` split into `S15a` and `S15b`), CipherAudit achieved 21/21 exact scenario matches (`76` live lab tests passing), micro-averaged precision of 1.000 (95% Wilson CI [0.8957, 1.0000]), recall of 1.000 (95% Wilson CI [0.8957, 1.0000]), F1 of 1.000 (`TP = 33`, `FP = 0`, `FN = 0`, `TN = 576`, `0` inconclusive results), and zero protocol or cipher mismatches against `testssl.sh` 3.2 on the four cross-checked scenarios (`s01`, `s02`, `s05`, `s20`). Offline remediation achieved 1.000 config validity, 1.000 snippet fix rate (`24/24` targeted findings across 11 snippet-fixable scenarios), 0.000 regressions, 1.000 `cipheraudit verify` agreement, 11/11 passing live `nginx -t` and `httpd -t` container syntax checks, and 14/14 static configuration-file parity. Across 20 single-factor weight perturbations (`0.50` to `1.50`), scenario rank stability remained high (minimum Kendall's $\tau_b = 0.7789$, with `16/20` settings unchanged at $\tau_b = 1.0000$). The blinded RQ2 expert-panel protocol and the RQ4 counterbalanced user-study environment (`study_A` and `study_B` matched at score 61, Grade D) are implemented and verified ready, while empirical expert ratings and human participant data collection remain pending ethics approval and execution.

**Keywords:** TLS, configuration assessment, usable security, standards compliance, severity scoring, post-quantum readiness, nginx, Apache

## **ACKNOWLEDGEMENT**

_[To be written by the authors.]_

## **DEDICATION**

_[To be written by the authors.]_

## **TABLE OF CONTENTS**

|**Contents**|**Section / Front Matter**|
|---|---|
|**DECLARATION**|Front Matter|
|**ABSTRACT**|Front Matter|
|**ACKNOWLEDGEMENT**|Front Matter|
|**DEDICATION**|Front Matter|
|**LIST OF FIGURES**|Front Matter|
|**LIST OF TABLES**|Front Matter|
|**LIST OF ABBREVIATIONS**|Front Matter|
|**CHAPTER 1 INTRODUCTION**|**1**|
|1.1. Background of the Study|1.1|
|1.2. Problem Statement|1.2|
|1.3. General Objective|1.3|
|1.3.1. Specific Objectives|1.3.1|
|1.4. Research Questions|1.4|
|1.5. Scope of the Study|1.5|
|1.6. Layout of the Thesis|1.6|
|**CHAPTER 2 LITERATURE REVIEW**|**2**|
|2.1. Overview of Project|2.1|
|2.2. Related Works|2.2|
|2.2.1. TLS Assessment Tools|2.2.1|
|2.2.2. Cryptographic Weaknesses and Historical Attacks|2.2.2|
|2.2.3. Standards, Guidance and Scoring Approaches|2.2.3|
|2.2.4. Post-Quantum Cryptography and Transition Readiness|2.2.4|
|2.2.5. Usability of TLS Deployment and Security Tools|2.2.5|
|2.2.6. Limitations of Existing Approaches and the Research Gap|2.2.6|
|2.3. Review of Proposed System|2.3|
|2.4. Technical Components Review|2.4|
|2.4.1. Python 3.13 and the SSLyze Engine|2.4.1|
|2.4.2. TLS Handshake and Extension Mechanics|2.4.2|
|2.4.3. X.509 Certificate Parsing and Validation|2.4.3|
|2.4.4. nginx and Apache TLS Configuration|2.4.4|
|2.4.5. Rules Engine, Scoring and Reporting|2.4.5|
|**CHAPTER 3 METHODOLOGY**|**3**|
|3.1. Research Design|3.1|
|3.2. System Requirements|3.2|
|3.2.1. Hardware and Operating Environment|3.2.1|
|3.2.2. Functional Requirements|3.2.2|
|3.2.3. Non-Functional Requirements|3.2.3|
|3.3. System Architecture and Design|3.3|
|3.3.1. High-Level Architecture|3.3.1|
|3.3.2. Separation of Facts and Judgments|3.3.2|
|3.3.3. Threat Model and Safeguards for CipherAudit|3.3.3|
|3.4. Software System Implementation|3.4|
|3.4.1. Development Environment and Technology Stack|3.4.1|
|3.4.2. Evidence Collection Layer|3.4.2|
|3.4.3. Standards Registry and Rule Pack|3.4.3|
|3.4.4. Configuration Severity Score and Prioritisation Model|3.4.4|
|3.4.5. Explanations, Remediation and Configuration Analysis|3.4.5|
|3.4.6. Report Generation|3.4.6|
|3.4.7. Data Model Design|3.4.7|
|3.5. Evaluation Methodology|3.5|
|3.5.1. Controlled Test Environment and Detection Accuracy (RQ1)|3.5.1|
|3.5.2. Standards Mapping, Severity and Prioritisation (RQ2)|3.5.2|
|3.5.3. Remediation Correctness (RQ3)|3.5.3|
|3.5.4. User Study (RQ4)|3.5.4|
|3.5.5. Threats to Validity|3.5.5|
|3.6. System Integration and Process Workflow|3.6|
|3.6.1. Process Flow of an Assessment|3.6.1|
|3.6.2. Network Handling, Rate Limiting and Error Handling|3.6.2|
|**CHAPTER 4 RESULTS AND DISCUSSION**|**4**|
|4.1. System Implementation and Safeguard Verification (Objective 1)|4.1|
|4.2. Controlled Test Environment and Detection Accuracy (RQ1, Objective 2)|4.2|
|4.3. Standards Mapping, Severity Heuristic and Weight Sensitivity (RQ2, Objective 3)|4.3|
|4.4. Remediation Correctness and Configuration-File Analysis (RQ3, Objective 2)|4.4|
|4.5. Exploratory User Study Preparation and Analysis Framework (RQ4, Objective 4)|4.5|
|4.6. Discussion of Findings|4.6|
|**CHAPTER 5 SUMMARY, CONCLUSION AND RECOMMENDATIONS**|**5**|
|5.1. Summary of the Study|5.1|
|5.2. Conclusions|5.2|
|5.3. Limitations of the Study|5.3|
|5.4. Recommendations for Practice and Future Work|5.4|
|**REFERENCES**|**References**|

## **LIST OF FIGURES**

|**Figure**|**Section**|
|---|---|
|Figure 2.1: High-level concept of CipherAudit|2.3|
|Figure 2.2: Separation of facts from judgments in CipherAudit|2.3|
|Figure 3.1: Research design and evaluation strands|3.1|
|Figure 3.2: Layered architecture of CipherAudit|3.3.1|
|Figure 3.3: Data flows and trust boundaries used for the CipherAudit threat model|3.3.3|
|Figure 3.4: Data model of CipherAudit|3.4.7|
|Figure 3.5: Procedure for each user study session|3.5.4|
|Figure 3.6: Process flow of a CipherAudit assessment|3.6.1|

## **LIST OF TABLES**

|**Table**|**Section**|
|---|---|
|Table 1.1: Research questions, objectives and evaluation methods|1.4|
|Table 2.1: Capabilities of existing TLS assessment tools compared with CipherAudit|2.2.1|
|Table 2.2: Standards and guidance in CipherAudit's baseline (pinned versions)|2.2.3|
|Table 3.1: Functional requirements|3.2.2|
|Table 3.2: Non-functional requirements|3.2.3|
|Table 3.3: Threat model for CipherAudit|3.3.3|
|Table 3.4: Severity factors and their levels|3.4.4|
|Table 3.5: Severity classes, deductions and caps|3.4.4|
|Table 3.6: Worked examples of the severity model (rule pack 1.0.0)|3.4.4|
|Table 3.7: Test scenarios in the controlled environment|3.5.1|
|Table 3.8: Counterbalancing of conditions and scenarios|3.5.4|
|Table 4.1: Automated safeguard verification results (T1–T7)|4.1|
|Table 4.2: Per-scenario detection accuracy, Configuration Severity Score, grade and post-quantum readiness across the 21 controlled containers (S01–S20)|4.2|
|Table 4.3: Cross-check comparison between CipherAudit and testssl.sh 3.2|4.2|
|Table 4.4: Rule pack 1.0.0 standards mappings, factor ratings, severity classes, deductions, caps and readability levels (29 rules)|4.3|
|Table 4.5: Single-factor weight sensitivity analysis across the 21 controlled containers (weights 0.50 to 1.50 in steps of 0.25)|4.3|
|Table 4.6: Expert panel validation protocol and evaluation status (RQ2)|4.3|
|Table 4.7: Remediation correctness and verification agreement across snippet-fixable (11 containers) and certificate-replacement (6 containers) scenarios|4.4|
|Table 4.8: Primary user study outcome family (H1–H3) and Holm-Bonferroni evaluation framework|4.5|
|Table 4.9: Exploratory user study measures and analysis status|4.5|

## **LIST OF ABBREVIATIONS**

|**Abbreviation**|**Definition**|
|---|---|
|**ACL**|Access Control List|
|**AEAD**|Authenticated Encryption with Associated Data|
|**ALPN**|Application-Layer Protocol Negotiation|
|**CA**|Certificate Authority|
|**CBC**|Cipher Block Chaining|
|**CCS**|ChangeCipherSpec|
|**CI**|Confidence Interval / Continuous Integration|
|**CLI**|Command-Line Interface|
|**CRIME**|Compression Ratio Info-leak Made Easy|
|**CVE**|Common Vulnerabilities and Exposures|
|**CVSS**|Common Vulnerability Scoring System|
|**DACL**|Discretionary Access Control List|
|**DER**|Distinguished Encoding Rules|
|**DHE**|Ephemeral (finite-field) Diffie-Hellman|
|**DNS**|Domain Name System|
|**DROWN**|Decrypting RSA with Obsolete and Weakened eNcryption|
|**ECDHE**|Ephemeral Elliptic Curve Diffie-Hellman|
|**FIPS**|Federal Information Processing Standard|
|**FK**|Flesch-Kincaid|
|**HRR**|HelloRetryRequest|
|**HSTS**|HTTP Strict Transport Security|
|**IETF**|Internet Engineering Task Force|
|**IQR**|Interquartile Range|
|**ML-KEM**|Module-Lattice-Based Key-Encapsulation Mechanism|
|**NCSC-NL**|National Cyber Security Centre of the Netherlands|
|**NIST**|National Institute of Standards and Technology|
|**PEM**|Privacy-Enhanced Mail|
|**POSIX**|Portable Operating System Interface|
|**PQ**|Post-Quantum|
|**PQ/T**|Post-Quantum/Traditional (hybrid)|
|**RFC**|Request for Comments|
|**ROBOT**|Return of Bleichenbacher's Oracle Threat|
|**SAN**|Subject Alternative Name|
|**SCSV**|Signaling Cipher Suite Value|
|**SD**|Standard Deviation|
|**SHA**|Secure Hash Algorithm|
|**SME**|Small and Medium-sized Enterprise|
|**SNI**|Server Name Indication|
|**SSL**|Secure Sockets Layer|
|**SSRF**|Server-Side Request Forgery|
|**STRIDE**|Spoofing, Tampering, Repudiation, Information disclosure, Denial of service, Elevation of privilege|
|**SUS**|System Usability Scale|
|**SWEET32**|Sweet32: Birthday Attacks on 64-bit Block Ciphers in TLS and OpenVPN|
|**TLS**|Transport Layer Security|

# **CHAPTER 1** 

# **INTRODUCTION** 

## **1.1. Background of the Study**

Almost every web application now sends passwords, payment details, health records or student data across public networks, and Transport Layer Security (TLS) is the protocol that protects that traffic. When a browser shows a padlock beside an address, a TLS handshake has taken place underneath HTTP (Rescorla, 2026).

TLS has changed a great deal since Netscape released SSL 2.0 in 1995 and SSL 3.0 in 1996. The IETF standardised TLS 1.0 in 1999 (Dierks & Allen, 1999), TLS 1.1 in 2006 (Dierks & Rescorla, 2006), TLS 1.2 in 2008 (Dierks & Rescorla, 2008) and TLS 1.3 in 2018 (Rescorla, 2018). In July 2026 the IETF published RFC 9846, which replaces RFC 8446 as the TLS 1.3 specification and also obsoletes RFC 5246 (Rescorla, 2026). Each revision followed attacks on its predecessor. Primitives that were once considered safe, including DES, 3DES, RC4, MD5 and SHA-1, have been broken in practice or weakened enough that standards bodies now prohibit them (Stevens et al., 2017; Wang et al., 2005). RFC 8996 formally deprecated TLS 1.0 and TLS 1.1 in March 2021 (Moriarty & Farrell, 2021).

Guidance for operators has moved in the same direction. NIST Special Publication 800-52 Revision 2 requires government TLS servers to support TLS 1.2 with approved cipher suites and to support TLS 1.3 by 1 January 2024 (McKay & Cooper, 2019). The IETF's current best-practice document, RFC 9325 (BCP 195), recommends TLS 1.2 or later, ephemeral key exchange and authenticated encryption (Sheffer et al., 2022). Mozilla published Server Side TLS profiles that many administrators copied directly into their server configurations, and those guidelines moved to the community TLSRef project in May 2026 (Mozilla, 2025; TLSRef, 2026).

Servers do not update themselves to match this guidance. A web server set up years ago from a hosting control panel, an operating system package or an old tutorial often keeps the protocols and cipher suites it shipped with. The browser padlock does not reveal this. It confirms that the certificate validated and that some encrypted session was negotiated; it says nothing about whether the server would also accept TLS 1.0 or 3DES from a client that asked for them. Earlier work on browser security indicators found that users pay little attention to these cues even when they matter (Schechter et al., 2007).

The people who fix these problems are usually not security specialists. In small and medium-sized enterprises (SMEs), startups and university IT departments, the person editing the nginx or Apache configuration is often a generalist administrator or a developer who also runs deployment. Krombholz et al. (2017) watched 28 knowledgeable participants configure HTTPS on Apache and found that most ended up with weak configurations because the process was too complex, even for people with proficient knowledge in the field.

In Ghana, the Cyber Security Act, 2020 (Act 1038) established the Cyber Security Authority and placed obligations on operators of critical information infrastructure (Republic of Ghana, 2020). Many of the organisations this project has in mind, such as SMEs, private schools and small fintech operators, fall outside that category but still handle customer data under the Data Protection Act, 2012 (Act 843) (Republic of Ghana, 2012). They need a way to check their own TLS configuration against current guidance and to act on what they find.

Detection alone is not the hard part. Mature scanners already enumerate protocols, cipher suites and certificate problems accurately (Section 2.2.1). What remains open is whether their output leads the people who receive it to understand the problem, fix the right thing first, and confirm that the fix worked. This project builds CipherAudit to test that question.

## **1.2. Problem Statement**

Weak TLS configurations persist on live servers because they are invisible to ordinary users and hard for non-specialists to diagnose. The tools that detect them each solve part of the problem, and the parts do not join up.

1. **Weak settings stay hidden.** A server can present a valid certificate, show the padlock, and still accept TLS 1.0, 64-bit block ciphers or static RSA key exchange. Nothing in normal use tells the administrator.

2. **Existing tools cover separate pieces.** Qualys SSL Labs and testssl.sh produce letter grades based on the SSL Labs rating guide (Ristić, 2026; Wetter, 2026). SSLyze checks a server against Mozilla's configuration profiles and returns a pass or fail result suitable for CI pipelines (Diquet, 2026b). Internet.nl explains each subtest in plain language against the Dutch NCSC TLS guidelines (Internet.nl, 2026). The Mozilla SSL Configuration Generator (now maintained under TLSRef) writes correct nginx and Apache configurations, but it never looks at the user's server (Mozilla, 2025; TLSRef, 2026). No single tool reviewed in Chapter 2 takes the evidence from a scan, maps each weakness to a specific clause of a named, versioned standard, explains it, ranks it, gives a fix for the server software actually in use, and then checks that the fix worked.

3. **Grades are not explained or justified in standards terms.** A grade of B tells an administrator that something is wrong but not which requirement it breaks or which publication says so. When an auditor asks "against which version of which standard?", a grade does not answer.

4. **Technical severity is easily confused with organisational risk.** A scanner sees the configuration of one endpoint. It does not know what data the service handles, who uses it or what other controls exist. Reports that call their output a "risk score" invite readers to treat a configuration measure as a business risk assessment.

5. **There is little evidence about what helps non-specialists act.** Usability research on TLS has focused on the deployment process itself (Krombholz et al., 2017; Tiefenau et al., 2019), and research on security tool usability has focused on code analysis tools (Smith et al., 2020). We found no controlled study measuring whether a particular way of presenting TLS scan results improves non-security technical users' ability to understand, prioritise and remediate weaknesses.

The problem this project addresses is therefore twofold. There is no integrated, standards-mapped and explainable path from TLS scan evidence to a verified fix aimed at non-security technical users, and there is no evidence about whether such a path actually helps them.

## **1.3. General Objective**

The general objective is to design, implement and evaluate CipherAudit, a TLS configuration assessment tool that collects evidence through SSLyze, maps each finding to a pinned, versioned standard and section, ranks findings with a documented Configuration Severity Score heuristic kept separate from organisational risk, and provides nginx- and Apache-specific remediation with targeted re-verification under safeguards derived from a threat model of the tool itself. The evaluation tests technical correctness against a frozen ground-truth environment, agreement of the interpretation and grading layer with an independent expert panel, and whether CipherAudit reports help non-security technical users comprehend, prioritise and remediate weaknesses more effectively than conventional scanner output.

## **1.3.1. Specific Objectives**

1. To design and implement CipherAudit, a TLS configuration assessment tool that collects evidence through SSLyze, maps each finding to a pinned, versioned standard and section, ranks findings with a documented Configuration Severity Score heuristic kept separate from organisational risk, and provides nginx and Apache remediation with targeted re-verification, under safeguards derived from a threat model of the tool itself.

2. To evaluate the technical correctness of CipherAudit's detection and remediation against a controlled environment of known server configurations, using independently established ground truth and a frozen evaluation set (RQ1, RQ3).

3. To evaluate CipherAudit's interpretation layer by measuring how closely its standards mappings, severity classes, priority order and overall scenario grades agree with an independent expert panel, and how sensitive its rankings and grades are to the model's weights (RQ2).

4. To evaluate whether CipherAudit reports improve non-security technical users' comprehension, prioritisation and remediation of TLS weaknesses compared with conventional scanner output, in a counterbalanced within-subjects study (RQ4).

## **1.4. Research Questions**

The project answers four research questions. RQ1 to RQ3 concern the technical correctness of the tool; RQ4 concerns its effect on users.

- **RQ1 (Detection).** To what extent does CipherAudit correctly identify TLS configuration weaknesses on servers whose configuration is known in advance?

- **RQ2 (Interpretation).** How closely do CipherAudit's standards mappings, severity classes, priority rankings and overall scenario grades agree with an independent expert reference, and how sensitive are its outputs to the model's factor weights?

- **RQ3 (Remediation).** When the nginx and Apache remediation that CipherAudit generates is applied, does it remove the targeted weaknesses without breaking the server or introducing new findings?

- **RQ4 (Human-centred effect).** Compared with conventional scanner output, does a CipherAudit report improve non-security technical users' ability to (a) understand TLS configuration weaknesses, (b) prioritise them and (c) remediate them correctly, and how does it affect task time and confidence?

Because the user study is exploratory (Section 3.5.4), H1 to H3 state directional expectations evaluated with effect sizes, confidence intervals and Holm-Bonferroni correction across this three-test primary outcome family:

- **H1.** Participants answer more comprehension questions correctly with a CipherAudit report than with conventional output.

- **H2.** Participants' priority rankings agree more closely with the expert reference when using a CipherAudit report.

- **H3.** Participants fix more targeted findings on re-scan when using a CipherAudit report.

Table 1.1 links each objective one-to-one with its research questions and Chapter 3 evaluation methods.

**_Table 1.1: Research questions, objectives and evaluation methods_**

|**Objective**|**Research question(s)**|**Evidence collected**|**Method (Chapter 3)**|
|---|---|---|---|
|1. Design and implement CipherAudit|Supports all; safeguards checked by security tests|Automated security test results for T1–T6 safeguards|3.3, 3.4|
|2. Technical correctness|RQ1, RQ3|Per-check pass/fail, micro-averaged precision and recall (Wilson 95% CIs), fix rate, regression rate, independent testssl.sh re-scan|3.5.1, 3.5.3|
|3. Interpretation layer|RQ2|Mapping accuracy, class and grade weighted kappa, Kendall's tau-b rank correlation, weight sensitivity|3.5.2|
|4. Effect on users|RQ4|Comprehension score, rank agreement, findings fixed and re-scan pass rate (CipherAudit and testssl.sh), time, confidence, SUS|3.5.4|

## **1.5. Scope of the Study**

## **In scope.**

- TLS endpoints reachable over TCP, primarily HTTPS on port 443, with support for other ports.

- Protocol versions SSL 2.0 to TLS 1.3, accepted cipher suites, server cipher preference, forward secrecy, key exchange groups and finite-field Diffie-Hellman sizes, as reported by the scanning engine.

- Certificate chain properties: key type and size, signature algorithm, validity period, hostname match, chain completeness and trust against the Mozilla root store.

- HTTP Strict Transport Security (HSTS) and a small set of related response headers.

- Vulnerability indicators wired into the SSLyze adapter (Heartbleed, CCS injection, ROBOT, TLS compression, insecure renegotiation and missing `TLS_FALLBACK_SCSV`), together with indicators derived from the protocol and cipher inventory (SWEET32 and POODLE exposure). Live RQ1 benchmark claims are scoped strictly to the checks instantiated in the controlled test containers in Table 3.7; checks without a positive scenario in Table 3.7 (SSL 2.0 / DROWN, ROBOT, CCS injection, export-grade suites, insecure renegotiation and missing `TLS_FALLBACK_SCSV`) are verified only against synthetic `ScanResult` unit-test fixtures and are excluded from RQ1 detection claims.

- A post-quantum readiness check covering all three standardised hybrid key exchange groups defined in RFC 10024 (`X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`).

- Remediation and configuration-file analysis for **nginx and Apache HTTP Server only**.

## **Out of scope.**

- Other server platforms (Microsoft IIS, Caddy, HAProxy, cloud load balancers). The rule format leaves room for them; they are listed as future work.

- Organisational risk assessment. CipherAudit reports technical configuration severity for one endpoint and says so in every report (Section 3.4.4).

- Exploitation, data extraction, load testing or scanning of IP ranges.

- Non-TLS protocols such as SSH and IPsec, and server-side practices invisible from the network, such as password storage.

- Post-quantum authentication. Hybrid key exchange protects session keys against later decryption; it does not make certificates or signatures quantum-resistant. A positive readiness result is evidence about key exchange only, not proof of post-quantum security.

- A hosted web service. CipherAudit is built as a local command-line tool. The threat model in Section 3.3.3 nevertheless covers a hosted deployment so that the safeguards needed for one are recorded.

**Ethical boundary.** Scans run only against systems the operator owns or has written permission to test. The tool enforces this with an authorisation step (Section 3.3.3), and all evaluation scans in this project target the team's own isolated test environment.

## **1.6. Layout of the Thesis**

Chapter 1 introduces the background, problem, the four specific objectives, the research questions and the scope of the study. Chapter 2 reviews existing TLS assessment tools, the cryptographic attacks and standards that define a weak configuration, post-quantum key exchange and research on the usability of security tools, identifying the research gap. Chapter 3 details the research design, the architecture and security safeguards of CipherAudit (Objective 1), the standards registry and experimental severity heuristic, the implementation and the evaluation methods for technical correctness (Objective 2), expert interpretation (Objective 3) and the user study (Objective 4). Chapter 4 presents the implementation and safeguard verification results, controlled detection accuracy, standards-mapping and weight-sensitivity analyses, remediation verification, configuration-file analysis and the prepared status of the expert-panel and exploratory user-study frameworks, followed by a discussion of the findings. Chapter 5 summarises the study, states conclusions across all four objectives and research questions, reviews limitations and outlines recommendations for practice and future work.

# **CHAPTER 2** 

# **LITERATURE REVIEW** 

## **2.1. Overview of Project**

This chapter reviews the work that CipherAudit builds on and positions it against. Section 2.2.1 compares existing TLS assessment tools and records, as precisely as their documentation allows, what each one does and does not do. Section 2.2.2 summarises the attacks that define a weak TLS configuration, since these determine what a scanner must detect and how serious each weakness is. Section 2.2.3 covers the standards and guidance that findings are mapped to, and the main approaches to scoring. Section 2.2.4 covers post-quantum key exchange. Section 2.2.5 reviews usability research on TLS deployment and security tools, and Section 2.2.6 draws these together into the research gap. Sections 2.3 and 2.4 describe the proposed system and its technical components.

## **2.2. Related Works**

## **2.2.1. TLS Assessment Tools**

**Qualys SSL Labs Server Test.** SSL Labs is a free public web service that tests a named HTTPS host and assigns a grade from A+ to F according to its published SSL Server Rating Guide (Ristić, 2026). The guide combines sub-scores for protocol support, key exchange and cipher strength, and then applies caps: for example, certain weaknesses limit the grade to B or C however good the rest of the configuration is. The report is detailed and widely trusted. Two limits matter here. It can only test servers reachable from the public internet, so staging and internal systems are excluded, and every test sends the hostname and its weaknesses to a third party. Its explanations are short and technical, and it does not produce server-specific configuration changes.

**testssl.sh.** testssl.sh is an open-source command-line tool written in Bash (Wetter, 2026). It combines calls to OpenSSL with its own socket code, which builds handshake messages directly so that it can test protocols and ciphers that a modern OpenSSL build refuses to offer. Since version 3.0 it includes what its documentation calls a near-complete implementation of the SSL Labs rating guide, so it does produce a grade, and it can write JSON, CSV and HTML output. Its terminal output is long and written for specialists: a typical result line names a cipher suite in IANA or OpenSSL notation and a CVE without explaining the consequence. It runs natively on Linux and macOS; on Windows it needs a Unix environment such as WSL, MSYS2 or Cygwin.

**SSLyze.** SSLyze is a Python library and command-line tool that installs with pip on Windows, Linux and macOS (Diquet, 2026b). It runs scan commands concurrently and exposes a documented Python API. By default it compares a server against Mozilla's "intermediate" configuration and returns a non-zero exit code if the server is not compliant; the profile can be switched to "modern" or "old". This makes it suitable for CI pipelines. It reports compliance failures as a list of problems against the Mozilla profile rather than against a named clause of a standard, and it does not produce a grade, a ranked list or remediation text. SSLyze tests legacy protocols through nassl, its own wrapper around OpenSSL that includes a legacy OpenSSL build, so results do not depend on the host's OpenSSL configuration (Diquet, 2026a).

**Nmap ssl-enum-ciphers.** The Nmap Scripting Engine includes a script that lists accepted cipher suites per protocol and assigns each suite a letter grade (Lyon, 2009; Nmap Project, 2026). It is convenient during network reconnaissance, but the grading is per cipher, certificate validation is limited, and the output sits inside Nmap's port scan report.

**Internet.nl.** Internet.nl is a public test run by the Dutch Internet Standards Platform, a collaboration between the internet community and the Dutch government (Internet.nl, 2026). Its website test checks HTTPS configuration against the NCSC-NL "ICT Security Guidelines for TLS", updated in May 2025, which classify settings as Good, Sufficient, Phase out or Insufficient (National Cyber Security Centre of the Netherlands [NCSC-NL], 2025). Each subtest comes with a plain-language explanation and general advice, and the report gives an overall percentage score. Internet.nl is the closest existing tool to what CipherAudit aims to do. It differs in three ways: it tests only publicly reachable hosts, it maps to the Dutch guidelines rather than to NIST and IETF publications, and its advice is general rather than written for the specific server software that produced the weakness.

**Mozilla SSL Configuration Generator and TLSRef.** Mozilla published Server Side TLS guidelines as versioned machine-readable files alongside a generator that writes ready-to-use configuration for nginx, Apache and other servers (Mozilla, 2025). Version 5.8 added the hybrid group `X25519MLKEM768` to the recommended curves, and version 6.0 removed the "old" profile. In May 2026, Mozilla archived its `mozilla/ssl-config-generator` repository and handed maintenance of the public guidelines and configuration generator to the community-run TLSRef project at `tlsref.org` (TLSRef, 2026). CipherAudit deliberately pins Mozilla Server Side TLS v6.0 as its historical configuration baseline so that rule-pack evaluations remain reproducible against a fixed snapshot. The generator produces a clean configuration from scratch, yet it never inspects an existing server, so the administrator still has to work out which current settings are wrong and why.

Table 2.1 summarises the comparison. "Partial" means the tool does part of what the column describes; the reason is given in the text above. The entries reflect each tool's documentation as reviewed in October 2026.

**_Table 2.1: Capabilities of existing TLS assessment tools compared with CipherAudit_**

|**Capability**|**SSL Labs**|**testssl.sh**|**SSLyze**|**Internet.nl**|**Mozilla / TLSRef generator**|**CipherAudit**|
|---|---|---|---|---|---|---|
|Scans internal or staging hosts|No|Yes|Yes|No|Does not scan|Yes|
|Overall grade or score|Yes|Yes|No|Yes|No|Yes|
|Maps findings to a named, versioned standard and section|No|No|Partial|Partial|Partial|Yes|
|Plain-language explanation of each finding|Partial|No|No|Yes|Partial|Yes|
|Fix written for the server software in use|No|No|No|Partial|Yes, not tied to a scan|Yes (nginx, Apache)|
|Checks that the fix worked|Re-run|Re-run|CI exit code|Re-run|No|Targeted re-scan|
|Published evidence that users act more effectively|No|No|No|None found|No|Evaluated in this study|

The pattern in Table 2.1 is that each capability exists somewhere, but no tool combines standards mapping at clause level, explanation, server-specific remediation and verification for one scan. None of the tools reports evidence that its presentation improves what users do.

## **2.2.2. Cryptographic Weaknesses and Historical Attacks**

The attacks below define most of what a TLS scanner checks. They also differ greatly in how practical they are today, which matters for the severity model in Section 3.4.4.

**CBC-mode attacks (BEAST, POODLE, Lucky Thirteen).** TLS up to version 1.2 used block ciphers in CBC mode with a MAC-then-encrypt construction. Duong and Rizzo's BEAST attack (2011) exploited predictable initialisation vectors in TLS 1.0 to recover cookie bytes from a victim's browser (Duong & Rizzo, 2011). POODLE (CVE-2014-3566) showed that SSL 3.0 does not specify the content of CBC padding bytes, so an attacker who forces a downgrade to SSL 3.0 can recover plaintext one byte at a time (Möller et al., 2014). Lucky Thirteen (CVE-2013-0169) used timing differences in CBC padding and MAC checks to recover plaintext even in TLS 1.1 and 1.2 (AlFardan & Paterson, 2013). Most implementations have since patched the timing leak and browsers mitigated BEAST on the client side, so CBC suites in TLS 1.2 are now treated as a weakness to phase out rather than an emergency. SSL 3.0 itself remains unsafe whatever the patches.

**64-bit block ciphers (SWEET32).** Bhargavan and Leurent (2016) showed that ciphers with a 64-bit block, mainly 3DES and Blowfish, produce block collisions after about $2^{32}$ blocks (around 32 GB) under one key, which lets an attacker who can observe a long-lived connection recover parts of the plaintext (CVE-2016-2183). The attack needs a lot of traffic, but the fix is simple: stop offering these ciphers.

**Export-grade cryptography and weak Diffie-Hellman (FREAK, Logjam).** Export-grade suites from the 1990s limited RSA keys to 512 bits. FREAK (CVE-2015-0204) used flaws in TLS state machines to make clients accept 512-bit export RSA keys, which could be factored in hours (Beurdouche et al., 2015). Logjam (CVE-2015-4000) downgraded connections to export-grade Diffie-Hellman and showed that a few widely shared 1024-bit primes were within reach of well-resourced attackers (Adrian et al., 2015).

**Cross-protocol attacks (DROWN).** DROWN (CVE-2016-0800) showed that a server supporting SSL 2.0, or sharing its RSA key with any server that does, can be used as an oracle to decrypt modern TLS sessions that use RSA key exchange (Aviram et al., 2016).

**Implementation flaws (Heartbleed, CCS injection).** Heartbleed (CVE-2014-0160) was a missing bounds check in OpenSSL's implementation of the TLS heartbeat extension (Seggelmann et al., 2012). A client could declare a payload longer than it sent, and the server would return up to 64 KB of its own memory, including private keys and session data (Durumeric et al., 2014). The CCS injection flaw (CVE-2014-0224) let an attacker force weak session keys by sending ChangeCipherSpec messages early. Both are properties of particular software versions, so they must be tested directly; they cannot be inferred from a cipher list.

**RSA padding oracles (ROBOT).** Bleichenbacher (1998) showed that a server revealing whether decrypted RSA PKCS#1 v1.5 padding was valid could be used to decrypt messages without the private key. Böck et al. (2018) found in 2017 that many major hosts and appliances were still vulnerable to variants of this attack, which they named ROBOT. The underlying weakness is static RSA key exchange, which TLS 1.3 removed.

**Compression (CRIME).** TLS-level compression lets an attacker who can inject chosen text into a request learn secret values, such as session cookies, from the compressed length (CVE-2012-4929) (Rizzo & Duong, 2012). Servers should not negotiate any compression method other than null (Hollenbeck, 2004).

**Weak hashes and keys in certificates.** Practical collisions for SHA-1 were demonstrated in 2017 (Stevens et al., 2017), and browsers stopped accepting SHA-1 signed certificates. RSA keys shorter than 2048 bits fall below the 112-bit security strength that NIST requires (Barker, 2020).

## **2.2.3. Standards, Guidance and Scoring Approaches**

**Standards.** A finding is only as defensible as the document it cites. An auditor reading a report will ask which version of which publication a requirement came from, and the answer changes over time: in 2026 alone the IETF obsoleted RFC 8446 and published the first standards-track hybrid post-quantum groups. CipherAudit therefore pins each publication to an exact version. Table 2.2 lists the baseline used in this project.

**_Table 2.2: Standards and guidance in CipherAudit's baseline (pinned versions)_**

|**Publication**|**Version and date**|**Status**|**Role in CipherAudit**|
|---|---|---|---|
|NIST SP 800-52|Rev. 2, Aug 2019|Final|Primary: TLS versions, cipher suites, certificates|
|NIST SP 800-131A|Rev. 2, Mar 2019|Final|Primary: algorithm and key-length transitions|
|NIST SP 800-131A|Rev. 3 initial public draft, Oct 2024|Draft|Advisory only, not used for scoring|
|NIST SP 800-57 Part 1|Rev. 5, May 2020|Final|Primary: security strength of key sizes|
|FIPS 203|Aug 2024|Final|Defines ML-KEM; cited for what ML-KEM is|
|RFC 8996|Mar 2021|Best Current Practice|Primary: deprecation of TLS 1.0 and 1.1|
|RFC 9325 (BCP 195)|Nov 2022|Best Current Practice|Primary: secure use of TLS|
|RFC 9846|Jul 2026|Proposed Standard|TLS 1.3 specification (obsoletes RFC 8446 and RFC 5246)|
|RFC 9954|Jul 2026|Informational|Framework for hybrid key exchange in TLS 1.3|
|RFC 10024|Aug 2026|Proposed Standard|Hybrid ML-KEM groups for TLS 1.3|
|Mozilla Server Side TLS|v6.0 (pinned historical baseline; moved to TLSRef May 2026)|Industry guidance|Secondary: practical configuration baseline|
|NCSC-NL TLS guidelines|May 2025|Government guidance|Comparison only|

NIST SP 800-52 Rev. 2 requires TLS 1.2 with FIPS-based cipher suites, requires support for TLS 1.3 by 1 January 2024, forbids SSL 3.0 and earlier, and allows TLS 1.0 and 1.1 only where needed for interoperability with non-government clients (McKay & Cooper, 2019). It prefers ephemeral key exchange and authenticated encryption, but it does not ban CBC suites in TLS 1.2 outright, so CipherAudit treats them as a weakness to phase out rather than a violation. SP 800-131A Rev. 2 sets transition dates for algorithms and key lengths (Barker & Roginsky, 2019); its third revision, which schedules the retirement of SHA-1 and adds the post-quantum transition, was released as a draft in October 2024 and is tracked but not enforced until final (Barker & Roginsky, 2024). SP 800-57 Part 1 Rev. 5 gives the security-strength equivalence of key sizes (Barker, 2020). RFC 9325 sets IETF best practice for TLS deployment (Sheffer et al., 2022). PCI DSS v4.0.1 also requires strong cryptography for cardholder data in transit, which is relevant to any SME that takes card payments directly (PCI Security Standards Council, 2024).

**Scoring approaches.** Three approaches appear in the literature and in practice. The SSL Labs rating guide combines weighted sub-scores with grade caps triggered by specific weaknesses (Ristić, 2026), and testssl.sh implements the same guide (Wetter, 2026). The Common Vulnerability Scoring System (CVSS) version 4.0 rates individual vulnerabilities using exploitability and impact metrics, and keeps base severity apart from environmental factors that depend on the affected organisation (Forum of Incident Response and Security Teams [FIRST], 2023). NIST SP 800-30 Rev. 1 defines organisational risk as a function of the likelihood that a threat exploits a vulnerability and the impact on the organisation's mission and assets (Joint Task Force Transformation Initiative, 2012). Taken together, these make a distinction that the original CipherAudit proposal blurred: a scanner can measure technical severity of a configuration, but organisational risk needs information about assets, data and threats that a scanner never sees.

## **2.2.4. Post-Quantum Cryptography and Transition Readiness**

Shor's algorithm would allow a large fault-tolerant quantum computer to factor integers and compute discrete logarithms efficiently, breaking RSA, finite-field Diffie-Hellman and elliptic-curve cryptography (Shor, 1997). No such computer exists yet. The concern for TLS today is "harvest now, decrypt later": traffic recorded now under classical key exchange could be decrypted once one does (European Union Agency for Cybersecurity [ENISA], 2021).

Three documents need to be kept apart.

- **FIPS 203** (August 2024) standardises ML-KEM, the Module-Lattice-Based Key-Encapsulation Mechanism (National Institute of Standards and Technology [NIST], 2024). It defines the algorithm. It says nothing about how TLS negotiates it.

- **RFC 9954** (July 2026, Informational) defines the general construction for hybrid key exchange in TLS 1.3, in which a classical and a post-quantum algorithm are combined so that the session remains secure as long as either one holds (Stebila et al., 2026).

- **RFC 10024** (August 2026, Proposed Standard) defines three concrete hybrid groups for TLS 1.3: `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`, each combining ML-KEM with ephemeral elliptic-curve Diffie-Hellman (Kwiatkowski et al., 2026).

A scanner can observe whether a server negotiates one of the RFC 10024 groups. It cannot observe whether the ML-KEM implementation behind it is correct or FIPS 203 validated, and hybrid key exchange does nothing for authentication: certificates and handshake signatures are still classical. CipherAudit therefore reports a **readiness assessment** for key exchange, cites RFC 10024 for the group and FIPS 203 for what ML-KEM is, and states in the report that a positive result is not proof of post-quantum security.

## **2.2.5. Usability of TLS Deployment and Security Tools**

Krombholz et al. (2017) ran a lab study in which 28 knowledgeable participants configured HTTPS on Apache, and interviewed seven experienced security auditors. Participants struggled to balance security against compatibility, relied on online tutorials of mixed quality, and mostly finished with weak configurations. The authors concluded that the deployment process was too complex even for people with proficient knowledge and that servers should be more secure by default.

Tiefenau et al. (2019) evaluated Let's Encrypt and Certbot in a within-subjects lab study with 31 participants, comparing them against the traditional certificate authority process. Automated, guided tooling produced faster and more secure deployments, which shows that how a security task is presented to administrators changes the security of the outcome.

Smith et al. (2020) evaluated four security-oriented static analysis tools through a heuristic walkthrough and a user study. They found that tools often detected problems but did not support developers in resolving them: workflows did not fit how developers worked, and explanations and fix guidance were weak. Their framing, that a security tool is only useful if it enables the user to fix what it finds, is the one this project applies to TLS scanners. Adams and Sasse (1999) made the broader point two decades earlier that security failures often come from tools and policies designed without regard for the people who must use them.

On method, within-subjects comparisons are efficient with small samples but expose results to learning and order effects; the standard controls are counterbalancing the order of conditions and using equivalent but distinct task materials in each condition (Lazar et al., 2017). The System Usability Scale (SUS) gives a short, widely used measure of perceived usability (Brooke, 1996).

## **2.2.6. Limitations of Existing Approaches and the Research Gap**

Reading Sections 2.2.1 to 2.2.5 together gives the following limitations, each tied to evidence above.

1. **Interpretation is fragmented.** Grading (SSL Labs, testssl.sh), profile compliance (SSLyze), plain-language explanation against a national guideline (Internet.nl) and configuration generation (Mozilla / TLSRef) each exist, but in separate tools with different baselines. None maps each finding to a named, versioned standard and section and then carries it through to a server-specific fix and a verification step (Table 2.1).

2. **Scores are under-specified as decision aids.** The SSL Labs guide documents its rules, but neither it nor the tools that implement it justify their thresholds against exploitability evidence or report how well their ranking matches expert judgment. None distinguishes configuration severity from organisational risk in its report.

3. **Public services cannot assess internal systems.** SSL Labs and Internet.nl test only public hosts, which excludes staging servers and internal applications and sends scan results to a third party.

4. **There is no evidence about the effect of presentation on remediation.** TLS usability research has studied deployment workflows (Krombholz et al., 2017; Tiefenau et al., 2019), and tool usability research has studied code analysis tools (Smith et al., 2020). No study found in this review measures whether a particular presentation of TLS scan results helps non-security technical users understand, prioritise and fix weaknesses.

The research gap this project addresses is therefore: **whether an integrated, standards-mapped and explainable reporting approach measurably improves non-security technical users' ability to understand, prioritise and remediate TLS configuration weaknesses, and whether that approach can be shown to be technically correct.** CipherAudit is the instrument built to test this. The contribution is not a new scanning engine, which mature tools already provide, but the interpretation, prioritisation, remediation and verification layer on top of one, together with evidence about its correctness and its effect on users.

## **2.3. Review of Proposed System**

CipherAudit is a local command-line tool that takes evidence from an established scanning engine and turns it into a report a non-security administrator can act on. Its design follows from the gap in Section 2.2.6.

1. **Use an established engine for evidence.** SSLyze collects protocol, cipher, certificate and vulnerability evidence. CipherAudit adds its own probe only for a property the engine cannot test: support for RFC 10024 hybrid groups. This keeps the project's effort on interpretation, which is where the gap is.

2. **Keep facts and judgments separate.** The evidence layer produces a typed record of what the server did (the `ScanResult`). A separate evaluation layer decides what that means, using a rule pack and a standards registry. Because the facts are stored, a scan can be re-evaluated under a newer rule pack without contacting the server again, and the same rules can run on facts extracted from a configuration file.

3. **Map every finding to pinned standards.** Each rule names the publication, version and section it relies on (Table 2.2). The registry is data, so a new revision of a standard means a new rule-pack version rather than a code change.

4. **Rank by documented technical severity.** Findings are classified by an experimental severity heuristic whose factors, weights and expert validation are defined in Section 3.4.4 and Section 3.5.2. The report calls the result a Configuration Severity Score and states that it is not an organisational risk rating.

5. **Explain, fix and verify.** Each finding has a plain-language explanation, technical detail, an nginx and an Apache remediation snippet with known side effects, and a verification step that re-tests only that finding.

Figure 2.1 shows the overall concept and Figure 2.2 the separation of facts from judgments.

```
Target server (nginx / Apache, HTTPS)          Configuration file (nginx / Apache, optional)
                 |                                              |
                 v                                              v
+-------------------------------------------------------------------------------------------+
| Evidence layer (facts only)                                                               |
|   SSLyze adapter (protocols, ciphers, certs, headers, vuln checks)                        |
|   + Hybrid-group probe (RFC 10024 groups)      + Config parser (crossplane / Apache)      |
+-------------------------------------------------------------------------------------------+
                                               |
                                               v
                                   ScanResult (normalised facts)
                                               |
                                               v
+-------------------------------------------------------------------------------------------+
| Evaluation and remediation layer (judgments)                                              |
|   Standards registry (pinned versions) + Rule pack (versioned) ---> Rules engine          |
|   -> Findings + standards references + Configuration Severity Score / grade / priority    |
|   -> Plain-language explanation + nginx / Apache fix + verification command               |
+-------------------------------------------------------------------------------------------+
                                               |
                                               v
                      Reports (terminal, JSON with checksum, self-contained HTML)
                                               |
                                               v
                       Admin applies fix -> cipheraudit verify (targeted re-scan)
```

**_Figure 2.1: High-level concept of CipherAudit_**

```
FACTS: what the server did
  - TLS 1.0 negotiated: yes
  - TLS_RSA_WITH_3DES_EDE_CBC_SHA accepted: yes
  - HSTS header: absent
                 |
                 +------------------------------+------------------------------+
                 v                                                             v
   Rule: PROTO_LEGACY_TLS                                        Rule: CIPHER_64BIT_BLOCK
   Refs: RFC 8996; NIST SP 800-52 Rev. 2, s. 3.1                 Ref:  NIST SP 800-131A Rev. 2
   Class: Medium (B = 6), compliance cap 89 (grade B max)        Class: Medium (B = 6), cap 89
   Plain-language explanation + nginx/Apache fix + verify        Plain-language + fix + verify
                 |                                                             |
                 +------------------------------+------------------------------+
                                                v
                    Score: 73 / Grade C (configuration severity heuristic,
                                         not organisational risk)
```

**_Figure 2.2: Separation of facts from judgments in CipherAudit_**

## **2.4. Technical Components Review**

## **2.4.1. Python 3.13 and the SSLyze Engine**

CipherAudit is written in Python 3.13, which runs natively on Windows, Linux and macOS and adds `SSLSocket.get_unverified_chain()`, useful for reading a certificate chain before validation. SSLyze is used through its Python API rather than its command line, so results arrive as typed objects that the adapter converts into CipherAudit's own model (Diquet, 2026b). Each scan records the SSLyze version, so a result can be traced to the engine that produced it. SSLyze is licensed under the GNU Affero General Public License; CipherAudit's source is released under AGPL-3.0-or-later.

## **2.4.2. TLS Handshake and Extension Mechanics**

A TLS connection starts with a ClientHello listing the client's protocol versions, cipher suites and extensions, to which the server replies with its choices. Several extensions matter for assessment. Server Name Indication (SNI) tells a server hosting many sites which certificate and configuration to use (Eastlake, 2011). In TLS 1.3 the protocol version moves into the `supported_versions` extension, and key exchange uses `supported_groups` and `key_share` (Rescorla, 2026). If a client lists a group in `supported_groups` without sending a key share for it, a server willing to use that group answers with a HelloRetryRequest naming it. CipherAudit's hybrid-group probe uses this behaviour, because it confirms support without the client having to generate a full ML-KEM key share or complete a handshake. Application-Layer Protocol Negotiation (ALPN) shows whether HTTP/2 is offered (Friedl et al., 2014).

## **2.4.3. X.509 Certificate Parsing and Validation**

Certificates are parsed with the Python `cryptography` library (Python Cryptographic Authority, 2026) and validated against the Mozilla root store distributed as `certifi`. Hostname matching follows RFC 9525, which replaced RFC 6125 in 2023 and requires matching against Subject Alternative Name entries rather than the Common Name (Saint-Andre & Salz, 2023). The checks cover key type and size, signature algorithm, validity dates, chain completeness and trust.

## **2.4.4. nginx and Apache TLS Configuration**

Remediation and configuration-file analysis target nginx and Apache HTTP Server, which together serve a large share of websites and are what most SME and university administrators manage directly. In nginx, TLS behaviour is controlled mainly by `ssl_protocols`, `ssl_ciphers`, `ssl_ecdh_curve`, `ssl_prefer_server_ciphers`, `ssl_conf_command Ciphersuites` (for TLS 1.3) and an `add_header Strict-Transport-Security` line (NGINX, 2026b). In Apache it is controlled by `SSLProtocol`, `SSLCipherSuite`, `SSLHonorCipherOrder`, `SSLOpenSSLConfCmd` and `Header always set Strict-Transport-Security` (Apache Software Foundation, 2026). Both servers can check a configuration before reloading (`nginx -t` and `apachectl configtest`), which CipherAudit includes in every verification step. nginx configuration is parsed with crossplane, an open-source parser that converts nginx configuration into JSON and follows `include` directives (NGINX, 2026a). Apache configuration is parsed with a limited parser written for this project that handles the TLS-related directives and `Include` statements.

## **2.4.5. Rules Engine, Scoring and Reporting**

Results and findings are defined as Pydantic v2 models, which validate types at runtime and serialise to a stable JSON schema (Colvin et al., 2026). The standards registry and rule pack are YAML files. Terminal output uses Rich (McGugan, 2026), HTML reports are rendered from Jinja2 templates into a single self-contained file, and the command-line interface uses Typer (Ramírez, 2026). 

# **CHAPTER 3** 

# **METHODOLOGY** 

## **3.1. Research Design**

The project follows a build-and-evaluate design: an artefact (CipherAudit) is built to address the gap in Section 2.2.6, and then evaluated against explicit research questions. The evaluation has two strands that answer different kinds of question.

- **Technical evaluation (RQ1 to RQ3)** asks whether CipherAudit's outputs are correct. It uses a controlled test environment of servers whose configuration is known in advance, so that every finding, standards mapping, severity decision and remediation can be checked against ground truth or an expert reference.

- **Human-centred evaluation (RQ4)** asks whether those outputs help the intended users. It uses a counterbalanced within-subjects study in which non-security technical users work with conventional scanner output and with CipherAudit reports.

Development and rule refinement happen against a development workspace before a formal **evaluation freeze** (Section 3.5.1). At the freeze, the source commit, rule-pack version `1.0.0` and ground-truth manifests are tagged in version control, and the primary RQ1 to RQ3 figures come from running that frozen build once against the controlled environment. Any bug discovered after the freeze is logged and reported separately as a post-freeze finding so that final benchmark metrics are not optimistically tuned on the test cases.

The order between strands also matters. A report that is easy to read but technically wrong would mislead users, so the user study is run only after the technical evaluation confirms that the reports shown to participants are accurate. Figure 3.1 shows the overall design.

```
Research gap (Section 2.2.6)
        |
        v
Build CipherAudit (Objective 1)
  evidence layer, standards registry, severity heuristic, remediation, reports, safeguards
        |
        +--- (Development checks & bug fixes; safeguard security tests)
        v
[ EVALUATION FREEZE: tag git commit + rule pack 1.0.0 + committed manifests ]
        |
        v
Controlled test environment (20 server configurations + runtime ground truth)
        |
        +-------------------------+-------------------------+
        v                         v                         v
RQ1 Detection             RQ2 Interpretation          RQ3 Remediation
(Objective 2)             (Objective 3)             (Objective 2)
pass/fail per check,      mapping accuracy,         configtest, fix rate,
micro precision/recall    class & grade kappa,      regression rate,
with 95% Wilson CIs       tau-b, weight sensitivity  independent testssl.sh scan
        |                         |                         |
        +-------------------------+-------------------------+
                                  |
                                  v
                  Outputs confirmed accurate?
                    |                   |
                   No                   Yes
                    |                   |
                    v                   v
        Log post-freeze fix     RQ4 User study (Objective 4)
        (report separately)     counterbalanced within-subjects
                                testssl.sh vs CipherAudit
                                        |
                                        v
                                Chapter 4 results
```

**_Figure 3.1: Research design and evaluation strands_**

## **3.2. System Requirements**

## **3.2.1. Hardware and Operating Environment**

CipherAudit runs on an ordinary workstation: a 64-bit x86 or ARM processor, at least 4 GB of RAM, about 500 MB of disk for the tool, engine and reports, and outbound TCP access to the target. The controlled test environment (Section 3.5.1) needs Docker and about 8 GB of RAM to run several server containers at once.

## **3.2.2. Functional Requirements**

**_Table 3.1: Functional requirements_**

|**ID**|**Requirement**|
|---|---|
|FR-1|Collect protocol, cipher suite, key exchange group, certificate, HTTP header and vulnerability evidence for a target through SSLyze, and store it as a normalised `ScanResult`.|
|FR-2|Test whether the server negotiates all three hybrid key exchange groups defined in RFC 10024 (`X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`), using a targeted probe where SSLyze cannot and recording `supported`, `not_supported` or `inconclusive` per group.|
|FR-3|Evaluate a `ScanResult` against a versioned rule pack, producing findings that each cite publication, version and section from the standards registry.|
|FR-4|Classify each finding with the Configuration Severity Score heuristic (Section 3.4.4), compute the score and grade, and order findings by priority.|
|FR-5|Attach to each finding a plain-language explanation, technical detail, nginx and Apache remediation, side effects and a verification step.|
|FR-6|Analyse uploaded nginx and Apache configuration files and report weaknesses that are configured, marked separately from weaknesses observed on a live server.|
|FR-7|Re-test a single finding after a fix (`cipheraudit verify <finding-id>`).|
|FR-8|Produce JSON, terminal and self-contained HTML reports, each stating the rule-pack version, the standards versions used and the limits of the score.|
|FR-9|Report post-quantum readiness separately from the score, with the limitations in Section 2.2.4.|
|FR-10|Refuse to scan until the operator confirms authorisation, and apply the safeguards in Section 3.3.3.|

## **3.2.3. Non-Functional Requirements**

**_Table 3.2: Non-functional requirements_**

|**ID**|**Requirement**|**Target**|
|---|---|---|
|NFR-1|Portability|Runs natively on Windows 10/11, Ubuntu 22.04 or later and macOS 13 or later|
|NFR-2|Detection accuracy|Controlled functional validation: pass/fail per check and micro-averaged precision and recall of at least 0.95 across evaluated check-scenario pairs, reported with 95% Wilson confidence intervals (measured, not assumed; see RQ1)|
|NFR-3|Determinism|The same `ScanResult` and rule-pack version always produce the same findings, score and order|
|NFR-4|Scan time|Full scan of one endpoint in under 120 seconds on a typical connection|
|NFR-5|Updatability|A change in guidance is handled by a new rule-pack version, without code changes|
|NFR-6|Safety|No exploit payloads; no memory contents or uploaded secrets stored in reports|
|NFR-7|Readability|Plain-language explanations at or below a Flesch-Kincaid grade level of 10|

## **3.3. System Architecture and Design**

## **3.3.1. High-Level Architecture**

CipherAudit has six layers, shown in Figure 3.2.

1. **Command-line interface** (`cli.py`, Typer and Rich). Parses options, runs the authorisation step and shows progress.

2. **Orchestrator** (`orchestrator.py`). Runs evidence collection, builds the `ScanResult`, then hands it to evaluation.

3. **Evidence layer** (`evidence/`). The SSLyze adapter, the hybrid-group probe and the nginx and Apache configuration parsers. Everything here records facts and nothing else.

4. **Evaluation layer** (`evaluation/`). Loads the standards registry and rule pack, applies the rules, assigns severity, computes the score and orders findings.

5. **Remediation layer** (`remediation/`). Selects the nginx or Apache snippet for each finding, adds side effects and verification steps, and in configuration mode produces a suggested diff.

6. **Reporting layer** (`report/`). Writes JSON (with an integrity checksum), terminal and self-contained HTML output.

```
+-------------------------------------------------------------------+
| 1. Command-line interface (Typer, Rich)                           |
|    authorisation step, options, progress                          |
+-------------------------------------------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
| 2. Orchestrator                                                   |
|    runs evidence collection, builds ScanResult                    |
+-------------------------------------------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
| 3. Evidence layer                                                 |
|    SSLyze adapter | hybrid-group probe | nginx & Apache parsers   |
+-------------------------------------------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
| 4. Evaluation layer                                               |
|    standards registry, rule pack, severity heuristic, priority    |
+-------------------------------------------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
| 5. Remediation layer                                              |
|    nginx / Apache snippets, side effects, verify steps, diffs     |
+-------------------------------------------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
| 6. Reporting layer                                                |
|    terminal, JSON (with integrity checksum), self-contained HTML  |
+-------------------------------------------------------------------+
```

**_Figure 3.2: Layered architecture of CipherAudit_**

## **3.3.2. Separation of Facts and Judgments**

The evidence layer never assigns severity, cites a standard or writes user-facing text. The evaluation layer never opens a network connection. This rule has three practical effects. First, a stored `ScanResult` can be re-evaluated when the rule pack changes, which makes it possible to show how a new version of a standard changes a server's result without scanning it again. Second, the same rules apply to facts extracted from a configuration file, so live and static analysis cannot drift apart. Third, the evaluation layer can be tested exhaustively with hand-written `ScanResult` fixtures, without any network access.

## **3.3.3. Threat Model and Safeguards for CipherAudit**

CipherAudit is itself a security tool that can be misused or attacked, so its own design was threat-modelled before implementation. The model uses the STRIDE categories (Shostack, 2014) over the data flows in Figure 3.3. It covers both the local command-line tool built in this project and a possible future hosted service, because some threats (such as internal-network scanning) only become serious in a hosted deployment.

The assets are: the ability to send TLS probes to arbitrary hosts; uploaded configuration files, which can contain file paths, upstream addresses and occasionally secrets; and audit reports, which are a map of an organisation's weaknesses.

```
[ Operator / User ]
        |
        | target, flags, config file
        v
+------------------- Trust boundary: local machine / hosted service -------------------+
| CLI + authorisation gate (T1)                                                         |
|       |                                                                               |
|       v                                                                               |
| Target guard: private-range block, DNS pinning (T2)                                   |
|       |                                              |                                |
|       | TLS probes (rate-limited, T6)                | Config parser (no execution,   |
|       v                                              | path/size limits, redact, T3)  |
| Evidence layer  <-- Pinned dependencies (T7)         +---------------+                |
|       |                                                              |                |
|       +------------------------------> Evaluation & reporting <------+                |
|                                        owner-only ACLs, --redact (T4),                |
|                                        integrity checksum (T5)                        |
+-------|-------------------------------------------------------------------------------+
        |
        +----X (blocked: loopback, RFC 1918, link-local, 169.254.169.254)
        |
        v
[ Network -> Authorised external target ]
```

**_Figure 3.3: Data flows and trust boundaries used for the CipherAudit threat model_**

**_Table 3.3: Threat model for CipherAudit_**

|**ID**|**Threat (STRIDE)**|**Example**|**Safeguards**|
|---|---|---|---|
|T1|Unauthorised scanning (Spoofing of authority)|Operator scans a third-party server without permission|Authorisation prompt before any connection; attestation, operator and timestamp recorded in every report; no target lists or IP ranges accepted; hosted mode would require domain ownership proof (DNS TXT record or `/.well-known/` file)|
|T2|Internal-network scanning (Elevation of privilege)|In a hosted service, a user submits `10.0.0.5` or a hostname that resolves to a cloud metadata address|Hosted mode: resolve first, then block loopback, RFC 1918, link-local (including `169.254.169.254`), `100.64.0.0/10`, `::1`, `fc00::/7` and `fe80::/10`; pin the resolved IP for the whole scan to defeat DNS rebinding; never follow redirects to blocked ranges. Local mode: private targets need an explicit `--allow-private` flag, which is logged|
|T3|Misuse of uploaded configuration files (Information disclosure, Tampering, Denial of service)|File contains a private key or passwords; crafted `include` paths reach outside the upload; very large or deeply nested files|Files are parsed, never executed; no shell command is built from file content; `include` resolved only inside the uploaded bundle; size and nesting limits; files containing private key blocks are refused; secret values and absolute paths are redacted from reports; processing in memory with no copy kept|
|T4|Unauthorised access to reports (Information disclosure)|A report left on a shared drive reveals which weaknesses a server has|Reports written with owner-only file permissions (POSIX mode `0600` on Linux/macOS; user-only DACLs on Windows); no telemetry or upload; `--redact` option masks hostnames and IP addresses for sharing; hosted mode would add per-user access control, encryption at rest and a retention limit|
|T5|Report corruption or tampering (Tampering, Repudiation)|A report is altered accidentally in transit or edited before reaching management|JSON report includes a `content_sha256` integrity checksum plus the tool version, engine version and rule-pack version. An embedded SHA-256 value detects accidental corruption, not deliberate alteration by an actor who can recompute the hash; cryptographic authenticity requires an external Ed25519 signature, a keyed HMAC with protected key or a separate write-once audit log (deferred to hosted mode)|
|T6|Harm to the target (Denial of service)|Cipher enumeration floods a small server|Connection rate limit and timeouts; non-destructive checks only; only the vulnerable or not-vulnerable status of memory-disclosure checks is stored|
|T7|Compromised dependency (Tampering)|A malicious package update alters scan results|Dependencies pinned with hashes; engine version recorded in every result|

**Safeguard verification tests.** Because the safeguards above sit inside Objective 1 as design requirements rather than a separate research question, they are checked by an automated security test suite under `tests/` and reported under implementation in Chapter 4:

1. **Authorisation refusal (T1):** running a scan without interactive confirmation or `--i-have-permission` exits with code 2 before any socket opens.

2. **Private-range and metadata blocking (T2):** target guard tests supply loopback (`127.0.0.1`, `::1`), RFC 1918 (`10.0.0.1`, `192.168.1.1`), CGNAT (`100.64.0.1`), link-local and cloud metadata (`169.254.169.254`) and IPv4-mapped IPv6 addresses, verifying refusal without `--allow-private`.

3. **DNS pinning (T2):** a mocked resolver test verifies that the hostname is resolved once before scanning and that both SSLyze and the hybrid-group probe connect to the pinned IP even if DNS answers change mid-scan.

4. **Parser containment (T3):** configuration-mode tests supply `include` traversal paths (`../etc/passwd`), oversized files, deeply nested blocks and PEM `PRIVATE KEY` markers, verifying rejection and zero shell invocation.

5. **Report redaction and permissions (T4, T5):** output tests verify that `--redact` replaces target hostnames and IP addresses across terminal, JSON and HTML reports, check owner-only file permissions (POSIX `0600` on Linux/macOS and user-restricted Windows ACLs), and confirm `content_sha256` integrity checksum verification.

## **3.4. Software System Implementation**

## **3.4.1. Development Environment and Technology Stack**

- **Language:** Python 3.13.

- **Scanning engine:** SSLyze 6.x through its Python API, with the exact version recorded per scan (Diquet, 2026b).

- **Cross-check engine (evaluation only):** testssl.sh 3.2 with JSON output (Wetter, 2026).

- **Certificates:** `cryptography` and `certifi` (Python Cryptographic Authority, 2026).

- **Configuration parsing:** crossplane for nginx (NGINX, 2026a); a project-written parser for Apache.

- **Models and rules:** Pydantic v2 (Colvin et al., 2026) and YAML.

- **Interface and reports:** Typer (Ramírez, 2026), Rich (McGugan, 2026) and Jinja2.

- **Quality:** pytest, ruff and mypy in strict mode for the evaluation layer.

- **Test environment:** Docker Compose on an isolated network.

## **3.4.2. Evidence Collection Layer**

**SSLyze adapter.** For each target, the adapter queues SSLyze scan commands for every protocol version from SSL 2.0 to TLS 1.3, supported elliptic curves, certificate information, HTTP headers, Heartbleed, OpenSSL CCS injection, ROBOT, TLS compression, session renegotiation and `TLS_FALLBACK_SCSV`. It then converts each result into CipherAudit's model: accepted suites per protocol with their IANA names, the groups accepted, the certificate chain, header values and each vulnerability check as `vulnerable`, `not_vulnerable` or `inconclusive`. A failed or timed-out command is recorded as `inconclusive` with the error, never as a pass.

**Hybrid-group probe.** If the installed SSLyze version cannot test the RFC 10024 groups, CipherAudit sends one TLS 1.3 ClientHello per group (`X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`), listing only that group in `supported_groups` and sending no key share. A HelloRetryRequest that names the group means the server supports it; a `handshake_failure` alert means it does not; anything else (such as a server that rejects TLS 1.3, times out or resets the connection) is `inconclusive`. The probe never completes a handshake. It is the only part of CipherAudit that builds TLS messages itself, and it exists because Section 2.2.4 requires this property and the engine may not provide it.

**Cross-checking.** During evaluation, every test scenario is also scanned with testssl.sh. testssl.sh is not treated as ground truth (Section 3.5.1 defines ground truth), but disagreements between the two engines are investigated, since they point to engine bugs, adapter bugs or ambiguous scenarios.

## **3.4.3. Standards Registry and Rule Pack**

The registry records every publication CipherAudit cites, with its exact version, date and status. Rules refer to registry entries by identifier and section, never by free text. A rule pack has a semantic version and a changelog. An extract is shown below.

```yaml
# standards.yaml (extract)
- id: NIST-SP-800-52r2
  title: Guidelines for the Selection, Configuration, and Use of TLS Implementations
  version: Rev. 2
  date: 2019-08
  status: final
  role: primary
- id: NIST-SP-800-131Ar3-ipd
  title: Transitioning the Use of Cryptographic Algorithms and Key Lengths
  version: Rev. 3 initial public draft
  date: 2024-10
  status: draft
  role: advisory
- id: RFC-10024
  title: Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3
  date: 2026-08
  status: proposed-standard
  role: primary
# rules.yaml (extract), rule pack 1.0.0
- id: PROTO_LEGACY_TLS
  when: protocols.tls1_0 or protocols.tls1_1
  refs:
    - {std: RFC-8996, section: "Abstract, Section 1"}
    - {std: NIST-SP-800-52r2, section: "3.1"}
  factors: {S: 3, E: 1, I: 1, X: 1}
  effort: 1
  justification: >
    RFC 8996 says TLS 1.0 and 1.1 MUST NOT be used. Known attacks
    (BEAST) are mitigated in current clients; impact is partial
    disclosure; only legacy clients negotiate these versions.
```

Four rules govern the registry:

1. Each standard is pinned to one version. Citing a newer version means adding a new registry entry and a new rule-pack version.

2. Draft documents have the role `advisory`. Their findings appear in the report as notes but do not affect the score.

3. An automated test fails the build if any rule references a missing standard, a section that is not recorded for that standard, or a draft standard in a scoring rule.

4. Every section reference is checked by a second team member against the pinned PDF before a rule pack is released. Section numbers are not copied from secondary sources.

When guidance changes, as happened with RFC 9846 and RFC 10024 in 2026, the team adds the new entries, updates affected rules, records the change in the changelog and releases a new rule-pack version. Old scan results can be re-evaluated against the new pack to show what changed. 

## **3.4.4. Configuration Severity Score and Prioritisation Model**

**What the score measures.** The Configuration Severity Score is a documented experimental heuristic that summarises how far the observed TLS configuration of one endpoint falls short of the pinned baseline, weighted by how exploitable and damaging each shortfall is. It is a technical measure. It is **not** an organisational risk rating: risk in the sense of NIST SP 800-30 depends on the value of the assets behind the service, the sensitivity of its data, the threats the organisation faces and its other controls (Joint Task Force Transformation Initiative, 2012), none of which a scanner can observe. Every report states this next to the score.

**Factors.** Each rule in the rule pack assigns four ordinal factors to its finding, with a written justification (see the extract in Section 3.4.3). They are adapted from the base metric groups of CVSS v4.0, which separate exploitability from impact (FIRST, 2023), with a standards factor added because compliance is part of what the tool reports.

**_Table 3.4: Severity factors and their levels_**

|**Factor**|**0**|**1**|**2**|**3**|
|---|---|---|---|---|
|S: Standards status|None|Secondary guidance only (Mozilla, NCSC-NL) advises against|A primary baseline says SHOULD NOT or deprecated|A primary baseline says MUST NOT or shall not|
|E: Ease of exploit|No known attack|Needs an active attacker plus large traffic volume, special client behaviour or major computation|Needs an active man-in-the-middle with modest effort and public tools|Remote attacker, no man-in-the-middle position needed|
|I: Impact|None|Partial secrets (for example cookie bytes) or reduced future protection|Decryption or tampering of individual sessions, or server impersonation|Disclosure of server keys or memory, or compromise of all sessions|
|X: Exposure|Not reachable|Only legacy or downgraded clients reach it|Current mainstream clients reach it|(not used)|

**Base points and class.** The base points of a finding are the sum of its factors:

$$B(f) = S(f) + E(f) + I(f) + X(f), \quad 0 \le B(f) \le 11$$

The four factors are weighted equally. There is no empirical data yet that would justify unequal weights, and equal weights make the heuristic easy to explain to users. The sensitivity analysis in Section 3.5.2 tests how much the classes, grades and rankings change when weights vary. Base points map to a severity class:

**_Table 3.5: Severity classes, deductions and caps_**

|**Class**|**Base points $B(f)$**|**Deduction $D(f)$**|**Score cap**|
|---|---|---|---|
|Critical|9 to 11, or $E = 3$ and $I = 3$|40|59 (grade F at best)|
|High|7 to 8|20|none from class|
|Medium|5 to 6|8|none from class|
|Low|1 to 4|3|none from class|
|Info|0|0|none|
|Obsolete SSL protocol (SSL 2.0 or SSL 3.0)|||59 (grade F at best)|
|Any other finding with $S = 3$|||89 (grade B at best)|

The floor rule ($E = 3$ and $I = 3$ is always Critical) covers implementation flaws such as Heartbleed, where the standards factor is not meaningful but a remote attacker can read server memory. The compliance caps limit how high a server can score regardless of remaining points: any server accepting SSL 2.0 or SSL 3.0 is capped at 59 (grade F at best), and any other finding breaking a `MUST NOT` requirement of a primary standard ($S = 3$) caps the score at 89 (grade B at best). The idea of grade caps comes from the SSL Labs rating guide (Ristić, 2026).

**Score and grade.** Let $F$ be the set of findings, with at most one finding per rule (a rule that matches several cipher suites produces one finding listing all of them as evidence). Then

$$S_{\text{prelim}} = \max\left(0,\; 100 - \sum_{f \in F} D(f)\right)$$

$$S_{\text{final}} = \min\left(S_{\text{prelim}},\; \min_{f \in F} \text{cap}(f)\right)$$

with grades A (90 to 100), B (80 to 89), C (70 to 79), D (60 to 69) and F (below 60). Post-quantum readiness findings are reported separately and do not affect the score, because no primary baseline in Table 2.2 requires hybrid key exchange yet; scoring it would penalise servers that fully meet current NIST guidance.

**Prioritisation.** Findings are listed in the order a user should fix them, using a deterministic sort key: severity class (highest first), then base points (highest first), then remediation effort (lowest first, where 1 means a single directive change, 2 means rebuilding a cipher list or several directives, and 3 means reissuing a certificate or upgrading software), then rule identifier. Placing low-effort fixes first within a class reflects the practical advice that quick wins should not wait behind a certificate reissue.

**Worked example.** Table 3.6 applies the heuristic to common findings. A typical "default" server that still accepts TLS 1.0 and 1.1, 3DES, static RSA key exchange and CBC suites on TLS 1.2 receives $100 - (8 + 8 + 8 + 3) = 73$. Two of its findings have $S = 3$, so the cap of 89 applies without binding; the final score is 73, grade C. By contrast, a server whose only weakness is SSL 3.0 (POODLE) has $B = 7$ (High, deduction 20); without the obsolete-SSL cap in Table 3.5, it would score $100 - 20 = 80$ (grade B), which the obsolete-SSL cap pulls down to 59 (grade F).

**_Table 3.6: Worked examples of the severity model (rule pack 1.0.0)_**

|**Finding**|**S**|**E**|**I**|**X**|**B**|**Class**|
|---|---|---|---|---|---|---|
|SSL 2.0 enabled (DROWN exposure)|3|2|2|2|9|Critical (capped at F)|
|Certificate expired or untrusted|3|2|2|2|9|Critical (capped at F)|
|Heartbleed vulnerable|0|3|3|2|8|Critical (floor, capped at F)|
|SSL 3.0 enabled (POODLE)|3|2|1|1|7|High (obsolete-SSL cap at F)|
|Finite-field DH below 2048 bits|3|1|2|1|7|High (capped at B)|
|TLS 1.0 or 1.1 enabled|3|1|1|1|6|Medium (capped at B)|
|3DES accepted (SWEET32)|3|1|1|1|6|Medium (capped at B)|
|Static RSA key exchange accepted|2|1|2|1|6|Medium|
|CBC suites accepted on TLS 1.2|1|1|1|1|4|Low|
|No RFC 10024 hybrid group||||||Readiness, unscored|

These factor values, deductions and caps belong to version 1.0.0 of the rule pack. They are an experimental heuristic rather than settled truth: Section 3.5.2 evaluates the resulting classes, priority rankings and scenario grades against independent expert judgment and reports every disagreement.

## **3.4.5. Explanations, Remediation and Configuration Analysis**

**Finding catalog.** Each rule has a catalog entry with a title, a plain-language explanation, a technical explanation, the standards references taken from the registry, and remediation for nginx and Apache. Plain-language text is checked automatically against the readability target in NFR-7 and reviewed by a team member who did not write it. An example entry for `PROTO_LEGACY_TLS`:

- **Plain language:** "Your server still accepts two old versions of the security protocol, TLS 1.0 and 1.1. Current browsers no longer use them, and the IETF says they must not be used. Leaving them on lets an attacker try to push some visitors onto a weaker connection."

- **nginx:** replace the `ssl_protocols` line with `ssl_protocols TLSv1.2 TLSv1.3;`

- **Apache:** set `SSLProtocol -all +TLSv1.2 +TLSv1.3`

- **Side effects:** very old clients (for example Android 4.3 and earlier, Internet Explorer on Windows 7 without updates) will no longer connect.

- **Verify:** run `nginx -t` or `apachectl configtest`, reload the server, then run `cipheraudit verify PROTO_LEGACY_TLS <host>`.

**Verification.** `cipheraudit verify` re-runs only the scan commands needed for one finding and reports whether it is resolved, still present or inconclusive. It also re-runs the full rule set on the new evidence, so that a fix which introduces a new weakness (for example a cipher list that drops all forward-secret suites) is caught.

**Configuration-file analysis.** For nginx, crossplane converts the configuration and its includes into a directive tree; for Apache, the project parser reads `SSLProtocol`, `SSLCipherSuite`, `SSLHonorCipherOrder`, `SSLOpenSSLConfCmd` and `Header` directives within each virtual host. Because nginx `ssl_ciphers` and Apache `SSLCipherSuite` follow OpenSSL cipher-string syntax (keywords such as `HIGH` and `aNULL`, the `!`, `-` and `+` operators, `@STRENGTH` and version-dependent aliases) rather than raw IANA names, the IANA registry alone cannot expand them. The analyser expands each cipher string using `openssl ciphers -s -v` (or the bundled `nassl` OpenSSL build) under a stated OpenSSL version, records that version in the report, and labels the expanded cipher list as an approximation when the target server's exact OpenSSL version and build options are not provided. TLS 1.3 cipher suites are parsed separately from `ssl_conf_command Ciphersuites` in nginx and `SSLCipherSuite TLSv1.3` in Apache, because `ssl_ciphers` and unprefixed `SSLCipherSuite` govern TLS 1.2 and earlier only. The analyser builds the partial `ScanResult` from these directives, marks findings as **configured** rather than **observed**, uses the rule default for the exposure factor $X$, and outputs a suggested unified diff. CipherAudit never writes directly to a server configuration file.

## **3.4.6. Report Generation**

All three report formats share the same content order: target and scan time; score, grade and the statement that it is an experimental configuration severity measure rather than an organisational risk rating; the top findings in priority order with plain-language text; post-quantum readiness with its limits; the full finding list with technical detail, standards references and remediation; and the raw evidence. The report footer lists the tool version, engine version, rule-pack version and the version of every standard cited.

## **3.4.7. Data Model Design**

The main entities and their relationships are shown in Figure 3.4. `ScanResult` and its children hold facts only. `Finding` links a rule to the evidence that triggered it and carries its severity factors, class and references to `StandardRef` entries. `Report` binds a scan, a rule-pack version, the findings, the score breakdown, the authorisation record and the `content_sha256` integrity checksum.

```
Report
  |-- schema_version, tool_version, engine_version, rule_pack_version
  |-- score, grade, pq_readiness, content_sha256 (integrity checksum)
  |-- Authorisation (method, operator, confirmed_at)
  |-- ScoreBreakdown (deductions, caps_applied, final_score)
  |
  +--> ScanResult (facts only; host, source: live | config)
  |      |-- ProtocolResult (versions, alpn)
  |      |-- CipherResult (suites, server_order, groups, dh_bits)
  |      |-- CertificateResult (chain, key, signature, validity, hostname_match, trusted)
  |      |-- ServerConfigCheck (hsts, headers, renegotiation, fallback_scsv)
  |      |-- VulnResult (check_id, status: vulnerable | not_vulnerable | inconclusive, evidence)
  |
  +--> Finding (judgments; 0..n)
         |-- rule_id, class, priority_rank, factors (S, E, I, X), base_points, evidence
         |-- StandardRef (std_id, version, section)
         |-- remediation (nginx, apache, side_effects), verify_step
```

**_Figure 3.4: Data model of CipherAudit_**

## **3.5. Evaluation Methodology**

## **3.5.1. Controlled Test Environment and Detection Accuracy (RQ1)**

**Environment.** The test environment is a set of Docker containers on an isolated Docker network with no route to the internet. Each container runs nginx or Apache with one deliberately chosen configuration. Scenarios that need legacy protocols or vulnerable libraries use images built against old OpenSSL releases (for example 1.0.2 for SSL 3.0 and RC4, and 1.0.1f for Heartbleed); these never leave the isolated network. Certificates come from a lab certificate authority that CipherAudit is told to trust with a `--ca-bundle` option, so that trust failures appear only in the scenarios designed to produce them.

**Ground truth and adjudication.** Ground truth reflects effective runtime behaviour rather than configuration text alone, because OpenSSL compile-time flags (such as disabling RC4 or SSL 3.0), default security levels, include order, SNI virtual-host matching and separate TLS 1.3 cipher directives alter what a server negotiates on the wire. For every scenario container, ground truth comprises: (a) the server configuration files, (b) runtime build and cipher metadata captured inside the container (`nginx -V` or `httpd -V`, `openssl version -a`, and `openssl ciphers -v '<string>'`), and (c) direct per-property protocol checks executed with `openssl s_client`. Before running CipherAudit, each scenario author writes a manifest listing expected positive and negative findings, and a second team member checks that manifest against both the configuration and the recorded runtime metadata. Manifests are committed to version control before any benchmark scan runs.

If the manifest, direct container/wire evidence, SSLyze and `testssl.sh` disagree during pre-freeze checks, the disagreement follows a documented adjudication procedure: direct runtime evidence (`openssl s_client` and container `openssl ciphers -v`) ranks above configuration text and above either scanner; two team members inspect the packet or handshake evidence together and record the ruling in an adjudication log; and manifests may be amended only with a logged reason before the evaluation freeze.

**Evaluation freeze.** Once development checks pass, the team freezes the evaluation baseline by tagging the git commit, locking rule pack `1.0.0` and freezing all scenario manifests. Primary RQ1 to RQ3 numbers come from running that frozen tag once. Any fix applied to code, rules or manifests after the freeze is logged and reported separately as a post-freeze result.

**_Table 3.7: Test scenarios in the controlled environment_**

|**ID**|**Server**|**Configuration**|**Expected findings**|
|---|---|---|---|
|S01|nginx|Mozilla intermediate v6.0|None (control); negative PQ group check|
|S02|nginx|TLS 1.3 only|None (control); negative PQ group check|
|S03|nginx|TLS 1.0 and 1.1 enabled|Legacy TLS|
|S04|Apache|TLS 1.0 enabled, 3DES accepted|Legacy TLS, SWEET32|
|S05|nginx|RC4 and static RSA suites (OpenSSL 1.0.2)|RC4, no forward secrecy, PQ probe `inconclusive` (no TLS 1.3)|
|S06|Apache|SSL 3.0 enabled (OpenSSL 1.0.2)|SSL 3.0 / POODLE, PQ probe `inconclusive`|
|S07|nginx|DHE with 1024-bit parameters|Weak DH|
|S08|nginx|CBC suites first, client cipher order|CBC on TLS 1.2, client-chosen order|
|S09|nginx|Expired certificate|Certificate expired|
|S10|nginx|Self-signed certificate (not in lab CA)|Untrusted certificate|
|S11|Apache|Certificate for a different hostname|Hostname mismatch|
|S12|nginx|Leaf certificate without intermediate|Incomplete chain|
|S13|nginx|RSA 1024-bit leaf key|Weak certificate key|
|S14|nginx|SHA-1 signed leaf|Weak signature algorithm|
|S15|Apache|No HSTS header; then max-age of 300 s|HSTS missing; HSTS too short|
|S16|nginx|RFC 10024 hybrid groups enabled (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` on OpenSSL 3.5+)|PQ readiness positive for all three groups|
|S17|Apache|TLS compression enabled (`SSLCompression on`, old OpenSSL with zlib)|Compression / CRIME|
|S18|nginx|OpenSSL 1.0.1f with heartbeat|Heartbleed, PQ probe `inconclusive`|
|S19|Apache|Mixed "default install" configuration|Several, listed in manifest|
|S20|nginx|Same as S19 for nginx|Several, listed in manifest|

**Scope of RQ1 claims.** Table 3.7 instantiates live server containers for the checks listed above, including all three RFC 10024 hybrid groups (`S16`), negative TLS 1.3 controls (`S01`, `S02`) and non-TLS-1.3 targets exercising the probe's `inconclusive` path (`S05`, `S06`, `S18`). Checks wired into SSLyze that do not have a positive scenario in Table 3.7 (SSL 2.0 / DROWN, ROBOT, OpenSSL CCS injection, export-grade cipher suites, insecure renegotiation and missing `TLS_FALLBACK_SCSV`) are verified against synthetic `ScanResult` unit-test fixtures only; they remain untested against live containers and are excluded from RQ1 detection metrics.

**Metrics.** Because most weaknesses appear in only one or two positive scenarios in Table 3.7, per-check recall alone would collapse to 0 or 1. The evaluation therefore treats the suite as **controlled functional validation**: it reports a pass/fail outcome for each evaluated check, the scenario exact-match rate, the count of `inconclusive` results, and aggregate **micro-averaged precision, recall and F1** across all evaluated check-scenario pairs with **95% Wilson score confidence intervals** (Wilson, 1927), matching revised NFR-2. Agreement with `testssl.sh` on negotiated protocols and accepted cipher suites is reported as a secondary measure.

## **3.5.2. Standards Mapping, Severity and Prioritisation (RQ2)**

**Expert reference.** Two or three practitioners with professional TLS or security auditing experience (for example faculty in network security or practising security engineers) work independently and without seeing CipherAudit's output. For each finding type they record (a) the publication and section that best supports it within the Table 2.2 baseline and (b) a severity class from Critical to Info. For each scored scenario (**S03 to S15 and S17 to S20**, excluding S16 because it represents an unscored positive post-quantum readiness configuration with no weaknesses), they also record (c) an overall letter grade from A to F and (d) an overall ranking from most to least severe. Inter-rater agreement among the experts is measured with Krippendorff's alpha for severity classes and grades, and Kendall's $W$ for rankings; disagreements are then resolved by discussion to form a consensus reference.

**Metrics.**

- **Mapping accuracy:** the share of findings where CipherAudit cites the same publication and section as the reference, and the share where it cites the same publication with a different but defensible section (judged by the experts).

- **Severity class agreement:** weighted Cohen's kappa between CipherAudit's finding classes and the expert consensus classes.

- **Grade agreement:** weighted Cohen's kappa between CipherAudit's overall A–F scenario grades and the expert consensus grades across S03–S15 and S17–S20, plus the share of scenarios graded within one letter grade of the consensus.

- **Ranking agreement:** Kendall's tau-b (accounting for tied scores and ranks) between CipherAudit's score-based ranking of scenarios and the consensus ranking, and between its within-report priority order and the experts' fix-first order.

**Sensitivity analysis.** Each factor weight is varied from 0.5 to 1.5 in steps of 0.25 while the remaining three stay at 1.0. To keep the 0–11 class boundaries in Table 3.5 meaningful when factor weights change, base points $B(f)$ are rescaled in proportion to the sum of active weights, and severity classes, deductions, scores and scenario grades are **fully recomputed** for each weight setting. The Critical floor rule ($E = 3$ and $I = 3$) and the score caps (59 for obsolete SSL or Critical, 89 for $S = 3$) do not depend on factor weights and stay fixed. The evaluation reports how many findings change severity class, how many scenarios change letter grade, and Kendall's tau-b between each perturbed ranking and the equal-weight baseline. Two property tests also run on the model: adding a finding never raises the score, and removing a finding never lowers it.

## **3.5.3. Remediation Correctness (RQ3)**

For every scenario with fixable findings, a script starts a fresh copy of the container, applies CipherAudit's remediation for that server type, runs `nginx -t` or `apachectl configtest`, reloads the server and runs `cipheraudit verify` followed by a full CipherAudit re-scan and an independent re-scan with `testssl.sh`. Any disagreement between CipherAudit's post-fix assessment and `testssl.sh` is recorded and inspected. Scenarios requiring a replacement certificate (**S09 to S14**) install a valid certificate from the lab CA rather than applying an nginx or Apache directive snippet; because those runs exercise the lab CA workflow rather than CipherAudit's server snippets, their outcomes are reported separately from the configuration-snippet fix rate.

The metrics are: **configuration validity** (the share of remediations that pass `nginx -t` or `apachectl configtest`), **snippet fix rate** (the share of targeted findings resolved on scenarios outside S09–S14, scored by both CipherAudit and `testssl.sh`), **regression rate** (the share of remediations that introduce any new finding or stop the server from serving HTTPS) and **verification agreement** (whether `cipheraudit verify` agrees with both the full CipherAudit re-scan and `testssl.sh`). The same procedure is applied to the suggested diffs from configuration-file analysis.

## **3.5.4. User Study (RQ4)**

**Participants.** The intended users are people who manage web servers but are not security specialists. Participants are recruited from junior system administrators, junior DevOps engineers, web developers who deploy to nginx or Apache, and IT staff at SMEs and at Academic City University. Inclusion criteria: has edited a web server configuration file at least once and is comfortable on a Linux command line. Exclusion criteria: works in a security role or holds a security certification such as OSCP or CISSP. A short screening questionnaire records role, years of experience, preferred server software (nginx or Apache) and self-rated TLS knowledge. Completely non-technical users are excluded because the tasks include editing a server configuration, which they would not do in practice.

The target sample is 20 to 24 participants, a multiple of four. At two-sided $\alpha = 0.05$, a paired standardised effect around $d_z = 0.48$ (corresponding to $r \approx 0.5$) yields only about 50% power at $n = 20$ and 58% at $n = 24$, whereas roughly 39 participants would be needed for 80% power. Rather than claiming confirmatory power, the study is explicitly **exploratory**: it reports paired effect sizes (matched-pairs rank-biserial correlation) and 95% confidence intervals alongside p-values, and frames H1 to H3 as directional expectations.

**Materials and external documentation.** Two scenarios, A and B, are built in the test environment. They are matched on the number of findings in each severity class, on the number of configuration lines that need to change and on the server software, but contain different weaknesses (for example, A has weak DH parameters, legacy TLS versions, 3DES and CBC suites; B has SSL 3.0, RC4, static RSA key exchange and a short HSTS max-age). A pilot with two or three participants checks that the scenarios take similar time, produce comparable difficulty and fit comfortably within the 40-minute session budget. The **conventional condition** shows the default HTML output of `testssl.sh` for the scenario. The **CipherAudit condition** shows the CipherAudit HTML report. Each participant works with nginx or Apache according to their stated familiarity. In both conditions, participants may consult local offline copies of the official nginx (`ngx_http_ssl_module`) and Apache (`mod_ssl`) reference documentation inside the sandbox; general web search and external AI assistants are disallowed, and every documentation page opened is logged.

**Design and counterbalancing.** Each participant completes both conditions, each with a different scenario, so no one sees the same configuration twice. Order of conditions and pairing of scenarios are counterbalanced across four groups (Table 3.8). Random assignment to G1–G4 is **stratified by server choice** (nginx versus Apache) so that each group holds an equal balance of nginx and Apache users, and results are reported descriptively by server type in addition to the pooled analysis.

**_Table 3.8: Counterbalancing of conditions and scenarios_**

|**Group**|**First session**|**Second session**|
|---|---|---|
|G1|Conventional, scenario A|CipherAudit, scenario B|
|G2|CipherAudit, scenario A|Conventional, scenario B|
|G3|Conventional, scenario B|CipherAudit, scenario A|
|G4|CipherAudit, scenario B|Conventional, scenario A|

```
[ Consent + screening (role, server choice: nginx / Apache) ]
                            |
                            v
[ Stratified random assignment to G1-G4 (balanced on server choice) ]
                            |
                            v
+-------------------------------------------------------------------+
| Session 1 (condition X, scenario A or B)                          |
|   1. Comprehension (6 questions)                                  |
|   2. Prioritisation (rank issues)                                 |
|   3. Remediation (15 min sandbox; local nginx/Apache docs logged) |
|   4. Confidence rating (5-point scale) + SUS for condition X      |
+-------------------------------------------------------------------+
                            |   (automated re-scan: testssl.sh + CipherAudit)
                            v
+-------------------------------------------------------------------+
| Session 2 (other condition Y, other scenario)                     |
|   1. Comprehension (6 questions)                                  |
|   2. Prioritisation (rank issues)                                 |
|   3. Remediation (15 min sandbox; local nginx/Apache docs logged) |
|   4. Confidence rating (5-point scale) + SUS for condition Y      |
+-------------------------------------------------------------------+
                            |   (automated re-scan: testssl.sh + CipherAudit)
                            v
[ Short semi-structured interview (recorded -> transcribed -> audio deleted) ]
```

**_Figure 3.5: Procedure for each user study session_**

**Tasks.** In each session (budgeted under 40 minutes per session and timed in the pilot), the participant:

1. **Comprehension:** answers six questions about what is wrong with the server and why it matters, scored against an answer key written by the expert panel.

2. **Prioritisation:** ranks the server's issues in the order they would fix them, compared with the expert fix-first order using Kendall's tau-b.

3. **Remediation:** has 15 minutes to edit the configuration in a sandbox container to fix as many issues as they can. Success is measured objectively afterwards by re-scanning the container with **both `testssl.sh` and CipherAudit**: the number of targeted findings resolved and whether the server still passes HTTPS without regressions.

4. **Confidence and usability:** rates their confidence in their answers and fix on a five-point scale, and immediately completes the System Usability Scale (SUS) for that report condition (Brooke, 1996) before moving to the next session, avoiding recency and memory distortion. Task time is logged automatically. After both sessions finish, participants take part in a short semi-structured interview about what helped or confused them.

**Analysis.** Because each participant contributes one observation per condition, comparisons are paired. Comprehension scores, Kendall's tau-b rank agreement and number of findings fixed are compared with the Wilcoxon signed-rank test, reporting the matched-pairs rank-biserial correlation and 95% confidence interval. These three outcomes (H1 comprehension score, H2 rank agreement and H3 number of targeted findings fixed) form the **primary outcome family**, and **Holm-Bonferroni correction** (Holm, 1979) is applied across those three tests to control family-wise error rate. All remaining measures (binary full-remediation pass rate tested with McNemar's exact test, noting that $n = 20$ to $24$ yields few discordant pairs, task time, confidence ratings, SUS scores and order-effect checks comparing first-session results between conditions) are explicitly labelled **exploratory**. Interview transcripts are analysed thematically.

**Ethics and data protection.** Both the pilot study and the main study will be submitted for approval through Academic City University's research ethics process before any recruitment begins. Role, server experience and interview responses constitute personal data alongside signed consent forms under Ghana's Data Protection Act, 2012 (Act 843) (Republic of Ghana, 2012). Only the minimum participant information required by the study is collected. Each participant is assigned a pseudonym code (`P01` to `P24`), and the key linking participant codes to signed consent forms is stored separately in an encrypted repository accessible only to the research team. Post-task interviews are recorded with consent and transcribed without personal names or host identifiers; audio files are permanently destroyed immediately after transcript verification. Pseudonymised transcripts, task logs and re-scan records follow the retention period specified in the approved Academic City University ethics protocol. Sandbox containers are destroyed after each session.

## **3.5.5. Threats to Validity**

- **Learning and fatigue effects.** Controlled by using different scenarios in each condition, counterbalancing order, administering SUS immediately after each condition, and keeping each session under 40 minutes (confirmed in the pilot).

- **Scenario non-equivalence.** Controlled by matching scenarios on severity profile and edit size, piloting them, and balancing which scenario appears with which condition.

- **Intervention bundling (remediation snippets).** CipherAudit reports provide ready-made nginx and Apache remediation snippets whereas `testssl.sh` output does not. Although generating server-specific fixes is part of CipherAudit's design contribution, any advantage observed in H3 reflects having the fix snippets together with the report rather than report layout alone. H1 (comprehension) and H2 (prioritisation) isolate report presentation before participants edit configuration files.

- **Experimenter bias.** The team built CipherAudit, so instructions are scripted, the facilitator does not help with tasks, and remediation success is scored automatically by both `testssl.sh` and CipherAudit rather than by subjective judgment.

- **Ground-truth errors.** Manifests are reviewed by a second person against runtime container evidence (`nginx -V`/`httpd -V`, `openssl ciphers -v`, `openssl s_client`) and frozen before the evaluation run; `testssl.sh` disagreements follow the adjudication log.

- **Engine dependence.** Errors in SSLyze would propagate into CipherAudit. The cross-check with `testssl.sh` and the controlled scenarios reduce but do not remove this risk.

- **External validity.** Lab configurations are simpler than production systems, and the sample is small and drawn largely from Ghana. Results are reported with these limits stated.

## **3.6. System Integration and Process Workflow**

## **3.6.1. Process Flow of an Assessment**

Figure 3.6 shows the flow of a live assessment.

```
[ Operator starts scan ]
          |
          v
1. Authorisation gate (--i-have-permission or prompt; refusal -> exit code 2)
          |
          v
2. Target guard (resolve DNS once, block private/metadata ranges unless --allow-private, pin IP)
          |
          v
3. Evidence collection (SSLyze adapter + RFC 10024 hybrid-group probe)
          |
          v
4. ScanResult (normalised facts only)
          |
          v
5. Evaluation layer (apply pinned rule pack -> classify, score heuristic, cap, prioritise)
          |
          v
6. Remediation & reporting (attach nginx/Apache fixes + write terminal/JSON/HTML
   with owner-only permissions and content_sha256 integrity checksum)
```

**_Figure 3.6: Process flow of a CipherAudit assessment_**

1. **Authorisation.** The operator starts a scan. CipherAudit asks them to confirm that they own the target or have written permission, unless `--i-have-permission` is passed. A refusal ends the run with exit code 2. The confirmation method and time are recorded.

2. **Target checks.** The hostname is resolved. Private addresses are rejected unless `--allow-private` is set, and the resolved IP is pinned for the rest of the scan.

3. **Evidence collection.** The SSLyze adapter runs its scan commands; the hybrid-group probe runs if needed. Results are normalised into a `ScanResult`.

4. **Evaluation.** The rule pack is applied, findings are classified, the score is computed and findings are ordered by priority.

5. **Remediation.** nginx and Apache remediation, side effects and verification steps are attached to each finding.

6. **Reporting.** JSON, terminal and HTML reports are written with owner-only permissions and a `content_sha256` integrity checksum.

7. **Verification (later).** After the operator applies a fix, `cipheraudit verify` retests the specific finding and runs the full rule set on the new evidence.

## **3.6.2. Network Handling, Rate Limiting and Error Handling**

Every connection has a timeout (5 seconds by default) and passes through a rate limiter (four new connections per second per host by default), configured through SSLyze's concurrency settings and applied to the hybrid-group probe. A timeout or reset is recorded as `inconclusive` and never treated as evidence that a feature is absent. If the target port does not speak TLS, CipherAudit stops with exit code 3 and a plain message rather than a stack trace. One failing scan command does not abort the others; its error is stored in the `ScanResult` and listed in the report.

# **CHAPTER 4**

# **RESULTS AND DISCUSSION**

This chapter reports the implementation outcomes and evaluation results for CipherAudit across Objectives 1 to 4 and Research Questions RQ1 to RQ4. Sections 4.1 to 4.4 present implemented system metrics, automated safeguard tests, controlled 21-container live detection results, cross-checks against `testssl.sh` 3.2, rule-pack standards mappings, readability scores, weight sensitivity analyses, remediation verification and static configuration-file parity. Sections 4.3 and 4.5 also document the current pre-collection status of the human-subject evaluation strands (the RQ2 independent expert panel and the RQ4 exploratory user study), detailing the completed instruments and analysis pipelines without fabricating uncollected participant ratings. Section 4.6 discusses the technical and design implications of the findings.

## **4.1. System Implementation and Safeguard Verification (Objective 1)**

CipherAudit (`version 0.1.0`) was implemented in Python 3.13 across the six-layer architecture specified in Section 3.3.1: the Typer and Rich CLI (`src/cipheraudit/cli.py`), orchestrator (`src/cipheraudit/orchestrator.py`), fact-only evidence layer (`src/cipheraudit/evidence/`), standards-mapped evaluation layer (`src/cipheraudit/evaluation/`), stack-specific remediation layer (`src/cipheraudit/remediation/diff.py`) and multi-format reporting layer (`src/cipheraudit/report/`). Typed models in `src/cipheraudit/models/` use Pydantic v2 (Colvin et al., 2026) to enforce the strict separation between observed facts (`ScanResult`) and interpretive judgments (`Finding`, `ScoreBreakdown`, `PqReadiness` and `Report`).

Data tables shipped with the implementation comprise `353` IANA cipher suites with strength and key-exchange metadata (`ciphers.json`), `57` named key-exchange groups including all three RFC 10024 hybrid ML-KEM groups (`groups.json`), `12` pinned publications (`standards.yaml`) matching Table 2.2, and version `1.0.0` of the scoring rule pack (`rules.yaml`, `29` rules). Across the core codebase (`src/cipheraudit/`), evaluation scripts (`eval/`) and unit tests (`tests/unit/`), static type checking (`mypy` across `50` source files, strict on `cipheraudit.*`), `ruff` linting and all `183` offline unit tests (`173` core, safeguard and benchmark-harness tests plus `10` RQ2/RQ4 statistical-pipeline tests in `tests/unit/test_rq2_rq4_scripts.py`) pass across the Windows, Linux and macOS continuous integration matrix (`.github/workflows/ci.yml`).

**Automated readability verification.** Every plain-language explanation in `rules.yaml` was verified against the NFR-7 ceiling (Flesch-Kincaid grade level $\le 10.0$) using `flesch_kincaid_grade` in `tests/unit/test_data.py`. All `29/29` rules passed (`min = 3.67`, `max = 8.73`, `mean = 6.23`). As documented in `eval/pre_freeze_audit_report.md`, `test_data.py` splits sentences on `[.!?]+`, which treats internal dots inside TLS/SSL version numbers (`2.0`, `3.0`, `1.0`, `1.1`, `1.2`, `1.3`) as sentence breaks on five rules (`PROTO_SSL2_ENABLED`, `PROTO_SSL3_ENABLED`, `PROTO_LEGACY_TLS`, `PROTO_TLS13_MISSING` and `CIPHER_CBC`). Recomputing those five items with true prose boundaries raises their scores from `3.67–4.15` to `4.81–5.86`, leaving all `29/29` rules well below the `10.0` ceiling. Every plain-language entry explains what is wrong and why it matters; `28/29` entries state the remediation action inside `plain`, while `HSTS_MISSING` states what is absent in `plain` and supplies the exact header syntax in the adjacent `remediation` field.

**Controlled-environment engineering adjustments.** Building the isolated Docker lab (`lab/docker-compose.yml`) and executing pre-freeze checks exposed several runtime constraints in modern TLS stacks that required documented engineering refinements before freezing the benchmark:

1. **Legacy OpenSSL source builds (`S04`, `S05`, `S06`, `S17`, `S18`, `S19`, `S20`).** Modern OpenSSL `3.5` in `nginx:1.28.3-alpine` removes 3DES, RC4, SSL 3.0 and Heartbleed. Dedicated `nginx` (`1.28.3`) and Apache `httpd` (`2.4.69`) images (`lab/images/`) were built from SHA-256-pinned tarballs using OpenSSL `1.1.1w` (`S04`, `S19`, `S20`), `1.0.2u` (`S05`, `S06`), `1.0.1f` (`S18`) and `1.1.1w` with `zlib` enabled (`S17`). Because `nginx` compiles with `SSL_OP_NO_COMPRESSION`, `S17` (CRIME) runs on Apache with `SSLCompression on` and `SSLOpenSSLConfCmd Options Compression`. Unavoidable OpenSSL library side effects (`PROTO_TLS13_MISSING` on `1.0.2u`/`1.0.1f`, `VULN_CCS_INJECTION` on `1.0.1f`, and `CIPHER_CBC` on `S03`/`S06`) were recorded in the committed manifests prior to benchmark execution.

2. **Split HSTS scenarios (`S15a`, `S15b`) and `S16` hybrid controls.** Scenario `S15` in Table 3.7 was instantiated as two simultaneously running Apache containers (`S15a` without HSTS; `S15b` with `max-age=300`), giving `21` containers across the `20` Table 3.7 scenario families. Scenario `S16` (`lab/scenarios/S16/nginx.conf`) enables `X25519MLKEM768` alongside classical curves while leaving `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` disabled, enabling both positive (`supported`) and negative (`not_supported`) `pq_probe.py` branches to be verified on one live target while `S05`, `S06` and `S18` exercise the skipped (`pq_groups=None`) path when TLS 1.3 is absent.

3. **DER SHA-1 certificate signing and trust separation (`S13`, `S14`).** Because `cryptography` 46+ blocks `CertificateBuilder.sign(..., SHA1)`, `lab/pki/gen_certs.py` implements `_sign_sha1_rsa` to construct the DER-encoded SHA-1 leaf certificate for `S14`. In `src/cipheraudit/evidence/certificate.py`, `assess_trust` re-validates chains within the leaf's validity window and sets `reason="unverifiable_signature"` (`trusted=None`) for SHA-1/MD5 and `reason="weak_key"` (`trusted=None`) for 1024-bit RSA (`S13`), preventing expiry, hostname mismatch, weak keys or SHA-1 signatures from emitting spurious `CERT_UNTRUSTED` findings.

4. **Server cipher order (`cipher_order.py`) and pre-TLS-1.3 rule gating.** Because SSLyze 6.3.1 (Diquet, 2026b) does not directly report server cipher preference, `src/cipheraudit/evidence/cipher_order.py` issues two ordinary `nassl` handshakes (`offer_set` and `decide`) with reversed suite lists, and `CIPHER_NO_SERVER_ORDER` fires only when weaker (non-AEAD or non-forward-secret) suites are accepted alongside client preference (`S08` fires while `S01` does not). In `src/cipheraudit/evidence/sslyze_adapter.py` and `rules.py`, `CONFIG_NO_SECURE_RENEGOTIATION` and `CONFIG_NO_FALLBACK_SCSV` are gated on pre-TLS-1.3 support, with `fallback_scsv` further gated on offering at least two protocol versions (`S02` and `S18`).

**Safeguard verification (T1 to T7).** All seven STRIDE safeguards defined in Table 3.3 were verified by automated unit tests (`tests/unit/test_cli.py`, `test_target_guard.py`, `test_config_mode.py`, `test_pq_probe.py`) and build-time lockfiles. Table 4.1 summarises the observed results.

**_Table 4.1: Automated safeguard verification results (T1–T7)_**

| **ID** | **STRIDE threat** | **Implemented safeguard and module** | **Automated verification scope** | **Result** |
|---|---|---|---|---|
| T1 | Unauthorised scanning | Interactive `[y/N]` prompt or `--i-have-permission` (`cli.py::authorize`, `EXIT_UNAUTHORIZED = 2`); single-host parser (`target_guard.py::parse_target`); `Authorization` block in every `Report` | `test_refusing_permission_exits_2_without_scanning`, `test_target_list_rejected`, `test_parse_target_refuses_anything_but_one_host` (11 invalid target strings rejected) | Pass |
| T2 | Internal-network scanning and DNS rebinding | Single DNS resolution pinned in `PinnedTarget`; blocks loopback, RFC 1918, CGNAT, link-local/`169.254.169.254`, IPv6 ULA/link-local and IPv4-mapped addresses unless `--allow-private` (`target_guard.py`, `EXIT_REFUSED = 4`) | `test_private_target_refused_before_permission_prompt`, `test_blocked_ranges` (16 blocked addresses), `test_public_addresses_allowed` (5 public addresses), `test_first_address_is_pinned`, `test_pinned_private_address_rejected_even_with_public_alternatives`, `test_probe_one_supported_group` (connects strictly to pinned IP) | Pass |
| T3 | Misuse of uploaded configuration files | Parse-only tokenizer/parser (`config_parser.py`), in-bundle `include` containment, `524,288`-byte single-file and `2,097,152`-byte total caps, depth caps (`MAX_INCLUDE_DEPTH = 5`, `MAX_BLOCK_DEPTH = 16`), PEM private-key refusal (`EXIT_REFUSED = 4`), in-memory unified diff | `test_t3_refuses_private_key_block`, `test_t3_refuses_include_traversal_and_absolute_paths`, `test_t3_allows_in_bundle_include`, `test_t3_refuses_oversized_and_deeply_nested_config`, `test_config_diff_and_cli_scan_never_edits_source` (source file verified unchanged) | Pass |
| T4 | Unauthorised access to reports | Owner-only file permissions (`report/security.py::write_owner_only` using POSIX `0o600` or Windows `icacls /inheritance:r /grant:r`); `--redact` target scrubbing (`[REDACTED-HOST]`, `[REDACTED-IP]`) | `test_scan_redact_checksum_and_html_order` (host and IP absent from JSON and HTML), `test_owner_only_permissions_helpers` (verifies POSIX `0o600` and rejects `BUILTIN\Users`, `Everyone`, `Authenticated Users` on Windows) | Pass |
| T5 | Report corruption or tampering | Canonical JSON `content_sha256` checksum (`compute_content_sha256`, `verify_content_sha256`), plus `tool_version`, `engine_version` and `rule_pack_version` metadata | `test_scan_redact_checksum_and_html_order` (`verify_content_sha256` returns `True` on valid report and `False` after mutating `score` to `100`) | Pass (integrity checksum; external signing deferred to hosted mode) |
| T6 | Harm to target / denial of service | Per-host `RateLimiter` (default `4` conn/s), `5 s` timeouts, `CONCURRENT_CONNECTIONS = 4`, `RENEGOTIATION_ATTEMPTS = 1`, memory-disclosure checks retain status flags only, PQ probe closes after first `ServerHello` or `Alert` (`MAX_RESPONSE = 32 KiB`) | `test_rate_limiter_rejects_nonpositive_rate`, `test_probe_one_supported_group` (single `ClientHello`, socket closed), `test_probe_stops_reading_an_endless_stream`, and `test_scan_completes_without_command_errors` (all 21 lab containers responsive) | Pass |
| T7 | Compromised dependency / build drift | Hash-pinned `requirements.lock` (`22` runtime packages, `571` SHA-256 hashes) and `requirements-dev.lock` (`33` packages, `849` SHA-256 hashes); CI `--require-hashes`; SHA-256-verified lab tarballs; `engine.version` stamped per scan | `.github/workflows/ci.yml` (`ubuntu-latest`, `windows-latest`, `macos-latest`), `lab/images/*/Dockerfile` checksum verification | Pass |

## **4.2. Controlled Test Environment and Detection Accuracy (RQ1, Objective 2)**

The controlled benchmark comprises `21` running Docker containers (`S01`–`S14`, `S15a`, `S15b`, `S16`–`S20`) across the `20` Table 3.7 scenario families on an internal-only Docker network (`internal: true`). All `21` manifests in `lab/manifests/*.yaml` partition the exact `29`-rule vocabulary cleanly with zero overlap or omissions, producing `21 x 29 = 609` rule-container evaluation pairs (`33` expected positives across `20` uniquely instantiated rules, plus `576` expected negatives). Pre-freeze automated parity checks (`eval/pre_freeze_audit_report.md`) confirmed `21/21` manifest-to-configuration parity, while final second-member human sign-off and git freeze tagging (`v1.0.0-eval-freeze`) remain tracked in Section 1D of that audit report.

In the recorded live Docker evaluation (`tasks/todo.md`, `PRD.md`, `TRD.md`), the live lab test suite (`tests/lab/test_adapter_live.py` and `tests/lab/test_pq_probe_live.py`) passed all `76/76` assertions with zero SSLyze command errors across all `21` containers, zero false `CERT_UNTRUSTED` alerts across all `15` lab-CA-signed valid-chain containers, and `3/3` live RFC 10024 hybrid-probe assertions (`S16` accepting `X25519MLKEM768` and rejecting `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`; `S01` rejecting all three; `S05` skipping the probe because TLS 1.3 is absent). Evaluating the live scans with `eval/detect.py` (`evaluate_detection`) yielded `21/21` exact scenario matches (`exact_match_rate = 1.000`), `TP = 33`, `FP = 0`, `FN = 0`, `TN = 576`, micro-averaged precision of `1.000` (95% Wilson CI `[0.8957, 1.0000]`), micro-averaged recall of `1.000` (95% Wilson CI `[0.8957, 1.0000]`), `F1 = 1.000`, and `0` inconclusive results (Wilson, 1927). Table 4.2 details every container's configuration, expected findings, deterministic score, grade and post-quantum readiness.

**_Table 4.2: Per-scenario detection accuracy, Configuration Severity Score, grade and post-quantum readiness across the 21 controlled containers (S01–S20)_**

| **ID** | **Server & OpenSSL build** | **Expected findings (count)** | **Exact match** | **Deduct / Cap** | **Score (Grade)** | **PQ readiness** |
|---|---|---|---|---|---|---|
| S01 | nginx 1.28.3 (OpenSSL 3.5) | None (`0`; 29 negatives) | Yes | 0 / None | 100 (A) | Not ready (0/3) |
| S02 | nginx 1.28.3 (OpenSSL 3.5) | None (`0`; 29 negatives) | Yes | 0 / None | 100 (A) | Not ready (0/3) |
| S03 | nginx 1.28.3 (OpenSSL 3.5) | `PROTO_LEGACY_TLS`, `CIPHER_CBC` (`2`) | Yes | 11 / 89 (non-binding) | 89 (B) | Not ready (0/3) |
| S04 | Apache 2.4.69 (OpenSSL 1.1.1w) | `PROTO_LEGACY_TLS`, `CIPHER_64BIT_BLOCK` (`2`) | Yes | 16 / 89 (non-binding) | 84 (B) | Not ready (0/3) |
| S05 | nginx 1.28.3 (OpenSSL 1.0.2u) | `CIPHER_RC4`, `CIPHER_NO_FORWARD_SECRECY`, `PROTO_TLS13_MISSING` (`3`) | Yes | 31 / 89 (non-binding) | 69 (D) | Not ready (no TLS 1.3) |
| S06 | Apache 2.4.69 (OpenSSL 1.0.2u) | `PROTO_SSL3_ENABLED`, `PROTO_TLS13_MISSING`, `CIPHER_CBC` (`3`) | Yes | 26 / 59 (binds; raw 74) | 59 (F) | Not ready (no TLS 1.3) |
| S07 | nginx 1.28.3 (OpenSSL 3.5) | `DH_WEAK` (`1`) | Yes | 20 / 89 (non-binding) | 80 (B) | Not ready (0/3) |
| S08 | nginx 1.28.3 (OpenSSL 3.5) | `CIPHER_NO_SERVER_ORDER`, `CIPHER_CBC` (`2`) | Yes | 6 / None | 94 (A) | Not ready (0/3) |
| S09 | nginx 1.28.3 (OpenSSL 3.5) | `CERT_EXPIRED` (`1`) | Yes | 40 / 59 (binds; raw 60) | 59 (F) | Not ready (0/3) |
| S10 | nginx 1.28.3 (OpenSSL 3.5) | `CERT_UNTRUSTED` (`1`) | Yes | 40 / 59 (binds; raw 60) | 59 (F) | Not ready (0/3) |
| S11 | Apache 2.4.69 (OpenSSL 3.5) | `CERT_HOSTNAME_MISMATCH` (`1`) | Yes | 40 / 59 (binds; raw 60) | 59 (F) | Not ready (0/3) |
| S12 | nginx 1.28.3 (OpenSSL 3.5) | `CERT_INCOMPLETE_CHAIN` (`1`) | Yes | 20 / 89 (non-binding) | 80 (B) | Not ready (0/3) |
| S13 | nginx 1.28.3 (OpenSSL 3.5) | `CERT_WEAK_KEY` (`1`) | Yes | 20 / 89 (non-binding) | 80 (B) | Not ready (0/3) |
| S14 | nginx 1.28.3 (OpenSSL 3.5) | `CERT_WEAK_SIGNATURE` (`1`) | Yes | 20 / 89 (non-binding) | 80 (B) | Not ready (0/3) |
| S15a | Apache 2.4.69 (OpenSSL 3.5) | `HSTS_MISSING` (`1`) | Yes | 8 / None | 92 (A) | Not ready (0/3) |
| S15b | Apache 2.4.69 (OpenSSL 3.5) | `HSTS_SHORT` (`1`) | Yes | 3 / None | 97 (A) | Not ready (0/3) |
| S16 | nginx 1.28.3 (OpenSSL 3.5) | None (`0`; 29 negatives) | Yes | 0 / None | 100 (A) | Ready (`X25519MLKEM768`) |
| S17 | Apache 2.4.69 (OpenSSL 1.1.1w + zlib) | `VULN_CRIME` (`1`) | Yes | 20 / 89 (non-binding) | 80 (B) | Not ready (0/3) |
| S18 | nginx 1.28.3 (OpenSSL 1.0.1f) | `VULN_HEARTBLEED`, `VULN_CCS_INJECTION`, `PROTO_TLS13_MISSING` (`3`) | Yes | 63 / 59 (raw 37 < 59) | 37 (F) | Not ready (no TLS 1.3) |
| S19 | Apache 2.4.69 (OpenSSL 1.1.1w) | `PROTO_LEGACY_TLS`, `CIPHER_64BIT_BLOCK`, `CIPHER_NO_FORWARD_SECRECY`, `CIPHER_CBC` (`4`) | Yes | 27 / 89 (non-binding) | 73 (C) | Not ready (0/3) |
| S20 | nginx 1.28.3 (OpenSSL 1.1.1w) | `PROTO_LEGACY_TLS`, `CIPHER_64BIT_BLOCK`, `CIPHER_NO_FORWARD_SECRECY`, `CIPHER_CBC` (`4`) | Yes | 27 / 89 (non-binding) | 73 (C) | Not ready (0/3) |

**Scope of live versus synthetic verification.** Across the `29` rules in `rules.yaml`, `20` rules had live positive triggers across the `21` containers (`33` true positives). The remaining `9` rules had `0` live positive instances in Table 3.7 and were verified negatively (`must_not_find`) across all `21` live containers: four (`CIPHER_EXPORT`, `CERT_EXPIRING_SOON`, `CONFIG_NO_SECURE_RENEGOTIATION` and `CONFIG_NO_FALLBACK_SCSV`) have direct positive `evaluate()` unit tests in `tests/unit/test_evaluation.py`; one (`CERT_NOT_YET_VALID`) is verified at the `assess_trust` evidence layer in `tests/unit/test_certificate.py` (`test_not_yet_valid_leaf`) and mapped in `rules.py`; and four (`PROTO_SSL2_ENABLED`, `CIPHER_NULL`, `CIPHER_ANON` and `VULN_ROBOT`) are covered by catalog completeness, manifest vocabulary, `make_finding` monotonicity tests (`tests/unit/test_data.py`, `test_manifests.py`, `test_evaluation.py`) and live negative runs. Consistent with Section 1.5, live RQ1 precision and recall claims apply strictly to the `20` rules instantiated positively and `29` rules checked negatively in the `21` containers.

**Cross-check against `testssl.sh` 3.2.** To guard against shared blind spots between manifests and SSLyze, `eval/compare_testssl.py` compared CipherAudit's protocol booleans and per-protocol accepted cipher suite hex codes against `drwetter/testssl.sh:3.2` (Wetter, 2026) on four representative containers (`s01`, `s02`, `s05`, `s20`) and against the captured JSON fixture (`tests/fixtures/testssl-modern.json`) in `tests/unit/test_compare_testssl.py`. As shown in Table 4.3, zero protocol or cipher mismatches were observed across all four live scenarios (`0 mismatch(es)`).

**_Table 4.3: Cross-check comparison between CipherAudit and testssl.sh 3.2_**

| **Target / fixture** | **Protocols compared** | **Per-protocol cipher suites compared** | **Protocol mismatches** | **Cipher mismatches** | **Scope note** |
|---|---|---|---|---|---|
| `s01` (live Docker) | SSLv2–TLS 1.3 | TLS 1.2, TLS 1.3 | 0 | 0 | Modern Mozilla v6.0 baseline |
| `s02` (live Docker) | SSLv2–TLS 1.3 | TLS 1.3 only | 0 | 0 | TLS 1.3-only control |
| `s05` (live Docker) | SSLv2–TLS 1.3 | TLS 1.2 (incl. RC4, static RSA) | 0 | 0 | OpenSSL `1.0.2u` legacy build |
| `s20` (live Docker) | SSLv2–TLS 1.3 | TLS 1.0–1.3 (incl. 3DES, CBC) | 0 | 0 | OpenSSL `1.1.1w` mixed default (`73`, C) |
| `testssl-modern.json` (unit fixture) | SSLv2–TLS 1.3 | TLS 1.2 (`0xC02B, 0xC02C, 0xCCA9`), TLS 1.3 (`0x1301–0x1303`) | 0 | 0 | Unit test also confirms injected mismatches (`0xC030`) fail |

## **4.3. Standards Mapping, Severity Heuristic and Weight Sensitivity (RQ2, Objective 3)**

Rule pack `1.0.0` encodes `29` rules linked to `57` `(std, section)` pairs drawn from `7` of the `12` entries in `standards.yaml` (`NIST-SP-800-52r2`: `25` citations; `RFC-9325`: `19`; `NIST-SP-800-131Ar2`: `5`; `MOZILLA-TLS-v6`: `5`; `NIST-SP-800-57p1r5`: `1`; `RFC-8996`: `1`; `RFC-9846`: `1`), while `pq_readiness()` also cites `RFC-10024` (section `3`) and `FIPS-203` (section `1`). Automated tests (`tests/unit/test_data.py::test_standards_registry_and_rule_refs`) confirmed `57/57` citations resolve to recorded sections and `0` scoring rules reference the draft `NIST-SP-800-131Ar3-ipd` entry (Barker & Roginsky, 2024). Table 4.4 lists every rule's standards references, factor ratings, severity class, deduction, score cap, effort level and Flesch-Kincaid grade.

**_Table 4.4: Rule pack 1.0.0 standards mappings, factor ratings, severity classes, deductions, caps and readability levels (29 rules)_**

| **#** | **Rule ID** | **Standards references (`standards.yaml`)** | **S** | **E** | **I** | **X** | **B** | **Class** | **Ded.** | **Cap** | **Effort** | **FK** |
|---:|---|---|---:|---:|---:|---:|---:|---|---:|---:|---:|---:|
| 1 | `PROTO_SSL2_ENABLED` | `NIST-SP-800-52r2` (3.1); `RFC-9325` (3.1.1) | 3 | 2 | 2 | 2 | 9 | Critical | -40 | 59 | 1 | 3.67 |
| 2 | `PROTO_SSL3_ENABLED` | `NIST-SP-800-52r2` (3.1); `RFC-9325` (3.1.1) | 3 | 2 | 1 | 1 | 7 | High | -20 | 59 | 1 | 4.43 |
| 3 | `PROTO_LEGACY_TLS` | `RFC-8996` (Abstract, Section 1); `NIST-SP-800-52r2` (3.1) | 3 | 1 | 1 | 1 | 6 | Medium | -8 | 89 | 1 | 3.72 |
| 4 | `PROTO_TLS13_MISSING` | `NIST-SP-800-52r2` (3.1.2); `RFC-9846` (1.2) | 2 | 0 | 1 | 1 | 4 | Low | -3 | None | 1 | 4.15 |
| 5 | `CIPHER_NULL` | `NIST-SP-800-52r2` (3.3.1); `RFC-9325` (4.2) | 3 | 3 | 2 | 2 | 10 | Critical | -40 | 59 | 2 | 5.53 |
| 6 | `CIPHER_ANON` | `NIST-SP-800-52r2` (3.3.1); `RFC-9325` (4.2) | 3 | 2 | 2 | 2 | 9 | Critical | -40 | 59 | 2 | 6.71 |
| 7 | `CIPHER_EXPORT` | `NIST-SP-800-131Ar2` (2); `RFC-9325` (4.2) | 3 | 2 | 2 | 2 | 9 | Critical | -40 | 59 | 2 | 6.90 |
| 8 | `CIPHER_RC4` | `NIST-SP-800-52r2` (3.3.1); `RFC-9325` (4.2.1) | 3 | 2 | 1 | 1 | 7 | High | -20 | 89 | 2 | 4.79 |
| 9 | `CIPHER_64BIT_BLOCK` | `NIST-SP-800-131Ar2` (2); `RFC-9325` (4.2.1) | 3 | 1 | 1 | 1 | 6 | Medium | -8 | 89 | 2 | 7.98 |
| 10 | `CIPHER_NO_FORWARD_SECRECY` | `NIST-SP-800-52r2` (3.3.1); `RFC-9325` (4.2) | 2 | 1 | 2 | 1 | 6 | Medium | -8 | None | 2 | 7.09 |
| 11 | `CIPHER_CBC` | `MOZILLA-TLS-v6` (Intermediate); `NIST-SP-800-52r2` (3.3.1) | 1 | 1 | 1 | 1 | 4 | Low | -3 | None | 2 | 4.08 |
| 12 | `CIPHER_NO_SERVER_ORDER` | `MOZILLA-TLS-v6` (Intermediate); `NIST-SP-800-52r2` (3.3.1) | 1 | 1 | 1 | 1 | 4 | Low | -3 | None | 1 | 4.45 |
| 13 | `DH_WEAK` | `NIST-SP-800-131Ar2` (Table 2); `RFC-9325` (4.2) | 3 | 1 | 2 | 1 | 7 | High | -20 | 89 | 2 | 6.01 |
| 14 | `CERT_EXPIRED` | `NIST-SP-800-52r2` (3.4.1.1); `RFC-9325` (6.1) | 3 | 2 | 2 | 2 | 9 | Critical | -40 | 59 | 3 | 5.14 |
| 15 | `CERT_NOT_YET_VALID` | `NIST-SP-800-52r2` (3.4.1.1); `RFC-9325` (6.1) | 3 | 2 | 2 | 2 | 9 | Critical | -40 | 59 | 3 | 5.14 |
| 16 | `CERT_UNTRUSTED` | `NIST-SP-800-52r2` (3.4.1.1); `RFC-9325` (6.1) | 3 | 2 | 2 | 2 | 9 | Critical | -40 | 59 | 3 | 7.75 |
| 17 | `CERT_INCOMPLETE_CHAIN` | `NIST-SP-800-52r2` (3.4.1.1); `RFC-9325` (6.1) | 3 | 1 | 2 | 2 | 8 | High | -20 | 89 | 1 | 6.27 |
| 18 | `CERT_HOSTNAME_MISMATCH` | `NIST-SP-800-52r2` (3.4.1.1); `RFC-9325` (6.1) | 3 | 2 | 2 | 2 | 9 | Critical | -40 | 59 | 3 | 6.71 |
| 19 | `CERT_EXPIRING_SOON` | `NIST-SP-800-52r2` (3.4.1.1); `MOZILLA-TLS-v6` (Recommended) | 1 | 0 | 1 | 2 | 4 | Low | -3 | None | 3 | 6.49 |
| 20 | `CERT_WEAK_KEY` | `NIST-SP-800-131Ar2` (Table 1); `NIST-SP-800-57p1r5` (5.6.1) | 3 | 1 | 2 | 2 | 8 | High | -20 | 89 | 3 | 5.90 |
| 21 | `CERT_WEAK_SIGNATURE` | `NIST-SP-800-131Ar2` (Table 8); `NIST-SP-800-52r2` (3.4.1.1) | 3 | 2 | 2 | 1 | 8 | High | -20 | 89 | 3 | 7.09 |
| 22 | `CONFIG_NO_SECURE_RENEGOTIATION` | `NIST-SP-800-52r2` (3.6); `RFC-9325` (3.5) | 3 | 2 | 2 | 1 | 8 | High | -20 | 89 | 3 | 8.01 |
| 23 | `CONFIG_NO_FALLBACK_SCSV` | `NIST-SP-800-52r2` (3.1.1); `RFC-9325` (3.1.2) | 2 | 1 | 1 | 1 | 5 | Medium | -8 | None | 3 | 8.73 |
| 24 | `HSTS_MISSING` | `NIST-SP-800-52r2` (4.5.2); `MOZILLA-TLS-v6` (Recommended) | 2 | 1 | 1 | 2 | 6 | Medium | -8 | None | 1 | 8.39 |
| 25 | `HSTS_SHORT` | `MOZILLA-TLS-v6` (Recommended); `NIST-SP-800-52r2` (4.5.2) | 1 | 1 | 1 | 1 | 4 | Low | -3 | None | 1 | 4.08 |
| 26 | `VULN_HEARTBLEED` | `NIST-SP-800-52r2` (3.1) | 0 | 3 | 3 | 2 | 8 | Critical | -40 | 59 | 3 | 7.75 |
| 27 | `VULN_CCS_INJECTION` | `RFC-9325` (3.1.1); `NIST-SP-800-52r2` (3.1) | 2 | 2 | 2 | 2 | 8 | High | -20 | None | 3 | 7.47 |
| 28 | `VULN_CRIME` | `NIST-SP-800-52r2` (3.6); `RFC-9325` (3.3) | 3 | 2 | 1 | 1 | 7 | High | -20 | 89 | 1 | 7.86 |
| 29 | `VULN_ROBOT` | `RFC-9325` (4.2); `NIST-SP-800-52r2` (3.3.1) | 3 | 2 | 2 | 1 | 8 | High | -20 | 89 | 2 | 8.37 |

*Note:* `PROTO_SSL2_ENABLED` and `PROTO_SSL3_ENABLED` carry `obsolete_ssl: true`, enforcing a maximum score cap of `59` (grade F). `VULN_HEARTBLEED` triggers the Critical floor (`E=3` and `I=3`) despite `S=0`. Mean Flesch-Kincaid grade across all `29` rules is `6.23`.

**Scoring properties and weight sensitivity analysis.** Formal property checks in `tests/unit/test_evaluation.py::test_score_monotonicity_and_determinism` verified across all `29` rules that appending any finding never increases the score, removing a finding never lowers it, and priority sorting (`prioritise`) is invariant to input ordering. Single-factor weight sensitivity analysis (`cipheraudit.evaluation.scoring::sensitivity_analysis`) was executed across all `21` controlled lab containers, varying each weight (`S`, `E`, `I`, `X`) across `{0.50, 0.75, 1.00, 1.25, 1.50}` while fixing the remaining three at `1.00` and keeping the `E=3, I=3` Critical floor and compliance caps (`59`, `89`) invariant (Section 3.5.2). Table 4.5 reports all `20` perturbation settings.

**_Table 4.5: Single-factor weight sensitivity analysis across the 21 controlled containers (weights 0.50 to 1.50 in steps of 0.25)_**

| **Factor** | **Weight** | **Class changes** | **Grade changes** | **Kendall's $\tau_b$** | **Affected rules / scenarios** |
|---|---:|---:|---:|---:|---|
| S | 0.50 | 4 | 1 | 0.9063 | `CIPHER_RC4`, `PROTO_SSL3_ENABLED`, `DH_WEAK`, `VULN_CRIME` (High to Medium); `S05`: 69 (D) to 81 (B) (`S06` held at 59 by obsolete-SSL cap) |
| S | 0.75 | 0 | 0 | 1.0000 | None |
| S | 1.00 | 0 | 0 | 1.0000 | Equal-weight baseline |
| S | 1.25 | 0 | 0 | 1.0000 | None |
| S | 1.50 | 7 | 4 | 0.7789 | `PROTO_LEGACY_TLS` (`S03, S04, S19, S20`) & `CIPHER_64BIT_BLOCK` (`S04, S19, S20`) (Medium to High); `S03`: B to C, `S04`: B to D, `S19/S20`: C to F |
| E | 0.50 | 5 | 2 | 0.8995 | `PROTO_TLS13_MISSING` (`S05, S06, S18`: Low to Medium); `CERT_INCOMPLETE_CHAIN` (`S12`) & `CERT_WEAK_KEY` (`S13`: High to Critical); `S12/S13`: B to F |
| E | 0.75 | 0 | 0 | 1.0000 | None |
| E | 1.00 | 0 | 0 | 1.0000 | Equal-weight baseline |
| E | 1.25 | 0 | 0 | 1.0000 | None |
| E | 1.50 | 0 | 0 | 1.0000 | None |
| I | 0.50 | 0 | 0 | 1.0000 | None |
| I | 0.75 | 0 | 0 | 1.0000 | None |
| I | 1.00 | 0 | 0 | 1.0000 | Equal-weight baseline |
| I | 1.25 | 0 | 0 | 1.0000 | None |
| I | 1.50 | 0 | 0 | 1.0000 | None |
| X | 0.50 | 1 | 1 | 0.9474 | `CERT_WEAK_SIGNATURE` (`S14`: High to Critical); `S14`: 80 (B) to 59 (F) |
| X | 0.75 | 0 | 0 | 1.0000 | None |
| X | 1.00 | 0 | 0 | 1.0000 | Equal-weight baseline |
| X | 1.25 | 0 | 0 | 1.0000 | None |
| X | 1.50 | 0 | 0 | 1.0000 | None |

Across all `20` perturbation settings, `16/20` settings produce zero severity-class changes and zero letter-grade changes ($\tau_b = 1.0000$), including the entire `[0.75, 1.25]` neighbourhood around equal weights (`1.00`) for every factor and the full `[0.50, 1.50]` range for Impact (`I`). Changes occur exclusively at the extreme `0.50` or `1.50` endpoints: raising `S` to `1.50` yields the minimum rank correlation (`tau_b = 0.7789`) because `S=3` rules that are `Medium` at baseline (`B=6`: `PROTO_LEGACY_TLS` and `CIPHER_64BIT_BLOCK`) round up to `B=8` (`High`). Conversely, halving `E` or `X` to `0.50` shrinks the active denominator to `3.50`, so proportional rescaling (`round(weighted * 4.0 / 3.5)`) lifts rules with `B=8` (`CERT_INCOMPLETE_CHAIN`, `CERT_WEAK_KEY`, `CERT_WEAK_SIGNATURE`, where `S=3` and the down-weighted factor equals `1`) from `B=8` (`High`) to `B=9` (`Critical`), lowering `S12`, `S13` and `S14` from `80` (B) to `59` (F). Notice also that `S06` stays at `59` (F) even when `S=0.50` lowers `PROTO_SSL3_ENABLED` from `High` to `Medium`, confirming that the fixed obsolete-SSL cap preserves expected behaviour against weight changes.

**Expert panel validation status (RQ2).** Independent empirical rating by two or three TLS security practitioners has not yet been completed. To support blinded execution without revealing CipherAudit's outputs, a full RQ2 instrument package was constructed under `eval/rq2_expert_panel/`: a blinded worksheet (`eval/rq2_expert_panel/expert_worksheet.md`) presenting the `12` pinned publications, `29` neutral rule triggers (alphabetical), `18` scored scenarios (`S03`–`S15b`, `S17`–`S20`, alphabetical findings) and `8` multi-finding scenarios (`S03`, `S04`, `S05`, `S06`, `S08`, `S18`, `S19`, `S20`); a structured JSON template (`eval/rq2_expert_panel/response_template.json`); and a pure-Python analysis script (`eval/rq2_expert_panel/analyze_rq2.py`) computing ordinal Krippendorff's alpha, tie-corrected Kendall's $W$, linear/quadratic weighted Cohen's kappa, within-one-grade share and Kendall's $\tau_b$. Table 4.6 records the exact protocol coverage and current awaiting-collection state.

**_Table 4.6: Expert panel validation protocol and evaluation status (RQ2)_**

| **RQ2 component** | **Evaluation scope** | **Prepared metrics and pipeline** | **Status** |
|---|---|---|---|
| Part A: Standards mapping | All `29` rules against `standards.yaml` (`12` pinned publications) | Primary-ref exact match, any-ref exact match, same-publication defensible section rate (`analyze_rq2.py::evaluate_standards_mapping`) | Blinded worksheet & pipeline ready; empirical expert ratings pending |
| Part A: Severity classification | All `29` rules (`Critical` to `Info`) | Panel ordinal Krippendorff's alpha; CipherAudit vs consensus linear/quadratic weighted Cohen's kappa and within-1-class share | Blinded worksheet & pipeline ready; empirical expert ratings pending |
| Part B1: Overall scenario grading | `18` scored containers (`S03`–`S15b`, `S17`–`S20`, `17` Table 3.7 families; `S01`, `S02`, `S16` excluded) | Panel ordinal Krippendorff's alpha; CipherAudit vs consensus weighted kappa (`A`–`F`) and within-1-grade share | Blinded worksheet & pipeline ready; empirical expert ratings pending |
| Part B1: Scenario severity ranking | `18` scored containers ranked `1` (most severe) to `18` | Panel tie-corrected Kendall's $W$; CipherAudit score rank vs consensus Kendall's $\tau_b$ | Blinded worksheet & pipeline ready; empirical expert ratings pending |
| Part B2: Fix-first prioritisation | `8` multi-finding scenarios (`S03, S04, S05, S06, S08, S18, S19, S20`) | Mean Kendall's $\tau_b$ and exact fix-order match rate against consensus order | Blinded worksheet & pipeline ready; empirical expert ratings pending |

## **4.4. Remediation Correctness and Configuration-File Analysis (RQ3, Objective 2)**

Remediation correctness was evaluated with `eval/remediate.py` (`evaluate_config_remediation` and `verify_live_remediated_syntax`) across the `11` configuration-snippet-fixable scenarios (`S03`–`S08`, `S15a`, `S15b`, `S17`, `S19`, `S20`), holding `24` targeted weaknesses in total. In-memory remediation (`src/cipheraudit/remediation/diff.py::apply_remediation_to_config`) replaces `ssl_protocols`/`SSLProtocol`, sets the six AEAD ECDHE cipher suites for `ssl_ciphers`/`SSLCipherSuite`, enforces `ssl_prefer_server_ciphers on`/`SSLHonorCipherOrder on`, strips weak `ssl_dhparam`/`DHParameters` lines, sets `SSLCompression off` (removing `SSLOpenSSLConfCmd Options`), and inserts or updates HSTS to `max-age=63072000`. As mandated in Section 3.5.3, the `6` certificate-replacement scenarios (`S09`–`S14`) are separated from directive-snippet metrics (`cert_scenarios_fixed=0` in `RemediationMetrics`), and `S18` (Heartbleed and CCS injection in OpenSSL `1.0.1f`) requires upgrading the TLS library rather than modifying `nginx.conf`.

Offline re-evaluation of the remediated configurations achieved `config_valid_rate = 1.000` (`11/11`), `snippet_fix_rate = 1.000` (`24/24` targeted findings resolved), `regression_rate = 0.000` (`0` newly introduced findings across all `11` configurations), and `verify_agreement_rate = 1.000` (`11/11` post-remediation evaluations scoring `100`, Grade `A`, with `0` remaining findings). Live syntax validation inside the running Docker containers (`verify_live_remediated_syntax`) passed `11/11` `nginx -t` and `/usr/local/apache2/bin/httpd -t` checks, confirming that on Apache `S06` (built against OpenSSL `1.0.2u`, which does not support TLS 1.3), `apply_remediation_to_config(..., tls13_capable=False)` must omit `+TLSv1.3` from `SSLProtocol` for `httpd -t` to succeed. Table 4.7 reports the per-scenario results.

**_Table 4.7: Remediation correctness and verification agreement across snippet-fixable (11 containers) and certificate-replacement (6 containers) scenarios_**

| **Scenario** | **Server** | **Remediation path** | **Before score (Grade)** | **Targeted fixed / total** | **After score (Grade)** | **Diff lines** | **Live syntax (`-t`)** | **Regressions** |
|---|---|---|---|---:|---|---:|---|---|
| S03 | nginx | Directive snippet | 89 (B) | 2 / 2 | 100 (A) | 14 | `nginx -t` pass | 0 |
| S04 | Apache | Directive snippet | 84 (B) | 2 / 2 | 100 (A) | 13 | `httpd -t` pass | 0 |
| S05 | nginx | Directive snippet | 69 (D) | 3 / 3 | 100 (A) | 14 | `nginx -t` pass | 0 |
| S06 | Apache | Directive snippet (`tls13_capable=False` live) | 59 (F) | 3 / 3 | 100 (A) (offline) | 13 | `httpd -t` pass | 0 |
| S07 | nginx | Directive snippet | 80 (B) | 1 / 1 | 100 (A) | 14 | `nginx -t` pass | 0 |
| S08 | nginx | Directive snippet | 94 (A) | 2 / 2 | 100 (A) | 13 | `nginx -t` pass | 0 |
| S15a | Apache | Directive snippet | 92 (A) | 1 / 1 | 100 (A) | 10 | `httpd -t` pass | 0 |
| S15b | Apache | Directive snippet | 97 (A) | 1 / 1 | 100 (A) | 9 | `httpd -t` pass | 0 |
| S17 | Apache | Directive snippet | 80 (B) | 1 / 1 | 100 (A) | 12 | `httpd -t` pass | 0 |
| S19 | Apache | Directive snippet | 73 (C) | 4 / 4 | 100 (A) | 13 | `httpd -t` pass | 0 |
| S20 | nginx | Directive snippet | 73 (C) | 4 / 4 | 100 (A) | 13 | `nginx -t` pass | 0 |
| **Snippet subtotal (11)** | **6 nginx, 5 Apache** | **Config snippets** | **59 (F) to 97 (A)** | **24 / 24 (`1.000`)** | **11/11 Grade A** | **9–14** | **11 / 11 pass** | **0 (`0.000`)** |
| S09–S14 (6) | 5 nginx, 1 Apache | Lab CA replacement / reissue | 59 (F) to 80 (B) | Lab CA workflow (separate) | 100 (A) when valid cert mounted | N/A | Validated separately | 0 |
| S18 (1) | nginx | OpenSSL upgrade (`> 1.0.1f`) | 37 (F) | Out of snippet scope | N/A | N/A | Requires library upgrade | N/A |

**Static configuration-file analysis parity (`--config`).** Using `crossplane` (NGINX, 2026a) for nginx and the project parser for Apache with `nassl` OpenSSL cipher-string expansion (`src/cipheraudit/evidence/config_parser.py`), `tests/unit/test_config_mode.py::test_lab_configs_match_manifest_findings` verified all `14` configuration-driven lab scenarios (`S01`–`S08`, `S15a`, `S15b`, `S16`, `S17`, `S19`, `S20`) against their manifest `expected_findings`. All `14/14` matched identically (`100%` parity), marking findings with `source="config"` and emitting non-destructive unified diffs (`--- a/nginx.conf`, `+++ b/nginx.conf`) while leaving source files untouched. On `S16`, static curve parsing (`ssl_ecdh_curve`) also accurately detected `X25519MLKEM768` readiness (`pq_ready=True`). The remaining `7` containers (`S09`–`S14` certificate defects and `S18` OpenSSL `1.0.1f` binary flaws) depend on runtime X.509 files or compiled TLS library state not visible in HTTP server directives alone.

## **4.5. Exploratory User Study Preparation and Analysis Framework (RQ4, Objective 4)**

Ethical review and human participant recruitment (`N = 20–24` non-security technical staff stratified across `nginx` and `Apache`, plus `2–3` pilot participants) have not yet been executed at this stage. All experimental environments, balanced task materials, scoring rubrics and statistical scripts required for RQ4 execution were implemented and verified:

1. **Matched study scenarios (`study_A` and `study_B`).** Both scenarios (`lab/scenarios/study_A/` and `lab/scenarios/study_B/`) were verified in `tests/unit/test_config_mode.py::test_user_study_scenarios_a_and_b_matched_profiles` for both `nginx.conf` and `httpd.conf`. Scenario A triggers `DH_WEAK` (High, `-20`, `B=7`, effort `2`), `PROTO_LEGACY_TLS` (Medium, `-8`, `B=6`, effort `1`), `CIPHER_64BIT_BLOCK` (Medium, `-8`, `B=6`, effort `2`) and `CIPHER_CBC` (Low, `-3`, `B=4`, effort `2`), yielding `score = 61` (Grade `D`, `39` total deductions) and `16`-line (`nginx`) / `15`-line (`Apache`) target diffs. Scenario B triggers `CIPHER_RC4` (High, `-20`, `B=7`, effort `2`), `HSTS_MISSING` (Medium, `-8`, `B=6`, effort `1`), `CIPHER_NO_FORWARD_SECRECY` (Medium, `-8`, `B=6`, effort `2`) and `CIPHER_NO_SERVER_ORDER` (Low, `-3`, `B=4`, effort `1`), yielding the exact same severity profile (`1 High, 2 Medium, 1 Low`), `score = 61` (Grade `D`, `39` total deductions) and `15`-line (`nginx`) / `13`-line (`Apache`) target diffs. Two compose deployment notes were recorded during pre-freeze checks (`eval/pre_freeze_audit_report.md`; `eval/rq4_user_study/facilitator_guide_and_packets.md`): `study_a` in `lab/docker-compose.yml` currently references `nginx:1.28.3-alpine` (OpenSSL `3.5`) whereas `study_A/nginx.conf` specifies 3DES and `dh1024.pem` without `@SECLEVEL=1` (requiring OpenSSL `1.1.1w` for live 3DES negotiation), and `study_b` runs OpenSSL `1.0.2u` (needed for RC4) which cannot negotiate TLS 1.3 at runtime, so Scenario B baseline CipherAudit HTML reports are generated in `--config` mode to avoid an artefactual `PROTO_TLS13_MISSING` finding.

2. **Facilitator packet and data protection controls.** `eval/rq4_user_study/facilitator_guide_and_packets.md` packages the Academic City University ethics and Ghana Data Protection Act, 2012 (Act 843) pseudonymisation protocol (`P01`–`P24`, separate encrypted consent key, audio destruction immediately after transcript verification, session container teardown), eligibility screening checklist, stratified `G1`–`G4` counterbalancing roster (Table 3.8), verbatim scripts, local offline official documentation logging (`docs_opened_count`), six-question comprehension rubrics (`0–12`), Task 2 alphabetical prioritisation sheets, `15`-minute (`900 s`) Task 3 remediation instructions, immediate post-session confidence and SUS forms (Brooke, 1996), and the post-study semi-structured interview codebook (`6` starter theme tags).

3. **Statistical analysis pipeline (`eval/rq4_user_study/analyze_rq4.py` and `study_data_template.csv`).** The analysis module validates the `28`-column CSV schema, computes per-observation SUS scores and Task 2 Kendall's $\tau_b$, runs paired two-sided Wilcoxon signed-rank tests (exact dynamic programming for $n_{\text{nz}} \le 20$) with matched-pairs rank-biserial correlation ($r_{rb}$) and Fisher-$z$ 95% confidence intervals, applies Holm-Bonferroni adjustment (Holm, 1979) across the three primary outcomes (Table 4.8), and computes all exploratory tests in Table 4.9.

**_Table 4.8: Primary user study outcome family (H1–H3) and Holm-Bonferroni evaluation framework_**

| **Hypothesis** | **Outcome metric** | **Statistical test & effect size** | **Multiplicity adjustment** | **Current status** |
|---|---|---|---|---|
| H1 (Comprehension) | `comprehension_score` (`0`–`12`, six 2-point rubric items) | Paired two-sided Wilcoxon signed-rank test; rank-biserial $r_{rb}$ [95% CI] | Step-down Holm-Bonferroni across `{H1, H2, H3}` | Protocol, rubric & `analyze_rq4.py` ready; awaiting ethics & participant collection |
| H2 (Prioritisation) | `task2_tau_b` (Kendall's $\tau_b$ vs verified reference order) | Paired two-sided Wilcoxon signed-rank test; rank-biserial $r_{rb}$ [95% CI] | Step-down Holm-Bonferroni across `{H1, H2, H3}` | Reference orders (`study_A`, `study_B`) & `analyze_rq4.py` ready; awaiting data collection |
| H3 (Remediation) | `findings_fixed_cipheraudit` and `findings_fixed_testssl` (`0`–`4` targeted findings) | Paired two-sided Wilcoxon signed-rank test (run under both verifiers); $r_{rb}$ [95% CI] | Step-down Holm-Bonferroni across `{H1, H2, H3}` | Matched sandboxes & dual-scanner scoring script ready; awaiting data collection |

**_Table 4.9: Exploratory user study measures and analysis status_**

| **Measure** | **Operationalisation** | **Statistical / analytical procedure** | **Current status** |
|---|---|---|---|
| Full-remediation pass rate | Binary `full_pass` (`4/4` fixed, `config_valid = 1`, `regressions = 0`), scored by CipherAudit & `testssl.sh` | Exact two-sided McNemar binomial test + discordant-pair odds ratio | Implemented in `analyze_rq4.py`; awaiting collection |
| Remediation time | `task_time_sec` (seconds, capped at `900 s`) | Paired Wilcoxon signed-rank + descriptive mean/SD, median/IQR | Implemented in `analyze_rq4.py`; awaiting collection |
| Perceived confidence | Single `1`–`5` rating immediately post-session | Paired Wilcoxon signed-rank + $r_{rb}$ [95% CI] | Implemented in `analyze_rq4.py`; awaiting collection |
| Perceived usability | 10-item System Usability Scale (`0`–`100`) immediately post-session (Brooke, 1996) | `compute_sus_score()` + paired Wilcoxon signed-rank | Implemented in `analyze_rq4.py`; awaiting collection |
| Documentation reliance | `docs_opened_count` from offline `ngx_http_ssl_module` / `mod_ssl` server logs | Paired Wilcoxon signed-rank + descriptive stats | Implemented in `analyze_rq4.py`; awaiting collection |
| Order-effect check | Session 1 between-subjects comparison (`CipherAudit` first vs `Conventional` first) | Two-sided Mann-Whitney $U$ across comprehension, $\tau_b$, fixes, SUS | Implemented in `analyze_rq4.py`; awaiting collection |
| Server-track breakdown | Stratified reporting across `nginx` vs `apache` tracks | `ServerConditionBreakdown` summary tables | Implemented in `analyze_rq4.py`; awaiting collection |
| Qualitative interviews | Post-study semi-structured interviews (audio deleted post-transcription) | Thematic coding using `6` starter codes in `facilitator_guide_and_packets.md` | Interview guide & codebook ready; awaiting collection |

## **4.6. Discussion of Findings**

Four substantive findings emerge from the implemented system and verified technical evaluations.

**First, separating evidence collection from standards-mapped evaluation resolves the "hidden weakness" and attribution gaps without rebuilding commodity scanners.** Delegating SSL 2.0–TLS 1.3 handshake enumeration to SSLyze 6.3.1 while restricting custom wire code to the `229`-line RFC 10024 hybrid-group probe (`pq_probe.py`) and dual-handshake cipher-order probe (`cipher_order.py`) produced `1.000` precision and recall across all `609` rule-container checks and `0` mismatches against `testssl.sh` 3.2 on the four cross-checked hosts. In contrast to tools that conflate X.509 expiry, hostname mismatch, weak RSA keys and SHA-1 signatures into generic trust failures, `certificate.py`'s window-adjusted chain re-validation isolates the exact defect on `S09`–`S14` (`76/76` live lab checks passing). Just as importantly, `S03`, `S04`, `S06`, `S18`, `S19` and `S20` show why runtime build evidence matters: OpenSSL `3.5` silently suppresses 3DES and RC4 directives unless legacy builds or explicit `@SECLEVEL` overrides are used, and OpenSSL `1.0.1f` couples Heartbleed with CVE-2014-0224 (`VULN_CCS_INJECTION`). Recording engine versions and building ground truth from runtime handshakes prevented false-negative manifests.

**Second, the S/E/I/X heuristic behaves predictably under weight perturbation while enforcing non-compensatory safety boundaries.** Across `16/20` weight perturbations (`0.75` to `1.25` for all factors and `0.50` to `1.50` for Impact), zero findings changed class and zero scenarios changed letter grade ($\tau_b = 1.0000$). The four extreme perturbations (`S=0.50`, `S=1.50`, `E=0.50`, `X=0.50`) highlight exactly where expert review in RQ2 should focus: rules sitting on the boundary between `Medium` and `High` (`B=6` with `S=3`: `PROTO_LEGACY_TLS` and `CIPHER_64BIT_BLOCK`) and rules sitting at `B=8` (`CERT_INCOMPLETE_CHAIN`, `CERT_WEAK_KEY`, `CERT_WEAK_SIGNATURE`), which shift when `E` or `X` are halved under proportional rescaling. Meanwhile, fixed compliance caps kept SSL 3.0 (`S06`) at Grade `F` even under `S=0.50`, confirming that the cap mechanism protects against numeric grade inflation (as intended in Section 3.4.4).

**Third, stack-specific remediation and static config-file analysis translate scan findings directly into syntax-valid server changes, with one library-capability boundary.** Achieving `24/24` targeted findings resolved (`1.000` fix rate) with `0` regressions and `14/14` offline config-file parity demonstrates that sharing one rule engine (`evaluation/rules.py`) across live scans and parsed configuration trees (`crossplane` and the Apache parser) prevents divergence between pre-deployment audits and live scans. However, the live syntax verification on `S06` (`OpenSSL 1.0.2u`) revealed an essential operational constraint: emitting `+TLSv1.3` unconditionally fails `httpd -t` on pre-1.1.1 OpenSSL builds. Parameterising `apply_remediation_to_config(..., tls13_capable=...)` resolves syntax errors cleanly, while highlighting that configuration snippets alone cannot remediate library-level defects (`S18` Heartbleed) or certificate-issuance defects (`S09`–`S14`).

**Fourth, strict empirical discipline separates verified technical performance from pending human validation.** While earlier usability studies established that HTTPS deployment complexity causes errors among proficient engineers (Krombholz et al., 2017; Smith et al., 2020) and that guided tooling improves outcomes (Tiefenau et al., 2019), whether CipherAudit's plain-language explanations, priority ordering and stack snippets measurably outperform `testssl.sh` HTML output remains an empirical hypothesis to be tested once Academic City University ethics clearance and expert-panel / participant data collection conclude. Reporting verified benchmark numbers alongside ready-to-run protocols preserves scientific integrity and prevents premature efficacy claims.

# **CHAPTER 5**

# **SUMMARY, CONCLUSION AND RECOMMENDATIONS**

## **5.1. Summary of the Study**

This thesis designed, implemented and evaluated CipherAudit, a standards-mapped TLS server configuration assessment tool tailored for generalist administrators, web developers and junior DevOps staff who are not security specialists. Motivated by the gap between mature cryptographer-oriented scanners (`testssl.sh`, Qualys SSL Labs, SSLyze) and actionable, standards-traceable remediation (Section 2.2.6), the system collects normalised protocol, cipher, key-exchange, X.509 certificate, HTTP header and vulnerability facts (`ScanResult`) via SSLyze 6.3.1, a custom RFC 10024 hybrid ML-KEM probe, a dual-handshake cipher-order probe and offline `nginx`/Apache configuration parsers. An isolated evaluation layer maps evidence through version `1.0.0` of a `29`-rule pack to `12` pinned publications (including NIST SP 800-52 Rev. 2, NIST SP 800-131A Rev. 2, NIST SP 800-57 Part 1 Rev. 5, RFC 8996, RFC 9325, RFC 9846, RFC 10024, FIPS 203 and Mozilla v6.0), computes a documented S/E/I/X Configuration Severity Score clearly distinguished from organisational risk, verifies plain-language readability (`3.67–8.73` Flesch-Kincaid grade), attaches `nginx` and Apache remediation snippets with side effects, and supports targeted re-verification (`cipheraudit verify`).

Evaluation followed two strands. Technically, an isolated `21`-container Docker benchmark spanning all `20` Table 3.7 scenario families (`S01`–`S20`, with `S15a`/`S15b`) verified detection accuracy (RQ1), cross-checked protocol and suite parity against `testssl.sh` 3.2, evaluated scoring properties and `20`-point weight sensitivity (RQ2), and tested offline and live remediation correctness alongside static config-file parity (RQ3). On the human-centred strand, blinded RQ2 expert-panel instruments (`eval/rq2_expert_panel/`) and a counterbalanced within-subjects RQ4 study environment (`study_A`, `study_B`, facilitator packets and `eval/rq4_user_study/analyze_rq4.py`) were built and verified prior to formal human data collection.

## **5.2. Conclusions**

Based on the verified implementation and controlled evaluation results, the study draws the following conclusions across its four objectives and research questions:

1. **System build and safeguards (Objective 1).** CipherAudit satisfies all ten functional requirements (`FR-1` to `FR-10`) and non-functional targets (`NFR-1` to `NFR-7`) in `src/cipheraudit/`. Every STRIDE threat safeguard (`T1` to `T7`) passes automated verification across the `183`-test unit suite (`173` core and safeguard tests plus `10` analysis-pipeline tests) and hash-pinned CI builds on Windows, Linux and macOS, demonstrating that authorisation gating, SSRF/DNS-rebinding protection, uploaded config containment, report redaction, owner-only permissions and non-destructive probing can be built directly into a local CLI assessment workflow.

2. **Detection accuracy (Objective 2, RQ1).** Against the `21`-container controlled environment (`609` rule-container pairs across `29` rules), CipherAudit achieved `21/21` exact scenario matches (`76/76` live lab tests passing), `1.000` micro-averaged precision and recall (95% Wilson CI `[0.8957, 1.0000]`), `0` inconclusive results, accurate RFC 10024 `X25519MLKEM768` hybrid-group detection on `S16`, and `0` protocol or cipher discrepancies against `testssl.sh` 3.2 on `s01`, `s02`, `s05` and `s20`. This performance confirms the reliability of the SSLyze adapter, certificate defect isolator and hybrid-group probe for the `20` positively instantiated rules and `29` negatively tested rules.

3. **Interpretation model, sensitivity and RQ2 status (Objective 3, RQ2).** Rule pack `1.0.0` achieves `100%` traceable section resolution across `57` citations (`0` draft rules in scoring) and monotonic, deterministic scoring. Across `20` weight perturbations (`0.50–1.50`), scenario rankings remain stable (`min tau_b = 0.7789`; `16/20` settings unchanged at `tau_b = 1.0000`), confirming that equal weights (`1.00`) represent a stable baseline. Agreement between CipherAudit's severity classes, grades and priority rankings and independent TLS practitioners remains unmeasured pending completion of the prepared blinded RQ2 expert panel.

4. **Remediation correctness and static analysis (Objective 2, RQ3).** Across the `11` directive-fixable scenarios (`24` targeted findings), CipherAudit's `nginx` and Apache snippets achieved `1.000` config validity, `1.000` snippet fix rate, `0.000` regressions, `1.000` `cipheraudit verify` agreement, and `11/11` passing live container syntax checks (with `tls13_capable=False` on OpenSSL `1.0.2u` Apache `S06`), while `14/14` configuration-driven scenarios matched live manifest expectations under offline `--config` mode. Directive snippets reliably remediate protocol, cipher, cipher-order, weak-DH, TLS compression and HSTS weaknesses without breaking HTTPS, whereas certificate defects (`S09`–`S14`) and library CVEs (`S18`) properly require PKI replacement or OpenSSL upgrades.

5. **Exploratory user study readiness (Objective 4, RQ4).** The counterbalanced `study_A` and `study_B` scenarios exhibit identical `1 High, 2 Medium, 1 Low` profiles (`score = 61`, Grade `D`) across `nginx` and `Apache`, and the facilitator packet, Act 843 compliance workflow and Holm-Bonferroni statistical pipeline (`eval/rq4_user_study/analyze_rq4.py`) are ready for execution. Causal and exploratory conclusions regarding H1 to H3, task time, confidence and SUS await ethics approval and `N = 20–24` participant collection.

## **5.3. Limitations of the Study**

1. **Uncollected human evaluations (RQ2 and RQ4).** Independent expert panel ratings (RQ2) and the exploratory within-subjects user study (RQ4) are designed, scripted and pipeline-tested, yet no empirical human ratings or participant observations have been collected. Consequently, expert calibration of the S/E/I/X heuristic and user-performance advantages over `testssl.sh` remain unverified empirically.

2. **Uninstantiated live positive scenarios (`9` of `29` rules).** As constrained in Section 1.5, `PROTO_SSL2_ENABLED`, `CIPHER_NULL`, `CIPHER_ANON`, `CIPHER_EXPORT`, `CERT_NOT_YET_VALID`, `CERT_EXPIRING_SOON`, `CONFIG_NO_SECURE_RENEGOTIATION`, `CONFIG_NO_FALLBACK_SCSV` and `VULN_ROBOT` had no positive live containers in the `21`-container lab and rely on negative live passes plus synthetic `ScanResult` or evidence-layer unit tests.

3. **Partial `testssl.sh` cross-check and study-compose image alignment.** Live cross-checking against `testssl.sh` 3.2 ran on four representative scenarios (`s01`, `s02`, `s05`, `s20`) rather than all `21` containers. In addition, pre-freeze inspection (`eval/pre_freeze_audit_report.md`) noted that `lab/docker-compose.yml` currently assigns OpenSSL `3.5` (`nginx:1.28.3-alpine`) to `study_a` while `study_A/nginx.conf` configures 3DES and 1024-bit DH without `@SECLEVEL=1`, and `study_b` uses OpenSSL `1.0.2u` which lacks TLS 1.3 at runtime; both details must be handled explicitly (switching `study_a` to the `1.1.1w` image and generating `study_b` baseline reports in `--config` mode) before live participant sessions.

4. **Platform and scope boundaries.** Remediation snippets and configuration-file analysis support only `nginx` and Apache HTTP Server, excluding Microsoft IIS, Caddy, HAProxy and cloud load balancers. In addition, `content_sha256` detects accidental report corruption rather than deliberate tampering by an actor who can recompute the digest, and post-quantum readiness evaluates RFC 10024 hybrid key exchange only (leaving certificates and signatures classical).

5. **Pre-freeze human sign-offs pending.** Automated manifest, standards-section and readability checks passed (`eval/pre_freeze_audit_report.md`), while manual second-member PDF spot-checks and non-security plain-language review sign-offs remain to be logged prior to tagging `v1.0.0-eval-freeze`.

## **5.4. Recommendations for Practice and Future Work**

1. **Complete pre-freeze sign-offs, RQ2 expert panel and RQ4 user study.** Complete the manual Section 1D sign-offs in `eval/pre_freeze_audit_report.md`, tag the frozen baseline (`v1.0.0-eval-freeze`), collect blinded RQ2 responses from two to three TLS practitioners (`eval/rq2_expert_panel/`), align the `study_a` container image in `lab/docker-compose.yml` to OpenSSL `1.1.1w`, obtain Academic City University ethics approval and execute the `N = 20–24` counterbalanced user study (`eval/rq4_user_study/`).

2. **Expand live container coverage and full-lab `testssl.sh` parity.** Add isolated legacy containers positively exercising `PROTO_SSL2_ENABLED`, `CIPHER_NULL`, `CIPHER_ANON`, `CIPHER_EXPORT`, `CERT_NOT_YET_VALID`, `CERT_EXPIRING_SOON`, `CONFIG_NO_SECURE_RENEGOTIATION`, `CONFIG_NO_FALLBACK_SCSV` and `VULN_ROBOT`, as well as `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` positive targets, and run `eval/compare_testssl.py` across all `21` scenarios. Also refine `HSTS_MISSING`'s `plain` text if non-security reviewers recommend an explicit imperative action sentence alongside the `remediation` block.

3. **Broaden server-stack support and OpenSSL-version awareness.** Extend `remediation/diff.py` and `evidence/config_parser.py` to support Caddy, HAProxy, Microsoft IIS and managed cloud ingress templates, and add automatic server-version detection or `--openssl-version` flags so remediation snippets (such as omitting `+TLSv1.3` on OpenSSL `1.0.2u` in `S06`) adapt cleanly to older server libraries.

4. **Harden integrity for hosted deployment.** When deploying CipherAudit as a multi-tenant web service beyond the local CLI, implement the hosted controls recorded in Table 3.3: domain-ownership verification (`T1`), strict internal-network egress filtering (`T2`), authenticated per-user report ACLs (`T4`), and external Ed25519 signing or an append-only audit log (`T5`) replacing self-contained checksums alone.

5. **Add Ghana regulatory and sector compliance profiles.** Build an optional mapping layer linking rule pack `1.0.0` findings to compliance obligations under Ghana's Cyber Security Act, 2020 (Act 1038) (Republic of Ghana, 2020), the Data Protection Act, 2012 (Act 843) (Republic of Ghana, 2012) and PCI DSS v4.0.1 (PCI Security Standards Council, 2024) so Ghanaian SMEs, educational institutions and fintech operators can generate regulator-ready evidence alongside technical remediation steps.

# **REFERENCES**

Adams, A., & Sasse, M. A. (1999). Users are not the enemy. *Communications of the ACM*, *42*(12), 40–46. https://doi.org/10.1145/322796.322806

Adrian, D., Bhargavan, K., Durumeric, Z., Gaudry, P., Green, M., Halderman, J. A., Heninger, N., Springall, D., Thomé, E., Valenta, L., VanderSloot, B., Wustrow, E., Zanella-Béguelin, S., & Zimmermann, P. (2015). Imperfect forward secrecy: How Diffie-Hellman fails in practice. In *Proceedings of the 22nd ACM SIGSAC Conference on Computer and Communications Security (CCS '15)* (pp. 5–17). Association for Computing Machinery. https://doi.org/10.1145/2810103.2813707

AlFardan, N. J., & Paterson, K. G. (2013). Lucky Thirteen: Breaking the TLS and DTLS record protocols. In *Proceedings of the 2013 IEEE Symposium on Security and Privacy* (pp. 526–540). IEEE. https://doi.org/10.1109/SP.2013.42

Apache Software Foundation. (2026). *Apache Module mod_ssl* (Apache HTTP Server 2.4 documentation). Retrieved October 2026, from https://httpd.apache.org/docs/2.4/mod/mod_ssl.html

Aviram, N., Schinzel, S., Somorovsky, J., Heninger, N., Dankel, M., Steube, J., Valenta, L., Adrian, D., Halderman, J. A., Dukhovni, V., Käsper, E., Cohney, S., Engels, S., Paar, C., & Shavitt, Y. (2016). DROWN: Breaking TLS using SSLv2. In *Proceedings of the 25th USENIX Security Symposium* (pp. 689–706). USENIX Association.

Barker, E. (2020). *Recommendation for key management: Part 1 – General* (NIST Special Publication 800-57 Part 1 Rev. 5). National Institute of Standards and Technology. https://doi.org/10.6028/NIST.SP.800-57pt1r5

Barker, E., & Roginsky, A. (2019). *Transitioning the use of cryptographic algorithms and key lengths* (NIST Special Publication 800-131A Rev. 2). National Institute of Standards and Technology. https://doi.org/10.6028/NIST.SP.800-131Ar2

Barker, E., & Roginsky, A. (2024). *Transitioning the use of cryptographic algorithms and key lengths* (NIST Special Publication 800-131A Rev. 3, Initial Public Draft). National Institute of Standards and Technology. https://doi.org/10.6028/NIST.SP.800-131Ar3.ipd

Beurdouche, B., Bhargavan, K., Delignat-Lavaud, A., Fournet, C., Kohlweiss, M., Pironti, A., Strub, P.-Y., & Zinzindohoué, J. K. (2015). A messy state of the union: Taming the composite state machines of TLS. In *Proceedings of the 2015 IEEE Symposium on Security and Privacy* (pp. 535–552). IEEE. https://doi.org/10.1109/SP.2015.39

Bhargavan, K., & Leurent, G. (2016). On the practical (in-)security of 64-bit block ciphers: Collision attacks on HTTP over TLS and OpenVPN. In *Proceedings of the 2016 ACM SIGSAC Conference on Computer and Communications Security (CCS '16)* (pp. 456–467). Association for Computing Machinery. https://doi.org/10.1145/2976749.2978423

Bleichenbacher, D. (1998). Chosen ciphertext attacks against protocols based on the RSA encryption standard PKCS #1. In *Advances in Cryptology – CRYPTO '98* (pp. 1–12). Springer. https://doi.org/10.1007/BFb0055716

Böck, H., Somorovsky, J., & Young, C. (2018). Return of Bleichenbacher's Oracle Threat (ROBOT). In *Proceedings of the 27th USENIX Security Symposium* (pp. 817–849). USENIX Association.

Brooke, J. (1996). SUS: A "quick and dirty" usability scale. In P. W. Jordan, B. Thomas, B. A. Weerdmeester, & I. L. McClelland (Eds.), *Usability evaluation in industry* (pp. 189–194). Taylor & Francis.

Colvin, S., Jolibois, E., Ramezani, H., Garcia Badaracco, A., Dorsey, T., Montague, D., Matveenko, S., Trylesinski, M., Runkle, S., Hewitt, D., Hall, A., & Plot, V. (2026). *Pydantic: Data validation using Python type hints* [Computer software]. Retrieved October 2026, from https://docs.pydantic.dev/

Dierks, T., & Allen, C. (1999). *The TLS protocol version 1.0* (RFC 2246). Internet Engineering Task Force. https://doi.org/10.17487/RFC2246

Dierks, T., & Rescorla, E. (2006). *The Transport Layer Security (TLS) protocol version 1.1* (RFC 4346). Internet Engineering Task Force. https://doi.org/10.17487/RFC4346

Dierks, T., & Rescorla, E. (2008). *The Transport Layer Security (TLS) protocol version 1.2* (RFC 5246; obsoleted by RFC 9846). Internet Engineering Task Force. https://doi.org/10.17487/RFC5246

Diquet, A. (2026a). *nassl: Experimental OpenSSL wrapper for Python* [Computer software]. GitHub. Retrieved October 2026, from https://github.com/nabla-c0d3/nassl

Diquet, A. (2026b). *SSLyze: Fast and powerful SSL/TLS scanning library* (Version 6) [Computer software]. GitHub. Retrieved October 2026, from https://github.com/nabla-c0d3/sslyze

Duong, T., & Rizzo, J. (2011). *Here come the XOR ninjas* [Conference presentation]. Ekoparty Security Conference, Buenos Aires, Argentina.

Durumeric, Z., Li, F. H., Kasten, J., Amann, J., Beekman, J. G., Payer, M., Weaver, N., Adrian, D., Paxson, V., Bailey, M., & Halderman, J. A. (2014). The matter of Heartbleed. In *Proceedings of the 2014 Conference on Internet Measurement Conference (IMC '14)* (pp. 475–488). Association for Computing Machinery. https://doi.org/10.1145/2663716.2663755

Eastlake, D., 3rd. (2011). *Transport Layer Security (TLS) extensions: Extension definitions* (RFC 6066). Internet Engineering Task Force. https://doi.org/10.17487/RFC6066

European Union Agency for Cybersecurity. (2021). *Post-quantum cryptography: Current state and quantum mitigation*. European Union Agency for Cybersecurity.

Forum of Incident Response and Security Teams. (2023). *Common Vulnerability Scoring System version 4.0: Specification document*. FIRST. https://www.first.org/cvss/v4.0/specification-document

Friedl, S., Popov, A., Langley, A., & Stephan, E. (2014). *Transport Layer Security (TLS) Application-Layer Protocol Negotiation extension* (RFC 7301). Internet Engineering Task Force. https://doi.org/10.17487/RFC7301

Hollenbeck, S. (2004). *Transport Layer Security protocol compression methods* (RFC 3749). Internet Engineering Task Force. https://doi.org/10.17487/RFC3749

Holm, S. (1979). A simple sequentially rejective multiple test procedure. *Scandinavian Journal of Statistics*, *6*(2), 65–70.

Internet.nl. (2026). *Website test and release notes for the 2025-05 NCSC TLS guidelines*. Dutch Internet Standards Platform. Retrieved October 2026, from https://internet.nl/

Joint Task Force Transformation Initiative. (2012). *Guide for conducting risk assessments* (NIST Special Publication 800-30 Rev. 1). National Institute of Standards and Technology. https://doi.org/10.6028/NIST.SP.800-30r1

Krombholz, K., Mayer, W., Schmiedecker, M., & Weippl, E. (2017). "I have no idea what I'm doing": On the usability of deploying HTTPS. In *Proceedings of the 26th USENIX Security Symposium* (pp. 1339–1356). USENIX Association.

Kwiatkowski, K., Kampanakis, P., Westerbaan, B. E., & Stebila, D. (2026). *Post-quantum traditional (PQ/T) hybrid key agreement mechanisms for TLS 1.3* (RFC 10024). Internet Engineering Task Force. https://doi.org/10.17487/RFC10024

Lazar, J., Feng, J. H., & Hochheiser, H. (2017). *Research methods in human-computer interaction* (2nd ed.). Morgan Kaufmann.

Lyon, G. F. (2009). *Nmap network scanning: The official Nmap Project guide to network discovery and security scanning*. Insecure.Com LLC.

McGugan, W. (2026). *Rich: Python library for rich text and beautiful formatting in the terminal* [Computer software]. Retrieved October 2026, from https://rich.readthedocs.io/

McKay, K. A., & Cooper, D. A. (2019). *Guidelines for the selection, configuration, and use of Transport Layer Security (TLS) implementations* (NIST Special Publication 800-52 Rev. 2). National Institute of Standards and Technology. https://doi.org/10.6028/NIST.SP.800-52r2

Möller, B., Duong, T., & Kotowicz, K. (2014). *This POODLE bites: Exploiting the SSL 3.0 fallback* (Google Security Advisory). Google.

Moriarty, K., & Farrell, S. (2021). *Deprecating TLS 1.0 and TLS 1.1* (RFC 8996; BCP 195). Internet Engineering Task Force. https://doi.org/10.17487/RFC8996

Mozilla. (2025). *Security/Server Side TLS and Mozilla SSL Configuration Generator* (Guideline v6.0; archived May 2026, succeeded by TLSRef). GitHub. https://github.com/mozilla/ssl-config-generator

National Cyber Security Centre of the Netherlands. (2025). *ICT security guidelines for Transport Layer Security (TLS)*. National Cyber Security Centre of the Netherlands.

National Institute of Standards and Technology. (2024). *Module-lattice-based key-encapsulation mechanism standard* (Federal Information Processing Standards Publication 203). U.S. Department of Commerce. https://doi.org/10.6028/NIST.FIPS.203

NGINX. (2026a). *crossplane: Quick and reliable way to convert NGINX configurations into JSON and back* [Computer software]. GitHub. Retrieved October 2026, from https://github.com/nginxinc/crossplane

NGINX. (2026b). *Module ngx_http_ssl_module* (nginx documentation). Retrieved October 2026, from https://nginx.org/en/docs/http/ngx_http_ssl_module.html

Nmap Project. (2026). *ssl-enum-ciphers NSE script documentation*. Retrieved October 2026, from https://nmap.org/nsedoc/scripts/ssl-enum-ciphers.html

PCI Security Standards Council. (2024). *Payment Card Industry Data Security Standard: Requirements and testing procedures* (Version 4.0.1). PCI Security Standards Council.

Python Cryptographic Authority. (2026). *cryptography* [Computer software]. Retrieved October 2026, from https://cryptography.io/

Ramírez, S. (2026). *Typer: Build great CLIs, easy to code, based on Python type hints* [Computer software]. Retrieved October 2026, from https://typer.tiangolo.com/

Republic of Ghana. (2012). *Data Protection Act, 2012 (Act 843)*. Parliament of the Republic of Ghana.

Republic of Ghana. (2020). *Cyber Security Act, 2020 (Act 1038)*. Parliament of the Republic of Ghana.

Rescorla, E. (2018). *The Transport Layer Security (TLS) protocol version 1.3* (RFC 8446; obsoleted by RFC 9846). Internet Engineering Task Force. https://doi.org/10.17487/RFC8446

Rescorla, E. (2026). *The Transport Layer Security (TLS) protocol version 1.3* (RFC 9846). Internet Engineering Task Force. https://doi.org/10.17487/RFC9846

Ristić, I. (2026). *SSL Server Rating Guide*. Qualys SSL Labs. Retrieved October 2026, from https://github.com/ssllabs/research/wiki/SSL-Server-Rating-Guide

Rizzo, J., & Duong, T. (2012). *The CRIME attack* [Conference presentation]. Ekoparty Security Conference, Buenos Aires, Argentina.

Saint-Andre, P., & Salz, R. (2023). *Service identity in TLS* (RFC 9525). Internet Engineering Task Force. https://doi.org/10.17487/RFC9525

Schechter, S. E., Dhamija, R., Ozment, A., & Fischer, I. (2007). The emperor's new security indicators. In *Proceedings of the 2007 IEEE Symposium on Security and Privacy* (pp. 51–65). IEEE. https://doi.org/10.1109/SP.2007.35

Seggelmann, R., Tuexen, M., & Williams, M. (2012). *Transport Layer Security (TLS) and Datagram Transport Layer Security (DTLS) heartbeat extension* (RFC 6520). Internet Engineering Task Force. https://doi.org/10.17487/RFC6520

Sheffer, Y., Saint-Andre, P., & Fossati, T. (2022). *Recommendations for secure use of Transport Layer Security (TLS) and Datagram Transport Layer Security (DTLS)* (RFC 9325; BCP 195). Internet Engineering Task Force. https://doi.org/10.17487/RFC9325

Shor, P. W. (1997). Polynomial-time algorithms for prime factorization and discrete logarithms on a quantum computer. *SIAM Journal on Computing*, *26*(5), 1484–1509. https://doi.org/10.1137/S0097539795293172

Shostack, A. (2014). *Threat modeling: Designing for security*. Wiley.

Smith, J., Nguyen Quang Do, L., & Murphy-Hill, E. (2020). Why can't Johnny fix vulnerabilities: A usability evaluation of static analysis tools for security. In *Proceedings of the 16th Symposium on Usable Privacy and Security (SOUPS 2020)* (pp. 221–238). USENIX Association.

Stebila, D., Fluhrer, S., & Gueron, S. (2026). *Hybrid key exchange in TLS 1.3* (RFC 9954). Internet Engineering Task Force. https://doi.org/10.17487/RFC9954

Stevens, M., Bursztein, E., Karpman, P., Albertini, A., & Markov, Y. (2017). The first collision for full SHA-1. In *Advances in Cryptology – CRYPTO 2017* (pp. 570–596). Springer. https://doi.org/10.1007/978-3-319-63688-7_19

Tiefenau, C., von Zezschwitz, E., Häring, M., Krombholz, K., & Smith, M. (2019). A usability evaluation of Let's Encrypt and Certbot: Usable security done right. In *Proceedings of the 2019 ACM SIGSAC Conference on Computer and Communications Security (CCS '19)* (pp. 1971–1988). Association for Computing Machinery. https://doi.org/10.1145/3319535.3363220

TLSRef. (2026). *TLSRef Server Side TLS guidelines and configuration generator*. Retrieved November 2026, from https://tlsref.org/

Wang, X., Yin, Y. L., & Yu, H. (2005). Finding collisions in the full SHA-1. In *Advances in Cryptology – CRYPTO 2005* (pp. 17–36). Springer. https://doi.org/10.1007/11535218_2

Wetter, D. (2026). *testssl.sh: Testing TLS/SSL encryption anywhere on any port* (Version 3.2) [Computer software]. Retrieved October 2026, from https://testssl.sh/

Wilson, E. B. (1927). Probable inference, the law of succession, and statistical inference. *Journal of the American Statistical Association*, *22*(158), 209–212. https://doi.org/10.1080/01621459.1927.10502953 

