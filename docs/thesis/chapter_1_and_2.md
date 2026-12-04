# ACADEMIC CITY UNIVERSITY COLLEGE
## FACULTY OF COMPUTATIONAL SCIENCES AND INFORMATICS
### DEPARTMENT OF COMPUTER SCIENCE

---

# CIPHERAUDIT: AUTOMATED CRYPTOGRAPHIC CONFIGURATION SCANNER FOR DETECTING WEAK ALGORITHM USAGE IN WEB APPLICATIONS

### FINAL YEAR PROJECT THESIS
**Chapters 1, 2 & 3: Introduction, Literature Review, and Methodology**

---

## TABLE OF CONTENTS

- **LIST OF FIGURES**
- **CHAPTER 1: INTRODUCTION**
  - 1.1. Background of the Study
  - 1.2. Problem Statement
  - 1.3. General Objective
    - 1.3.1. Specific Objectives
  - 1.4. Scope of the Study
  - 1.5. Layout of the Thesis
- **CHAPTER 2: LITERATURE REVIEW**
  - 2.1. Overview of Project
  - 2.2. Related Works
    - 2.2.1. Protocol and Cipher Suite Auditing Tools
    - 2.2.2. Cryptographic Weaknesses and Historical Attacks in Web Applications
    - 2.2.3. Cryptographic Standards, Compliance Frameworks, and Risk Scoring
    - 2.2.4. Post-Quantum Cryptography and Transition Preparedness
    - 2.2.5. Limitations and Challenges of Existing Cryptographic Scanners
  - 2.3. Review of Proposed System
  - 2.4. Technical Components Review
    - 2.4.1. Python 3.13+ Runtime and Raw Socket Wire Layer
    - 2.4.2. TLS Handshake Protocol and Extension Mechanics
    - 2.4.3. X.509 Certificate Chain Parsing and PKI Validation
    - 2.4.4. Vulnerability Detection Engine: Derived vs. Active Probes
    - 2.4.5. Evaluation Rules Engine, Deterministic Scoring, and Multi-Format Reporting
- **CHAPTER 3: METHODOLOGY**
  - 3.1. System Architecture and Design
    - 3.1.1. System Requirements (Hardware, Functional, and Non-Functional Requirements)
    - 3.1.2. High-Level Architectural Design and Modularity
    - 3.1.3. Ethical Safeguards and Operational Safety Framework
  - 3.2. Software System Implementation
    - 3.2.1. Development Environment and Technology Stack
    - 3.2.2. Core 1: Raw TLS Wire Layer and Protocol Probing Implementation
    - 3.2.3. Core 2: Cipher Suite Enumeration and Server Preference Detection
    - 3.2.4. Core 3: X.509 Certificate Chain and Transport Security Analysis
    - 3.2.5. Core 4: Vulnerability Detection Engine
    - 3.2.6. Core 5: Deterministic Evaluation, Scoring Model, and Report Generation
    - 3.2.7. Database and Data Model Design
  - 3.3. System Integration and Process Workflow
    - 3.3.1. Process Flow Chart of Cryptographic Scanning
    - 3.3.2. Network Socket Management, Rate-Limiting, and Error Handling
- **REFERENCES**

---

## LIST OF FIGURES

- **Figure 2.1:** High-Level Concept Diagram of CipherAudit
- **Figure 2.2:** Separation of Facts from Judgments in CipherAudit Architecture
- **Figure 3.1:** Database and Data Architecture Object Model
- **Figure 3.2:** Process Flow Chart of CipherAudit Scanning Pipeline

---

# CHAPTER 1: INTRODUCTION

## 1.1. Background of the Study

The exponential growth of web-based digital infrastructure has established the internet as the primary medium for modern commerce, banking, governance, healthcare, and interpersonal communication. As web applications increasingly process sensitive personal, transactional, and proprietary data, the integrity, confidentiality, and authenticity of communications over public networks have become paramount [1]. To safeguard data in transit, the global web ecosystem relies almost universally on the Transport Layer Security (TLS) protocol—and its historical predecessor, the Secure Sockets Layer (SSL)—encapsulated beneath HTTP to form HTTPS (Hypertext Transfer Protocol Secure) [2].

The cryptographic protocols governing HTTPS have undergone over two decades of rapid evolutionary pressure. Beginning with Netscape’s early SSL 2.0 (1995) and SSL 3.0 (1996), transport encryption transitioned to standardized Internet Engineering Task Force (IETF) protocols through TLS 1.0 (RFC 2246, 1999), TLS 1.1 (RFC 4346, 2006), TLS 1.2 (RFC 5246, 2008), and culminating in modern TLS 1.3 (RFC 8446, 2018) [3], [4]. Over this period, mathematical cryptanalysis, computing hardware advancements, and implementation vulnerabilities consistently invalidated foundational cryptographic primitives. Primitive algorithms that were once considered robust—such as the Data Encryption Standard (DES), Triple-DES (3DES), the Rivest Cipher 4 (RC4) stream cipher, MD5, and SHA-1 hashing algorithms—have succumbed to practical collision, decryption, and plaintext recovery attacks [5], [6]. In recognition of these critical vulnerabilities, the IETF formally deprecated both TLS 1.0 and TLS 1.1 in March 2021 via RFC 8996, classifying any server configuration supporting them as non-compliant with modern security baselines [7].

Concurrently, authoritative international regulatory standards, such as the National Institute of Standards and Technology (NIST) Special Publication 800-52 Revision 2 [8] and the Payment Card Industry Data Security Standard (PCI-DSS v4.0) [9], explicitly mandate the complete phase-out of legacy protocols and the exclusive deployment of robust, authenticated cipher suites (such as AES-GCM and ChaCha20-Poly1305) supported by ephemeral key exchange mechanisms that guarantee Perfect Forward Secrecy (PFS).

Despite these unambiguous technical mandates, the real-world operational landscape reveals widespread cryptographic stagnation. Globally, and particularly within emerging technological hubs such as Ghana and the broader Sub-Saharan African digital ecosystem, an enormous number of web applications operate on misconfigured, legacy, or default web server settings [10]. Small-to-medium enterprises (SMEs), academic institutions, healthcare providers, and burgeoning fintech platforms frequently establish HTTPS endpoints using default configurations provided by their operating systems, hosting control panels, or reverse proxies. Because modern web browsers display the standard "padlock" security icon as long as *any* valid certificate handshake is successfully completed, system administrators are often deceived by the "padlock illusion" [11]. This visual confirmation gives administrators and end-users a false sense of absolute security, completely obscuring the reality that the underlying web server remains vulnerable to passive eavesdropping, man-in-the-middle (MITM) downgrade attacks, and session interception caused by the active negotiation of obsolete ciphers and legacy protocol fallbacks.

To mitigate these systemic vulnerabilities, organizations require rigorous, continuous, and automated cryptographic auditing mechanisms. An automated scanner capable of interrogating a web server's TLS endpoint, enumerating its accepted cipher suites, validating its public key infrastructure (PKI) certificates, and assessing its susceptibility to known cryptographic flaws is vital to maintaining digital sovereignty and data protection [12].

## 1.2. Problem Statement

While the critical necessity of maintaining robust cryptographic configurations is well-established in theory, existing methods and tools for detecting and remediating weak algorithms in live web applications suffer from fundamental architectural, operational, and usability deficiencies:

1. **The "Padlock Illusion" and Latent Misconfigurations:** System administrators frequently assume that procuring an SSL/TLS certificate from a recognized Certificate Authority (CA) guarantees total transport security. However, certificates only establish identity; the actual confidentiality and integrity of the session depend entirely on the negotiated protocol version and cipher suite. Default configurations on widely used web servers (such as Apache HTTP Server, Nginx, and Microsoft IIS) often retain backward-compatible support for obsolete primitives (such as CBC-mode ciphers susceptible to padding oracle attacks or 64-bit block ciphers susceptible to collision attacks) without the administrator's knowledge.
2. **Cryptic, Specialist-Oriented Reporting in Existing Scanners:** Existing command-line and open-source scanners (such as `testssl.sh` or `sslyze`) output dense, specialized cryptographic terminology—for example, presenting findings such as `TLS_RSA_WITH_3DES_EDE_CBC_SHA - SWEET32 (CVE-2016-2183)`. Generalist IT administrators, DevOps engineers, and SME leadership lack the specialized cryptanalytic background needed to determine the actual business risk, severity, or precise corrective actions required, resulting in critical findings being neglected.
3. **The Local OpenSSL/OS Negotiation Bias:** Conventional scanning scripts often delegate connection negotiation directly to the underlying host operating system’s local OpenSSL library or system cryptographic provider. When executed on modern, hardened operating systems (such as contemporary Linux distributions or modern Windows), the local client library automatically suppresses and refuses to negotiate legacy protocols (SSLv2, SSLv3, TLS 1.0) or legacy export ciphers. As a result, the scanner produces dangerous false negatives, reporting that a target server is secure when, in reality, the server still exposes legacy protocols to malicious clients that do not enforce modern client-side restrictions.
4. **Data Privacy and Perimeter Limitations of Third-Party SaaS Scanners:** Widely used public cloud assessment tools (such as Qualys SSL Labs) require target web servers to be publicly exposed to the internet. They cannot audit internal enterprise endpoints, pre-production staging environments, microservices, or private intranet web applications. Furthermore, scanning via external web portals transmits the target server’s hostnames and vulnerability metadata to external third-party servers, creating significant privacy, compliance, and corporate reconnaissance concerns.
5. **Absence of Deterministic Scoring and Standards-Based Mapping:** Many existing tools provide arbitrary pass/fail flags or unweighted vulnerability lists without a transparent, deterministic scoring algorithm. Most critically, they fail to map specific technical failures directly to recognized regulatory frameworks such as NIST SP 800-52 Rev. 2, leaving organizations unable to benchmark their compliance during formal security audits.

Consequently, there is an urgent research and engineering necessity for **CipherAudit**: an automated, standalone, cross-platform cryptographic scanner that bypasses host-library limitations through raw byte-level protocol probing, provides deterministic risk scoring, and translates complex cryptographic flaws into plain-language, actionable remediation guidelines aligned with NIST guidelines.

## 1.3. General Objective

The primary objective of this project is to design, develop, and evaluate **CipherAudit**, an automated cryptographic configuration scanner for web applications that accurately identifies obsolete protocols, weak cipher suites, certificate misconfigurations, and known TLS vulnerabilities, and translates technical findings into plain-language explanations with deterministic risk scoring and standards-aligned remediation.

### 1.3.1. Specific Objectives

To accomplish the general objective, the research and development process is partitioned into the following specific, measurable objectives:

1. **Design and Implement a Raw TLS Wire Layer:** Develop a custom, socket-level protocol engine capable of synthesizing byte-exact TLS `ClientHello` packets (supporting SSLv2, SSLv3, and TLS 1.0 through TLS 1.3) and parsing server handshake responses directly from network records, completely independent of the host operating system's local OpenSSL restrictions.
2. **Develop a Comprehensive Protocol Probing Module:** Construct an automated protocol interrogation engine to reliably detect server support for SSLv2, SSLv3, TLS 1.0, TLS 1.1, TLS 1.2, and TLS 1.3, including Application-Layer Protocol Negotiation (ALPN) extensions (e.g., HTTP/2, HTTP/1.1).
3. **Construct a Cipher Suite Enumeration and Cryptographic Classification Engine:** Implement an automated probing module that systematically tests accepted cipher suites from the IANA registry, determines server cipher preference ordering, evaluates Perfect Forward Secrecy (PFS), inspects key exchange groups (including Diffie-Hellman parameter sizes), and identifies modern post-quantum hybrid key exchange groups (such as X25519MLKEM768).
4. **Implement an X.509 Certificate Chain and Transport Security Analyzer:** Build an analytical engine to retrieve unverified certificate chains from live servers, assess public key properties (algorithm and bit length), evaluate signature algorithms, verify trust against a standard root store (Mozilla CA bundle via `certifi`), inspect validity dates, check Subject Alternative Names (SAN), and audit vital HTTP security headers (including HTTP Strict Transport Security [HSTS] and Content Security Policy [CSP]).
5. **Engineer a Non-Destructive Vulnerability Assessment Engine:** Formulate safe detection algorithms for derived structural vulnerabilities (including SWEET32, POODLE, BEAST, FREAK, LOGJAM, DROWN, and Lucky13 exposure) and active non-destructive checks (including Heartbleed buffer over-read probing and TLS Compression/CRIME detection) without executing destructive payloads or extracting server memory.
6. **Design a Deterministic Evaluation Engine and Multi-Format Reporting System:** Develop a deterministic rules-based evaluation engine that computes a 0–100 risk score and letter grade (A through F), generating structured JSON, color-coded terminal summaries, and self-contained executive HTML dashboards featuring plain-language vulnerability translations, non-specialist impact summaries, and NIST SP 800-52 Rev. 2 remediation guidance.
7. **Incorporate Ethical Authorization and Operational Safety Safeguards:** Embed an interactive authorization confirmation gate and automated network rate-limiting mechanisms to ensure compliance with ethical vulnerability assessment standards and prevent denial-of-service impacts.

## 1.4. Scope of the Study

The scope of this research and software development effort is defined across the following boundaries:

- **Target Domain:** The scanner is designed to evaluate web applications and network services accessible over the Transmission Control Protocol (TCP) that implement SSL/TLS transport encryption (primarily targeting port 443 for HTTPS, while supporting arbitrary TLS service ports).
- **Cryptographic Protocols Covered:** The analytical scope encompasses all legacy and modern transport protocols defined by RFC specifications, specifically SSL 2.0, SSL 3.0, TLS 1.0, TLS 1.1, TLS 1.2, and TLS 1.3.
- **Cryptographic Primitives and Algorithms Analyzed:** The system classifies symmetric ciphers (NULL, Anonymous, Export, RC4, 3DES, CBC-mode ciphers, and AEAD ciphers such as AES-GCM and ChaCha20-Poly1305), asymmetric key exchange mechanisms (RSA, static DH, DHE, ECDHE), key sizes (RSA/DH bit lengths, elliptic curves), hash algorithms used in signatures (MD5, SHA-1, SHA-256, SHA-384), and emerging hybrid post-quantum groups (e.g., X25519MLKEM768).
- **Public Key Infrastructure (PKI) Assessment:** In-scope certificate checks include certificate chain completeness, hostname verification (SAN and Common Name matching), validity window analysis, self-signed certificate detection, CA trust verification, and presence of Certificate Transparency (SCT) or OCSP stapling indicators.
- **Safety and Ethical Delimitations:** In strict adherence to ethical computing guidelines, all vulnerability detection routines are strictly **non-destructive**. The scanner detects the vulnerability condition (e.g., verifying whether a server echoes a malformed TLS Heartbeat length) without reading beyond memory boundaries or extracting proprietary data. Scanning requires affirmative user consent via an interactive authorization prompt or explicit command-line flag (`--i-have-permission`).
- **Out-of-Scope Elements:** The foundation phase explicitly excludes:
  - Non-TLS network protocols such as Secure Shell (SSH), Virtual Private Networks (IPSec/OpenVPN), or database wire protocols.
  - Automated mass-scanning across broad Internet Protocol (IP) address ranges or subnet CIDR blocks.
  - Active exploitation, penetration testing, data extraction, or stress-testing (Denial-of-Service).
  - Static source code analysis (SAST) of web application code bases or server-side password hashing storage configurations.

## 1.5. Layout of the Thesis

The remainder of this thesis is structured systematically into five chapters as follows:

- **Chapter 1: Introduction:** Presents the background of the study, articulates the problem statement, details the general and specific research objectives, establishes the operational and ethical scope of the scanner, and outlines the organization of the thesis.
- **Chapter 2: Literature Review:** Explores the theoretical concepts of transport layer cryptography, reviews existing literature and contemporary tools for SSL/TLS auditing, examines known cryptographic vulnerabilities and historical attacks, outlines authoritative compliance standards (NIST SP 800-52 Rev. 2, RFC 8996), analyzes the emergence of post-quantum cryptography, evaluates the limitations of existing scanners, and presents a detailed technical review of the foundational components powering CipherAudit.
- **Chapter 3: Methodology:** Formulates the research design, system architecture, functional and non-functional requirements, data modeling principles, raw wire-layer packet framing mechanics, handshake probing algorithms, non-destructive vulnerability heuristics, deterministic scoring algorithms, and database/reporting workflows.
- **Chapter 4: Results and Analysis:** Documents the experimental setup, validation against controlled local Docker test targets and live testbeds, comparative accuracy benchmarks against established tools (such as `testssl.sh`), performance evaluation (scan execution speeds and resource consumption), and visual demonstrations of the terminal and executive HTML reporting outputs.
- **Chapter 5: Summary, Conclusion, and Recommendations:** Summarizes the principal research achievements, draws definitive conclusions regarding the efficacy of automated raw wire-layer cryptographic scanning, discusses academic and industrial contributions, and provides actionable recommendations for future enhancements, including automated remediation script generation and static server configuration file auditing.

---

# CHAPTER 2: LITERATURE REVIEW

## 2.1. Overview of Project

The integrity of web applications depends heavily upon the security of the underlying cryptographic protocols that protect the transport layer. A cryptographic configuration scanner is a specialized security auditing tool engineered to examine, analyze, and report on the transport-layer encryption settings of a target web application endpoint [12]. The primary purpose of such a system is to identify vulnerabilities, obsolete cryptographic suites, insecure protocol versions, certificate defects, and non-compliance with authoritative security standards before malicious adversaries can exploit these weaknesses.

CipherAudit represents an automated, cross-platform cryptographic scanner developed specifically to bridge the divide between deep, byte-level network protocol analysis and practical, non-specialist vulnerability management. Unlike traditional scanning scripts that function as mere diagnostic aggregators, CipherAudit is architected upon a strict separation between **facts** (raw, unadulterated protocol observations captured at the wire level) and **judgments** (contextual evaluations, deterministic risk scores, and standards-based remediation advice). By synthesizing custom TLS packet framing with a plain-language translation engine, CipherAudit enables organizations of all sizes—ranging from resource-constrained SMEs and university IT departments to professional security audit teams—to achieve continuous visibility into their cryptographic posture and transition smoothly toward modern, quantum-resistant security baselines.

```
       ┌─────────────────────────────────────────────────────────────────┐
       │             Live Web Application (Target Server)                │
       └───────────────────────────────▲─────────────────────────────────┘
                                       │ Raw TCP Sockets
                                       │ (ClientHello / ServerHello)
       ┌───────────────────────────────▼─────────────────────────────────┐
       │                CIPHERAUDIT WIRE LAYER ENGINE                    │
       │  • Byte-exact RFC 5246 / RFC 8446 Framing                       │
       │  • Bypasses local OS / OpenSSL Legacy Restrictions              │
       └───────────────────────────────┬─────────────────────────────────┘
                                       │ Raw Network Facts
                                       ▼
       ┌─────────────────────────────────────────────────────────────────┐
       │                 FIVE CORE AUDITING CAPABILITIES                 │
       │ 1. Protocol Probing (SSLv2, SSLv3, TLS 1.0, 1.1, 1.2, 1.3)     │
       │ 2. Cipher Suite Enumeration (IANA Registry, PFS, Groups, Order) │
       │ 3. Certificate & Configuration (Chain, Expiry, SAN, Trust, HSTS)│
       │ 4. Vulnerability Detection (Derived: POODLE, SWEET32; Active)   │
       │ 5. Post-Quantum Readiness (Hybrid ML-KEM Key Exchange Probing)  │
       └───────────────────────────────┬─────────────────────────────────┘
                                       │ ScanResult (Typed Pydantic Model)
                                       ▼
       ┌─────────────────────────────────────────────────────────────────┐
       │             EVALUATION & DETERMINISTIC SCORING ENGINE           │
       │  • Rules Catalog (findings.yaml)                                │
       │  • Deductions & Capping Algorithm (0–100 Score, Letter Grade)   │
       │  • Standards Alignment: NIST SP 800-52 Rev. 2 Mapping           │
       └───────────────────────────────┬─────────────────────────────────┘
                                       │ Scored Findings & Explanations
                                       ▼
       ┌─────────────────────────────────────────────────────────────────┐
       │                   MULTI-FORMAT REPORT GENERATION                │
       │  • Plain-Language Explanations & Direct Actionable Fixes        │
       │  • Machine-Readable JSON  • Rich Terminal UI  • Executive HTML  │
       └─────────────────────────────────────────────────────────────────┘
```
*Figure 2.1: High-Level Concept Diagram of CipherAudit*

## 2.2. Related Works

### 2.2.1. Protocol and Cipher Suite Auditing Tools

Over the past two decades, various network diagnostic and security assessment tools have been introduced to evaluate SSL/TLS configurations.

**Qualys SSL Labs (SSL Server Test):**
Qualys SSL Labs represents one of the most widely referenced benchmarks for assessing public HTTPS web servers [13]. It performs a comprehensive suite of tests, evaluating protocol support, cipher suite preference, certificate chain validation, and vulnerability status, ultimately aggregating these metrics into an A+ to F letter grade. However, SSL Labs is implemented strictly as a centralized, public Software-as-a-Service (SaaS) web application. This architectural constraint introduces significant limitations: it cannot audit internal corporate servers, development environments, staging systems, or firewalled infrastructure. Furthermore, every scan performed via SSL Labs transmits hostnames and security profiles to external servers, which is unacceptable for organizations with strict data-confidentiality policies or during confidential penetration testing engagements.

**testssl.sh:**
Developed by Dirk Wetter, `testssl.sh` is an acclaimed, open-source command-line tool written in Bourne-Again Shell (Bash) [14]. Its core architectural strength lies in its "socket mode": it constructs raw socket connections to probe for legacy SSLv2/SSLv3 ciphers without relying entirely on the local OpenSSL installation. However, `testssl.sh` possesses notable practical drawbacks. Being implemented in approximately 20,000 lines of complex Bash scripting, it relies heavily on standard Unix userland utilities (`sed`, `awk`, `grep`, `coreutils`), making native execution on Windows operating systems exceptionally difficult without emulation environments such as WSL, Cygwin, or MSYS2. Furthermore, its output is tailored exclusively for senior cryptographic specialists, presenting hundreds of lines of cryptographic strings that lack structured executive summaries, deterministic mathematical scoring, or non-technical explanations.

**SSLyze:**
SSLyze is a Python-based library and command-line scanning tool developed by Alban Diquet [15]. SSLyze achieves high throughput by executing concurrent scans utilizing multiple threads. However, SSLyze relies heavily on a specialized wrapper around the OpenSSL C-library (`nassl`). While this provides raw cryptographic capabilities, compiling and maintaining `nassl` across diverse CPU architectures and operating systems has historically introduced complex binary dependency chains. Furthermore, SSLyze serves primarily as a raw data extraction engine; it deliberately avoids computing an overall risk score or generating plain-language remediation instructions for end users.

**Nmap (ssl-enum-ciphers):**
Nmap, the industry-standard network discovery scanner, includes the `ssl-enum-ciphers` script within its Nmap Scripting Engine (NSE) [16]. This script enumerates accepted cipher suites per protocol version and computes a rudimentary score based on cipher strength. However, its analysis is largely static: it does not perform deep certificate path validation against commercial root stores, omits advanced active vulnerability checks (such as Heartbleed or CCS Injection), lacks HTTP transport security header auditing, and produces output deeply embedded within standard Nmap port scan logs.

The following comparative table summarizes the operational characteristics of these established tools alongside the proposed CipherAudit system:

| Feature / Dimension | Qualys SSL Labs [13] | testssl.sh [14] | SSLyze [15] | Nmap NSE [16] | **CipherAudit (Proposed)** |
|:---|:---|:---|:---|:---|:---|
| **Execution Architecture** | Public Cloud SaaS | Local Bash Script | Local Python CLI | Local Lua/C++ Script | **Local Python 3.13+ CLI** |
| **Cross-Platform Support** | Web Browser (Any) | Unix/Linux (WSL needed on Win) | Windows, Linux, macOS | Windows, Linux, macOS | **Native Windows, Linux, macOS** |
| **Internal/Private Scanning** | No (Public IPs only) | Yes | Yes | Yes | **Yes (Internal & External)** |
| **Raw Wire Socket Probing** | Proprietary Cloud Engine | Yes (Bash socket mode) | Yes (via C `nassl`) | Partial (Lua sockets) | **Yes (Pure Python Raw Wire)** |
| **Local OpenSSL Independence** | Cloud Independent | Yes | Partial (Custom binary) | Dependent on Nmap stack | **Complete Independence** |
| **Vulnerability Detection** | Derived & Active | Comprehensive | Derived Only | Basic | **Derived & Safe Active** |
| **Deterministic Scoring Model**| Yes (Letter grade) | No (Arbitrary flags) | No | Rudimentary (A–F per cipher) | **Yes (0–100 Score + A–F Grade)** |
| **Plain-Language Explanations**| Minimal | None (Technical IDs) | None (Raw facts) | None | **Yes (Dedicated translation layer)**|
| **Standards Compliance Mapping**| Generic best practice| Generic | None | None | **Explicit NIST SP 800-52 Rev. 2** |
| **Post-Quantum Readiness** | Limited | Experimental | Limited | None | **Yes (ML-KEM / Hybrid Groups)** |
| **Ethical Authorization Gate** | None (Implicit) | None | None | None | **Mandatory Consent Verification** |

### 2.2.2. Cryptographic Weaknesses and Historical Attacks in Web Applications

The necessity for continuous cryptographic scanning is highlighted by the rich history of practical attacks that have broken SSL/TLS implementations over the last fifteen years:

**1. Padding Oracle Attacks and CBC Mode Flaws (BEAST, POODLE, Lucky13):**
Cipher Block Chaining (CBC) was historically the dominant mode of operation for symmetric block ciphers in TLS. However, CBC mode in SSL/TLS was specified using a "MAC-then-Encrypt" paradigm, which makes implementations susceptible to padding oracle attacks. In 2011, Duong and Rizzo demonstrated the Browser Exploit Against SSL/TLS (BEAST) attack [17], exploiting predictable Initialization Vectors (IVs) in TLS 1.0 to decrypt confidential HTTP cookies byte-by-byte. In 2014, Möller, Duong, and Kotowicz discovered the Padding Oracle On Downgraded Legacy Encryption (POODLE) attack (CVE-2014-3566) [18]. POODLE demonstrated that the CBC padding validation in SSL 3.0 was insufficiently specified: because the contents of the padding bytes are not covered by the MAC, an active attacker who forces a connection downgrade to SSL 3.0 can modify ciphertext blocks and recover arbitrary plaintext bytes through iterative trial requests. Furthermore, the Lucky13 attack (CVE-2013-0169), presented by AlFardan and Paterson [19], established that subtle timing differences during CBC decryption and MAC verification allow attackers to recover plaintext even in TLS 1.1 and 1.2. Consequently, modern standards universally mandate modern Authenticated Encryption with Associated Data (AEAD) algorithms (such as AES-GCM and ChaCha20-Poly1305) and classify CBC-mode cipher suites as hazardous.

**2. 64-Bit Block Cipher Collisions (SWEET32):**
In 2016, Bhargavan and Leurent published the SWEET32 vulnerability (CVE-2016-2183) [20]. SWEET32 targets legacy block ciphers with a 64-bit block size, most notably Triple-DES (3DES / `DES-EDE3-CBC`) and Blowfish. Due to the mathematical principles of the birthday paradox, a collision in CBC ciphertext blocks occurs with significant probability after encrypting approximately $2^{32}$ blocks (equivalent to only 32 gigabytes of data under the same TLS session key). An attacker observing long-running HTTPS sessions (such as persistent HTTP/1.1 or WebSocket connections) can exploit these collisions to recover plaintext session tokens. As a result, NIST deprecated 3DES across all federal applications, and security scanners must flag any server accepting 3DES suites.

**3. Downgrade Attacks and Export Cryptography (FREAK, LOGJAM, DROWN):**
During the 1990s, United States export regulations restricted the strength of cryptographic algorithms exported abroad, capping symmetric keys at 40 or 56 bits and RSA keys at 512 bits ("export-grade" ciphers). Although export laws were subsequently relaxed, legacy export ciphers remained latent within server and client libraries. In 2015, Beurdouche et al. discovered the Factoring Attack on RSA-EXPORT Keys (FREAK, CVE-2015-0204) [21], which exploited flawed TLS state machines to trick servers into negotiating 512-bit ephemeral RSA keys that attackers factored in hours on commercial cloud computing. Later that year, Adrian et al. revealed the LOGJAM attack (CVE-2015-4000) [22], which demonstrated that servers sharing common, pre-computed 512-bit Diffie-Hellman primes could be downgraded to export Diffie-Hellman (DHE-EXPORT), permitting real-time decryption of TLS traffic. In 2016, Aviram et al. introduced the Decrypting RSA with Obsolete and Weakened eNcryption (DROWN, CVE-2016-0801) attack [23], demonstrating that if a web server shared its RSA private key with any other server or service supporting SSLv2, an attacker could use the SSLv2 endpoint as an oracle to decrypt modern TLS 1.2 handshakes.

**4. Implementation Buffer Over-reads (Heartbleed):**
In April 2014, Neel Mehta and researchers at Codenomicon uncovered the catastrophic Heartbleed vulnerability (CVE-2014-0160) within OpenSSL’s implementation of the RFC 6520 TLS Heartbeat Extension [24]. The defect occurred because OpenSSL allocated a response buffer based on an untrusted, client-specified payload length field without verifying whether the actual payload data matched that length. Consequently, an attacker transmitting a single-byte payload with a declared length of 65,535 bytes caused the server to read up to 64 kilobytes of adjacent memory from its heap, leaking private keys, authentication passwords, and confidential user data. This disaster highlighted the imperative for security scanners to actively probe for Heartbeat configuration defects in a non-destructive manner.

**5. Adaptive Chosen-Ciphertext Attacks (ROBOT):**
In 1998, Daniel Bleichenbacher demonstrated an adaptive chosen-ciphertext attack against RSA encryption using PKCS#1 v1.5 padding [25]. By sending modified ciphertexts to a server and observing subtle differences in error responses (whether the decrypted plaintext conformed to the PKCS#1 v1.5 format), an attacker could iteratively decrypt ciphertexts or forge signatures without possessing the private key. In 2017, Böck et al. discovered the Return Of Bleichenbacher's Oracle Threat (ROBOT) [26], proving that dozens of major internet hosts and commercial appliances remained vulnerable to variants of Bleichenbacher's attack nearly two decades after its initial publication, reinforcing why static RSA key exchange must be eliminated in favor of ephemeral Diffie-Hellman (ECDHE).

### 2.2.3. Cryptographic Standards, Compliance Frameworks, and Risk Scoring

To systematically eliminate these vulnerabilities, international standards bodies have formulated rigorous cryptographic compliance frameworks:

- **NIST Special Publication 800-52 Revision 2:** Published in August 2019, NIST SP 800-52 Rev. 2 governs TLS configuration across all United States federal government systems and is globally recognized as the gold standard for enterprise transport security [8]. Key mandates include:
  - Complete elimination of SSLv2, SSLv3, TLS 1.0, and TLS 1.1.
  - Mandatory support for TLS 1.2, with strong recommendations for TLS 1.3.
  - Exclusive authorization of cipher suites offering Perfect Forward Secrecy (PFS), primarily ECDHE with NIST-approved curves (P-256, P-384) or finite-field DHE with parameters of at least 2048 bits ($DH \ge 2048$).
  - Strict prohibition of CBC-mode ciphers in new deployments, mandating AEAD modes (AES-GCM, AES-CCM).
  - Minimum certificate key sizes of 2048-bit RSA or 256-bit ECDSA, with SHA-256 or stronger signature hashes.
- **IETF RFC 8446 (TLS 1.3) and RFC 8996 (Deprecation of TLS 1.0 and 1.1):** TLS 1.3 fundamentally restructured transport security by purging obsolete cryptographic primitives: static RSA key exchange, Diffie-Hellman parameters below 2048 bits, custom curves, arbitrary symmetric ciphers, and CBC mode were completely excised from the protocol specification [4]. RFC 8996 formally cemented the obsolescence of TLS 1.0 and 1.1, establishing that their continued deployment represents an unacceptable security liability [7].
- **Payment Card Industry Data Security Standard (PCI-DSS v4.0):** Requirement 4.1 of PCI-DSS v4.0 mandates that payment card data transmitted across public networks must use strong cryptography. It strictly forbids TLS 1.0 and early TLS 1.1, requiring audited compliance before merchant accreditation can be granted [9].
- **Mozilla Server Side TLS Guidelines:** Mozilla maintains operational configuration profiles—Modern, Intermediate, and Old—guiding system engineers on cipher string formatting, HSTS parameters, and session caching across popular web servers (Nginx, Apache, Caddy, HAProxy) [27].

### 2.2.4. Post-Quantum Cryptography and Transition Preparedness

The emergence of quantum computing represents an existential threat to modern asymmetric cryptography. Under Shor's algorithm, a sufficiently large fault-tolerant quantum computer can factor large composite integers and compute discrete logarithms in polynomial time, completely breaking RSA, finite-field Diffie-Hellman, and Elliptic Curve Cryptography (ECC) [28].

Although commercially viable quantum computers capable of breaking production keys do not yet exist, web applications face an immediate and active threat known as **"Harvest Now, Decrypt Later" (HNDL)** [29]. Hostile state-sponsored actors and cybercriminal syndicates are actively intercepting and storing massive volumes of encrypted web communications today, anticipating the ability to retroactively decrypt this traffic once cryptanalytically relevant quantum computers emerge.

To counteract this risk, NIST executed a multi-year Post-Quantum Cryptography (PQC) Standardization Project, selecting the Module-Lattice-based Key-Encapsulation Mechanism (ML-KEM, historically known as Kyber) as the global standard for quantum-resistant key establishment (FIPS 203) [30]. The IETF and major browser vendors (Google Chrome, Cloudflare) have pioneered hybrid key exchange mechanisms—most notably `X25519MLKEM768`—which combine classical X25519 elliptic curve key exchange with ML-KEM-768 in a single TLS handshake [31]. If either algorithm remains secure, the entire session remains secure. Therefore, a modern cryptographic scanner cannot simply audit past and present protocols; it must actively evaluate whether web servers support hybrid post-quantum key exchange groups, providing organizations with a definitive readiness posture for the quantum transition.

### 2.2.5. Limitations and Challenges of Existing Cryptographic Scanners

A critical review of the literature and current tooling highlights several unresolved bottlenecks:

1. **The Operating System & OpenSSL Bias Trap:** As highlighted by Durumeric et al. in large-scale Internet measurement studies [32], active network scanning tools that rely on generic system sockets inherit the security profile of the scanner's host environment. Modern enterprise operating systems deliberately ship with OpenSSL configurations that disable legacy ciphers (e.g., `SECLEVEL=2` in modern Debian/Ubuntu). Consequently, if a scanner attempts to test whether a remote server accepts an obsolete cipher using the host OpenSSL API, the local client will abort the handshake before packet transmission, generating an erroneous report that the remote server does not accept the cipher.
2. **The Cryptic Jargon and Cognitive Overhead Barrier:** As observed in security usability research by Adams and Sasse [33], presenting raw technical security telemetry without human-readable translation induces cognitive fatigue and operational paralysis. Generalist IT teams cannot readily parse whether `TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256` represents an urgent vulnerability or a compliant configuration. Without plain-language translations and concrete remediation directives, vulnerability reports fail to achieve their intended purpose.
3. **Lack of Transparent, Deterministic Scoring:** Existing security tools often rely on opaque grading algorithms or subjective risk assignments. A lack of transparent, reproducible mathematical scoring undermines confidence during executive risk evaluations and makes quantitative progress tracking impossible across longitudinal audit cycles.
4. **Third-Party SaaS Data Leakage:** Cloud-hosted scanning platforms inherently store scan targets, timestamps, and discovered vulnerabilities on external infrastructure. In highly regulated environments (e.g., healthcare, defense, financial services), scanning internal microservices or staging servers via an external cloud platform constitutes an unacceptable operational security risk.

## 2.3. Review of Proposed System

To address the limitations identified in existing scanning frameworks, **CipherAudit** is conceived as a modular, local-first, automated cryptographic scanner. The architecture of CipherAudit is guided by three fundamental engineering principles:

1. **Strict Separation of Facts and Judgments:**
   In CipherAudit, the gathering of raw technical observations is decoupled entirely from the evaluation and interpretation of risk. Cores 1 through 4 interrogate the target server over raw network sockets and construct a typed, immutable data model (`ScanResult`) capturing solely what the server *does* (e.g., supported protocol versions, negotiated cipher suites, unverified certificate chains, raw heartbeat responses). Core 5 (the Evaluation Engine) subsequently applies a documented catalog of rules (`findings.yaml`) against the `ScanResult` to determine what those facts *mean* (generating `Finding` objects, calculating severity scores, assigning NIST citations, and drafting plain-language remediation instructions). This separation guarantees that scan results remain pristine, reproducible, and testable, while scoring policies and explanation catalogs can be adjusted or extended without re-scanning the target.
2. **Byte-Level Protocol Independence:**
   By implementing a dedicated wire layer (`cipheraudit.wire`), CipherAudit synthesizes `ClientHello` packets directly at the byte level in strict compliance with RFC 5246, RFC 8446, and the legacy SSLv2 record structure. The scanner opens standard TCP streams and manually formats the record header, handshake message types, cipher suite lists, and extension blocks. Consequently, CipherAudit can probe for legacy SSLv2/SSLv3 protocols, export ciphers, and deprecated hashes regardless of whether the underlying host operating system (Windows, macOS, or Linux) or local OpenSSL installation supports or permits them.
3. **Human-Centric Translation and NIST Alignment:**
   CipherAudit translates every discovered technical defect into three distinct layers of abstraction:
   - *Technical Detail:* Exact cryptographic parameters (e.g., `TLS_RSA_WITH_3DES_EDE_CBC_SHA`, 64-bit block size).
   - *Plain-Language Explanation:* An intuitive description explaining what the flaw is and why it matters in accessible terms (e.g., *"This cipher uses 3DES, an obsolete encryption standard that allows attackers to slowly recover encrypted cookies or credentials from long-running sessions."*).
   - *NIST Compliance Reference & Remediation Directive:* Explicit mapping to NIST SP 800-52 Rev. 2 sections accompanied by concrete configuration adjustments for common web servers (e.g., Nginx and Apache).
4. **Deterministic Mathematical Scoring:**
   The evaluation engine employs a transparent mathematical deduction and capping algorithm. Starting from a baseline score of 100, identified findings incur deterministic penalty deductions based on severity (Critical: $-40$, High: $-20$, Medium: $-10$, Low: $-3$). Furthermore, severe findings enforce deterministic score caps (e.g., supporting SSLv2 caps the score at 20 [Grade F]; supporting TLS 1.0 or sweet32 caps the score at 65 [Grade C]). This prevents false inflation of security posture and delivers unambiguous metrics for executive decision-makers.

```
       RAW TLS NETWORK PROBE                      EVALUATION & TRANSLATION
    ┌───────────────────────────┐               ┌───────────────────────────┐
    │     Raw Wire Record       │               │      Finding Catalog      │
    │  [Content Type: Handshake]│               │   (Plain Text + NIST)     │
    │  [Version: TLS 1.0]       │               └─────────────┬─────────────┘
    │  [Cipher: 0x000A (3DES)]  │                             │
    └─────────────┬─────────────┘                             │
                  │                                           │
                  ▼                                           ▼
    ┌───────────────────────────┐               ┌───────────────────────────┐
    │        ScanResult         │──────────────▶│       Core 5 Rules        │
    │  (Raw, Immutable Facts)   │               │   • Deductions (-20)      │
    └───────────────────────────┘               │   • Score Cap (65 -> C)   │
                                                └─────────────┬─────────────┘
                                                              │
                                                              ▼
                                                ┌───────────────────────────┐
                                                │     Executive Output      │
                                                │   "Score: 65/100 (Grade C)│
                                                │    SWEET32 Vulnerable:    │
                                                │    Plain-language fix..." │
                                                └───────────────────────────┘
```
*Figure 2.2: Separation of Facts from Judgments in CipherAudit Architecture*

## 2.4. Technical Components Review

### 2.4.1. Python 3.13+ Runtime and Raw Socket Wire Layer

CipherAudit is developed using modern Python (version 3.13 or higher). Python was selected due to its expressive typing system, extensive standard library, and robust cross-platform interoperability across Windows, Linux, and macOS environments. Crucially, Python 3.13 introduced native support for `SSLSocket.get_unverified_chain()`, enabling the retrieval and examination of the entire unverified X.509 certificate chain directly from the underlying SSL context before certificate path validation takes place.

The foundational layer of the architecture is the **Raw Socket Wire Layer** (`cipheraudit.wire`). Standard high-level networking libraries (such as `urllib` or standard `ssl` wrappers) abstract away protocol records and enforce modern security baselines, rendering them incapable of probing for obsolete or insecure states. CipherAudit bypasses these abstractions by establishing raw TCP connections using standard Python sockets and synthesizing binary packet structures directly:

- **Record Layer Serialization:** Implements binary encoding and decoding for TLS record headers conforming to RFC 5246:
  $$\text{TLS Record Header} = [\text{ContentType (1 byte)} \,||\, \text{ProtocolVersion (2 bytes)} \,||\, \text{Length (2 bytes)} \,||\, \text{Fragment (Length bytes)}]$$
  For legacy SSLv2 interrogation, the wire layer synthesizes the 2-byte header format:
  $$\text{SSLv2 Record Header} = [(\text{0x80} \lor (\text{Length} \gg 8)) \,||\, (\text{Length} \land \text{0xFF})]$$
- **Handshake Layer Framing:** Encodes client handshake messages (`ClientHello`) and parses incoming server handshake streams, extracting `ServerHello`, `HelloRetryRequest`, `Certificate`, `ServerKeyExchange`, `ServerHelloDone`, and TLS Alert notifications.

By implementing this low-level wire abstraction in pure Python, the scanner maintains total autonomy over handshake parameters, ensuring consistent, reproducible scanning behavior across all host platforms without external binary dependencies.

### 2.4.2. TLS Handshake Protocol and Extension Mechanics

The TLS handshake protocol is the mechanism by which client and server negotiate cryptographic parameters, authenticate endpoints, and establish shared session keys. CipherAudit systematically manipulates handshake structures to extract server capabilities:

- **Server Name Indication (SNI, RFC 6066):** Modern web servers frequently host multiple virtual domains on a single IP address [36]. CipherAudit dynamically populates the SNI extension with the target hostname in every `ClientHello`, ensuring that multi-tenant reverse proxies and content delivery networks (CDNs) present the correct virtual host configuration and certificate.
- **Supported Versions Extension (RFC 8446):** In TLS 1.3, protocol version negotiation was moved out of the static record header and into the `supported_versions` handshake extension. CipherAudit probes for TLS 1.3 by advertising extension ID `0x002b` containing version `0x0304`, while simultaneously maintaining fallback probes for TLS 1.2 (`0x0303`), TLS 1.1 (`0x0302`), TLS 1.0 (`0x0301`), and legacy SSLv3 (`0x0300`).
- **Supported Groups and Key Exchange (RFC 8422, RFC 8446):** The scanner advertises standard elliptic curves (e.g., X25519, P-256, P-384), finite-field Diffie-Hellman groups (`ffdhe2048`, `ffdhe3072`), and modern post-quantum hybrid groups (such as `X25519MLKEM768`, group ID `0x11ec`). Inspecting the server's negotiated group and parameter sizes in the `ServerKeyExchange` or `ServerHello` reveals whether the endpoint enforces secure Diffie-Hellman parameters ($\ge 2048$ bits) or supports post-quantum key encapsulation.
- **Application-Layer Protocol Negotiation (ALPN, RFC 7301):** CipherAudit probes for ALPN extension support (ID `0x0010`), advertising protocol strings such as `h2` (HTTP/2) and `http/1.1` to confirm modern transport protocol optimization [37].

### 2.4.3. X.509 Certificate Chain Parsing and PKI Validation

To validate server authenticity and identity, CipherAudit integrates the `cryptography` library [34] alongside the `certifi` CA trust bundle:

- **Chain Reconstruction:** Utilizing Python 3.13’s unverified chain extraction, the scanner collects all intermediate and leaf certificates transmitted by the server during the handshake.
- **Cryptographic Property Inspection:** The leaf certificate is decoded into a typed X.509 object, extracting public key algorithm type (RSA, ECDSA), key size (bit length), signature hashing algorithm (SHA-256, SHA-1, MD5), serial number, and validity period.
- **Trust Validation and Expiry Tracking:** The certificate path is evaluated against Mozilla’s commercial root store provided by `certifi`. The engine calculates exact days until expiration, flagging expired certificates, premature validity dates, or missing intermediate certificates that cause trust anchor failures on mobile devices.
- **Subject Alternative Name (SAN) Verification:** In compliance with modern RFC 6125 standards, the scanner matches the target hostname against the certificate’s SAN extension entries (including wildcard domains), flagging obsolete fallback reliance on the legacy Common Name (CN) field [39].

### 2.4.4. Vulnerability Detection Engine: Derived vs. Active Probes

CipherAudit implements a bifurcated vulnerability detection architecture:

1. **Derived Vulnerability Checks:**
   A significant proportion of critical cryptographic vulnerabilities can be mathematically deduced directly from the baseline protocol and cipher suite inventory without dispatching separate exploit packets:
   - *SWEET32:* Derived immediately if the server accepts any cipher suite utilizing 64-bit block ciphers (`3DES` or `Blowfish`).
   - *POODLE:* Derived if the server supports SSLv3 with CBC-mode cipher suites.
   - *BEAST:* Derived if the server supports TLS 1.0 with CBC-mode cipher suites.
   - *FREAK / LOGJAM:* Derived if the server accepts export-grade cipher suites (`RSA_EXPORT` or `DH_EXPORT`) or finite-field DH parameters below 1024 bits.
   - *DROWN:* Derived if the server enables SSLv2 on the target port or shares an RSA key with an SSLv2-enabled endpoint.
2. **Active Non-Destructive Vulnerability Checks:**
   For implementation-specific vulnerabilities that cannot be derived from cipher lists alone, CipherAudit executes tailored, non-destructive probe sequences:
   - *Heartbleed (RFC 6520):* The scanner establishes a valid TLS 1.2 handshake, transmits a TLS Heartbeat Request packet containing a single byte of payload data but declaring a payload length of 64 bytes [24]. If the server responds with a Heartbeat Response containing more bytes than were transmitted, the server is definitively marked `vulnerable`. The received buffer is immediately discarded without parsing or writing to disk, ensuring zero data leakage. If the server returns an alert, drops the connection, or ignores the heartbeat, it is marked `not_vulnerable`.
   - *TLS Compression / CRIME (RFC 3749):* The scanner inspects whether the server selects a non-null compression method in its `ServerHello`, confirming susceptibility to the CRIME ciphertext-leakage attack [40].
   - *Inconclusive Handling:* Every vulnerability check strictly emits one of three definitive states: `vulnerable`, `not_vulnerable`, or `inconclusive`. The engine never speculates on ambiguous network drops or timeouts.

### 2.4.5. Evaluation Rules Engine, Deterministic Scoring, and Multi-Format Reporting

The presentation and governance layer of CipherAudit converts raw protocol telemetry into accessible, actionable guidance:

- **Pydantic v2 Data Modeling:** All data structures across the application—`ScanResult`, `ProtocolResult`, `CipherSuiteResult`, `CertificateResult`, `Finding`, and `Report`—are defined as strongly typed Pydantic models [35]. This ensures strict runtime type validation, immutability, and deterministic serialization into stable JSON schemas.
- **Deterministic Rules and Scoring Algorithm:** The evaluation engine evaluates the `ScanResult` against an externalized YAML findings catalog (`findings.yaml`). Each rule specifies a unique vulnerability identifier, human-readable title, plain-language description, technical description, severity level (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`), NIST SP 800-52 Rev. 2 citations, and remediation directives. The final score is computed through an explicit deduction and capping formula:
  $$\text{Total Deductions} = \sum_{f \in \text{Findings}} \text{Deduct}(f)$$
  $$\text{Preliminary Score} = \max(0, 100 - \text{Total Deductions})$$
  $$\text{Final Score} = \min\left(\text{Preliminary Score}, \min_{f \in \text{Findings}} (\text{Cap}(f))\right)$$
  The resulting score maps directly to standardized letter grades:
  $$\text{Grade} = \begin{cases} \text{A} & \text{if } \text{Score} \ge 90 \\ \text{B} & \text{if } 75 \le \text{Score} < 90 \\ \text{C} & \text{if } 60 \le \text{Score} < 75 \\ \text{D} & \text{if } 50 \le \text{Score} < 60 \\ \text{F} & \text{if } \text{Score} < 50 \end{cases}$$
- **Multi-Format Reporting:**
  - *Rich Terminal UI:* Built with the `rich` Python library, rendering color-coded progress bars, structured vulnerability tables, and highlight banners directly in the terminal console [42].
  - *Machine-Readable JSON:* Complete, untruncated telemetry output formatted for ingestion into Security Information and Event Management (SIEM) systems or continuous integration (CI/CD) pipelines.
  - *Executive HTML Dashboard:* Compiled via Jinja2 templates into a single, self-contained HTML document featuring an executive summary, score breakdown badges, plain-language impact statements, and copy-paste-ready web server configuration snippets (Nginx, Apache).

---

# CHAPTER 3: METHODOLOGY

## 3.1. System Architecture and Design

The design and engineering methodology of CipherAudit is founded upon the principles of modular software engineering, low-level network protocol synthesis, defensive security auditing, and transparent data evaluation. The system is architected as an automated command-line and programmatic security auditing tool that executes non-destructive cryptographic evaluations of live web application endpoints.

### 3.1.1. System Requirements

The design of CipherAudit is guided by a formal specification of functional, non-functional, and operational requirements:

#### Hardware and Operational Environment Requirements:
- **Processor Architecture:** Standard x86-64 (AMD64/Intel 64) or ARM64 (Apple Silicon, ARM Cortex-A) microprocessor with a minimum clock frequency of 2.0 GHz.
- **System Memory (RAM):** Minimum 2.0 GB of system memory (4.0 GB recommended during concurrent multi-target test suite runs).
- **Secondary Storage:** Minimum 100 MB of available storage for runtime dependencies, cipher registries, report output artifacts, and cache data.
- **Network Interface:** Active TCP/IP network interface (Ethernet or 802.11 Wi-Fi) with outbound network egress on port 443 (HTTPS) and arbitrary user-specified destination ports.

#### Software Functional Requirements (SFR):
- **SFR-1 (Raw Protocol Framing):** The system must synthesize raw, RFC-compliant binary `ClientHello` messages and decode incoming TLS record structures directly over TCP sockets without delegating protocol negotiation to the local host's operating system or OpenSSL libraries.
- **SFR-2 (Protocol Version Probing):** The system must accurately determine server support for SSLv2, SSLv3, TLS 1.0, TLS 1.1, TLS 1.2, and TLS 1.3, including Application-Layer Protocol Negotiation (ALPN) protocols (`h2`, `http/1.1`).
- **SFR-3 (Cipher Suite Enumeration & Order Preference):** The system must systematically probe all IANA-registered cipher suites, classify accepted suites by cryptographic strength (NULL, anonymous, export, RC4, 3DES, CBC, AEAD), detect whether the server enforces its own cipher order preference, determine Perfect Forward Secrecy (PFS) support, inspect finite-field Diffie-Hellman parameters, and identify post-quantum hybrid key exchange groups (`X25519MLKEM768`).
- **SFR-4 (Certificate Chain and PKI Analysis):** The system must extract the unverified certificate chain from the server, validate trust paths against the Mozilla root store (via `certifi`), extract public key types and bit lengths, verify signature hashing algorithms, calculate expiration timelines, and enforce RFC 6125 Subject Alternative Name (SAN) validation.
- **SFR-5 (Transport Configuration & HTTP Security):** The system must audit transport-level features including secure renegotiation (RFC 5746), session resumption mechanisms (Session ID and Session Tickets), and essential HTTP security headers (HSTS with `max-age`, `includeSubDomains`, and `preload`, Content Security Policy, and `X-Content-Type-Options`).
- **SFR-6 (Non-Destructive Vulnerability Assessment):** The system must evaluate derived vulnerabilities (SWEET32, POODLE, BEAST, FREAK, LOGJAM, DROWN, Lucky13 exposure) and execute safe active probes (Heartbleed buffer over-read check, TLS compression/CRIME) without data exfiltration or denial-of-service, strictly classifying results into `vulnerable`, `not_vulnerable`, or `inconclusive`.
- **SFR-7 (Deterministic Scoring & Evaluation):** The system must execute a deterministic rules engine that deducts points from a baseline score of 100 and applies mandatory score caps for critical vulnerabilities, computing a numerical score (0–100) and letter grade (A through F).
- **SFR-8 (Multi-Format Plain-Language Reporting):** The system must generate machine-readable JSON reports, color-coded terminal summaries, and self-contained executive HTML dashboards translating complex technical findings into non-specialist language with direct NIST SP 800-52 Rev. 2 remediation guidance.
- **SFR-9 (Ethical Authorization Gate):** The system must prevent unauthorized target scanning by enforcing an affirmative consent verification step before any TCP connection is initiated.

#### Software Non-Functional Requirements (SNFR):
- **SNFR-1 (Cross-Platform Portability):** The software must execute natively on Windows (10/11), Linux (Ubuntu, Debian, Fedora), and macOS without requiring containerized runtimes (Docker) or Unix emulation layers (Cygwin/WSL).
- **SNFR-2 (Host OpenSSL Independence):** The scanner must never allow host operating system security policies (e.g., Linux `SECLEVEL=2`) to inhibit the probing of legacy protocols or weak ciphers.
- **SNFR-3 (Measurement Accuracy):** The scanner must achieve 100% agreement with established ground-truth benchmarks (`testssl.sh`) across protocol and cipher suite detection.
- **SNFR-4 (Performance and Scan Latency):** A comprehensive scan of a standard web application endpoint must complete in under 120 seconds over a broadband internet connection.
- **SNFR-5 (Operational Safety):** Memory buffers received during active vulnerability probing must be discarded immediately without persisting to disk or logging heap contents.
- **SNFR-6 (Usability and Actionability):** Findings must provide concrete configuration snippets for standard web servers (Nginx, Apache) to ensure non-specialist IT administrators can resolve issues rapidly.

### 3.1.2. High-Level Architectural Design and Modularity

CipherAudit is organized into a six-layer decoupled architecture designed to maintain strict separation of concerns, high maintainability, and deterministic repeatability:

1. **Presentation and CLI Layer (`cli.py`):** Powered by `typer` [41] and `rich` [42], this layer handles command-line arguments, user configuration options, progress rendering, and the interactive ethical authorization gate.
2. **Scan Orchestration Layer (`orchestrator.py`):** The orchestrator manages the lifecycle of the scan. It receives validated configuration options (`ScanOptions`), executes the probing cores in strict dependency order, passes preliminary telemetry forward, and aggregates facts into an immutable result model.
3. **Core Probing Engines (`core/`):**
   - *Core 1 (Protocols):* Probes support for SSLv2, SSLv3, TLS 1.0, 1.1, 1.2, 1.3, and ALPN.
   - *Core 2 (Ciphers):* Probes accepted cipher suites, server order, PFS, and key exchange groups.
   - *Core 3 (Certificate & Server Config):* Gathers X.509 chains, trust status, and HTTP security headers.
   - *Core 4 (Vulnerabilities):* Evaluates derived cryptographic flaws and executes non-destructive active probes.
4. **Network and Raw Wire Layer (`wire/`, `net/`):** Operates directly over raw TCP sockets. Handles byte-level record layer framing, handshake message serialization, TLS extension manipulation, connection timeouts, and rate limiting.
5. **Evaluation Rules and Scoring Engine (`evaluation/`):** Evaluates the raw factual `ScanResult` against an external YAML catalog (`findings.yaml`). Computes deterministic deductions, applies score caps, assigns NIST compliance tags, and formats plain-language explanations.
6. **Multi-Format Reporting Layer (`report/`):** Formats evaluated results into machine-readable JSON (`json_out.py`), colored console terminal tables (`terminal.py`), or self-contained HTML dashboards (`html/render.py`).

A central design tenet of CipherAudit is the **strict decoupling of facts from judgments**. Cores 1 through 4 are entirely agnostic of risk scoring, severity rankings, or regulatory compliance policies; they solely record observable facts about the server's network behavior. Core 5 alone applies security policies and scoring rules. This separation ensures that raw network scans remain completely reproducible, while scoring rubrics and remediation text can be refined or adapted to different jurisdictional standards (such as national cybersecurity guidelines) without re-executing network probes.

### 3.1.3. Ethical Safeguards and Operational Safety Framework

Because active network probing tools can inadvertently trigger intrusion detection systems or disrupt unstable legacy endpoints, CipherAudit incorporates rigorous operational safeguards:

- **Mandatory Authorization Gate:** Prior to initiating any network connection, CipherAudit enforces an authorization verification check. In interactive CLI mode, the user is presented with a prominent warning:
  ```
  ⚠ Only scan systems you own or have written permission to test.
  Do you have permission to scan <target>? [y/N]:
  ```
  If the user denies permission or aborts the prompt, the process terminates immediately with exit code 2. In automated or headless scripting environments (such as CI/CD pipelines), the operator must explicitly pass the `--i-have-permission` flag. The method and timestamp of confirmation are permanently recorded in the resulting audit report.
- **Non-Destructive Probing Policy:** CipherAudit strictly forbids the transmission of exploit payloads. In testing for the Heartbleed vulnerability (CVE-2014-0160), the probe requests a single byte of heartbeat data while claiming a length of 64 bytes. If the server echoes more than one byte, vulnerability is established; the received buffer is immediately dropped from memory without inspection or storage, completely preventing the capture or exposure of server heap data.
- **Defensive Rate-Limiting:** To prevent connection exhaustion or denial-of-service on resource-constrained servers, CipherAudit embeds a token-bucket rate limiter (`net/ratelimit.py`) that enforces a default maximum threshold of concurrent TCP connections and injects brief inter-probe delays.

---

## 3.2. Software System Implementation

### 3.2.1. Development Environment and Technology Stack

The development of CipherAudit was implemented using the following technologies:

- **Programming Language:** Python 3.13.0, selected for strict type hinting, robust asynchronous and socket APIs, cross-platform portability, and the introduction of `SSLSocket.get_unverified_chain()`.
- **Command-Line Interface:** `typer` (v0.12+) built upon `click`, providing declarative CLI parsing, subcommands, and automated shell completion.
- **Terminal Formatting:** `rich` (v13.7+), utilized for rendering live progress spinners, color-coded severity badges, and structured terminal data tables.
- **Data Modeling and Serialization:** `pydantic` (v2.7+), enforcing runtime type validation, immutability, and deterministic JSON serialization.
- **Cryptographic Primitives:** `cryptography` (v43.0+) and `certifi` (v2024.2.2+), used for parsing X.509 ASN.1 certificate structures, extracting public keys, verifying signature hashes, and evaluating trust paths against the Mozilla CA root store.
- **HTTP Transport Client:** `httpx` (v0.27+), utilized for auditing HTTP Strict Transport Security (HSTS) headers and redirect behaviors over TLS.
- **Templating Engine:** `jinja2` (v3.1+), used for rendering the standalone, zero-dependency executive HTML audit report.
- **Configuration and Rules Storage:** `pyyaml` (v6.0+), managing the externalized vulnerability findings catalog (`findings.yaml`).
- **Testing and Verification Framework:** `pytest` (v8.0+), `ruff` (v0.5+) for linting and code hygiene, and `mypy` (v1.10+) configured for strict static type checking across low-level wire modules.

### 3.2.2. Core 1: Raw TLS Wire Layer and Protocol Probing Implementation

Standard high-level networking libraries automatically negotiate the highest available TLS protocol supported by both client and server, masking whether obsolete versions remain enabled. To accurately interrogate individual protocols, CipherAudit implements a custom, byte-exact wire layer (`src/cipheraudit/wire/`).

#### 1. Binary Packet Framing:
The wire layer defines encoders and decoders for the TLS Record Layer (RFC 5246):
- **Content Type (1 byte):** Handshake (`0x16`), ChangeCipherSpec (`0x14`), Alert (`0x15`), Application Data (`0x17`), or Heartbeat (`0x18`).
- **Protocol Version (2 bytes):** Record version indicator (e.g., `0x0301` for TLS 1.0, `0x0303` for TLS 1.2).
- **Length (2 bytes):** Big-endian integer specifying the fragment length $L \le 2^{14}$ bytes.
- **Fragment ($L$ bytes):** Encapsulated handshake payload.

For legacy SSLv2 detection, the system synthesizes the historical 2-byte header format:
$$\text{Header} = [(\text{0x80} \lor (\text{Length} \gg 8)) \,||\, (\text{Length} \land \text{0xFF})]$$
accompanied by client handshake message type `0x01` (`CLIENT-HELLO`), cipher specification length, session ID length, and challenge data.

#### 2. Handshake Synthesis and Version Probing Algorithm:
To test for a specific protocol version $V \in \{\text{SSLv2}, \text{SSLv3}, \text{TLS 1.0}, \text{TLS 1.1}, \text{TLS 1.2}, \text{TLS 1.3}\}$:
1. Establish a raw TCP socket connection to the target host and port.
2. If probing SSLv2, format and send a raw SSLv2 `CLIENT-HELLO`. If the server responds with an SSLv2 `SERVER-HELLO`, mark SSLv2 as `supported`. If the server responds with a TLS Alert, TCP FIN/RST, or closes the connection, mark SSLv2 as `unsupported`.
3. If probing versions SSLv3 through TLS 1.2, construct a TLS record containing a `ClientHello` with the record version and handshake version set to $V$, offering standard cipher suites appropriate for that era.
4. If probing TLS 1.3, set the record version to `0x0301` (TLS 1.0 legacy compatibility) and the handshake version to `0x0303` (TLS 1.2 legacy compatibility), while appending the `supported_versions` extension (`0x002b`) containing version `0x0304` (TLS 1.3) [4].
5. Parse the server’s response stream:
   - If the server returns a `ServerHello` with the matching version (or `supported_versions` extension indicating TLS 1.3), record the protocol as `supported`.
   - If the server returns a TLS Alert (e.g., `protocol_version` alert `0x46` or `handshake_failure` alert `0x28`) or immediately terminates the TCP connection, record the protocol as `unsupported`.
6. To audit Application-Layer Protocol Negotiation (ALPN), the scanner injects extension `0x0010` listing protocol identifiers `h2` and `http/1.1`, reading the server's selected application protocol from the returned extension.

### 3.2.3. Core 2: Cipher Suite Enumeration and Server Preference Detection

Enumerating all cipher suites accepted by a server without relying on local host libraries requires an iterative discovery mechanism known as the **Cipher Elimination Loop**.

#### 1. IANA Cipher Registry Integration:
CipherAudit maintains an internal database (`data/ciphers.json`) containing all IANA-assigned 16-bit cipher suite identifiers mapped to their official IANA nomenclature, OpenSSL equivalent aliases, key exchange algorithms (RSA, DHE, ECDHE), authentication algorithms, symmetric encryption algorithms, block sizes, and security classifications (NULL, anonymous, export, RC4, 3DES, CBC, AEAD).

#### 2. The Cipher Elimination Algorithm:
For each protocol version confirmed supported in Core 1:
1. Initialize the candidate set $S_{\text{candidate}}$ containing all known cipher suites for that protocol.
2. Initialize the accepted set $S_{\text{accepted}} = \emptyset$.
3. While $S_{\text{candidate}} \ne \emptyset$:
   a. Synthesize a `ClientHello` offering all cipher suites in $S_{\text{candidate}}$.
   b. Send the packet to the server over a newly established TCP socket.
   c. Read the server's response.
   d. If the server negotiates a cipher suite $C_i \in S_{\text{candidate}}$ in its `ServerHello`:
      - Add $C_i$ to $S_{\text{accepted}}$.
      - Remove $C_i$ from $S_{\text{candidate}}$ ($S_{\text{candidate}} \leftarrow S_{\text{candidate}} \setminus \{C_i\}$).
   e. If the server rejects the handshake (issuing a `handshake_failure` alert, dropping the connection, or returning a timeout):
      - Terminate the loop; no further ciphers in $S_{\text{candidate}}$ are accepted.
4. Return $S_{\text{accepted}}$.

#### 3. Server Cipher Order Preference Detection:
To determine whether the web server enforces its own configured cipher preference or allows the client to dictate the negotiated cipher:
1. Identify the first accepted cipher suite $C_{\text{first}}$ negotiated during the initial probe.
2. Formulate a new `ClientHello` containing the accepted suites $S_{\text{accepted}}$ ordered in reverse: $S_{\text{reversed}} = \text{reverse}(S_{\text{accepted}})$, such that $C_{\text{first}}$ is placed at the end of the offered list.
3. Transmit the reversed probe to the server:
   - If the server still selects $C_{\text{first}}$, the server **enforces its own cipher order preference**.
   - If the server selects the first cipher of $S_{\text{reversed}}$, the server **honors client cipher preference**, which constitutes a vulnerability allowing malicious clients to force weaker algorithms.

#### 4. Key Exchange Group and Post-Quantum Probing:
The cipher module inspects the `supported_groups` extension (RFC 8422, RFC 8446) by advertising classical elliptic curves (X25519, P-256, P-384, P-521), finite-field groups (`ffdhe2048`, `ffdhe3072`), and post-quantum hybrid groups:
- **`X25519MLKEM768` (ID `0x11ec`):** Combines classical X25519 with the NIST-standardized Module-Lattice-based Key-Encapsulation Mechanism (ML-KEM-768 / FIPS 203) [30], [31]. If negotiated, CipherAudit records the server as **Post-Quantum Ready**.
- **Finite-Field DH Parameter Inspection:** For servers selecting DHE ciphers in TLS 1.2, the module parses the `ServerKeyExchange` message, extracts the prime modulus $p$, computes its bit length ($\text{length}(p)$), and calculates its SHA-256 fingerprint to detect weak or common prime parameters.

### 3.2.4. Core 3: X.509 Certificate Chain and Transport Security Analysis

Certificate chain inspection evaluates the authenticity and cryptographic robustness of the server's identity credentials:

- **Unverified Chain Extraction:** Utilizing Python 3.13’s `SSLSocket.get_unverified_chain()`, CipherAudit intercepts the raw DER-encoded certificate chain directly from the TLS handshake before client-side trust errors can terminate the connection.
- **Cryptographic Property Inspection:** Each certificate is parsed via `cryptography.x509` [34]:
  - *Public Key Parameters:* Algorithm type (RSA, ECDSA), modulus length in bits (e.g., 2048-bit RSA, 256-bit prime curve), and public exponent.
  - *Signature Hash:* Hashing algorithm used by the issuing CA (e.g., SHA-256, SHA-384, SHA-1, MD5). SHA-1 and MD5 certificates are flagged as critical vulnerabilities.
  - *Validity Period:* Evaluates `not_valid_before` and `not_valid_after` against the current UTC timestamp, calculating the exact number of days until expiration.
  - *Subject Alternative Name (SAN) Validation:* In accordance with RFC 6125 [39], the target domain name is matched against all `dNSName` and `iPAddress` entries in the SAN extension, including wildcard patterns (e.g., `*.example.com`). If a certificate relies exclusively on the legacy Common Name (CN) field without a SAN extension, a finding is generated.
- **Trust Path Verification:** The certificate chain is validated against the Mozilla CA root store packaged via `certifi`. The verification verifies that the leaf certificate is signed by an intermediate CA whose chain successfully anchors to a recognized root CA. Self-signed certificates, expired certificates, untrusted roots, and incomplete intermediate chains are identified.
- **Transport Security and HTTP Headers:** Core 3 performs an HTTP GET/HEAD request using `httpx` to verify whether the web application enforces transport security:
  - *HTTP Strict Transport Security (HSTS, RFC 6797):* Inspects the `Strict-Transport-Security` header, checking the `max-age` duration (flagging values below 10,368,000 seconds / 120 days), verifying the presence of the `includeSubDomains` directive, and checking the `preload` directive [38].
  - *Defense-in-Depth Headers:* Inspects `Content-Security-Policy` (CSP), `X-Content-Type-Options: nosniff`, and `X-Frame-Options`.

### 3.2.5. Core 4: Vulnerability Detection Engine

Core 4 combines mathematical deduction with targeted, non-destructive probe sequences to identify known cryptographic exploits.

#### 1. Derived Cryptographic Vulnerabilities:
Because many historical attacks stem directly from the presence of specific protocol and cipher combinations, they are deduced from Cores 1–3 facts without generating extraneous network packets:
- **SWEET32 (CVE-2016-2183):** Flagged if the server accepts any cipher containing `3DES` or `IDEA` (64-bit block ciphers susceptible to birthday collisions after $2^{32}$ blocks) [20].
- **POODLE (CVE-2014-3566):** Flagged if the server enables SSLv3 with any CBC-mode cipher suite [18].
- **BEAST (CVE-2011-3389):** Flagged if the server enables TLS 1.0 with any CBC-mode cipher suite [17].
- **FREAK (CVE-2015-0204):** Flagged if the server accepts `RSA_EXPORT` cipher suites utilizing 512-bit keys [21].
- **LOGJAM (CVE-2015-4000):** Flagged if the server accepts `DHE_EXPORT` cipher suites or negotiates finite-field Diffie-Hellman parameters with a prime modulus $p < 1024$ bits [22].
- **DROWN (CVE-2016-0801):** Flagged if the server supports SSLv2, exposing its RSA private key to cross-protocol chosen-ciphertext attacks [23].
- **Lucky13 (CVE-2013-0169):** Flagged if the server supports CBC-mode ciphers in TLS 1.1 or TLS 1.2 [19].

#### 2. Active Non-Destructive Vulnerabilities:
For implementation defects requiring network verification, CipherAudit executes non-destructive probe sequences:
- **Heartbleed (RFC 6520 / CVE-2014-0160):** The scanner completes a standard TLS 1.2 handshake and transmits a single TLS Heartbeat Request record (Content Type `0x18`) with the payload:
  $$\text{Payload} = [\text{0x01} \,(\text{HeartbeatRequest}) \,||\, \text{0x0040} \,(\text{Declared Length: 64 bytes}) \,||\, \text{0x41} \,(\text{Actual Data: 1 byte})]$$
  If the target server responds with a Heartbeat Response containing more than one byte of payload, the server is definitively marked `vulnerable`. The incoming buffer is immediately discarded from memory without writing to disk. If the server returns an alert, resets the connection, or ignores the heartbeat within the timeout period, it is marked `not_vulnerable`. If a network timeout occurs prior to handshake completion, it is marked `inconclusive`.
- **TLS Compression / CRIME (RFC 3749 / CVE-2012-4929):** The scanner inspects the `compression_methods` field returned in the `ServerHello`. If any compression method other than `0x00` (`null`) is selected, the server is marked `vulnerable` [40].

### 3.2.6. Core 5: Deterministic Evaluation, Scoring Model, and Report Generation

Core 5 translates raw technical facts into an authoritative risk assessment.

#### 1. Findings Catalog Architecture:
All evaluation rules are defined externally in `data/findings.yaml`. Each entry defines:
- `id`: Unique identifier (e.g., `PROTO_TLS10_ACCEPTED`, `CIPHER_3DES_ACCEPTED`).
- `title`: Short descriptive title.
- `severity`: Categorized as `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, or `INFO`.
- `plain`: Plain-language explanation articulating what the issue is and why it matters in accessible terms.
- `technical`: Precise cryptographic explanation including protocol states, bit lengths, and RFC citations.
- `nist`: Direct cross-references to clauses within NIST SP 800-52 Rev. 2 and related standards.
- `remediation`: Explicit configuration directives for standard web servers.
- `deduct`: Numerical penalty deducted from the base score.
- `cap`: Optional maximum score ceiling imposed when this finding is triggered.

#### 2. Deterministic Scoring Algorithm:
The scoring engine evaluates the list of active findings $F = \{f_1, f_2, \dots, f_k\}$ derived from the `ScanResult`:
1. The base score is established at $S_{\text{base}} = 100$.
2. The total penalty deduction is calculated as:
   $$\Delta_{\text{total}} = \sum_{f \in F} \text{Deduct}(f)$$
3. The uncapped preliminary score is computed:
   $$S_{\text{preliminary}} = \max(0, S_{\text{base}} - \Delta_{\text{total}})$$
4. The system determines the minimum score cap across all triggered findings:
   $$C_{\text{min}} = \min_{f \in F \land \text{Cap}(f) \ne \text{null}} (\text{Cap}(f))$$
5. The final score is computed by applying the cap:
   $$S_{\text{final}} = \begin{cases} \min(S_{\text{preliminary}}, C_{\text{min}}) & \text{if caps exist} \\ S_{\text{preliminary}} & \text{otherwise} \end{cases}$$
6. The letter grade is deterministically assigned according to established academic and industry grading thresholds:
   $$\text{Grade} = \begin{cases} 
   \text{A} & \text{if } S_{\text{final}} \ge 90 \\ 
   \text{B} & \text{if } 75 \le S_{\text{final}} < 90 \\ 
   \text{C} & \text{if } 60 \le S_{\text{final}} < 75 \\ 
   \text{D} & \text{if } 50 \le S_{\text{final}} < 60 \\ 
   \text{F} & \text{if } S_{\text{final}} < 50 
   \end{cases}$$

#### 3. Multi-Format Output Generation:
The final evaluation produces three presentation formats:
- **Terminal Console Output:** Renders high-priority alert cards, a color-coded findings list grouped by severity, and a summary scoreboard using `rich`.
- **Machine-Readable JSON:** Fully serializes the `Report` Pydantic model for automated ingestion into SIEMs or CI/CD pipelines.
- **Executive HTML Dashboard:** Utilizes Jinja2 templates (`report/html/report.html.j2`) to produce a standalone, zero-dependency HTML file containing an executive summary, score breakdown badges, plain-language vulnerability descriptions, and server remediation code blocks.

### 3.2.7. Database and Data Model Design

CipherAudit uses typed, validated Pydantic models to represent scan telemetry and evaluation judgments. The entity relationships between these objects are illustrated in Figure 3.1.

```
┌────────────────────────────────────────────────────────────────────────┐
│                                 Report                                 │
│  - schema_version: str                                                 │
│  - tool_version: str                                                   │
│  - score: int                                                          │
│  - grade: str                                                          │
│  - pq_ready: bool | None                                               │
│  - pq_explanation: str                                                 │
└──────────────────┬─────────────────┬─────────────────┬─────────────────┘
                   │ 1               │ 1               │ 1..*
                   ▼                 ▼                 ▼
  ┌────────────────────────┐  ┌──────────────┐  ┌────────────────────────┐
  │     Authorization      │  │ScoreBreakdown│  │        Finding         │
  │ - method: str          │  │ - base: int  │  │ - id: str              │
  │ - confirmed_at: str    │  │ - deduct: int│  │ - title: str           │
  └────────────────────────┘  │ - cap: int?  │  │ - severity: Severity   │
                              │ - score: int │  │ - plain: str           │
                              │ - grade: str │  │ - technical: str       │
                              └──────────────┘  │ - nist: list[str]      │
                                                │ - remediation: str     │
                                                │ - evidence: dict       │
                                                └────────────────────────┘
                   │ 1
                   ▼
┌────────────────────────────────────────────────────────────────────────┐
│                               ScanResult                               │
│  - target: str                                                         │
│  - port: int                                                           │
│  - ip_address: str                                                     │
│  - start_time: str                                                     │
│  - end_time: str                                                       │
└─────┬──────────────┬───────────────┬───────────────┬───────────────────┘
      │ 1            │ 1             │ 1             │ 1
      ▼              ▼               ▼               ▼
┌─────────────┐┌─────────────┐┌──────────────┐┌──────────────────────────┐
│Protocol-    ││CipherSuite- ││Certificate-  ││   ServerConfigResult     │
│Result       ││Result       ││Result        ││ - secure_renegotiation   │
│- supported  ││- accepted   ││- leaf_cert   ││ - session_resumption     │
│- alpn       ││- order_pref ││- chain       ││ - hsts_header            │
│- protocols  ││- groups     ││- is_trusted  ││ - security_headers       │
└─────────────┘└─────────────┘│- days_left   │└──────────────────────────┘
                              └──────────────┘             │ 1
                                                           ▼
                                              ┌──────────────────────────┐
                                              │   VulnerabilityResult    │
                                              │ - heartbleed: str        │
                                              │ - crime: str             │
                                              │ - sweet32: str           │
                                              │ - poodle: str            │
                                              │ - beast: str             │
                                              └──────────────────────────┘
```
*Figure 3.1: Database and Data Architecture Object Model*

---

## 3.3. System Integration and Process Workflow

### 3.3.1. Process Flow Chart of Cryptographic Scanning

The integration of low-level networking, raw wire protocol framing, vulnerability evaluation, and multi-format report generation is coordinated through the end-to-end scanning pipeline illustrated in Figure 3.2.

```
                            ┌─────────────────────┐
                            │     START SCAN      │
                            └──────────┬──────────┘
                                       │
                                       ▼
                            ┌─────────────────────┐
                            │    Authorization    │
                            │   Permission Check  │
                            └──────────┬──────────┘
                                       │
                                  Authorized?
                                 /            \
                           [No] /              \ [Yes]
                               ▼                ▼
                     ┌──────────────────┐  ┌─────────────────────┐
                     │ Terminate Scan   │  │ Resolve DNS & Open  │
                     │ (Exit Code 2)    │  │ Raw TCP Socket      │
                     └──────────────────┘  └──────────┬──────────┘
                                                      │
                                                      ▼
                                           ┌─────────────────────┐
                                           │  Core 1: Protocol   │
                                           │  Probing (SSL2-1.3) │
                                           └──────────┬──────────┘
                                                      │
                                                      ▼
                                           ┌─────────────────────┐
                                           │   Core 2: Cipher    │
                                           │   Suite Enumeration │
                                           └──────────┬──────────┘
                                                      │
                                                      ▼
                                           ┌─────────────────────┐
                                           │  Core 3: Certificate│
                                           │  Chain & Config     │
                                           └──────────┬──────────┘
                                                      │
                                                      ▼
                                           ┌─────────────────────┐
                                           │ Core 4: Vulnerabil- │
                                           │ ity Checks (Active) │
                                           └──────────┬──────────┘
                                                      │
                                                      ▼
                                           ┌─────────────────────┐
                                           │ Build ScanResult    │
                                           │ (Immutable Facts)   │
                                           └──────────┬──────────┘
                                                      │
                                                      ▼
                                           ┌─────────────────────┐
                                           │   Core 5: Apply     │
                                           │   Rules & Deductions│
                                           └──────────┬──────────┘
                                                      │
                                                      ▼
                                           ┌─────────────────────┐
                                           │ Calculate Final     │
                                           │ Score & Caps        │
                                           └──────────┬──────────┘
                                                      │
                                                      ▼
                                           ┌─────────────────────┐
                                           │ Generate Multi-     │
                                           │ Format Reports      │
                                           │ (JSON, Term, HTML)  │
                                           └──────────┬──────────┘
                                                      │
                                                      ▼
                                           ┌─────────────────────┐
                                           │      END SCAN       │
                                           └─────────────────────┘
```
*Figure 3.2: Process Flow Chart of CipherAudit Scanning Pipeline*

#### Step-by-Step Execution Sequence:
1. **CLI Initialization and Permission Check:** The operator initiates the scan by specifying the target hostname and optional parameters. The system checks for the `--i-have-permission` flag or prompts the user interactively. If authorization is absent, the scan terminates immediately.
2. **Network Resolution and Socket Initialization:** The scanner resolves the target host's IP address and verifies basic TCP reachability on the specified port.
3. **Core 1 Protocol Probing:** The scanner synthesizes raw binary `ClientHello` frames for SSLv2, SSLv3, TLS 1.0, 1.1, 1.2, and 1.3, interrogating the server to establish supported protocol versions and ALPN options.
4. **Core 2 Cipher Suite Enumeration:** For each supported protocol, the cipher elimination loop systematically determines all accepted cipher suites, tests for server cipher ordering, identifies supported elliptic curves/groups, and evaluates hybrid post-quantum readiness.
5. **Core 3 Certificate & Configuration Audit:** The unverified certificate chain is retrieved via `SSLSocket.get_unverified_chain()`, parsed with `cryptography`, and checked against the `certifi` Mozilla root store. HTTP security headers (HSTS, CSP, etc.) are fetched and audited.
6. **Core 4 Vulnerability Assessment:** Derived checks (SWEET32, POODLE, BEAST, LOGJAM, FREAK, DROWN) are calculated from inventory data. Active non-destructive checks (Heartbleed, TLS compression/CRIME) are safely executed over dedicated connections.
7. **Fact Aggregation (`ScanResult`):** All telemetry from Cores 1–4 is assembled into a validated, immutable `ScanResult` Pydantic model.
8. **Core 5 Rules Evaluation and Scoring:** The rules engine evaluates `ScanResult` against `findings.yaml`. Penalty deductions and mandatory score caps are applied, yielding a final numerical score (0–100) and letter grade (A–F). Plain-language explanations and NIST remediation steps are attached.
9. **Report Dispatch:** The final `Report` is formatted and output to the terminal console (`rich`), exported as structured JSON, and compiled into a standalone executive HTML dashboard (`reports/<target>-<timestamp>.html`).

### 3.3.2. Network Socket Management, Rate-Limiting, and Error Handling

Given the diversity of web server implementations across the public internet, robust error handling and network management are critical:

- **Socket Timeout and Retry Mechanics:** Every raw network interaction is governed by an explicit timeout window (defaulting to 5.0 seconds). If a probe encounters a socket timeout or TCP connection drop, the scanner differentiates between an outright rejection (`handshake_failure`) and an ambiguous network error, categorizing uncertain outcomes as `inconclusive`.
- **Target Rate-Limiting:** The `net/ratelimit.py` module throttles outbound connection velocity, ensuring that large-scale cipher suite elimination loops do not overwhelm legacy servers or trigger distributed denial-of-service (DDoS) alarms on target firewalls.
- **Port and Service Fallbacks:** If the target port is unreachable or hosts a plain HTTP non-TLS service, CipherAudit catches the initial connection error and aborts with an informative, user-friendly error message, preventing unhandled socket exceptions.

---

# REFERENCES

[1] R. Anderson, *Security Engineering: A Guide to Building Dependable Distributed Systems*, 3rd ed. Indianapolis, IN: John Wiley & Sons, 2020.

[2] E. Rescorla, *SSL and TLS: Designing and Building Secure Systems*. Boston, MA: Addison-Wesley, 2001.

[3] T. Dierks and E. Rescorla, "The Transport Layer Security (TLS) Protocol Version 1.2," Internet Engineering Task Force (IETF), RFC 5246, Aug. 2008. [Online]. Available: https://rfc-editor.org/rfc/rfc5246.txt

[4] E. Rescorla, "The Transport Layer Security (TLS) Protocol Version 1.3," Internet Engineering Task Force (IETF), RFC 8446, Aug. 2018. [Online]. Available: https://rfc-editor.org/rfc/rfc8446.txt

[5] X. Wang, Y. L. Yin, and H. Yu, "Finding collisions in the full SHA-1," in *Advances in Cryptology – CRYPTO 2005*, Berlin, Heidelberg: Springer, 2005, pp. 17–36.

[6] M. Stevens, E. Bursztein, P. Karpman, A. Albertini, and Y. Markov, "The first collision for full SHA-1," in *Advances in Cryptology – CRYPTO 2017*, Cham: Springer, 2017, pp. 570–596.

[7] K. Moriarty and S. Farrell, "Deprecating TLS 1.0 and TLS 1.1," Internet Engineering Task Force (IETF), RFC 8996, Mar. 2021. [Online]. Available: https://rfc-editor.org/rfc/rfc8996.txt

[8] K. McKay and D. Cooper, "Guidelines for the Selection, Configuration, and Use of Transport Layer Security (TLS) Implementations," National Institute of Standards and Technology (NIST), Gaithersburg, MD, NIST Special Publication 800-52 Revision 2, Aug. 2019. doi: 10.6028/NIST.SP.800-52r2.

[9] Payment Card Industry Security Standards Council (PCI SSC), "Payment Card Industry (PCI) Data Security Standard: Requirements and Testing Procedures, Version 4.0," Wakefield, MA, Tech. Rep., Mar. 2022.

[10] Z. Durumeric et al., "Tracking the FREAK attack and insecure export cryptography," in *Proceedings of the 24th International Conference on World Wide Web (WWW '15 Companion)*, Florence, Italy, 2015, pp. 29–30.

[11] S. Schechter, R. Dhamija, A. Ozment, and I. Fischer, "The emperor's new security indicators: An evaluation of website authentication and the effect of role playing on usability," in *2007 IEEE Symposium on Security and Privacy (S&P '07)*, Berkeley, CA, 2007, pp. 52–65.

[12] N. Spring, M. Chesire, M. Berryman, V. Sahasranaman, T. Anderson, and B. Bershad, "Quantifying the security posture of network services through automated configuration scanning," *IEEE Trans. Dependable Secure Comput.*, vol. 8, no. 4, pp. 512–525, Jul. 2011.

[13] I. Ristić, "SSL Server Rating Guide," Qualys SSL Labs, Tech. Rep. Version 2020.1, 2020. [Online]. Available: https://github.com/ssllabs/research/wiki/SSL-Server-Rating-Guide

[14] D. Wetter, "testssl.sh: Testing TLS/SSL encryption anywhere on any port," 2023. [Online]. Available: https://testssl.sh/

[15] A. Diquet, "SSLyze: Fast and powerful SSL/TLS scanning library and CLI," 2023. [Online]. Available: https://github.com/nabla-c0d3/sslyze

[16] G. F. Lyon, *Nmap Network Scanning: The Official Nmap Project Guide to Network Discovery and Vulnerability Scanning*. Sunnyvale, CA: Insecure.com LLC, 2008.

[17] T. Duong and J. Rizzo, "Here come the $\times$OR ninjas," in *Ekoparty Security Conference*, Buenos Aires, Argentina, 2011.

[18] B. Möller, T. Duong, and K. Kotowicz, "This POODLE bites: Exploiting the SSL 3.0 fallback," Google Security Advisory, Oct. 2014. [Online]. Available: https://www.openssl.org/~bodo/ssl-poodle.pdf

[19] N. J. AlFardan and K. G. Paterson, "Lucky thirteen: Breaking the TLS and DTLS record protocols," in *2013 IEEE Symposium on Security and Privacy*, Berkeley, CA, 2013, pp. 526–540.

[20] K. Bhargavan and G. Leurent, "On the practical (in-)security of 64-bit block ciphers: The SWEET32 attack," in *Proceedings of the 2016 ACM SIGSAC Conference on Computer and Communications Security (CCS '16)*, Vienna, Austria, 2016, pp. 1083–1097.

[21] B. Beurdouche et al., "A messy state of the union: Taming the composite state machines of TLS," in *2015 IEEE Symposium on Security and Privacy*, San Jose, CA, 2015, pp. 535–551.

[22] D. Adrian et al., "Imperfect forward secrecy: How Diffie-Hellman fails in practice," in *Proceedings of the 22nd ACM SIGSAC Conference on Computer and Communications Security (CCS '15)*, Denver, CO, 2015, pp. 5–17.

[23] N. Aviram et al., "DROWN: Breaking TLS using SSLv2," in *25th USENIX Security Symposium (USENIX Security 16)*, Austin, TX, 2016, pp. 689–706.

[24] R. Seggelmann, M. Tuexen, and M. Williams, "Transport Layer Security (TLS) and Datagram Transport Layer Security (DTLS) Heartbeat Extension," Internet Engineering Task Force (IETF), RFC 6520, Feb. 2012.

[25] D. Bleichenbacher, "Chosen ciphertext attacks against protocols based on the RSA encryption standard PKCS #1," in *Advances in Cryptology – CRYPTO '98*, Berlin, Heidelberg: Springer, 1998, pp. 1–12.

[26] H. Böck, J. Somorovsky, and C. Young, "Return of Bleichenbacher's Oracle Threat (ROBOT)," in *27th USENIX Security Symposium (USENIX Security 18)*, Baltimore, MD, 2018, pp. 817–849.

[27] Mozilla Foundation, "Security/Server Side TLS," MozillaWiki, 2023. [Online]. Available: https://wiki.mozilla.org/Security/Server_Side_TLS

[28] P. W. Shor, "Polynomial-time algorithms for prime factorization and discrete logarithms on a quantum computer," *SIAM J. Comput.*, vol. 26, no. 5, pp. 1484–1509, Oct. 1997.

[29] European Union Agency for Cybersecurity (ENISA), "Post-Quantum Cryptography: Current state and quantum mitigation," ENISA Research Report, Athens, Greece, May 2021.

[30] National Institute of Standards and Technology (NIST), "Module-Lattice-Based Key-Encapsulation Mechanism Standard," U.S. Department of Commerce, Washington, D.C., FIPS PUB 203, Aug. 2024.

[31] D. Stebila, S. Fluhrer, and S. Gueron, "Hybrid key exchange in TLS 1.3," Internet Engineering Task Force (IETF), Internet-Draft draft-ietf-tls-hybrid-design-11, Jul. 2024.

[32] Z. Durumeric, E. Wustrow, and J. A. Halderman, "ZMap: Fast internet-wide scanning and its security applications," in *22nd USENIX Security Symposium (USENIX Security 13)*, Washington, D.C., 2013, pp. 605–620.

[33] A. Adams and M. A. Sasse, "Users are not the enemy," *Commun. ACM*, vol. 42, no. 12, pp. 40–46, Dec. 1999.

[34] Cryptography Core Developers, "Cryptography: A package designed to expose cryptographic primitives and recipes to Python developers," Python Software Foundation, 2024. [Online]. Available: https://cryptography.io/

[35] S. Colvin et al., "Pydantic: Data validation using Python type hints," 2024. [Online]. Available: https://docs.pydantic.dev/

[36] D. Eastlake, "Transport Layer Security (TLS) Extensions: Extension Definitions," Internet Engineering Task Force (IETF), RFC 6066, Jan. 2011.

[37] S. Friedl, A. Popov, A. Langley, and E. Stephan, "Transport Layer Security (TLS) Application-Layer Protocol Negotiation Extension," Internet Engineering Task Force (IETF), RFC 7301, Jul. 2014.

[38] J. Hodges, C. Jackson, and A. Barth, "HTTP Strict Transport Security (HSTS)," Internet Engineering Task Force (IETF), RFC 6797, Nov. 2012.

[39] P. Saint-Andre and J. Hodges, "Representation and Verification of Domain-Based Application Service Identity within Internet Public Key Infrastructure Using X.509 (PKIX) Certificates in the Context of Transport Layer Security (TLS)," Internet Engineering Task Force (IETF), RFC 6125, Mar. 2011.

[40] S. L. Josefsson, "The Transport Layer Security (TLS) Protocol Version 1.2 – Compression Methods," Internet Engineering Task Force (IETF), RFC 3749, May 2004.

[41] T. Tauber, "Typer: Building great CLIs. Easy to code. Based on Python type hints," 2024. [Online]. Available: https://typer.tiangolo.com/

[42] W. McGugan, "Rich: Python library for rich text and beautiful formatting in the terminal," 2024. [Online]. Available: https://rich.readthedocs.io/
