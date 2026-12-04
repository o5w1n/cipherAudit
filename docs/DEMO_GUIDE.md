# CipherAudit Presentation Demo Guide

Use this guide to demonstrate the CipherAudit prototype in a general presentation (no external Wi-Fi required for the core workflow).

## 1. Launch the Prototype

From the project root in PowerShell:

```powershell
.\.venv\Scripts\cipheraudit.exe serve
```

This starts the local web server at `http://127.0.0.1:8765` and opens it in your default browser.
Click **Projector Mode** in the top-right bar to enlarge typography and widen the layout for a room projector.

---

## 2. Suggested 4-Minute Live Demo Flow

### Step A — Worked Example & Remediation Loop (Config Audit Tab, ~90 s)
1. **S20 — Legacy nginx (Worked Example)** is pre-loaded in the editor. Click **Run Config Audit**.
2. Point out the **Hero Score Card**:
   - **Grade C (73 / 100)** matching the Thesis Chapter 3 worked example.
   - The explicit **Configuration Severity Score ≠ Organisational Risk** disclaimer.
   - `content_sha256` integrity checksum and pinned `Rule Pack 1.0.1`.
3. Scroll through the prioritised findings (`#1`–`#4`), highlighting:
   - Plain-language explanation paired with `S/E/I/X` factors and effort.
   - Clause-level standards citations (`NIST SP 800-52 Rev. 2`, `RFC 8996`, `RFC 9325`, `NIST SP 800-131A Rev. 2`).
   - Side-by-side **nginx / Apache** snippets and side effects.
4. Click **Apply Suggested Fix & Re-Audit** on the Unified Diff card:
   - Watch the **Before → After Comparison Banner** appear: `Grade C (73/100) · 4 findings → Grade A (100/100) · 0 findings`.
   - Click **Open HTML Report** to show the standalone single-file deliverable.

### Step B — Obsolete-SSL Cap & Post-Quantum Readiness (~60 s)
1. Click **S06 — Obsolete SSL 3.0 Apache** in the preset strip:
   - Show that enabling `SSLv3` triggers the **Obsolete-SSL Cap** (`Grade F`, capped at `59`), preventing weak legacy protocols from hiding behind a passing numeric average.
2. Click **S16 — Post-Quantum Hybrid Ready**:
   - Show **Grade A (100/100)** and the unscored **Post-Quantum Key Exchange Readiness** card detecting `X25519MLKEM768` (`RFC 10024` / `FIPS 203`) along with its explicit scope limitations.

### Step C — Safeguards & Live Server Verification (~45 s, optional if internet/Docker is available)
1. Open **2. Live Server Scan**:
   - Show the **Authorization Gate (T1)** keeping **Run Live Scan** disabled until permission is confirmed.
   - Demonstrate **Target Guard (T2)** by entering `127.0.0.1` without allowing private IPs (refused with HTTP 403 before any packet is sent).
   - If online, scan a public test host (e.g. `tls-v1-0.badssl.com` or `example.com`) and click **Verify this rule →** on any finding to jump to **3. Verify Remediation**.

### Step D — Standards Traceability for Q&A (Tab 4, ~30 s)
1. Open **4. Standards & Rules (29)**.
2. Filter by severity or search `RFC 8996` / `FIPS 203` to show the complete rule catalog and the 13 pinned standards publications.
