# Changelog

All notable changes to CipherAudit and its versioned rule pack are documented in this file.

## Rule Pack 1.0.1 (2026-11-21)

Citation corrections from the pre-freeze standards spot-check against the primary texts. No change to rule logic, S/E/I/X factors, scores, or grades.

- Corrected section numbers that pointed at the wrong topic or did not exist: SP 800-52r2 (`3.1.1`/`3.1.2` do not exist; certificate rules now cite `4.5.1` path validation instead of `3.4.1.1` renegotiation; renegotiation `3.4.1.1`, compression `3.7`, fallback SCSV `3.4.2.1`, Heartbleed `3.4`, cipher preferences `3.3.1.1`/`3.3.2.1`, signature strength `3.2.1`); RFC 9325 (cipher prohibitions `4.1` not `4.2`/`4.2.1`, DH length `4.5`, host name validation `7.1` instead of non-existent `6.1`); SP 800-131A r2 (DH `Table 4`, key sizes `Table 2`, 112-bit floor `1.2.1`); RFC 8996 (`Section 4`/`Section 5`); RFC 9846 (`1.3`, `4.5.1`; registry sections renumbered from RFC 8446 numbering); RFC 10024 groups `4`.
- Removed citations that did not support the rule: RFC 9325 for anonymous suites, RFC 9325 `3.1.2` for fallback SCSV, Mozilla Intermediate for server cipher order (it specifies client order), SP 800-52r2 for HSTS and certificate expiry warnings.
- Added `RFC-6797` (HSTS) to the registry; `HSTS_MISSING` and `HSTS_SHORT` now cite it. The 180-day `HSTS_SHORT` and 30-day `CERT_EXPIRING_SOON` thresholds are stated as CipherAudit heuristics.
- Registry metadata: `MOZILLA-TLS-v6` dated 2026-04 (TLSRef move June 2026); `NCSC-NL-TLS-2025` title corrected.

## Rule Pack 1.0.0 (2026-11-16)

Initial release of the pinned standards registry (`standards.yaml`) and rule pack (`rules.yaml`), aligned with Thesis Table 2.2 and Table 3.6.

- Added 12 pinned standards entries (`NIST-SP-800-52r2`, `NIST-SP-800-131Ar2`, `NIST-SP-800-131Ar3-ipd` advisory, `NIST-SP-800-57p1r5`, `FIPS-203`, `RFC-8996`, `RFC-9325`, `RFC-9846`, `RFC-9954`, `RFC-10024`, `MOZILLA-TLS-v6`, `NCSC-NL-TLS-2025`).
- Defined all 29 scoring rules matching the controlled evaluation manifest vocabulary (`PROTO_*`, `CIPHER_*`, `DH_WEAK`, `CERT_*`, `CONFIG_*`, `HSTS_*`, `VULN_*`).
- Introduced S/E/I/X Configuration Severity Score heuristic with obsolete-SSL cap (59), Critical floor ($E=3$ and $I=3$), $S=3$ cap (89), and deterministic priority ordering `(severity, -base_points, effort, id)`.
- Attached plain-language explanations ($\le 10$ Flesch-Kincaid grade level), nginx and Apache remediation snippets, side effects, and `cipheraudit verify` verification steps.
- Separated post-quantum hybrid key exchange readiness (`RFC-10024`, `FIPS-203`) from the configuration score.
