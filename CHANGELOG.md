# Changelog

All notable changes to CipherAudit and its versioned rule pack are documented in this file.

## Rule Pack 1.0.0 (2026-11-16)

Initial release of the pinned standards registry (`standards.yaml`) and rule pack (`rules.yaml`), aligned with Thesis Table 2.2 and Table 3.6.

- Added 12 pinned standards entries (`NIST-SP-800-52r2`, `NIST-SP-800-131Ar2`, `NIST-SP-800-131Ar3-ipd` advisory, `NIST-SP-800-57p1r5`, `FIPS-203`, `RFC-8996`, `RFC-9325`, `RFC-9846`, `RFC-9954`, `RFC-10024`, `MOZILLA-TLS-v6`, `NCSC-NL-TLS-2025`).
- Defined all 29 scoring rules matching the controlled evaluation manifest vocabulary (`PROTO_*`, `CIPHER_*`, `DH_WEAK`, `CERT_*`, `CONFIG_*`, `HSTS_*`, `VULN_*`).
- Introduced S/E/I/X Configuration Severity Score heuristic with obsolete-SSL cap (59), Critical floor ($E=3$ and $I=3$), $S=3$ cap (89), and deterministic priority ordering `(severity, -base_points, effort, id)`.
- Attached plain-language explanations ($\le 10$ Flesch-Kincaid grade level), nginx and Apache remediation snippets, side effects, and `cipheraudit verify` verification steps.
- Separated post-quantum hybrid key exchange readiness (`RFC-10024`, `FIPS-203`) from the configuration score.
