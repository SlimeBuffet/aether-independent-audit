# Limitations — release 2026-12-06-r4

- Security scan is pattern/deny-term only; it cannot prove absence of
  secrets in other encodings or of private meaning. The deny-term
  list is private, so the exact scan is not reproducible from public
  data alone (E2 for counts/coverage, not E3).
- Scan covers the working-tree snapshot at scan time; commit_shas pin
  each repository HEAD, but uncommitted work included in the scan is
  not in those commits.
- r4 scan outputs (datasets/reports r4) are excluded from scan scope
  as generated-after-scan; SHA-256 provenance covers their integrity.
- Graph/toolkit/mission FAILs from r3 remain open; see audit_summary.
- Evidence level remains E2, not E3; competence remains M0.
