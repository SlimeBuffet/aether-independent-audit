# Audit summary — release 2026-12-06-r4 (correction release)

r4 corrects the stale security evidence found by external evaluation
of r3 (evidence 76/100): r3 shipped the r2 scan manifest
(`release=2026-12-06-r2`, 132 files) and the security auditor passed
it without validating `manifest.release`. r1–r3 snapshots are
unchanged; under the r4 auditor, r3 security now correctly FAILs as
STALE.

## What changed in r4

- Auditor: `manifest.release` must equal the audited release and
  `manifest.commit_shas` must pin a 40-hex commit SHA per scanned
  repository; stale or unpinned manifests FAIL. Regression tests:
  stale manifest, missing commit_shas, malformed SHA (43 tests, OK).
- Fresh scan of all three local repositories at scan time:
  178/178 files (public-audit 153, private-vault 10,
  private-toolkit-registry 15), 2 closed info findings
  (intentional private content), 0 open. Manifest records release,
  scan time, commit SHAs, scope, and exclusion reasons.
- Datasets otherwise identical to r3; provenance rehashed.

```text
AUDIT RESULTS
Graph integrity: FAIL
Skill score audit: PASS
Toolkit test audit: FAIL
Mission audit: FAIL
Security evidence: PASS
Evidence integrity: PASS
Missing evidence: 0
Unresolved anomalies: 11
```

PASS means the defined check succeeded on the released records, not
that capability claims are true. Remaining FAILs are unchanged and
honest: 4 graph orphans; 30/30 toolkits without per-case evidence;
historical mission attempt/retry/intervention/criteria unrecorded.
