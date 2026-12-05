# Changelog

All notable changes to the auditor, methodology, and evidence
releases are recorded here. Dates use `YYYY-MM-DD`.

## Unreleased

- Nothing yet.

## 2026-12-06

- First evidence release: `datasets/releases/2026-12-06/` with graph,
  skills, toolkits, missions, and security datasets and a
  `provenance/SHA256SUMS` manifest.
- Added the standard-library-only auditor (`auditor/`): graph
  integrity, skill score, toolkit test, mission, and security
  evidence audits, plus SHA-256 evidence-integrity verification.
- Mission rates use missions started as the denominator; unknown
  outcomes remain in the denominator and count as unresolved
  anomalies.
- Added record schemas (`schemas/`), audit policy, data dictionary,
  methodology, and security policy documents.
- Added auditor tests over small synthetic fixtures labelled
  `SYNTHETIC` (`tests/`), and a CI workflow that runs the tests and
  the strict audit for the current release.
