# Audit Policy

This policy governs how evidence is released and audited in this
repository. It binds the owner and anyone publishing a release.

## Principles

1. **Evidence before claims.** A public claim must point to a named
   evidence release whose records support it, or be labelled as
   unsupported.
2. **Recompute, never transcribe.** Headline metrics are produced by
   the auditor from the released records. Hand-written numbers in
   documents are not evidence.
3. **PASS is narrow.** `PASS` means the defined checks in
   [METHODOLOGY.md](METHODOLOGY.md) succeeded on the released
   records. It is never a claim of correctness, quality, or
   competence.
4. **Missing evidence fails.** An absent dataset, absent test
   results, or absent hash manifest is reported as `FAIL` with a
   missing-evidence count. It is never treated as a pass, a zero, or
   an error to be hidden.
5. **Unknowns stay visible.** Mission outcomes that are unknown stay
   in every rate denominator and are counted as unresolved
   anomalies. Records are never dropped to improve a metric.

## Releases

- A release is an immutable snapshot under
  `datasets/releases/<release>/`, identified by its release date or
  another stable identifier.
- Every released file is listed in `provenance/SHA256SUMS` with its
  SHA-256 hash.
- Corrections, additions, and retractions are published as a new
  release. A released snapshot is not edited in place; if a file must
  be removed for safety or legal reasons, the removal and its reason
  are recorded in [CHANGELOG.md](CHANGELOG.md) and the hash manifest
  is regenerated in a new release.
- Each release records, in the changelog, what it contains and which
  claims it supports or supersedes.

## Auditor changes

- The auditor uses only the Python standard library, so anyone can
  run it without installing dependencies.
- Changes to checks, metric definitions, or PASS criteria are
  documented in [METHODOLOGY.md](METHODOLOGY.md) and
  [CHANGELOG.md](CHANGELOG.md) in the same change.
- Auditor tests use small synthetic fixtures, labelled `SYNTHETIC`,
  and must pass before a release is published:
  `python -m unittest discover -s tests -v`.
- A release is published only after
  `python auditor/run_all.py --release <release> --verify-hashes --strict`
  has been run and its output recorded, whether it passes or fails.
  A failing audit is published as failing; it is not a reason to
  withhold the release.

## Anomalies

Unresolved anomalies (invalid references, duplicates, unknown
outcomes, open findings, hash mismatches, and the other cases defined
in the methodology) are counted in every audit run. An anomaly is
resolved only by corrected evidence in a new release or by a
documented methodology change — never by editing the auditor to stop
counting it without disclosure.

## Roles

The owner is responsible for release contents, for responding to
discrepancy reports, and for keeping this policy, the methodology,
and the data dictionary consistent with the auditor's behaviour.
Independent reviewers may re-run the auditor, inspect the records,
and publish their own findings; no permission is required.
