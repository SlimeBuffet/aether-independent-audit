# Evidence Audit Repository

To check a claim made about this project, do not take the claim at face
value: find the evidence release it refers to, run the auditor against
that release, and compare the recomputed metrics with the claim.

```bash
python auditor/run_all.py --release 2026-12-06-r4 --verify-hashes --strict
```

A `PASS` line means the defined checks succeeded on the released
records (see [METHODOLOGY.md](METHODOLOGY.md)). It is **not** a claim
that the underlying work is correct, complete, or competent, and no
metric in this repository should be read that way.

## Purpose

This repository publishes the evidence behind project claims — graph,
skill-score, toolkit-test, mission-outcome, and security-finding
records — together with a small standard-library-only auditor that
recomputes every headline metric from those records. Anyone can
re-run the audit and get the same numbers, or find that the evidence
is missing, inconsistent, or does not support a claim.

## Scope

In scope:

- Released datasets under `datasets/releases/<release>/`.
- The auditor in `auditor/`, its schemas in `schemas/`, and its tests
  in `tests/` (synthetic fixtures only, clearly labelled).
- Audit policy, methodology, and data definitions.

Out of scope:

- Source code or working files that are not part of a released
  evidence dataset.
- Any claim of competence, quality, or fitness for a purpose. The
  auditor reports what the records show; interpretation is the
  reader's responsibility.

## Current evidence release

The current evidence release is **2026-12-06-r4**, under
`datasets/releases/2026-12-06-r4/`. It is a correction release: an
external evaluator (70/100, then 74/100 for r2, 76/100 for r3) found
that release 2026-12-06 labelled missions `verified_success` from
note mentions alone, combined independent and non-independent skill
re-grades into one mean, summed overlapping toolkit test aggregates
(210/210), and reported a security PASS over a 14/16-file scan. r2
renames the mission metric to
`note_marked_independent_verification`, separates skill statistics,
reports toolkit aggregates per source with per-toolkit evidence
explicitly unknown, and rescans all files. r3 fixes skill
deduplication: the latest independent event per skill is selected by
recorded `evaluated_at` (ISO 8601; tie-break: larger `sequence`,
then lexicographically largest `event_id`), and an invalid
`evaluated_at` is an explicit `invalid_timestamp` anomaly excluded
from deduplication. The historical events record no evaluation time,
so every event carries `evaluated_at: "unknown"` plus `sequence`
(dataset file order) and the deduplication basis is labelled
`file-order-labeled (evaluated_at unknown)` -- no date is invented.
r4 fixes the security evidence: the r3 release shipped the r2 scan
manifest and still passed, so the auditor now validates
`manifest.release` against the audited release and requires
per-repository `commit_shas`; a stale or unpinned manifest FAILs.
r4 carries a fresh scan of all three repositories (178/178 files,
0 open findings) with release, scan time, commit SHAs, scope, and
exclusion reasons recorded in its manifest. The r1, r2, and r3
snapshots are unchanged; corrections are never edited into a
released snapshot. If that directory is absent or incomplete in
your copy, the auditor reports the missing evidence as `FAIL` with
a count — that is the correct result for an incomplete copy, not an
auditor error.

## Quick start

Requirements: Python 3.10 or newer. No third-party packages.

```bash
# Run the auditor's own tests (synthetic data only)
python -m unittest discover -s tests -v

# Audit the current evidence release, verifying file hashes
python auditor/run_all.py --release 2026-12-06-r4 --verify-hashes --strict

# Also write the full metrics report to reports/2026-12-06-r4/metrics.json
python auditor/run_all.py --release 2026-12-06-r4 --verify-hashes --strict --write-report

# List every missing item and unresolved anomaly
python auditor/run_all.py --release 2026-12-06-r4 --verify-hashes --strict --verbose
```

Actual output for release 2026-12-06-r4 (honest FAILs remain:
graph orphans, no per-case toolkit evidence, unrecorded historical
mission fields):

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

With `--strict`, the exit code is non-zero if any line is `FAIL`,
evidence is missing, or anomalies remain unresolved. Without
`--strict`, the same summary is printed and the exit code is 0.

## Metrics

All metrics are recomputed from the released CSV/JSONL/JSON records;
none are copied from a summary document.

| Area | Recomputed metrics |
| --- | --- |
| Graph | Node/edge counts, orphan nodes, duplicate node ids and edges, invalid references, self-loops |
| Skills | Independent vs non-independent statistics separately; latest independent event per skill by `evaluated_at` (deduped, basis labelled); never one combined mean |
| Toolkits | Per-case pass rate; aggregate rows per source, never summed; toolkits without per-case evidence are `UNKNOWN_NO_EVIDENCE` |
| Missions | Completion, note-marked independent verification, autonomous, intervention, and retry rates, each over missions started |
| Security | Findings by severity/status, open findings, and scan coverage (files scanned / in scope, exclusions with reasons) |
| Evidence | SHA-256 entries verified, mismatched, missing, or malformed |

Mission rates always use **missions started** as the denominator.
Missions with unknown outcomes stay in the denominator and are
reported as unresolved anomalies; they are never silently dropped to
improve a rate. Definitions and formulas are in
[METHODOLOGY.md](METHODOLOGY.md); field definitions are in
[DATA_DICTIONARY.md](DATA_DICTIONARY.md).

Three mission metrics are defined explicitly, because they are easy
to over-read:

- **Completion**: missions with a completed status divided by all
  missions started (the denominator is every mission begun, including
  failed and unknown outcomes). It says a mission ended as completed,
  nothing about quality.
- **Acceptance**: a mission's acceptance outcome is `true` only when
  an explicit acceptance PASS is recorded with no FAIL recorded
  alongside it; `false` only for an explicit FAIL with no PASS; and
  `unknown` otherwise -- including notes mentioning both PASS and
  FAIL, which are never resolved in favour of PASS.
- **Note-marked independent verification**: the mission note mentions
  independent verification and records no failure. It proves a
  mention in a note, **not** that verification succeeded, was blind or
  rigorous, or even that it happened. It is not evidence of success
  and must never be reported as "verified success".

Likewise, a **Skill score audit PASS** is a statement about the
structural validity of the released dataset only: records present and
readable, ids present, every score within 0-100, every `event_kind`
recognised, and every present `evaluated_at` valid ISO 8601 (or
explicitly `"unknown"`). It is **not** a certification of competence,
and the scores themselves are reported, not endorsed.

## Evidence index

| Evidence | Location |
| --- | --- |
| Graph records | `datasets/releases/<release>/graph/` (`nodes.*`, `edges.*`) |
| Skill scores | `datasets/releases/<release>/skills/` (`skills.*`) |
| Toolkit tests | `datasets/releases/<release>/toolkits/` (`toolkits.*`, `test_results.*`) |
| Mission outcomes | `datasets/releases/<release>/missions/` (`missions.*`) |
| Security findings | `datasets/releases/<release>/security/` (`findings.*`) |
| File hashes | `datasets/releases/<release>/provenance/SHA256SUMS` |
| Metrics report | `reports/<release>/metrics.json` (generated by `--write-report`) |
| Record schemas | `schemas/*.schema.json` |
| Auditor tests | `tests/` (synthetic fixtures in `tests/fixtures/`) |

## Data provenance

Note: the repository-root `provenance/` directory is the r1
(2026-12-06) manifest, kept unchanged. The current release carries
its own manifest at
`datasets/releases/2026-12-06-r4/provenance/SHA256SUMS`.

Each release is a fixed snapshot. `provenance/SHA256SUMS` lists the
SHA-256 hash of every released file, with paths relative to the
release directory (repository-root-relative paths are also accepted).
`--verify-hashes` recomputes each hash; a changed, missing, or
unlisted-in-error file fails evidence integrity. Corrections are
published as a new release, never by editing a released snapshot in
place. See [AUDIT_POLICY.md](AUDIT_POLICY.md).

## Known limitations

- The auditor checks internal consistency of the released records. It
  cannot detect records that were never released, and a `PASS` does
  not prove the records describe real work accurately.
- Scores, statuses, and severities are taken as recorded. The auditor
  validates their form and arithmetic, not the judgement behind them.
- Hash verification proves files match the release manifest. It does
  not prove who produced them or when.
- Orphan graph nodes and self-loops are treated as anomalies by
  definition; a dataset that uses them legitimately will report
  `FAIL` until the definition is revised in the methodology.
- An explicit empty security-findings dataset is valid evidence of no
  recorded findings; a missing findings dataset is missing evidence.

## Audit history

| Date | Release | Notes |
| --- | --- | --- |
| 2026-12-06 | 2026-12-06 | First evidence release and auditor version. See [CHANGELOG.md](CHANGELOG.md). |
| 2026-12-06 | 2026-12-06-r2 | Correction release after external evaluation (70/100): metric rename, separated skill statistics, unsummed toolkit aggregates, full security rescan. |
| 2026-12-06 | 2026-12-06-r3 | Correction release after external evaluation of r2 (74/100): `evaluated_at`-based skill deduplication with explicit basis labelling (`file-order-labeled` while evaluation times are unrecorded), explicit mission-metric and Skill PASS definitions. |
| 2026-12-06 | 2026-12-06-r4 | Correction release after external evaluation of r3 (76/100): security auditor validates `manifest.release` + per-repository `commit_shas` (stale manifest FAILs; r3 shipped the r2 manifest), fresh scan 178/178 files, 0 open findings, regression tests for stale/unpinned manifests. |

## Security and disclosure

Do not include secrets, credentials, or private data in evidence
datasets. To report a security issue in this repository or its
datasets, follow [SECURITY.md](SECURITY.md). The owner reviews
reports and publishes corrections as a new release where evidence is
affected.
