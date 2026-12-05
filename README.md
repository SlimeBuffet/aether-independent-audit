# Evidence Audit Repository

To check a claim made about this project, do not take the claim at face
value: find the evidence release it refers to, run the auditor against
that release, and compare the recomputed metrics with the claim.

```bash
python auditor/run_all.py --release 2026-12-06-r2 --verify-hashes --strict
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

The current evidence release is **2026-12-06-r2**, under
`datasets/releases/2026-12-06-r2/`. It is a correction release: an
external evaluator (70/100) found that release 2026-12-06 labelled
missions `verified_success` from note mentions alone, combined
independent and non-independent skill re-grades into one mean, summed
overlapping toolkit test aggregates (210/210), and reported a security
PASS over a 14/16-file scan. r2 renames the mission metric to
`note_marked_independent_verification`, separates skill statistics,
reports toolkit aggregates per source with per-toolkit evidence
explicitly unknown, and rescans all files. The r1 snapshot is
unchanged; corrections are never edited into a released snapshot. If that directory is absent or
incomplete in your copy, the auditor reports the missing evidence as
`FAIL` with a count — that is the correct result for an incomplete
copy, not an auditor error.

## Quick start

Requirements: Python 3.10 or newer. No third-party packages.

```bash
# Run the auditor's own tests (synthetic data only)
python -m unittest discover -s tests -v

# Audit the current evidence release, verifying file hashes
python auditor/run_all.py --release 2026-12-06-r2 --verify-hashes --strict

# Also write the full metrics report to reports/2026-12-06-r2/metrics.json
python auditor/run_all.py --release 2026-12-06-r2 --verify-hashes --strict --write-report

# List every missing item and unresolved anomaly
python auditor/run_all.py --release 2026-12-06-r2 --verify-hashes --strict --verbose
```

Actual output for release 2026-12-06-r2 (honest FAILs remain:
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
| Skills | Independent vs non-independent statistics separately; latest independent event per skill (deduped); never one combined mean |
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
`datasets/releases/2026-12-06-r2/provenance/SHA256SUMS`.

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

## Security and disclosure

Do not include secrets, credentials, or private data in evidence
datasets. To report a security issue in this repository or its
datasets, follow [SECURITY.md](SECURITY.md). The owner reviews
reports and publishes corrections as a new release where evidence is
affected.
