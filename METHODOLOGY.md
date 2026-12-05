# Methodology

How the auditor recomputes metrics and decides `PASS`/`FAIL`. The
auditor (`auditor/`) is the executable form of this document; if the
two disagree, that is a defect to report and fix.

## General rules

- Input is one release directory:
  `datasets/releases/<release>/{graph,skills,toolkits,missions,security}`
  plus `provenance/SHA256SUMS`.
- Records are read from CSV, JSONL, or JSON files. Malformed rows are
  counted as anomalies, not silently skipped.
- Missing datasets are reported as `FAIL` with a missing-evidence
  count. The auditor never crashes on missing or malformed evidence.
- `PASS` means the checks defined below succeeded on the released
  records. It does not mean the underlying work, scores, or
  conclusions are correct.
- Performance is not audited. A low skill-score mean, a low mission
  success rate, or a failed mission is a reported metric, not an
  audit failure. Inconsistent, incomplete, or unresolved evidence is
  an audit failure.
- With `--strict`, the process exits non-zero when any section fails,
  evidence is missing, or anomalies remain unresolved.

## Graph integrity

Recomputed: node count, unique node count, edge count, orphan count
and rate, duplicate node ids, duplicate `(source, target, type)`
edges, invalid edges (missing endpoints or references to unknown
nodes), self-loops, and node/edge type counts.

`PASS` requires: both datasets present and readable; every node has a
unique id; every edge references known nodes; no duplicate edges; no
self-loops; no orphan nodes.

## Skill score audit

Recomputed over valid scores, **separately** for independent events
(`independent_regrade`, `independent_regrade_sample`), for the latest
independent event per skill (explicit deduplication, dataset file
order), and for non-independent events (team-internal, self,
provisional). Independent and non-independent events are never
combined into a headline mean; a mixed figure is kept only under an
explicitly mixed label. Events without a recognised `event_kind` are
unknown-class anomalies, never assumed independent.

`PASS` requires: dataset present with at least one record; ids
present; every score numeric and within 0-100; every event carries a
recognised independence class.

## Toolkit test audit

Recomputed: toolkit count; per-case passed, failed/errored, and
skipped counts; per-case pass rate `passed / (passed + failed +
error)` (skipped excluded, reported separately). Aggregate rows
(`granularity: aggregate`) are reported per source with their scope;
scopes may overlap, so aggregates are **never summed** into a
unique-test total and never create per-toolkit evidence.

`PASS` requires: toolkit dataset and `test_results` present; toolkit
ids unique; every per-case result names a known toolkit with a
recognised status; **every toolkit has per-case evidence** (a toolkit
without it is `UNKNOWN_NO_EVIDENCE`, an unresolved anomaly, never an
empty bucket that passes); no per-case test failed or errored.

## Mission audit

Denominator for every rate: **missions started** (all records).
Unknown outcomes stay in the denominator.

| Metric | Formula |
| --- | --- |
| Completion rate | completed / started |
| Note-marked independent verification rate | missions whose note mentions independent verification with no recorded failure / started |
| Autonomous rate | autonomous missions / started |
| Intervention rate | missions with ≥1 intervention / started |
| Mean interventions | total interventions / started |
| Retry rate | missions with ≥1 retry / started |
| Mean retries | total retries / started |

`PASS` requires: dataset present with at least one record; ids
unique; every status resolved (`completed` or `failed`); boolean and
count fields parseable; attempt, retry, intervention, and
acceptance-criteria fields recorded. Unknown or unrecognised
statuses and unrecorded fields are unresolved anomalies and fail the
audit, while remaining in every denominator.

Note classification (release r2): a note recording a failed re-grade
never counts as note-marked verification; acceptance is `true` only
for an explicit PASS with no FAIL, `false` only for an explicit FAIL
with no PASS, and `unknown` otherwise -- mixed PASS+FAIL evidence is
unknown, never resolved in favour of PASS. Future missions must emit
the event log in `schemas/missions_event.schema.json` (attempt,
retry, human intervention, pre-registered acceptance criteria,
evaluator outcome) instead of relying on notes.

## Security evidence

Recomputed: findings count, counts by severity and by status, open
findings, open critical/high findings, and scan coverage from
`security/scan_manifest.json` (files scanned / files in scope,
exclusions with reasons).

`PASS` requires: findings dataset present (an explicit empty dataset
is valid); ids unique; severity and status values recognised; no
open findings; **and complete scan coverage of the stated scope**.
Zero findings inside a partial scan is not a PASS; a missing scan
manifest is an unscoped PASS and fails.

## Evidence integrity

With `--verify-hashes`, each `provenance/SHA256SUMS` entry is
recomputed and compared. Paths resolve relative to the release
directory first, then the repository root.

`PASS` requires: the manifest exists, contains at least one entry,
every line is well-formed, every named file exists, and every hash
matches. Without `--verify-hashes`, only manifest presence is
checked and the metrics report says verification was not requested.

## Missing evidence and unresolved anomalies

The summary counts both across all sections. Missing evidence counts
absent dataset files, absent test results, an absent hash manifest,
and hashed files that do not exist. Unresolved anomalies count every
individual inconsistency the sections above define. `--verbose` lists
each item; `--write-report` writes counts, metrics, missing items,
and anomalies to `reports/<release>/metrics.json`.

## Limitations

The auditor validates the released records against each other and
against the hash manifest. It cannot detect unreleased records,
verify that recorded scores or statuses were assigned fairly, or
establish authorship or timing. Those questions require evidence
outside this repository, and claims depending on them should say so.
