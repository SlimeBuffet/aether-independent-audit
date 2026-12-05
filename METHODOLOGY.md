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
independent event per skill (explicit deduplication, below), and for
non-independent events (team-internal, self, provisional).
Independent and non-independent events are never combined into a
headline mean; a mixed figure is kept only under an explicitly mixed
label. Events without a recognised `event_kind` are unknown-class
anomalies, never assumed independent.

Deduplication (release r3): the latest independent event per skill is
selected by recorded `evaluated_at`, parsed as ISO 8601 with offsets
and the `Z` suffix honoured (a naive value with no offset, or a bare
date, is read as UTC -- a stated interpretation, not a hidden one).
Ordering per skill: newest `evaluated_at` wins; on a timestamp tie
the larger `sequence` wins (a missing/invalid `sequence` ranks below
any recorded sequence); on a further tie the lexicographically
largest `event_id` wins. The tie-break is deterministic and does not
depend on file order. A present-but-invalid `evaluated_at` (not a
string, or not valid ISO 8601) is rejected as an explicit
`invalid_timestamp` anomaly: the event still counts in the
descriptive statistics, is never used for deduplication, and fails
the audit. An absent or `"unknown"` `evaluated_at` is never replaced
by an invented date; the event still counts in the statistics, and
for a skill whose independent events are not all timestamped that
skill's deduplication falls back to dataset file order. The dedupe
metrics state the basis explicitly -- `timestamp` when every
independent event considered for deduplication has a valid
`evaluated_at`, `file-order-labeled` when none does (policy label:
`file-order-labeled (evaluated_at unknown)`), `mixed-labeled` when
only some do -- together with `n_with_evaluated_at`,
`n_unknown_evaluated_at`, and `n_invalid_timestamp` counted over
independent events with a valid score. In release 2026-12-06-r3 all
69 historical events carry `evaluated_at: "unknown"` (54 of them
independent), so the basis is `file-order-labeled` and the deduped
statistics match r2's file-order selection, now labelled as such.

`PASS` requires: dataset present and readable with at least one
record; ids present; every score numeric and within 0-100; every
event carries a recognised independence class (`event_kind`); and
every present `evaluated_at` is valid ISO 8601 or explicitly
`"unknown"`. This PASS is a statement about the **structural
validity of the released dataset only** -- records present, readable,
in range, classified, and timestamp-valid where a timestamp is
present. It is **not** a certification of competence, and it does not
endorse the recorded scores.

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

Three metrics are defined explicitly, because they are easy to
over-read:

- **Completion** (`completion_rate`): missions with a completed
  status divided by **all missions started** -- the denominator is
  every mission begun, including failed and unknown outcomes, which
  are never dropped to improve the rate. Completion says a mission
  ended with a completed status; it says nothing about quality,
  acceptance, or verification.
- **Acceptance** (`acceptance_test_passed`): `true` only when an
  explicit acceptance PASS is recorded **with no FAIL recorded
  alongside it**; `false` only for an explicit FAIL with no PASS;
  `unknown` otherwise -- including notes mentioning both PASS and
  FAIL, and notes mentioning neither. Mixed PASS+FAIL evidence is
  unknown, never resolved in favour of PASS. Counts of
  true/false/unknown are reported over all missions started.
- **Note-marked independent verification**
  (`note_marked_independent_verification_rate`): missions whose note
  mentions independent verification **and records no failure**,
  divided by all missions started. This proves only that a note
  mentions independent verification without a recorded failure. It is
  **not** evidence that verification succeeded, was blind or
  rigorous, or even that it happened, and it must never be reported
  as verified success.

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

Note classification (releases r2/r3): a note recording a failed re-grade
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
