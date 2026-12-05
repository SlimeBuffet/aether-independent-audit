# Data Dictionary

Field definitions for every released dataset. Records may be CSV,
JSONL (one JSON object per line), or JSON (a list of objects). CSV
values are strings; the auditor parses numbers and booleans from
their string forms. Extra fields are allowed and ignored. The
machine-readable versions of these definitions are in `schemas/`.

All datasets live under `datasets/releases/<release>/`.

## Graph — `graph/nodes.*` and `graph/edges.*`

Node record:

| Field | Required | Meaning |
| --- | --- | --- |
| `id` | yes | Unique node identifier. |
| `node_type` | no | Node kind or category (`type`/`kind`/`category` accepted). |
| `label` | no | Human-readable label. |

Edge record:

| Field | Required | Meaning |
| --- | --- | --- |
| `source` | yes | `id` of the source node (`source_id`/`from`/`src` accepted). |
| `target` | yes | `id` of the target node (`target_id`/`to`/`dst` accepted). |
| `relation_type` | no | Relation type (`type`/`relation`/`relationship`/`label` accepted). |

An edge referencing an unknown node is invalid. A node with no edges
is an orphan. A repeated `(source, target, type)` triple is a
duplicate edge. An edge with `source == target` is a self-loop.

## Skills -- `skills/scores.*` / `skills/regrades.*`

One record per re-grade event; one skill may have several events.

| Field | Required | Meaning |
| --- | --- | --- |
| `skill_id` | yes | Skill identifier (`id`/`name` accepted). |
| `event_id` | no | Unique re-grade event identifier. |
| `score` | yes | Recorded score on a 0-100 scale. |
| `event_kind` | yes | Independence class: `independent_regrade`, `independent_regrade_sample`, `team_internal_regrade`, `self_adversarial_regrade`, or `provisional_self_regrade`. Independent and non-independent events are never combined into one mean. |
| `grader_id` | no | Anonymous grader identifier. |
| `rubric_version` | no | Rubric version, or `unknown` when not recorded. |
| `evaluated_at` | no | ISO 8601 date/time the re-grade was evaluated (offsets/`Z` accepted; naive read as UTC), or `unknown` when not recorded. Any other present value is an `invalid_timestamp` anomaly, excluded from deduplication. |
| `sequence` | no | Recorded order of the event within the dataset, from 1; deduplication tie-break after `evaluated_at`, before `event_id`. |

A score is a recorded value. The auditor reports its distribution
per independence class; it does not validate the judgement behind it.
The latest independent event per skill is deduplicated by
`evaluated_at` (newest wins; tie-break larger `sequence`, then
lexicographically largest `event_id`); when `evaluated_at` is
`unknown`/absent the basis is labelled `file-order-labeled
(evaluated_at unknown)` and no date is invented. A skill-audit PASS
is structural dataset validity only, not competence certification.
See [METHODOLOGY.md](METHODOLOGY.md).

## Toolkits -- `toolkits/toolkits.*` and `toolkits/test_results.*`

Toolkit record:

| Field | Required | Meaning |
| --- | --- | --- |
| `toolkit_id` | yes | Unique toolkit identifier (`id`/`name` accepted). |
| `has_tests` | no | Bundled test files exist on disk (not a run result). |
| `has_readme` | no | Toolkit README exists. |

Per-case test-result record:

| Field | Required | Meaning |
| --- | --- | --- |
| `toolkit_id` | yes | `id` of an existing toolkit. |
| `test` | no | Test case name. |
| `status` | yes | `passed`, `failed`, `error`, or `skipped` (synonyms accepted). |

Aggregate record (`granularity: aggregate`): `scope`, `source`,
`tests_run`, `tests_passed`. Aggregate scopes may overlap; they are
reported per source and never summed, and they do not create
per-toolkit evidence.

Per-case pass rate is `passed / (passed + failed + error)`. Skipped
tests are counted separately and excluded from the denominator. A
toolkit with no per-case results is `UNKNOWN_NO_EVIDENCE` (an
unresolved anomaly), never PASS.

## Missions -- `missions/missions.*`

One record per mission started.

| Field | Required | Meaning |
| --- | --- | --- |
| `mission_id` | yes | Unique mission identifier (`id` accepted). |
| `final_status` | yes | `completed`, `failed`, or `unknown` (unresolved) (`status` accepted). |
| `note_marked_independent_verification` | yes | Boolean: the mission note mentions independent verification with no recorded failure. Proves a mention only -- never report as verified success. (Legacy r1 column `verified_success` accepted on input.) |
| `acceptance_test_passed` | yes | `true` only for explicit PASS without FAIL; `false` only for explicit FAIL without PASS; otherwise `unknown`. |
| `attempt_id` | yes | Attempt identifier, or `unknown` for historical missions. |
| `acceptance_criteria_ref` | yes | Pre-registered acceptance criteria reference, or `unknown`. |
| `human_intervention` | yes | Intervention count, or `unknown` when not recorded. |
| `retry_count` | yes | Number of retries, or `unknown` when not recorded. |
| `verification_level` | no | `note_marked_independent_verification`, `self_reported`, or `unknown`. |

Every mission rate uses missions started (the record count) as its
denominator. Unknown-status missions remain in the denominator and
are unresolved anomalies. Future missions emit the append-only event
log defined in `schemas/missions_event.schema.json` instead of
relying on notes. See [METHODOLOGY.md](METHODOLOGY.md) for formulas.

## Security — `security/findings.*`

| Field | Required | Meaning |
| --- | --- | --- |
| `id` | yes | Unique finding identifier. |
| `title` | no | Short description. |
| `severity` | yes | `critical`, `high`, `medium`, `low`, or `info`. |
| `status` | yes | `open`, `closed`, `resolved`, `mitigated`, or `false_positive`. |

An explicit empty dataset (for example, a header-only CSV) is valid
evidence of no recorded findings **only with complete scan
coverage**. `security/scan_manifest.json` (required) records
`scope`, `files_scanned`, `files_in_scope`, and `exclusions` with
reasons. A missing dataset or manifest is missing/unscoped evidence.
Open findings and incomplete coverage are unresolved anomalies.

## Provenance — `provenance/SHA256SUMS`

One line per released file, in the usual `sha256sum` format:

```text
<64-hex-digit SHA-256>  <path>
```

Paths are relative to the release directory; paths relative to the
repository root are also accepted by the auditor. Blank lines and
`#` comment lines are ignored. Every other line must be a valid hash
entry naming an existing file whose recomputed hash matches.
