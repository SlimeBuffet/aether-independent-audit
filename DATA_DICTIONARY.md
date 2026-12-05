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
| `type` | no | Node kind or category (`kind`/`category` accepted). |
| `label` | no | Human-readable label. |

Edge record:

| Field | Required | Meaning |
| --- | --- | --- |
| `source` | yes | `id` of the source node (`source_id`/`from`/`src` accepted). |
| `target` | yes | `id` of the target node (`target_id`/`to`/`dst` accepted). |
| `type` | no | Relation type (`relation`/`relationship`/`label` accepted). |

An edge referencing an unknown node is invalid. A node with no edges
is an orphan. A repeated `(source, target, type)` triple is a
duplicate edge. An edge with `source == target` is a self-loop.

## Skills — `skills/skills.*`

| Field | Required | Meaning |
| --- | --- | --- |
| `id` | yes | Unique skill identifier (`skill_id`/`name` accepted). |
| `name` | no | Human-readable name. |
| `score` | yes | Recorded score on a 0–100 scale. |
| `domain` | no | Grouping label; not used in metrics. |

A score is a recorded value. The auditor reports its distribution;
it does not validate the judgement that produced it.

## Toolkits — `toolkits/toolkits.*` and `toolkits/test_results.*`

Toolkit record:

| Field | Required | Meaning |
| --- | --- | --- |
| `id` | yes | Unique toolkit identifier (`toolkit_id`/`name` accepted). |
| `name` | no | Human-readable name. |
| `version` | no | Released version string. |

Test-result record:

| Field | Required | Meaning |
| --- | --- | --- |
| `toolkit_id` | yes | `id` of an existing toolkit. |
| `test` | no | Test case name. |
| `status` | yes | `passed`, `failed`, `error`, or `skipped` (common synonyms accepted). |

Pass rate is `passed / (passed + failed + error)`. Skipped tests are
counted separately and excluded from the denominator. A toolkit with
no test results, or a missing `test_results` dataset, is missing
evidence.

## Missions — `missions/missions.*`

One record per mission started.

| Field | Required | Meaning |
| --- | --- | --- |
| `id` | yes | Unique mission identifier. |
| `status` | yes | `completed`, `failed`, or `unknown` (unresolved). |
| `verified_success` | yes | Boolean: success was independently verified. |
| `autonomous` | yes | Boolean: completed without human intervention. |
| `intervention_count` | yes | Number of human interventions, zero or more. |
| `retry_count` | yes | Number of retries, zero or more. |

Every mission rate uses missions started (the record count) as its
denominator. Unknown-status missions remain in the denominator and
are unresolved anomalies. See [METHODOLOGY.md](METHODOLOGY.md) for
formulas.

## Security — `security/findings.*`

| Field | Required | Meaning |
| --- | --- | --- |
| `id` | yes | Unique finding identifier. |
| `title` | no | Short description. |
| `severity` | yes | `critical`, `high`, `medium`, `low`, or `info`. |
| `status` | yes | `open`, `closed`, `resolved`, `mitigated`, or `false_positive`. |

An explicit empty dataset (for example, a header-only CSV) is valid
evidence of no recorded findings. A missing dataset is missing
evidence. Open findings are unresolved anomalies.

## Provenance — `provenance/SHA256SUMS`

One line per released file, in the usual `sha256sum` format:

```text
<64-hex-digit SHA-256>  <path>
```

Paths are relative to the release directory; paths relative to the
repository root are also accepted by the auditor. Blank lines and
`#` comment lines are ignored. Every other line must be a valid hash
entry naming an existing file whose recomputed hash matches.
