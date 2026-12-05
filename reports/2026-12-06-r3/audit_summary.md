# Audit summary — release 2026-12-06-r3 (correction release)

Generated from `metrics.json`, which `auditor/run_all.py` recomputes
from the released datasets. The run was executed on a clean local
copy of the repository (no `.git`, no `__pycache__`):

```bash
python -m unittest discover -s tests        # 40 tests, OK
python auditor/run_all.py --release 2026-12-06-r3 --verify-hashes \
    --strict --write-report --verbose       # exit code 1 (FAILs remain)
```

PASS means the defined check succeeded on the released records, not
that capability claims are true. r3 corrects the skill
deduplication basis found by external evaluation of r2 (74/100, up
from 70/100 for r1); the r1 and r2 snapshots are unchanged.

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

| Section | Status | Why |
|---|---|---|
| Graph integrity | FAIL | 4 orphan nodes remain |
| Skill score audit | PASS | structural dataset validity only (see below); dedupe basis labelled `file-order-labeled` |
| Toolkit test audit | FAIL | 30/30 toolkits UNKNOWN_NO_EVIDENCE per-case |
| Mission audit | FAIL | attempt/retry/intervention/criteria unrecorded historically; acceptance unknown for 93/138 |
| Security evidence | PASS | r2 scan evidence carried over (132/132 files, 0 open findings); no fresh scan was run for r3 |
| Evidence integrity | PASS | 32/32 SHA-256 entries verified (every r3 file except `SHA256SUMS` itself) |

## What changed in r3

- Skill deduplication is based on recorded `evaluated_at` (ISO 8601,
  offsets/`Z` honoured, naive values read as UTC): newest timestamp
  wins, tie-break larger `sequence`, then lexicographically largest
  `event_id` (deterministic, independent of file order). A
  present-but-invalid `evaluated_at` is an explicit
  `invalid_timestamp` anomaly, excluded from deduplication, and
  fails the skill audit.
- The historical re-grade events record no evaluation time. All 69
  events in `skills/regrades.jsonl` and `skills/scores.jsonl` (the
  same 69 events in both files) now carry `evaluated_at: "unknown"`
  plus `sequence` (dataset file order, from 1). No date is invented.
- README and METHODOLOGY now define completion, acceptance, and
  note-marked independent verification explicitly, and state that a
  Skill score audit PASS is structural dataset validity, not a
  certification of competence.

## Recomputed metrics

- Skills: 69 events. Independent 54 events / 52 skills, mean 83.89,
  median 84; non-independent 15 events, mean 89.20 (never combined).
  Deduped latest-independent: 52 skills, mean 83.83, median 84 --
  unchanged from r2, because the basis is honestly
  `file-order-labeled (evaluated_at unknown)`
  (`n_with_evaluated_at: 0`, `n_unknown_evaluated_at: 54`,
  `n_invalid_timestamp: 0` over independent events). Skill PASS here
  means only: records present and readable, ids present, scores
  0-100, `event_kind` recognised, `evaluated_at` valid where present
  (here: explicitly `unknown`). It is not competence certification.
- Missions: 138 started, 138 completed, 0 failed, 0 unknown;
  completion rate 1.0 (completed / all missions started).
  Note-marked independent verification 71/138 = 0.5145: the note
  mentions independent verification with no recorded failure. That is
  a mention, not evidence of success. Acceptance: 40 true (explicit
  PASS, no FAIL) / 5 false / 93 unknown (including PASS+FAIL notes).
  Autonomous/intervention/retry rates: null (not recorded).
- Graph: 1959 nodes, 4745 edges, 4 orphans, 0 duplicate/invalid,
  0 self-loops.
- Toolkits: 30 toolkits; aggregate sources reported separately
  (73/73, 102/102, 13/13, 7/7, 15/15) and never summed. Per-case
  evidence: none recorded, so the audit FAILs.
- Security: 2 closed info findings, 0 open; scan coverage 132/132
  from the r2 scan manifest carried over unchanged (it keeps its
  2026-12-06-r2 label). This is r2 evidence, not a fresh r3 scan.
- Evidence integrity: 32 hash entries verified, 0 mismatched,
  0 missing, 0 malformed. `SHA256SUMS` covers every file in the r3
  release directory including `provenance/manifest.json`, except
  `SHA256SUMS` itself.
- Missing evidence: 0. Unresolved anomalies: 11 (4 graph orphans,
  1 toolkit per-case-evidence anomaly covering 30 toolkits, 6
  mission historical-field anomalies).

## Correction of an evaluator finding (README release pointer)

The external evaluation of r2 stated that the README still pointed
at release r1. That finding is incorrect for the published r2
README. Lines 44-45 of the published README (pre-r3) read:

> The current evidence release is **2026-12-06-r2**, under
> `datasets/releases/2026-12-06-r2/`. It is a correction release: an

The quick-start command on line 8 likewise named
`--release 2026-12-06-r2`. Verification: clone the published
repository fresh and run `sed -n '42,46p' README.md` (or
`grep -n "current evidence release" README.md`); this was verified
on a clone by the coordinating parent, and the local pre-r3 working
copy contained the identical lines. The README now points at r3
because r3 supersedes r2 as the current release, not as a rebuttal
edit. This correction is recorded here, in the r3 report, so the
disagreement and its evidence stay auditable.

## Remaining FAILs (honest, unresolved)

Graph orphans (4), no per-case toolkit test evidence (30/30
`UNKNOWN_NO_EVIDENCE`), and unrecorded historical mission fields
(attempt, retry, human intervention, acceptance criteria;
acceptance outcome unknown for 93/138) still FAIL under `--strict`
(exit code 1). Evidence level remains **E2** (reproducible), not E3
(independently verified). Competence remains unassessed (**M0**).
