# Audit summary — release 2026-12-06-r2 (correction release)

Generated from `metrics.json`, which `auditor/run_all.py` recomputes
from the released datasets. PASS means the defined check succeeded,
not that capability claims are true. r2 corrects label/aggregation
defects found by external evaluation (70/100) in release 2026-12-06;
the r1 snapshot is unchanged.

| Section | Status | Why |
|---|---|---|
| Graph integrity | FAIL | 4 orphan nodes (types now read correctly) |
| Skill score audit | PASS | independent/non-independent separated |
| Toolkit test audit | FAIL | 30/30 toolkits UNKNOWN_NO_EVIDENCE per-case |
| Mission audit | FAIL | attempt/retry/intervention/criteria unrecorded historically |
| Security evidence | PASS | 132/132 files scanned, 0 open findings |
| Evidence integrity | PASS | SHA-256 manifest verified |

## Recomputed metrics
- Missions: 138 started, 138 completed (the 1 running at r1 has since
  completed), completion rate 1.0.
- Note-marked independent verification: 71/138 = 0.5145. This replaces
  r1 "verified success 74/138", which counted note mentions including
  any failed re-grade. It proves a mention without a recorded
  failure, not verified success.
- Acceptance: 40 true / 5 false / 93 unknown (PASS+FAIL = unknown).
- Autonomous/intervention/retry rates: null (not recorded).
- Graph: 1959 nodes, 4745 edges, 4 orphans, 0 duplicate/invalid;
  node/edge types recomputed (12 node types, 31 relation types).
- Skills: independent 54 events / 52 skills, mean 83.89, median 84;
  deduped latest-independent 52 skills, mean 83.83; non-independent
  15 events, mean 89.20. The r1 combined mean 85.04 is retracted.
- Toolkits: 30 toolkits; aggregate sources reported separately
  (73/73, 102/102, 13/13, 7/7, 15/15) and never summed — the r1
  210/210 figure is retracted. Per-case evidence: none recorded.
- Security: 132 files scanned across three repositories, 0 open
  findings, 2 closed info findings (intentional private content).
- Unresolved anomalies: 11.
