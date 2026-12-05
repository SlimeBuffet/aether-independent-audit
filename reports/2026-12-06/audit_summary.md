# Audit summary — release 2026-12-06

Generated from `metrics.json`, which `auditor/run_all.py` recomputes from the released datasets. PASS means the defined check succeeded, not that capability claims are true.

| Section | Status |
|---|---|
| Graph integrity | FAIL |
| Skill score audit | PASS |
| Toolkit test audit | PASS |
| Mission audit | FAIL |
| Security evidence | PASS |
| Evidence integrity | PASS |

## Recomputed metrics
- Missions started: 138; completed 137; unknown 1; completion rate 0.9928
- Verified success: 74 (0.5362 of started). Autonomous/intervention/retry rates: not computable (not recorded) — see limitations.
- Graph: 1959 nodes, 4745 edges, 4 orphans, 0 duplicate edges, 0 invalid edges.
- Skills: 69 re-grade events over 61 skills; mean 85.04, median 86.0, min 73.0, max 94.0.
- Toolkits: 30 toolkits; aggregate recorded tests passed 210, failed 0 (aggregate rows, not per-case).
- Security findings released: 0.
- Unresolved anomalies: 8 (graph orphans + unrecorded mission fields + 1 unresolved mission).
