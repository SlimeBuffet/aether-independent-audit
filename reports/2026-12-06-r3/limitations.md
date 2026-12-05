# Known limitations — release 2026-12-06-r3

- `evaluated_at` is `unknown` for all 69 historical skill events
  (54 independent): evaluation times were not recorded and are not
  invented. Deduplication is therefore `file-order-labeled
  (evaluated_at unknown)`, not timestamp-based, until future
  re-grades record real ISO 8601 evaluation times. The auditor's
  timestamp ordering, `sequence`/`event_id` tie-breaks, and
  `invalid_timestamp` rejection are covered by synthetic tests, not
  yet by recorded historical timestamps.
- Naive `evaluated_at` values (no offset, or a bare date) are read
  as UTC by stated interpretation; a recorded offset/`Z` is always
  preferable.
- Skill score audit PASS is structural dataset validity only
  (present, readable, ids present, scores 0-100, `event_kind`
  recognised, `evaluated_at` valid where present). It is not a
  certification of competence. Independent mean 83.89 (54
  events/52 skills); non-independent mean 89.20 is higher, which is
  exactly why the classes must not be combined. Blind status mostly
  unknown; `rubric_version` unrecorded; 3 of claimed 64 skills have
  no recorded re-grade.
- Note-marked independent verification (71/138) proves a note
  mention without a recorded failure. It is not verified success,
  not blind re-verification, and not evidence the verification was
  rigorous or that it happened.
- Acceptance is `true` only for an explicit PASS with no FAIL
  alongside (40), `false` only for explicit FAIL with no PASS (5),
  and `unknown` otherwise (93/138, including PASS+FAIL notes).
  Acceptance criteria were not pre-registered; attempt, retry, and
  human-intervention were not recorded for historical missions, so
  autonomous/intervention/retry rates remain null and the mission
  audit FAILs. Future missions must emit
  `schemas/missions_event.schema.json` events.
- Toolkit per-case test evidence does not exist for the first wave;
  all 30 toolkits are `UNKNOWN_NO_EVIDENCE` and the toolkit audit
  FAILs until per-case results are recorded. Aggregate rows are
  reported per source and never summed.
- Graph: 4 orphan nodes remain and the graph audit FAILs;
  validated-edge rate remains an extraction-provenance proxy, not
  independent relation validation.
- Security evidence is the r2 scan carried over unchanged
  (`scan_manifest.json`, `findings_summary.json`, and
  `sanitization_report.md` keep their 2026-12-06-r2 label): 132/132
  files scanned, 0 open findings, 2 closed info findings. No fresh
  secret/privacy scan was run for r3, whose only content changes are
  the added `evaluated_at`/`sequence` fields, summary policy text,
  and release labels. The scan is pattern/deny-term based with a
  private deny list; 0 open findings is not zero risk, and the exact
  scan is not reproducible from public data alone.
- Hash verification (32/32) proves the r3 files match the r3
  manifest. It does not prove who produced them or when, and
  `SHA256SUMS` cannot list its own hash.
- Evidence level remains E2 (reproducible), not E3 (independently
  verified). Competence remains unassessed (M0).
