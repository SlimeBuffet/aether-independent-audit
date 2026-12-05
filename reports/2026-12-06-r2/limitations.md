# Known limitations — release 2026-12-06-r2

- Note-marked independent verification (71/138) proves a note mention
  without a recorded failure. It is not verified success, not blind
  re-verification, and not evidence the verification was rigorous.
- Acceptance criteria were not pre-registered; attempt, retry, and
  human-intervention were not recorded for historical missions, so
  autonomous/intervention/retry rates remain null. Future missions
  must emit schemas/missions_event.schema.json events.
- Acceptance outcome unknown for 93/138 missions (no explicit
  PASS/FAIL in notes, or both).
- Skill scores: independent mean 83.89 (54 events/52 skills);
  non-independent mean 89.20 is higher, which is exactly why the
  classes must not be combined. Blind status mostly unknown;
  rubric_version unrecorded; 3 of claimed 64 skills missing.
- Toolkit per-case test evidence does not exist for the first wave;
  all 30 toolkits are UNKNOWN_NO_EVIDENCE and the toolkit audit
  FAILs until per-case results are recorded.
- Graph: 4 orphan nodes; validated-edge rate remains an
  extraction-provenance proxy, not independent relation validation.
- Security scan is pattern/deny-term based with a private deny list;
  0 open findings is not zero risk. Intentional private content
  (anonymous-ID mapping, deny-term list) exists only in the private
  vault and must never move to the public repository.
- Evidence level remains E2 (reproducible), not E3 (independently
  verified). Competence remains unassessed (M0).
