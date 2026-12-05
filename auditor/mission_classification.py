"""Conservative text classification of mission notes (stdlib only).

Added in release 2026-12-06-r2 after external evaluation found that the
original generator labelled a mission ``verified_success=true`` whenever
its note merely *mentioned* independent verification / re-grade — even
when that re-grade had failed — and that a note containing both PASS
and FAIL was counted as acceptance passed because PASS was checked
first.

Rules here are deliberately conservative:

- ``note_marked_independent_verification`` is true only when the note
  mentions independent verification and records no failure outcome
  anywhere in the note. A note recording a *failed* re-grade never
  counts. The flag proves only that verification was *mentioned in
  the note* without a recorded failure; it does not prove the
  verification passed a defined bar, was rigorous or blind, or even
  that it happened. It must never be reported as "verified success".
- ``acceptance_test_passed`` is ``"true"`` only for an explicit pass
  mention with no failure mention, ``"false"`` only for an explicit
  failure mention with no pass mention, and ``"unknown"`` otherwise —
  including notes that mention both (mixed evidence is unknown, never
  resolved in favour of PASS).
"""

from __future__ import annotations

import re

INDEP_MENTION_RE = re.compile(
    r"(re-?grade|verifikasi independen|diverifikasi independen|"
    r"verifier independen|grader independen|grading buta|"
    r"independent verification|independent re-?grade|"
    r"independent verifier|blind grading)",
    re.I,
)
PASS_RE = re.compile(r"\b(PASS|LULUS|PASSED)\b", re.I)
FAIL_RE = re.compile(r"\b(FAIL|GAGAL|FAILED|FAILURE)\b", re.I)


def classify_note(text, status):
    """Classify one mission note.

    Returns a dict with:
    - ``note_marked_independent_verification``: bool
    - ``independent_verification_mentioned``: bool
    - ``acceptance_test_passed``: "true" / "false" / "unknown"
    - ``verification_level``: "note_marked_independent_verification" /
      "self_reported" / "unknown"
    """
    text = text or ""
    mentioned = bool(INDEP_MENTION_RE.search(text))
    has_pass = bool(PASS_RE.search(text))
    has_fail = bool(FAIL_RE.search(text))

    if has_pass and not has_fail:
        acceptance = "true"
    elif has_fail and not has_pass:
        acceptance = "false"
    else:
        # No outcome mentioned, or both PASS and FAIL mentioned:
        # mixed/absent evidence is unknown, never PASS by default.
        acceptance = "unknown"

    # A failed re-grade can never count: any failure mention in the
    # note disqualifies the note-marked verification flag.
    note_marked = bool(mentioned and status == "completed" and not has_fail)

    if note_marked:
        level = "note_marked_independent_verification"
    elif status == "completed" and text.strip():
        level = "self_reported"
    else:
        level = "unknown"

    return {
        "note_marked_independent_verification": note_marked,
        "independent_verification_mentioned": mentioned,
        "acceptance_test_passed": acceptance,
        "verification_level": level,
    }
