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

Blind holdout BLIND-HOLDOUT-008 (H8-602/H8-603/H8-606): a hedged
pass is not a pass -- "belum tentu lulus" (not necessarily
passed), "nyaris lulus" (nearly passed), and "LULUS bersyarat"
(conditional pass) record no unqualified outcome, so acceptance
is ``"unknown"`` and the note-marked flag stays false.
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
# H7-110: "verifikasi independen tidak lulus" contains LULUS, and
# checking PASS before negation classified a failed verification
# as note-marked + acceptance true. A negated pass ("tidak/belum
# lulus", "not passed", "failed to pass") is failure evidence,
# never a pass mention; a negated fail ("tidak gagal") is
# ambiguous and disqualifies the conservative flags without
# counting as a pass. Intervening words are limited to auxiliaries
# so "tidak ada keraguan, verifikasi lulus" is not negated.
_AUX = (r"(?:\s+(?:pernah|sempat|juga|jadi|dinyatakan|terbukti|"
        r"berhasil|akan|bisa|dapat|sama|sekali|yet|actually|really|"
        r"officially|formally))*")
NEGATED_PASS_RE = re.compile(
    r"\b(?:tidak|belum|bukan|tak|nggak|enggak|not|never|no)\b"
    + _AUX + r"\s+(?:pass|passed|lulus)\b"
    r"|\b(?:pass|passed|lulus)\b\s+(?:tidak|belum|not)\b"
    r"|\b(?:did|does|do|is|was|were|has|have)\s+not\s+"
    r"(?:pass|passed)\b"
    r"|\bfailed\s+to\s+pass\b", re.I)
NEGATED_FAIL_RE = re.compile(
    r"\b(?:tidak|belum|bukan|tak|nggak|enggak|not|never|no)\b"
    + _AUX + r"\s+(?:fail|failed|failure|gagal)\b", re.I)
# H8-602/H8-603/H8-606: hedged/qualified pass mentions. The hedge
# must attach to the pass token itself (auxiliaries only between),
# so "hampir semua tes lulus" (almost all tests passed) and
# "lulus tanpa syarat" (unconditional pass) are not hedged.
HEDGED_PASS_RE = re.compile(
    r"\b(?:belum|tidak|tak)\s+(?:tentu|pasti|jelas)\b" + _AUX
    + r"\s+(?:pass|passed|lulus)\b"
    r"|\b(?:nyaris|hampir|almost|nearly|mungkin|barangkali|"
    r"sepertinya|diduga|maybe|perhaps|probably)\b"
    + r"(?:\s+(?:saja|juga|jadi))?\s+(?:pass|passed|lulus)\b"
    r"|\b(?:pass|passed|lulus)\b\s+(?:bersyarat|"
    r"dengan\s+syarat|conditional(?:ly)?|"
    r"with\s+conditions?)\b"
    r"|\bconditional(?:ly)?\s+(?:pass|passed)\b", re.I)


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
    negated_pass = bool(NEGATED_PASS_RE.search(text))
    negated_fail = bool(NEGATED_FAIL_RE.search(text))
    hedged_pass = bool(HEDGED_PASS_RE.search(text))
    # Judge pass/fail mentions only outside negated/hedged spans,
    # so the LULUS inside "tidak lulus" or "nyaris lulus" cannot
    # win over its qualifier.
    cleaned = HEDGED_PASS_RE.sub(
        " ", NEGATED_FAIL_RE.sub(
            " ", NEGATED_PASS_RE.sub(" ", text)))
    has_pass = bool(PASS_RE.search(cleaned))
    has_fail = bool(FAIL_RE.search(cleaned)) or negated_pass

    if has_pass and not has_fail and not negated_fail \
            and not hedged_pass:
        acceptance = "true"
    elif has_fail and not has_pass:
        acceptance = "false"
    else:
        # No outcome mentioned, or both PASS and FAIL mentioned:
        # mixed/absent evidence is unknown, never PASS by default.
        acceptance = "unknown"

    # A failed re-grade can never count: any failure mention in the
    # note disqualifies the note-marked verification flag.
    note_marked = bool(mentioned and status == "completed"
                       and not has_fail and not negated_fail
                       and not hedged_pass)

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
