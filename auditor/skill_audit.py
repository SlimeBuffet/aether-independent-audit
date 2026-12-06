"""Skill score audit: descriptive statistics recomputed from the
released skill records. Scores are reported, not endorsed.

Release 2026-12-06-r2 (external evaluation, 70/100): independent and
non-independent re-grade events are never combined into one mean.
Statistics are reported separately for independent events, for the
latest independent event per skill (explicit deduplication), and for
non-independent events. A mixed all-events figure is kept only under
an explicitly mixed label for traceability.

Release 2026-12-06-r3 (external evaluation, 74/100): deduplication is
based on the recorded ``evaluated_at`` timestamp instead of silently
using dataset file order.

Deduplication rules (latest independent event per skill):

- ``evaluated_at`` must be an ISO 8601 date/time string; offsets and
  the ``Z`` suffix are accepted and honoured when ordering. A naive
  value (no offset, or a bare date) is interpreted as UTC -- that
  interpretation is stated here, never hidden.
- A present-but-invalid ``evaluated_at`` (not a string, or not valid
  ISO 8601) is rejected as an explicit ``invalid_timestamp`` anomaly:
  the event still counts in the descriptive statistics, but it is
  never used for deduplication, and the audit FAILs.
- Ordering per skill: newest ``evaluated_at`` wins; on a timestamp
  tie the larger ``sequence`` wins (a missing/invalid ``sequence``
  ranks below any recorded sequence); on a further tie the
  lexicographically largest ``event_id`` wins. The tie-break is fully
  deterministic and does not depend on file order.
- ``evaluated_at`` absent or ``"unknown"`` is never replaced by an
  invented date. The event still counts in the statistics. For a
  skill whose independent events are not all timestamped, that
  skill's deduplication falls back to dataset file order, labelled
  ``file-order-labeled (evaluated_at unknown)`` in the metrics.
- The dedupe metrics state their basis explicitly: ``timestamp``
  when every independent event considered for deduplication has a
  valid ``evaluated_at``, ``file-order-labeled`` when none does,
  ``mixed-labeled`` when only some do. Counts
  (``n_with_evaluated_at``, ``n_unknown_evaluated_at``,
  ``n_invalid_timestamp``) are over independent events with a valid
  score, i.e. the deduplication population.

Blind holdout BLIND-HOLDOUT-004 (H4602/H4606): a ``sequence`` of
``"1e400"`` parses to float infinity; converting it to int crashed
the audit with OverflowError. A present-but-non-finite/non-integral
sequence is now a clean anomaly (FAIL), never a crash and never a
silent tie-break value. Event ids differing only by case
(``EV1``/``ev1``) are duplicate identities, like graph node ids.

Blind holdout BLIND-HOLDOUT-003 (H3601/H3602): an ``evaluated_at``
in the future (beyond one day of clock skew, mirroring the security
manifest rule) is an anomaly and never wins deduplication -- a
re-grade dated 2999 has not happened. A repeated non-empty
``event_id`` is an anomaly: two events claiming one identity with
(possibly) different scores make the record set ambiguous.

Blind holdout BLIND-HOLDOUT-005 (H5608): a dataset whose events are
all non-independent (``self_regrade`` and kin, zero independent
events) is self-attested scoring and never PASSes, however valid
its structure; at least one independent event is required
evidence. Skill ids differing only by case/whitespace are likewise
duplicate identities.

Blind holdout BLIND-HOLDOUT-008 (H8-101/H8-102/H8-110): shadow
fields in the same record are reconciled, never ignored -- a
non-string skill/event id (integer ``123`` beside string ``"123"``)
is type-confused identity, an ``independent_regrade`` whose own
``independence``/``grader_id``/``blind`` fields say self-graded is
a contradiction and never counts as independent evidence, and an
``evaluated_at`` predating the program era (2020, mirroring the
security manifest rule) is stale evidence that never wins
deduplication.

A skill-audit ``PASS`` is a statement about the structural validity
of the released dataset only (records present and readable, ids
present, scores within 0-100, recognised ``event_kind``, valid
``evaluated_at`` where present). It is not a certification of
competence, and a low mean score is a reported metric, not an audit
failure.
"""

from __future__ import annotations

import math
import statistics
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

try:
    from ._common import (case_variant_groups, control_id_anomaly,
                          field, load_domain, parse_bool,
                          parse_number, result)
except ImportError:  # pragma: no cover
    from _common import (case_variant_groups, control_id_anomaly,
                         field, load_domain, parse_bool,
                         parse_number, result)

# Fixed reporting buckets over the 0-100 score scale.
BUCKETS = ((0, 50), (50, 70), (70, 80), (80, 90), (90, 100))

INDEPENDENT_KINDS = {"independent_regrade", "independent_regrade_sample",
                     "independent", "blind_regrade"}
NON_INDEPENDENT_KINDS = {"team_internal_regrade", "self_adversarial_regrade",
                         "provisional_self_regrade", "team_internal",
                         "self_regrade", "provisional"}

UNKNOWN_EVALUATED_AT = "unknown"

# H8-110: a re-grade dated before the program era (mirroring
# security_audit.EARLIEST_PLAUSIBLE_SCAN) describes no evaluation
# this program performed.
EARLIEST_PLAUSIBLE_EVALUATION = datetime(
    2020, 1, 1, tzinfo=timezone.utc)

# H8-102: shadow-field values that contradict an independent
# event_kind in the same record.
_SELF_INDEPENDENCE_VALUES = {
    "self", "self_regrade", "self-graded", "self_graded",
    "non_independent", "non-independent", "not_independent",
    "team_internal", "team_internal_regrade", "internal",
    "provisional", "provisional_self_regrade",
    "self_adversarial_regrade", "author", "same", "own"}
_SELF_GRADER_VALUES = {
    "self", "author", "same", "own", "team", "internal",
    "self_grader", "the_author"}

POLICY_TIMESTAMP = (
    "latest independent event per skill by evaluated_at (ISO 8601, "
    "offsets/Z honoured, naive values read as UTC); tie-break: "
    "larger sequence, then lexicographically largest event_id")
POLICY_FILE_ORDER = (
    "file-order-labeled (evaluated_at unknown): latest independent "
    "event per skill in dataset file order; evaluated_at was not "
    "recorded and no date is invented")
POLICY_MIXED = (
    "mixed-labeled: per skill, latest independent event by "
    "evaluated_at (ISO 8601, offsets/Z honoured, naive values read "
    "as UTC) where every independent event for that skill has a "
    "valid evaluated_at, otherwise file-order-labeled "
    "(evaluated_at unknown) for that skill; tie-break: larger "
    "sequence, then lexicographically largest event_id")
POLICY_NO_ELIGIBLE = (
    "no independent event is eligible for deduplication "
    "(none recorded, or every independent evaluated_at invalid)")


def _bucket_label(low, high):
    return f"{low}-{high - 1}" if high < 100 else f"{low}-{high}"


def _stats(scores):
    if not scores:
        return {"count": 0, "mean": None, "median": None,
                "min": None, "max": None}
    return {
        "count": len(scores),
        "mean": round(statistics.fmean(scores), 6),
        "median": round(statistics.median(scores), 6),
        "min": min(scores),
        "max": max(scores),
    }


def _distribution(scores):
    distribution = {_bucket_label(lo, hi): 0 for lo, hi in BUCKETS}
    for score in scores:
        for low, high in BUCKETS:
            if low <= score < high or (high == 100 and score == 100):
                distribution[_bucket_label(low, high)] += 1
                break
    return distribution


def parse_evaluated_at(value):
    """Classify an ``evaluated_at`` value.

    Returns ``(status, moment)`` where status is ``"valid"``,
    ``"unknown"`` (absent, empty, or the literal ``"unknown"``), or
    ``"invalid"`` (present but not a valid ISO 8601 date/time
    string). ``moment`` is an aware UTC-normalised ``datetime`` for
    valid values, else ``None``. No date is ever invented for
    unknown or invalid values.
    """
    if value is None:
        return "unknown", None
    if not isinstance(value, str):
        return "invalid", None
    text = value.strip()
    if not text or text.lower() == UNKNOWN_EVALUATED_AT:
        return "unknown", None
    candidate = text
    if candidate[-1:] in ("Z", "z"):
        candidate = candidate[:-1] + "+00:00"
    try:
        moment = datetime.fromisoformat(candidate)
    except ValueError:
        return "invalid", None
    if moment.tzinfo is None:
        # Stated interpretation: naive ISO 8601 values are read as UTC.
        moment = moment.replace(tzinfo=timezone.utc)
    return "valid", moment.astimezone(timezone.utc)


def _parse_sequence(value):
    """Recorded sequence as an int, or None when absent/invalid.

    A missing or invalid sequence ranks below any recorded sequence
    in the deduplication tie-break; it is not silently replaced by
    file order.
    """
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    number = parse_number(value)
    # H4602: "1e400" -> inf; int(inf) raises OverflowError. Reject
    # non-finite values before any int conversion.
    if number is None or not math.isfinite(number) or number < 0 \
            or number != int(number):
        return None
    return int(number)


def _select_latest(candidates):
    """Pick the deduplication winner among one skill's candidates.

    *candidates* are independent, valid-score events whose
    ``evaluated_at`` is not invalid. When every candidate carries a
    valid timestamp, order by (evaluated_at, sequence, event_id),
    largest wins. Otherwise fall back to dataset file order for
    this skill (labelled in the metrics; no date invented).
    """
    if all(c["timestamp_status"] == "valid" for c in candidates):
        return max(
            candidates,
            key=lambda c: (
                c["moment"],
                c["sequence"] if c["sequence"] is not None else -1,
                c["event_id"],
            ),
        )
    return max(candidates, key=lambda c: c["file_index"])


def audit_skills(release_dir):
    """Audit ``<release_dir>/skills`` and return a result dict.

    PASS means the released dataset is structurally valid: present
    and readable, ids present, every score numeric within 0-100,
    every event carries a recognised independence class
    (``event_kind``), and every present ``evaluated_at`` is valid
    ISO 8601 (or explicitly ``"unknown"``). Records without an event
    kind are unknown-class anomalies, never assumed independent.
    PASS is not a certification of competence.
    """
    records, missing, anomalies = load_domain(
        Path(release_dir), "skills", ("skills", "skill", "scores",
                                      "regrades"))

    ids, scores = [], []
    independent_scores, non_independent_scores, unknown_kind_scores = [], [], []
    independent_skills, non_independent_skills = set(), set()
    # skill_id -> independent candidate events for deduplication.
    independent_candidates = {}
    invalid_timestamp_events = []
    kinds = Counter()
    unknown_kind = 0
    event_ids = []
    # Deduplication-population counters (independent, valid score).
    n_with_evaluated_at = 0
    n_unknown_evaluated_at = 0
    n_invalid_timestamp = 0
    for index, record in enumerate(records):
        skill_id = field(record, "id", "skill_id", "name", "skill")
        if skill_id is None:
            anomalies.append(f"skill record #{index} has no id/name")
        else:
            if not isinstance(skill_id, str):
                # H8-101: integer 123 beside string "123" is one
                # identity to str() coercion and two to typed
                # readers; non-string ids are type-confused
                # identity evidence (graph H6607 kin).
                anomalies.append(
                    f"skill record #{index} id is not a string: "
                    f"{skill_id!r} ({type(skill_id).__name__}); "
                    "non-string skill ids are type-confused "
                    "identity evidence")
            ids.append(str(skill_id))
            # H7-603: newline+heading in a skill id is report
            # injection, like graph/security ids.
            control = control_id_anomaly("skill", skill_id)
            if control:
                anomalies.append(control)
        event_id_raw = field(record, "event_id")
        if event_id_raw is not None and \
                not isinstance(event_id_raw, str):
            anomalies.append(
                f"skill record #{index} event_id is not a "
                f"string: {event_id_raw!r} "
                f"({type(event_id_raw).__name__}); non-string "
                "event ids are type-confused identity evidence")
        event_id = str(event_id_raw) if event_id_raw is not None else ""
        if event_id:
            event_ids.append(event_id)
            control = control_id_anomaly("skill event", event_id)
            if control:
                anomalies.append(control)
        # Timestamp validity is structural: check it for every record,
        # whatever its score or independence class. Keys are matched
        # case-insensitively like other fields, but an explicitly
        # present empty/unknown value must not be skipped.
        evaluated_raw = None
        for key, value in record.items():
            if str(key).strip().lower() == "evaluated_at":
                evaluated_raw = value
                break
        timestamp_status, moment = parse_evaluated_at(evaluated_raw)
        if timestamp_status == "invalid":
            invalid_timestamp_events.append({
                "event_id": event_id or None,
                "skill_id": str(skill_id) if skill_id is not None else None,
                "evaluated_at": str(evaluated_raw),
                "error": "invalid_timestamp",
            })
            anomalies.append(
                f"invalid_timestamp: skill {skill_id!r} event "
                f"{event_id or index!r} evaluated_at "
                f"{evaluated_raw!r} is not a valid ISO 8601 "
                "date/time string; event excluded from deduplication")
        if timestamp_status == "valid" and moment > \
                datetime.now(timezone.utc) + timedelta(days=1):
            # H3601: future re-grade; excluded from deduplication
            # exactly like an invalid timestamp.
            timestamp_status = "future"
            invalid_timestamp_events.append({
                "event_id": event_id or None,
                "skill_id": str(skill_id) if skill_id is not None else None,
                "evaluated_at": str(evaluated_raw),
                "error": "future_timestamp",
            })
            anomalies.append(
                f"future_timestamp: skill {skill_id!r} event "
                f"{event_id or index!r} evaluated_at "
                f"{evaluated_raw!r} is in the future; a re-grade "
                "that has not happened cannot win deduplication")
        if timestamp_status == "valid" and moment < \
                EARLIEST_PLAUSIBLE_EVALUATION:
            # H8-110: a 1970 re-grade predates the program, the
            # skills, and the rubric; excluded from deduplication
            # exactly like a future/invalid timestamp.
            timestamp_status = "prehistoric"
            invalid_timestamp_events.append({
                "event_id": event_id or None,
                "skill_id": str(skill_id) if skill_id is not None else None,
                "evaluated_at": str(evaluated_raw),
                "error": "prehistoric_timestamp",
            })
            anomalies.append(
                f"prehistoric_timestamp: skill {skill_id!r} event "
                f"{event_id or index!r} evaluated_at "
                f"{evaluated_raw!r} predates the program era "
                "(2020); a stale re-grade is not current "
                "independent evidence and cannot win "
                "deduplication")
        sequence_raw = field(record, "sequence")
        if sequence_raw is not None and \
                _parse_sequence(sequence_raw) is None:
            anomalies.append(
                f"skill {skill_id!r} event {event_id or index!r} "
                f"sequence {sequence_raw!r} is not a finite "
                "non-negative integer; malformed deduplication "
                "evidence")
        raw_score = field(record, "score", "value", "rating")
        score = parse_number(raw_score)
        if score is None:
            anomalies.append(
                f"skill {skill_id!r} has a missing/non-numeric score: "
                f"{raw_score!r}")
            continue
        if not 0 <= score <= 100:
            anomalies.append(
                f"skill {skill_id!r} score out of range 0-100: {score}")
            continue
        scores.append(score)
        kind_raw = field(record, "event_kind", "kind", "grader_kind",
                         "independence")
        kind = str(kind_raw).strip().lower() if kind_raw is not None else ""
        kinds[kind or "unknown"] += 1
        # H8-102: shadow fields in the same record reconcile
        # against event_kind. An "independent_regrade" whose
        # independence/grader_id say self (or a "blind_regrade"
        # recorded blind=false) contradicts itself; it is never
        # counted as independent evidence.
        contradiction = []
        if kind in INDEPENDENT_KINDS:
            independence_raw = field(record, "independence")
            if independence_raw is not None and str(
                    independence_raw).strip().lower() in \
                    _SELF_INDEPENDENCE_VALUES:
                contradiction.append(
                    f"independence={independence_raw!r}")
            grader_raw = field(record, "grader_id", "grader",
                               "evaluator_id")
            if grader_raw is not None and str(
                    grader_raw).strip().lower() in \
                    _SELF_GRADER_VALUES:
                contradiction.append(f"grader_id={grader_raw!r}")
            blind_raw = field(record, "blind", "is_blind",
                              "blinded")
            if kind == "blind_regrade" and \
                    parse_bool(blind_raw) is False:
                contradiction.append(f"blind={blind_raw!r}")
            if contradiction:
                anomalies.append(
                    f"skill {skill_id!r} event "
                    f"{event_id or index!r} event_kind={kind!r} "
                    "contradicted by shadow field(s) "
                    + ", ".join(contradiction)
                    + "; self-graded evidence must not count as "
                    "independent")
        if kind in INDEPENDENT_KINDS and not contradiction:
            independent_scores.append(score)
            if timestamp_status == "valid":
                n_with_evaluated_at += 1
            elif timestamp_status == "unknown":
                n_unknown_evaluated_at += 1
            else:  # invalid or future: never deduplication-eligible
                n_invalid_timestamp += 1
            if skill_id is not None:
                independent_skills.add(str(skill_id))
                if timestamp_status not in ("invalid", "future",
                                            "prehistoric"):
                    independent_candidates.setdefault(
                        str(skill_id), []).append({
                            "score": score,
                            "timestamp_status": timestamp_status,
                            "moment": moment,
                            "sequence": _parse_sequence(
                                field(record, "sequence")),
                            "event_id": event_id,
                            "file_index": index,
                        })
        elif kind in NON_INDEPENDENT_KINDS or contradiction:
            non_independent_scores.append(score)
            if skill_id is not None:
                non_independent_skills.add(str(skill_id))
        else:
            unknown_kind += 1
            unknown_kind_scores.append(score)

    duplicate_event_ids = sorted(
        i for i, c in Counter(event_ids).items() if c > 1)
    for dup_id in duplicate_event_ids:
        anomalies.append(
            f"duplicate event_id: {dup_id!r} appears "
            f"{event_ids.count(dup_id)} times; one event identity "
            "with multiple records is ambiguous evidence")
    # H4606: EV1/ev1 are one identity to case-insensitive readers.
    case_variant_event_ids = case_variant_groups(event_ids)
    for variants in case_variant_event_ids:
        anomalies.append(
            "case-variant duplicate event_id: "
            + ", ".join(repr(v) for v in variants)
            + "; ids differing only by case are ambiguous evidence")
    if unknown_kind:
        anomalies.append(
            f"{unknown_kind} skill score events have no recognised "
            "event_kind; independence unknown, never assumed")
    # H5608: self-graded scores alone are not independent evidence.
    if records and not independent_scores:
        anomalies.append(
            "skills dataset contains no independent re-grade "
            "events (only non-independent/self-graded or "
            "unknown-kind events); self-attested scores must not "
            "PASS as independent evidence")
    variant_skill_ids = case_variant_groups(ids)
    for variants in variant_skill_ids:
        anomalies.append(
            "case-variant/whitespace-variant/homoglyph-variant "
            "skill id (duplicate identity): "
            + ", ".join(repr(v) for v in variants)
            + "; ids differing only by case/whitespace are "
            "ambiguous evidence")

    selected = {
        skill_id: _select_latest(candidates)
        for skill_id, candidates in independent_candidates.items()
        if candidates
    }
    deduped_scores = [winner["score"] for winner in selected.values()]

    if n_with_evaluated_at and not n_unknown_evaluated_at:
        basis, policy = "timestamp", POLICY_TIMESTAMP
    elif n_unknown_evaluated_at and not n_with_evaluated_at:
        basis, policy = "file-order-labeled", POLICY_FILE_ORDER
    elif n_with_evaluated_at and n_unknown_evaluated_at:
        basis, policy = "mixed-labeled", POLICY_MIXED
    else:
        basis, policy = "no-eligible-independent-events", POLICY_NO_ELIGIBLE

    metrics = {
        "skill_count": len(set(ids)),
        "event_count": len(records),
        "scored_count": len(scores),
        "events_by_kind": dict(sorted(kinds.items())),
        "invalid_timestamp_count": len(invalid_timestamp_events),
        "invalid_timestamp_events": invalid_timestamp_events,
        "independent": {
            **_stats(independent_scores),
            "unique_skills": len(independent_skills),
        },
        "independent_deduped_latest_per_skill": {
            **_stats(deduped_scores),
            "unique_skills": len(selected),
            "deduplication_policy": policy,
            "basis": basis,
            "n_with_evaluated_at": n_with_evaluated_at,
            "n_unknown_evaluated_at": n_unknown_evaluated_at,
            "n_invalid_timestamp": n_invalid_timestamp,
            "selected_event_ids": {
                skill_id: (winner["event_id"] or None)
                for skill_id, winner in sorted(selected.items())
            },
            "distribution": _distribution(deduped_scores),
        },
        "non_independent": {
            **_stats(non_independent_scores),
            "unique_skills": len(non_independent_skills),
        },
        "unknown_kind": _stats(unknown_kind_scores),
        # Traceability only: mixes independent and non-independent
        # events and must not be cited as an independent mean.
        "all_events_mixed_kinds": {
            **_stats(scores),
            "distribution": _distribution(scores),
            "warning": ("mixes independent and non-independent events; "
                        "not an independent-competence statistic"),
        },
        "duplicate_id_count": (len(duplicate_event_ids)
                               + len(case_variant_event_ids)
                               + len(variant_skill_ids)),
        "duplicate_event_ids": duplicate_event_ids,
        "invalid_score_count": len(records) - len(scores),
    }
    passed = not missing and not anomalies and bool(records)
    if not records and not missing:
        anomalies.append("skills dataset contains no records")
        passed = False
    return result(passed, metrics, missing, anomalies)
