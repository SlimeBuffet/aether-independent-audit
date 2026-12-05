"""Skill score audit: descriptive statistics recomputed from the
released skill records. Scores are reported, not endorsed.

Release 2026-12-06-r2 (external evaluation): independent and
non-independent re-grade events are never combined into one mean.
Statistics are reported separately for independent events, for the
latest independent event per skill (explicit deduplication), and for
non-independent events. A mixed all-events figure is kept only under
an explicitly mixed label for traceability.
"""

from __future__ import annotations

import statistics
from collections import Counter
from pathlib import Path

try:
    from ._common import field, load_domain, parse_number, result
except ImportError:  # pragma: no cover
    from _common import field, load_domain, parse_number, result

# Fixed reporting buckets over the 0-100 score scale.
BUCKETS = ((0, 50), (50, 70), (70, 80), (80, 90), (90, 100))

INDEPENDENT_KINDS = {"independent_regrade", "independent_regrade_sample",
                     "independent", "blind_regrade"}
NON_INDEPENDENT_KINDS = {"team_internal_regrade", "self_adversarial_regrade",
                         "provisional_self_regrade", "team_internal",
                         "self_regrade", "provisional"}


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


def audit_skills(release_dir):
    """Audit ``<release_dir>/skills`` and return a result dict.

    PASS means: the dataset is present and readable, ids are present,
    every score is numeric within 0-100, and every event carries a
    recognised independence class (``event_kind``). Records without an
    event kind are reported as unknown-class anomalies, never assumed
    independent. A low mean score is a reported metric, not an audit
    failure.
    """
    records, missing, anomalies = load_domain(
        Path(release_dir), "skills", ("skills", "skill", "scores",
                                      "regrades"))

    ids, scores = [], []
    independent_scores, non_independent_scores, unknown_kind_scores = [], [], []
    independent_skills, non_independent_skills = set(), set()
    latest_independent = {}  # skill_id -> score, last in file order
    kinds = Counter()
    unknown_kind = 0
    for index, record in enumerate(records):
        skill_id = field(record, "id", "skill_id", "name", "skill")
        if skill_id is None:
            anomalies.append(f"skill record #{index} has no id/name")
        else:
            ids.append(str(skill_id))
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
        if kind in INDEPENDENT_KINDS:
            independent_scores.append(score)
            if skill_id is not None:
                independent_skills.add(str(skill_id))
                # Deduplication policy: latest independent event per
                # skill, in dataset file order (stated, not hidden).
                latest_independent[str(skill_id)] = score
        elif kind in NON_INDEPENDENT_KINDS:
            non_independent_scores.append(score)
            if skill_id is not None:
                non_independent_skills.add(str(skill_id))
        else:
            unknown_kind += 1
            unknown_kind_scores.append(score)

    if unknown_kind:
        anomalies.append(
            f"{unknown_kind} skill score events have no recognised "
            "event_kind; independence unknown, never assumed")

    deduped_scores = list(latest_independent.values())
    metrics = {
        "skill_count": len(set(ids)),
        "event_count": len(records),
        "scored_count": len(scores),
        "events_by_kind": dict(sorted(kinds.items())),
        "independent": {
            **_stats(independent_scores),
            "unique_skills": len(independent_skills),
        },
        "independent_deduped_latest_per_skill": {
            **_stats(deduped_scores),
            "unique_skills": len(latest_independent),
            "deduplication_policy": (
                "latest independent event per skill in dataset file order"),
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
        "duplicate_id_count": 0,
        "invalid_score_count": len(records) - len(scores),
    }
    passed = not missing and not anomalies and bool(records)
    if not records and not missing:
        anomalies.append("skills dataset contains no records")
        passed = False
    return result(passed, metrics, missing, anomalies)
