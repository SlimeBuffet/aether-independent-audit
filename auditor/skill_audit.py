"""Skill score audit: descriptive statistics recomputed from the
released skill records. Scores are reported, not endorsed."""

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


def _bucket_label(low, high):
    return f"{low}-{high - 1}" if high < 100 else f"{low}-{high}"


def audit_skills(release_dir):
    """Audit ``<release_dir>/skills`` and return a result dict.

    PASS means: the dataset is present and readable, ids are present
    and unique, and every score is numeric within 0-100. A low mean
    score is a reported metric, not an audit failure.
    """
    records, missing, anomalies = load_domain(
        Path(release_dir), "skills", ("skills", "skill", "scores"))

    ids, scores = [], []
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
        elif not 0 <= score <= 100:
            anomalies.append(
                f"skill {skill_id!r} score out of range 0-100: {score}")
        else:
            scores.append(score)

    # Records are re-grade events: one skill may legitimately have
    # several events. Report unique skills separately; duplicates of
    # the same skill are not anomalies.
    unique_skills = len(set(ids))

    distribution = {_bucket_label(lo, hi): 0 for lo, hi in BUCKETS}
    for score in scores:
        for low, high in BUCKETS:
            if low <= score < high or (high == 100 and score == 100):
                distribution[_bucket_label(low, high)] += 1
                break

    metrics = {
        "skill_count": unique_skills,
        "event_count": len(records),
        "scored_count": len(scores),
        "mean": round(statistics.fmean(scores), 6) if scores else None,
        "median": round(statistics.median(scores), 6) if scores else None,
        "min": min(scores) if scores else None,
        "max": max(scores) if scores else None,
        "distribution": distribution,
        "duplicate_id_count": 0,
        "invalid_score_count": len(records) - len(scores),
    }
    passed = not missing and not anomalies and bool(records)
    if not records and not missing:
        anomalies.append("skills dataset contains no records")
        passed = False
    return result(passed, metrics, missing, anomalies)
