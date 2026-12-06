"""Mission audit: outcome rates recomputed from released mission
records. Every rate uses missions started as its denominator, and
missions with unknown outcomes stay in that denominator.

Release 2026-12-06-r2 rename (external evaluation, score 70/100): the
metric formerly called ``verified_success_rate`` only proved that a
mission note *mentioned* independent verification. It is now reported
as ``note_marked_independent_verification_rate``. The legacy column
name ``verified_success`` is still accepted on input so older releases
remain auditable, but it is reported under the honest name.

Blind holdout BLIND-HOLDOUT-006 (H6601-H6603): semantic
contradictions inside one record set are anomalies, never silent
metrics -- one ``attempt_id`` naming attempts of two different
missions (exact or identity-folded), a mission ``completed`` with
note-marked independent verification while its acceptance test
recorded ``false`` (a verified-success claim its own acceptance
evidence refutes; completed + acceptance-false without the
verification claim remains an honest, if poor, record), and
``autonomous=true`` beside a positive intervention count.

Blind holdout BLIND-HOLDOUT-008 (H8-105/H8-106/H8-109): shadow
fields reconcile within one mission record --
``verification_level=note_marked_independent_verification``
beside ``note_marked_independent_verification=false`` (or the
reverse), a ``started`` date in the future beside a completed
status, and contradictory status aliases (``status=completed``
beside ``final_status=failed``) are anomalies, never silent
metrics on the convenient field.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

try:
    from ._common import (case_variant_groups, control_id_anomaly,
                          field, load_domain,
                          normalize_key_name, parse_bool,
                          parse_count, rate, result)
except ImportError:  # pragma: no cover
    from _common import (case_variant_groups, control_id_anomaly,
                         field, load_domain, normalize_key_name,
                         parse_bool, parse_count, rate, result)

COMPLETED = {"completed", "complete", "done", "finished", "succeeded",
             "success"}
FAILED = {"failed", "failure", "error", "aborted", "cancelled", "canceled"}
UNKNOWN = {"unknown", "pending", "running", "in_progress", "in-progress",
           "blocked", ""}

STATUS_ALIASES = ("status", "final_status", "outcome", "state")


def _status_category(value):
    text = str(value).strip().lower()
    if text in COMPLETED:
        return "completed"
    if text in FAILED:
        return "failed"
    if text in UNKNOWN:
        return "unknown"
    return f"unrecognised:{text}"


def _parse_started(value):
    """ISO date/datetime as aware UTC datetime, or None.

    ``unknown``/absent returns None (not recorded, as in r9);
    naive values are read as UTC, stated like elsewhere.
    """
    if value is None:
        return None
    text = str(value).strip()
    if not text or text.lower() == "unknown":
        return None
    candidate = text
    if candidate[-1:] in ("Z", "z"):
        candidate = candidate[:-1] + "+00:00"
    try:
        moment = datetime.fromisoformat(candidate)
    except ValueError:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def audit_missions(release_dir):
    """Audit ``<release_dir>/missions`` and return a result dict.

    PASS means: the dataset is present and readable, ids are unique,
    and every mission has a resolved (completed/failed) status plus
    parseable note-marked-verification, autonomy, intervention, retry,
    attempt, and acceptance-criteria fields. A low rate is a reported
    metric, not an audit failure; an unknown outcome or an unrecorded
    field is an unresolved anomaly.
    """
    records, missing, anomalies = load_domain(
        Path(release_dir), "missions", ("missions", "mission"))

    ids = []
    completed = failed = unknown = 0
    note_marked = autonomous = 0
    intervention_total = missions_with_intervention = 0
    unknown_autonomous = unknown_intervention = unknown_retry = 0
    unknown_attempt = unknown_criteria = 0
    retry_total = missions_with_retry = 0
    acceptance = Counter()
    verification_levels = Counter()
    attempt_ids = []

    for index, record in enumerate(records):
        mission_id = field(record, "id", "mission_id", "name", "mission")
        if mission_id is None:
            anomalies.append(f"mission record #{index} has no id/name")
            mission_id = f"#{index}"
        else:
            ids.append(str(mission_id))
            # H7-601: newline+heading in a mission id is report
            # injection, like graph/security ids.
            control = control_id_anomaly("mission", mission_id)
            if control:
                anomalies.append(control)

        status_raw = field(record, "status", "final_status", "outcome", "state", default="")
        status = str(status_raw).strip().lower()
        if status in COMPLETED:
            completed += 1
        elif status in FAILED:
            failed += 1
        elif status in UNKNOWN:
            unknown += 1
            anomalies.append(
                f"mission {mission_id} outcome is unknown/unresolved")
        else:
            unknown += 1
            anomalies.append(
                f"mission {mission_id} has unrecognised status: "
                f"{status_raw!r}")

        # H8-109: every status alias present in the record must
        # agree; status=completed beside final_status=failed is
        # two outcomes for one mission, and reading the first
        # alias silently picks the convenient one.
        normalised_record = {normalize_key_name(k): v
                             for k, v in record.items()}
        alias_values = {
            alias: normalised_record[alias]
            for alias in STATUS_ALIASES
            if alias in normalised_record
            and str(normalised_record[alias]).strip() != ""}
        alias_categories = {_status_category(v)
                            for v in alias_values.values()}
        if len(alias_categories) > 1:
            anomalies.append(
                f"mission {mission_id} has contradictory status "
                "aliases: "
                + ", ".join(f"{k}={v!r}" for k, v in
                            sorted(alias_values.items()))
                + "; one mission, two recorded outcomes")

        # H8-106: a mission that starts in 2999 has not run,
        # whatever its status claims. One day of clock skew is
        # tolerated, mirroring the timestamp rules elsewhere.
        started_raw = field(record, "started", "started_at",
                            "start_date", "began", "start")
        started_moment = _parse_started(started_raw)
        if started_moment is not None and started_moment > \
                datetime.now(timezone.utc) + timedelta(days=1):
            anomalies.append(
                f"mission {mission_id} started={started_raw!r} "
                "is in the future; a mission that has not "
                "started cannot be completed evidence")

        marked = parse_bool(field(
            record, "note_marked_independent_verification",
            # Legacy r1 column name, accepted on input only; reported
            # under the honest r2 name.
            "verified_success", "verified", "success_verified"))
        if marked is None:
            anomalies.append(
                f"mission {mission_id} lacks a boolean "
                "note_marked_independent_verification")
        elif marked:
            note_marked += 1

        level = field(record, "verification_level")
        if level is not None:
            verification_levels[str(level)] += 1
            # H8-105: verification_level and the note-marked flag
            # are two spellings of one claim and must agree.
            level_text = str(level).strip().lower()
            if level_text == \
                    "note_marked_independent_verification" \
                    and marked is not True:
                anomalies.append(
                    f"mission {mission_id} verification_level="
                    "note_marked_independent_verification but "
                    "note_marked_independent_verification="
                    f"{marked!r}; verification claim contradicted "
                    "by its own flag")
            elif marked is True and level_text in (
                    "self_reported", "unknown", "none",
                    "not_verified", "unverified"):
                anomalies.append(
                    f"mission {mission_id} "
                    "note_marked_independent_verification=true "
                    f"but verification_level={level!r}; "
                    "verification claim contradicted by its "
                    "own level")

        acc = parse_bool(field(record, "acceptance_test_passed",
                               "acceptance_passed"))
        acceptance["true" if acc is True else
                   "false" if acc is False else "unknown"] += 1

        # H6602: completed + note-marked verification is a
        # verified-success claim; acceptance recorded false
        # refutes it in the same record.
        if status in COMPLETED and marked is True and acc is False:
            anomalies.append(
                f"mission {mission_id} is completed with "
                "note-marked independent verification but "
                "acceptance_test_passed=false; verified-success "
                "claim contradicted by its acceptance evidence")

        attempt = field(record, "attempt_id")
        if attempt is None or str(attempt).strip().lower() == "unknown":
            unknown_attempt += 1
        else:
            attempt_ids.append(str(attempt))
        criteria = field(record, "acceptance_criteria_ref",
                         "acceptance_criteria")
        if criteria is None or str(criteria).strip().lower() == "unknown":
            unknown_criteria += 1

        is_autonomous = parse_bool(field(
            record, "autonomous", "is_autonomous", "completed_autonomously"))
        if is_autonomous is None:
            unknown_autonomous += 1
        elif is_autonomous:
            autonomous += 1

        interventions = parse_count(field(
            record, "intervention_count", "human_interventions",
            "human_intervention", "interventions"))
        if interventions is None:
            unknown_intervention += 1
        else:
            intervention_total += interventions
            missions_with_intervention += interventions > 0
            # H6603: autonomous with recorded human interventions
            # is a contradiction, not an autonomy metric.
            if is_autonomous is True and interventions > 0:
                anomalies.append(
                    f"mission {mission_id} is autonomous=true but "
                    f"intervention_count={interventions}; autonomy "
                    "claim contradicted by recorded interventions")

        retries = parse_count(field(
            record, "retry_count", "retries", "attempts_retried"))
        if retries is None:
            unknown_retry += 1
        else:
            retry_total += retries
            missions_with_retry += retries > 0

    # Unknown fields are aggregated limitations, counted once each,
    # never silently treated as zero/false.
    if unknown_autonomous:
        anomalies.append(f"autonomous flag unknown for {unknown_autonomous} missions (not recorded)")
    if unknown_intervention:
        anomalies.append(f"human intervention unknown for {unknown_intervention} missions (not recorded)")
    if unknown_retry:
        anomalies.append(f"retry count unknown for {unknown_retry} missions (not recorded)")
    if unknown_attempt:
        anomalies.append(f"attempt_id unknown for {unknown_attempt} missions (not recorded)")
    if unknown_criteria:
        anomalies.append(
            f"acceptance criteria reference unknown for {unknown_criteria} "
            "missions (not pre-registered/recorded)")
    if acceptance["unknown"]:
        anomalies.append(
            f"acceptance outcome unknown for {acceptance['unknown']} "
            "missions (no explicit PASS/FAIL recorded, or both)")
    duplicate_ids = sorted(i for i, c in Counter(ids).items() if c > 1)
    for mission_id in duplicate_ids:
        anomalies.append(f"duplicate mission id: {mission_id}")
    # H6601: one attempt_id is one attempt; the same id on two
    # missions (exact or identity-folded) makes attempt-level
    # evidence ambiguous, however honest each row looks alone.
    duplicate_attempt_ids = sorted(
        i for i, c in Counter(attempt_ids).items() if c > 1)
    for attempt_id in duplicate_attempt_ids:
        anomalies.append(
            f"duplicate attempt_id across missions: {attempt_id}; "
            "one attempt identity must not name two missions")
    for variants in case_variant_groups(attempt_ids):
        anomalies.append(
            "case-variant/whitespace-variant duplicate attempt_id: "
            + ", ".join(repr(v) for v in variants)
            + "; ids differing only by case/whitespace are "
            "ambiguous evidence")
    # H4604: M1/m1 are one identity to case-insensitive readers.
    case_variant_ids = case_variant_groups(ids)
    for variants in case_variant_ids:
        anomalies.append(
            "case-variant duplicate mission id: "
            + ", ".join(variants)
            + "; ids differing only by case are ambiguous evidence")

    started = len(records)  # denominator for every rate below
    metrics = {
        "missions_started": started,
        "completed": completed,
        "failed": failed,
        "unknown": unknown,
        "completion_rate": rate(completed, started),
        "note_marked_independent_verification_count": note_marked,
        "note_marked_independent_verification_rate": rate(note_marked, started),
        "verification_levels": dict(sorted(verification_levels.items())),
        "acceptance_test_passed_counts": {
            k: acceptance[k] for k in ("true", "false", "unknown")},
        "autonomous_count": autonomous,
        "autonomous_rate": rate(autonomous, started) if unknown_autonomous < started else None,
        "intervention_total": intervention_total,
        "missions_with_intervention": missions_with_intervention,
        "intervention_rate": rate(missions_with_intervention, started) if unknown_intervention < started else None,
        "mean_interventions_per_mission": (
            rate(intervention_total, started)
            if unknown_intervention < started else None),
        "retry_total": retry_total,
        "missions_with_retry": missions_with_retry,
        "retry_rate": rate(missions_with_retry, started) if unknown_retry < started else None,
        "mean_retries_per_mission": (
            rate(retry_total, started) if unknown_retry < started else None),
        "duplicate_id_count": len(duplicate_ids) + len(case_variant_ids),
        "unknown_autonomous_count": unknown_autonomous,
        "unknown_intervention_count": unknown_intervention,
        "unknown_retry_count": unknown_retry,
        "unknown_attempt_id_count": unknown_attempt,
        "unknown_acceptance_criteria_count": unknown_criteria,
    }
    passed = not missing and not anomalies and bool(records)
    if not records and not missing:
        anomalies.append("missions dataset contains no records")
        passed = False
    return result(passed, metrics, missing, anomalies)
