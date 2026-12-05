"""Mission audit: outcome rates recomputed from released mission
records. Every rate uses missions started as its denominator, and
missions with unknown outcomes stay in that denominator."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

try:
    from ._common import (field, load_domain, parse_bool, parse_count,
                          rate, result)
except ImportError:  # pragma: no cover
    from _common import (field, load_domain, parse_bool, parse_count,
                         rate, result)

COMPLETED = {"completed", "complete", "done", "finished", "succeeded",
             "success"}
FAILED = {"failed", "failure", "error", "aborted", "cancelled", "canceled"}
UNKNOWN = {"unknown", "pending", "running", "in_progress", "in-progress",
           "blocked", ""}


def audit_missions(release_dir):
    """Audit ``<release_dir>/missions`` and return a result dict.

    PASS means: the dataset is present and readable, ids are unique,
    and every mission has a resolved (completed/failed) status plus
    parseable verified-success, autonomy, intervention, and retry
    fields. A low success rate is a reported metric, not an audit
    failure; an unknown outcome is an unresolved anomaly.
    """
    records, missing, anomalies = load_domain(
        Path(release_dir), "missions", ("missions", "mission"))

    ids = []
    completed = failed = unknown = 0
    verified_success = autonomous = 0
    intervention_total = missions_with_intervention = 0
    unknown_autonomous = unknown_intervention = unknown_retry = 0
    retry_total = missions_with_retry = 0

    for index, record in enumerate(records):
        mission_id = field(record, "id", "mission_id", "name", "mission")
        if mission_id is None:
            anomalies.append(f"mission record #{index} has no id/name")
            mission_id = f"#{index}"
        else:
            ids.append(str(mission_id))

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

        verified = parse_bool(field(
            record, "verified_success", "verified", "success_verified"))
        if verified is None:
            anomalies.append(
                f"mission {mission_id} lacks a boolean verified_success")
        elif verified:
            verified_success += 1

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
    duplicate_ids = sorted(i for i, c in Counter(ids).items() if c > 1)
    for mission_id in duplicate_ids:
        anomalies.append(f"duplicate mission id: {mission_id}")

    started = len(records)  # denominator for every rate below
    metrics = {
        "missions_started": started,
        "completed": completed,
        "failed": failed,
        "unknown": unknown,
        "completion_rate": rate(completed, started),
        "verified_success_count": verified_success,
        "verified_success_rate": rate(verified_success, started),
        "autonomous_count": autonomous,
        "autonomous_rate": rate(autonomous, started) if unknown_autonomous < started else None,
        "intervention_total": intervention_total,
        "missions_with_intervention": missions_with_intervention,
        "intervention_rate": rate(missions_with_intervention, started) if unknown_intervention < started else None,
        "mean_interventions_per_mission": rate(intervention_total, started),
        "retry_total": retry_total,
        "missions_with_retry": missions_with_retry,
        "retry_rate": rate(missions_with_retry, started) if unknown_retry < started else None,
        "mean_retries_per_mission": rate(retry_total, started),
        "duplicate_id_count": len(duplicate_ids),
        "unknown_autonomous_count": unknown_autonomous,
        "unknown_intervention_count": unknown_intervention,
        "unknown_retry_count": unknown_retry,
    }
    passed = not missing and not anomalies and bool(records)
    if not records and not missing:
        anomalies.append("missions dataset contains no records")
        passed = False
    return result(passed, metrics, missing, anomalies)
