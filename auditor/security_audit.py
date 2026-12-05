"""Security evidence audit: finding counts by severity and status,
recomputed from the released findings records."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

try:
    from ._common import field, load_domain, result
except ImportError:  # pragma: no cover
    from _common import field, load_domain, result

SEVERITIES = {"critical", "high", "medium", "low", "info", "informational"}
OPEN = {"open", "unresolved", "pending", "in_progress", "in-progress",
        "accepted", "acknowledged"}
CLOSED = {"closed", "resolved", "fixed", "mitigated", "false_positive",
          "false-positive", "wontfix", "won't fix", "duplicate"}


def audit_security(release_dir):
    """Audit ``<release_dir>/security`` and return a result dict.

    PASS means: the findings dataset is present and readable (an
    explicit empty dataset is valid evidence of no findings), ids are
    unique, severity/status values are recognised, and no critical or
    high finding is still open. Other open findings are reported as
    unresolved anomalies.
    """
    records, missing, anomalies = load_domain(
        Path(release_dir), "security", ("findings", "finding", "security"))

    ids = []
    by_severity, by_status = Counter(), Counter()
    open_count = open_critical_high = 0
    for index, record in enumerate(records):
        finding_id = field(record, "id", "finding_id", "name", "title")
        if finding_id is None:
            anomalies.append(f"security finding #{index} has no id/title")
            finding_id = f"#{index}"
        else:
            ids.append(str(finding_id))

        severity_raw = field(record, "severity", "level", default="")
        severity = str(severity_raw).strip().lower()
        if severity not in SEVERITIES:
            anomalies.append(
                f"finding {finding_id} has unrecognised severity: "
                f"{severity_raw!r}")
            severity = "unknown"
        by_severity[severity] += 1

        status_raw = field(record, "status", "state", default="")
        status = str(status_raw).strip().lower()
        if status in OPEN:
            by_status["open"] += 1
            open_count += 1
            if severity in ("critical", "high"):
                open_critical_high += 1
            anomalies.append(
                f"finding {finding_id} is open (severity: {severity})")
        elif status in CLOSED:
            by_status["closed"] += 1
        else:
            by_status["unknown"] += 1
            anomalies.append(
                f"finding {finding_id} has unrecognised status: "
                f"{status_raw!r}")

    duplicate_ids = sorted(i for i, c in Counter(ids).items() if c > 1)
    for finding_id in duplicate_ids:
        anomalies.append(f"duplicate security finding id: {finding_id}")

    metrics = {
        "findings_count": len(records),
        "by_severity": dict(sorted(by_severity.items())),
        "by_status": dict(sorted(by_status.items())),
        "open_count": open_count,
        "open_critical_high_count": open_critical_high,
        "duplicate_id_count": len(duplicate_ids),
    }
    passed = not missing and not anomalies
    return result(passed, metrics, missing, anomalies)
