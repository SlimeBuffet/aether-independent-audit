"""Security evidence audit: finding counts by severity and status,
plus scan-coverage evidence, recomputed from the released records.

Release 2026-12-06-r4 (external evaluation): the scan manifest must
belong to the release being audited. ``manifest.release`` must equal
the release directory name and ``manifest.commit_shas`` must record a
40-hex commit SHA per scanned repository; a stale manifest carried
over from an earlier release is STALE/FAIL, never PASS.

Release 2026-12-06-r2 (external evaluation): a security PASS must
state its scan scope. ``security/scan_manifest.json`` is required
evidence: files scanned vs files in scope, exclusions with reasons.
Missing manifest or incomplete coverage is an unresolved anomaly,
never silently treated as a clean full scan.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path

try:
    from ._common import field, load_domain, parse_count, rate, result
except ImportError:  # pragma: no cover
    from _common import field, load_domain, parse_count, rate, result

SEVERITIES = {"critical", "high", "medium", "low", "info", "informational"}
OPEN = {"open", "unresolved", "pending", "in_progress", "in-progress",
        "accepted", "acknowledged"}
CLOSED = {"closed", "resolved", "fixed", "mitigated", "false_positive",
          "false-positive", "wontfix", "won't fix", "duplicate"}


def _scan_coverage(release_dir, anomalies):
    """Read security/scan_manifest.json; return coverage metrics."""
    path = Path(release_dir) / "security" / "scan_manifest.json"
    if not path.is_file():
        anomalies.append(
            "security scan manifest missing: scan scope/coverage "
            "unknown, PASS would be unscoped")
        return {"manifest_present": False, "files_scanned": None,
                "files_in_scope": None, "coverage_rate": None,
                "exclusions": []}
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        anomalies.append(f"security scan manifest unreadable: {exc}")
        return {"manifest_present": True, "files_scanned": None,
                "files_in_scope": None, "coverage_rate": None,
                "exclusions": []}
    expected_release = Path(release_dir).name
    manifest_release = manifest.get("release")
    if manifest_release != expected_release:
        anomalies.append(
            f"STALE security scan manifest: manifest.release="
            f"{manifest_release!r} != audited release "
            f"{expected_release!r}; scan evidence from another "
            "release is not evidence for this release")
    commit_shas = manifest.get("commit_shas")
    if not isinstance(commit_shas, dict) or not commit_shas:
        anomalies.append(
            "security scan manifest lacks commit_shas: scanned "
            "snapshot is not pinned to a commit")
        commit_shas = {}
    else:
        for repo, sha in sorted(commit_shas.items()):
            if not (isinstance(sha, str)
                    and re.fullmatch(r"[0-9a-f]{40}", sha)):
                anomalies.append(
                    f"security scan manifest commit_shas[{repo!r}] "
                    f"is not a 40-hex commit SHA: {sha!r}")
    scanned = parse_count(manifest.get("files_scanned",
                                       manifest.get(
                                           "files_scanned_by_builtin_scanner")))
    in_scope = parse_count(manifest.get("files_in_scope",
                                        manifest.get(
                                            "package_files_in_manifest")))
    exclusions = manifest.get("exclusions", [])
    if scanned is None or in_scope is None:
        anomalies.append(
            "security scan manifest lacks files_scanned/files_in_scope; "
            "coverage unknown")
    elif scanned != in_scope:
        anomalies.append(
            f"security scan coverage mismatch: {scanned}/{in_scope} "
            "files scanned; unscanned or double-counted files are "
            "not evidence of cleanliness")
    return {
        "manifest_present": True,
        "scope": manifest.get("scope"),
        "files_scanned": scanned,
        "files_in_scope": in_scope,
        "coverage_rate": rate(scanned, in_scope)
        if scanned is not None and in_scope else None,
        "exclusions": exclusions,
        "manifest_release": manifest_release,
        "expected_release": expected_release,
        "stale": manifest_release != expected_release,
        "commit_shas": commit_shas,
        "scanned_at": manifest.get("scanned_at"),
    }


def audit_security(release_dir):
    """Audit ``<release_dir>/security`` and return a result dict.

    PASS means: the findings dataset is present and readable (an
    explicit empty dataset is valid evidence of no findings), ids are
    unique, severity/status values are recognised, no finding is
    open, and the scan manifest shows complete coverage of its stated
    scope. Zero findings within a partial scan is not a PASS.
    """
    release_dir = Path(release_dir)
    records, missing, anomalies = load_domain(
        release_dir, "security", ("findings", "finding", "security"))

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

    coverage = _scan_coverage(release_dir, anomalies)
    metrics = {
        "findings_count": len(records),
        "by_severity": dict(sorted(by_severity.items())),
        "by_status": dict(sorted(by_status.items())),
        "open_count": open_count,
        "open_critical_high_count": open_critical_high,
        "duplicate_id_count": len(duplicate_ids),
        "scan_coverage": coverage,
    }
    passed = not missing and not anomalies
    return result(passed, metrics, missing, anomalies)
