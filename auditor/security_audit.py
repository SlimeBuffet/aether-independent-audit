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

Blind holdout BLIND-HOLDOUT-001 (H202/H205): manifest numbers alone
are self-attested. A PASS requires at least one piece of supporting
evidence that is cross-checked against the disk or against the
totals: a non-empty file list, ``files_scanned_by_repo`` summing to
``files_scanned``, or ``dataset_file_count`` matching the recomputed
release-tree file count. Exclusions are only valid in the released
format -- a list of ``{"path": ..., "reason": ...}`` entries naming
material outside the scan scope (version-control internals, caches,
post-scan outputs); ``files_in_scope`` is defined after those
exclusions, so ``files_scanned == files_in_scope`` alongside such
exclusions is consistent. An exclusion that admits an in-scope file
was not scanned (``in_scope: true``, a positive
``unscanned_in_scope`` count, or wording to that effect) contradicts
complete-coverage numbers and FAILs; malformed exclusion entries
(not a list of path/reason objects) FAIL as unverifiable claims.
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

# H202: an exclusion admitting an in-scope file went unscanned.
_IN_SCOPE_RE = re.compile(r"in[-\s]?scope|dalam\s+scope", re.IGNORECASE)
_UNSCANNED_RE = re.compile(
    r"not\s+(?:scanned|covered|included)|unscanned|skipped|"
    r"tidak\s+(?:di)?pindai|belum\s+(?:di)?pindai|dilewati|"
    r"tidak\s+tercakup|belum\s+tercakup", re.IGNORECASE)


def _exclusion_admits_in_scope_unscanned(entry):
    """True when an exclusion entry admits in-scope material unscanned."""
    if entry.get("in_scope") is True:
        return True
    declared = parse_count(entry.get("unscanned_in_scope"))
    if declared:
        return True
    text = f"{entry.get('path', '')} {entry.get('reason', '')}"
    return bool(_IN_SCOPE_RE.search(text) and _UNSCANNED_RE.search(text))


def _check_exclusions(exclusions, scanned, in_scope, anomalies):
    """Validate exclusion format/consistency; return admission count."""
    if exclusions is None:
        exclusions = []
    if not isinstance(exclusions, list):
        anomalies.append(
            "security scan manifest exclusions is not a list of "
            f"path/reason entries: {exclusions!r}")
        return 0
    admissions = 0
    for index, entry in enumerate(exclusions):
        if not isinstance(entry, dict) or not str(
                entry.get("path", "")).strip() or not str(
                entry.get("reason", "")).strip():
            anomalies.append(
                f"security scan manifest exclusions[{index}] is not a "
                f"path/reason entry: {entry!r}; unverifiable exclusion")
            continue
        for count_key in ("count", "file_count", "files"):
            if count_key in entry and parse_count(entry[count_key]) is None:
                anomalies.append(
                    f"security scan manifest exclusions[{index}] "
                    f"{count_key} is not a valid count: "
                    f"{entry[count_key]!r}")
        if _exclusion_admits_in_scope_unscanned(entry):
            admissions += 1
            if scanned is not None and scanned == in_scope:
                anomalies.append(
                    "security scan manifest exclusions admit an "
                    f"in-scope file was not scanned ({entry!r}) while "
                    f"files_scanned == files_in_scope == {scanned}; "
                    "coverage numbers contradict the exclusions")
            else:
                anomalies.append(
                    "security scan manifest exclusions admit an "
                    f"in-scope file was not scanned: {entry!r}; "
                    "scan coverage is incomplete by admission")
    return admissions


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
    # D04-001: manifest numbers are self-attested; recompute what can
    # be recomputed from disk and cross-check internal consistency.
    dataset_files = sorted(
        str(f.relative_to(release_dir))
        for f in Path(release_dir).rglob("*") if f.is_file())
    dataset_recomputed = len(dataset_files)
    declared_dataset = parse_count(manifest.get("dataset_file_count"))
    if declared_dataset is not None and declared_dataset != dataset_recomputed:
        anomalies.append(
            f"security scan manifest dataset_file_count="
            f"{declared_dataset} != recomputed {dataset_recomputed} "
            "files in release dataset tree; manifest does not match disk")
    by_repo = manifest.get("files_scanned_by_repo")
    if isinstance(by_repo, dict) and by_repo and scanned is not None:
        parts = [parse_count(v) for v in by_repo.values()]
        if any(v is None for v in parts) or sum(parts) != scanned:
            anomalies.append(
                "security scan manifest files_scanned_by_repo does "
                f"not sum to files_scanned={scanned}: {by_repo!r}")
    file_list = manifest.get("files", manifest.get("file_list"))
    if file_list is not None:
        if not isinstance(file_list, list) or not all(
                isinstance(x, str) for x in file_list):
            anomalies.append(
                "security scan manifest file list is not a list of paths")
            file_list = []
        if len(set(file_list)) != len(file_list):
            anomalies.append(
                "security scan manifest file list has duplicates")
        for entry in file_list:
            rel = Path(entry)
            if rel.is_absolute() or ".." in rel.parts:
                anomalies.append(
                    f"security scan manifest file list entry escapes "
                    f"release tree: {entry!r}")
            elif not (Path(release_dir) / rel).is_file():
                anomalies.append(
                    f"security scan manifest lists file not on disk: "
                    f"{entry!r}; fabricated manifest entry")
        if scanned is not None and len(file_list) != scanned:
            anomalies.append(
                f"security scan manifest file list has "
                f"{len(file_list)} entries != files_scanned={scanned}")
    exclusions = manifest.get("exclusions", [])
    admissions = _check_exclusions(exclusions, scanned, in_scope,
                                   anomalies)
    # H205: numbers without supporting evidence are self-attested.
    supporting = []
    if isinstance(file_list, list) and file_list:
        supporting.append("file_list")
    if isinstance(by_repo, dict) and by_repo:
        supporting.append("files_scanned_by_repo")
    if declared_dataset is not None:
        supporting.append("dataset_file_count")
    if not supporting:
        anomalies.append(
            "security scan manifest is self-attested: files_scanned/"
            "files_in_scope with no supporting evidence (file list, "
            "files_scanned_by_repo, or dataset_file_count); invented "
            "numbers would be indistinguishable from a real scan")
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
        "dataset_file_count_recomputed": dataset_recomputed,
        "dataset_file_count_declared": declared_dataset,
        "supporting_evidence": supporting,
        "exclusions_in_scope_admissions": admissions,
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
