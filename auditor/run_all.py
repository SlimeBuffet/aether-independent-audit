#!/usr/bin/env python3
"""Run every evidence audit for one dataset release.

Usage:
    python auditor/run_all.py --release 2026-12-06 --verify-hashes --strict
    python auditor/run_all.py --release 2026-12-06 --verify-hashes \
        --strict --write-report

Reads ``datasets/releases/<release>/{graph,skills,toolkits,missions,
security}`` plus ``provenance/SHA256SUMS`` (inside the release
directory, or at the repository root). Missing evidence is reported
as FAIL with a missing-evidence count; it never crashes the run.

PASS means the defined checks succeeded on the released records. It
is not a claim that the underlying work, scores, or conclusions are
correct. With ``--strict`` the exit code is non-zero when any check
fails, evidence is missing, or anomalies remain unresolved.

Blind holdout BLIND-HOLDOUT-001 (H203/H204): ``SHA256SUMS`` must
cover every file in the release dataset tree except the sums file
itself -- a partial list verifying cleanly is not provenance for
the uncovered remainder. Entries must stay inside the release:
absolute paths, ``..`` traversal, and symlinks resolving outside
the release tree are anomalies, never hashed as evidence. Entry
paths are release-relative, optionally prefixed with
``datasets/releases/<release>/``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

if __package__ in (None, ""):  # run as a script: python auditor/run_all.py
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from auditor.graph_audit import audit_graph
    from auditor.mission_audit import audit_missions
    from auditor.security_audit import audit_security
    from auditor.skill_audit import audit_skills
    from auditor.toolkit_audit import audit_toolkits
else:  # run as a module: python -m auditor.run_all
    from .graph_audit import audit_graph
    from .mission_audit import audit_missions
    from .security_audit import audit_security
    from .skill_audit import audit_skills
    from .toolkit_audit import audit_toolkits

RELEASE_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
HASH_LINE = re.compile(r"^([0-9a-fA-F]{64})[ \t]+\*?(.+?)\s*$")


def find_sha256sums(release_dir, root):
    """Locate provenance/SHA256SUMS for a release, or return None."""
    candidates = (
        Path(release_dir) / "provenance" / "SHA256SUMS",
        Path(release_dir) / "SHA256SUMS",
        Path(root) / "provenance" / "SHA256SUMS",
        Path(root) / "datasets" / "releases" / Path(release_dir).name
        / "provenance" / "SHA256SUMS",
    )
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def _entry_release_rel(entry, release_dir):
    """Release-relative POSIX path for a SHA256SUMS entry, or None.

    None means the entry escapes the release (H204): an absolute
    path, a ``..`` component, or a symlink resolving outside the
    release tree. A ``datasets/releases/<release>/`` prefix is the
    only accepted non-release-relative form.
    """
    release_dir = Path(release_dir)
    entry_path = Path(entry)
    if entry_path.is_absolute() or ".." in entry_path.parts:
        return None
    rel = entry_path.as_posix()
    prefix = f"datasets/releases/{release_dir.name}/"
    if rel.startswith(prefix):
        rel = rel[len(prefix):]
    if rel.startswith("./"):
        rel = rel[2:]
    if not rel or rel == ".":
        return None
    candidate = release_dir / rel
    try:
        resolved = candidate.resolve()
        base = release_dir.resolve()
    except OSError:
        return None
    if resolved != base and base not in resolved.parents:
        return None
    return rel


def verify_hashes(release_dir, root):
    """Verify provenance/SHA256SUMS. Returns a result-style dict."""
    release_dir, root = Path(release_dir), Path(root)
    sums_file = find_sha256sums(release_dir, root)
    if sums_file is None:
        return {
            "status": "FAIL",
            "metrics": {"entries": 0, "verified": 0, "mismatched": 0,
                        "missing_files": 0, "malformed_lines": 0,
                        "traversal_entries": 0, "dataset_file_count": 0,
                        "covered_file_count": 0, "uncovered_files": [],
                        "sha256sums": None},
            "missing": ["provenance/SHA256SUMS"],
            "anomalies": [],
            "missing_count": 1,
            "anomaly_count": 0,
        }
    missing, anomalies = [], []
    entries = verified = mismatched = missing_files = malformed = 0
    traversal = 0
    covered = []
    try:
        lines = sums_file.read_text(encoding="utf-8-sig").splitlines()
    except OSError as exc:
        lines = []
        anomalies.append(f"unreadable {sums_file}: {exc}")
    for line_no, line in enumerate(lines, start=1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        match = HASH_LINE.match(line.strip())
        if not match:
            malformed += 1
            anomalies.append(
                f"SHA256SUMS line {line_no} is malformed")
            continue
        entries += 1
        expected, entry = match.group(1).lower(), match.group(2).strip()
        rel = _entry_release_rel(entry, release_dir)
        if rel is None:
            # H204: never hash a file outside the release as evidence.
            traversal += 1
            anomalies.append(
                f"SHA256SUMS entry escapes the release tree: {entry!r}")
            continue
        if rel in covered:
            anomalies.append(
                f"SHA256SUMS lists {rel!r} more than once")
            continue
        covered.append(rel)
        path = release_dir / rel
        if not path.is_file():
            missing_files += 1
            missing.append(f"hashed file not found: {entry}")
            continue
        digest = hashlib.sha256()
        try:
            with path.open("rb") as handle:
                for chunk in iter(lambda: handle.read(65536), b""):
                    digest.update(chunk)
        except OSError as exc:
            anomalies.append(f"cannot hash {entry}: {exc}")
            continue
        if digest.hexdigest() == expected:
            verified += 1
        else:
            mismatched += 1
            anomalies.append(f"SHA-256 mismatch: {entry}")
    if entries == 0:
        anomalies.append("SHA256SUMS contains no hash entries")
    # H203: provenance must cover the whole release dataset tree,
    # except the sums file itself (it cannot hash itself).
    dataset_files = []
    if release_dir.is_dir():
        sums_resolved = sums_file.resolve()
        dataset_files = sorted(
            f.relative_to(release_dir).as_posix()
            for f in release_dir.rglob("*")
            if f.is_file() and f.resolve() != sums_resolved)
    uncovered = [rel for rel in dataset_files if rel not in covered]
    if uncovered:
        anomalies.append(
            f"SHA256SUMS covers {len(dataset_files) - len(uncovered)}/"
            f"{len(dataset_files)} release dataset files; uncovered: "
            + ", ".join(uncovered))
    metrics = {
        "entries": entries,
        "verified": verified,
        "mismatched": mismatched,
        "missing_files": missing_files,
        "malformed_lines": malformed,
        "traversal_entries": traversal,
        "dataset_file_count": len(dataset_files),
        "covered_file_count": len(dataset_files) - len(uncovered),
        "uncovered_files": uncovered,
        "sha256sums": str(sums_file),
    }
    passed = not missing and not anomalies and entries > 0
    return {
        "status": "PASS" if passed else "FAIL",
        "metrics": metrics,
        "missing": missing,
        "anomalies": anomalies,
        "missing_count": len(missing),
        "anomaly_count": len(anomalies),
    }


def run_audit(release, root, verify=True):
    """Audit one release under *root*; return the full report dict."""
    root = Path(root)
    release_dir = root / "datasets" / "releases" / release
    sections = {
        "graph": audit_graph(release_dir),
        "skills": audit_skills(release_dir),
        "toolkits": audit_toolkits(release_dir),
        "missions": audit_missions(release_dir),
        "security": audit_security(release_dir),
    }
    if verify:
        sections["evidence_integrity"] = verify_hashes(release_dir, root)
    else:
        # Not requested: report presence only, clearly labelled.
        sums = find_sha256sums(release_dir, root)
        sections["evidence_integrity"] = {
            "status": "PASS" if sums else "FAIL",
            "metrics": {"verified": 0, "hash_verification": "not requested",
                        "sha256sums": str(sums) if sums else None},
            "missing": [] if sums else ["provenance/SHA256SUMS"],
            "anomalies": [],
            "missing_count": 0 if sums else 1,
            "anomaly_count": 0,
        }
    missing_count = sum(s["missing_count"] for s in sections.values())
    anomaly_count = sum(s["anomaly_count"] for s in sections.values())
    return {
        "release": release,
        "release_dir": str(release_dir),
        "sections": sections,
        "missing_evidence": missing_count,
        "unresolved_anomalies": anomaly_count,
        "overall_status": (
            "PASS" if all(s["status"] == "PASS" for s in sections.values())
            else "FAIL"),
    }


def format_summary(report):
    """The fixed nine-line summary printed to stdout."""
    sections = report["sections"]
    return "\n".join([
        "AUDIT RESULTS",
        f"Graph integrity: {sections['graph']['status']}",
        f"Skill score audit: {sections['skills']['status']}",
        f"Toolkit test audit: {sections['toolkits']['status']}",
        f"Mission audit: {sections['missions']['status']}",
        f"Security evidence: {sections['security']['status']}",
        f"Evidence integrity: {sections['evidence_integrity']['status']}",
        f"Missing evidence: {report['missing_evidence']}",
        f"Unresolved anomalies: {report['unresolved_anomalies']}",
    ])


def write_report(report, root):
    """Write reports/<release>/metrics.json under *root*."""
    path = Path(root) / "reports" / report["release"] / "metrics.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "release": report["release"],
        "overall_status": report["overall_status"],
        "missing_evidence": report["missing_evidence"],
        "unresolved_anomalies": report["unresolved_anomalies"],
        "metrics": {name: section["metrics"]
                    for name, section in report["sections"].items()},
        "status": {name: section["status"]
                   for name, section in report["sections"].items()},
        "missing": {name: section["missing"]
                    for name, section in report["sections"].items()},
        "anomalies": {name: section["anomalies"]
                      for name, section in report["sections"].items()},
    }
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8")
    return path


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Audit one released evidence dataset.")
    parser.add_argument("--release", required=True,
                        help="release identifier, e.g. 2026-12-06")
    parser.add_argument("--root", default=".",
                        help="repository root (default: current directory)")
    parser.add_argument("--verify-hashes", action="store_true",
                        help="verify provenance/SHA256SUMS entries")
    parser.add_argument("--strict", action="store_true",
                        help="exit non-zero on FAIL, missing evidence, "
                             "or unresolved anomalies")
    parser.add_argument("--write-report", action="store_true",
                        help="write reports/<release>/metrics.json")
    parser.add_argument("--verbose", action="store_true",
                        help="also list missing evidence and anomalies")
    args = parser.parse_args(argv)

    if not RELEASE_PATTERN.match(args.release) or ".." in args.release:
        parser.error(f"invalid release identifier: {args.release!r}")

    report = run_audit(args.release, Path(args.root),
                       verify=args.verify_hashes)
    print(format_summary(report))
    if args.verbose:
        for name, section in report["sections"].items():
            for item in section["missing"]:
                print(f"missing[{name}]: {item}")
            for item in section["anomalies"]:
                print(f"anomaly[{name}]: {item}")
    if args.write_report:
        path = write_report(report, Path(args.root))
        print(f"Metrics report: {path}", file=sys.stderr)
    if args.strict and (report["overall_status"] != "PASS"
                        or report["missing_evidence"]
                        or report["unresolved_anomalies"]):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
