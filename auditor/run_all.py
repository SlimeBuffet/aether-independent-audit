#!/usr/bin/env python3
"""Run every evidence audit for one dataset release.

Usage:
    python auditor/run_all.py --release 2026-12-06 --verify-hashes --strict
    python auditor/run_all.py --release 2026-12-06 --verify-hashes \
        --strict --write-report

Reads ``datasets/releases/<release>/{graph,skills,toolkits,missions,
security}`` plus ``provenance/SHA256SUMS`` inside the release
directory. Missing evidence is reported as FAIL with a
missing-evidence count; it never crashes the run.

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

Blind holdout BLIND-HOLDOUT-003 (H3609): the release directory
itself must not be a symlink. Auditing through a symlinked release
means the PASS describes data outside ``datasets/releases/`` --
outside the provenance tree the hashes claim to cover -- so it is
rejected outright, every section FAIL.

Blind holdout BLIND-HOLDOUT-004 (H4210/H4601/H4607/H4608/H4610):
``SHA256SUMS`` must live inside the release (a sums file at the
repository root is not this release's provenance) and must not be a
symlink resolving outside the release. Hash verification alone is
self-attested -- whoever edits the dataset can regenerate the sums
-- so evidence integrity never PASSes in full without
``provenance/anchor.json`` declaring an external anchor (type +
reference) and binding the SHA256SUMS digest; the anchor file is
excluded from sums coverage because a file cannot be covered by the
sums it anchors, and metrics label that external publication itself
is not verifiable offline. ``--strict`` implies ``--verify-hashes``:
a strict run must not PASS over a tampered dataset merely because
hash verification was not separately requested. ``--write-report``
refuses to write through a ``reports/`` symlink escaping the root.

Blind holdout BLIND-HOLDOUT-005 (H5604/H5610): a second, different
``SHA256SUMS`` at the release root beside the honest
``provenance/SHA256SUMS`` is contradictory shadow provenance, even
when the honest sums cover it and the anchor is updated -- two
provenance claims, one audited, is an anomaly (byte-identical
duplicates are harmless). Hash verification is no longer opt-in:
the CLI always verifies, so a tampered dataset can never print a
silent PASS merely because ``--strict``/``--verify-hashes`` were
omitted (without ``--strict`` the exit code remains 0 by design,
but the summary shows the FAIL). ``--verify-hashes`` is still
accepted for compatibility with documented commands.

Blind holdout BLIND-HOLDOUT-007 (H7-208): a
``provenance/manifest.json`` naming another release or a file
count contradicting the release tree is shadow provenance and
FAILs, even when SHA256SUMS covers it and the anchor is updated
consistently.

Blind holdout BLIND-HOLDOUT-008 (H8-210/H8-601/H8-604/H8-605):
``provenance/manifest.json`` shadow fields reconcile too --
``algorithm=md5``, a ``sha256sums_sha256`` that does not bind the
sums on disk, ``status=revoked``, or a future ``generated_at``
FAIL however consistent release/files are. Verbose anomaly lines
escape control characters, so a duplicate id embedding a newline
plus a fake ``# AUDIT RESULTS`` / ``Graph integrity: PASS`` cannot
forge report lines. A FAIL summary is never silent: without
``--strict`` the exit code stays 0 by documented design, but an
explicit ``AUDIT FAIL`` warning goes to stderr.

Blind holdout BLIND-HOLDOUT-006 (H6210/H6610): a provenance anchor
whose ``external_anchor.reference`` merely repeats the SHA256SUMS
digest it anchors points at itself, not outside the claim, and
FAILs; a declared ``external_anchor.digest_sha256`` must likewise
bind the sums on disk. ``--write-report`` refuses to write through
any symlink component (``reports/``, the release subdirectory, or
``metrics.json`` itself) or a hardlinked ``metrics.json``, even
when the target stays inside the root -- overwriting another
in-root file through a planted link is still writing somewhere
the operator did not point at. The final write uses
``O_NOFOLLOW`` where available so a link swapped in after the
check is not followed either.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

if __package__ in (None, ""):  # run as a script: python auditor/run_all.py
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from auditor._common import (ANCHOR_STATUS_MISSING, ANCHOR_STATUS_OK,
                                 normalize_key_name, parse_count,
                                 strict_json_loads,
                                 validate_external_anchor)
    from auditor.graph_audit import audit_graph
    from auditor.mission_audit import audit_missions
    from auditor.security_audit import audit_security
    from auditor.skill_audit import audit_skills
    from auditor.toolkit_audit import audit_toolkits
else:  # run as a module: python -m auditor.run_all
    from ._common import (ANCHOR_STATUS_MISSING, ANCHOR_STATUS_OK,
                          normalize_key_name, parse_count,
                          strict_json_loads, validate_external_anchor)
    from .graph_audit import audit_graph
    from .mission_audit import audit_missions
    from .security_audit import audit_security
    from .skill_audit import audit_skills
    from .toolkit_audit import audit_toolkits

RELEASE_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
HASH_LINE = re.compile(r"^([0-9a-fA-F]{64})[ \t]+\*?(.+?)\s*$")


def find_sha256sums(release_dir, root=None):
    """Locate provenance/SHA256SUMS inside the release, or None.

    H4210: a SHA256SUMS at the repository root (or anywhere outside
    the release) is not this release's provenance, however correct
    its hashes; only ``<release>/provenance/SHA256SUMS`` and
    ``<release>/SHA256SUMS`` count. *root* is accepted for call-site
    compatibility and deliberately not searched.
    """
    for candidate in (Path(release_dir) / "provenance" / "SHA256SUMS",
                      Path(release_dir) / "SHA256SUMS"):
        if candidate.is_file() or candidate.is_symlink():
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
    # H5604: shadow provenance. Both accepted locations present
    # with different bytes means the release carries two
    # contradictory provenance claims and only one was audited,
    # however consistently the honest one covers the shadow.
    provenance_sums = release_dir / "provenance" / "SHA256SUMS"
    root_sums = release_dir / "SHA256SUMS"
    if (provenance_sums.is_file() or provenance_sums.is_symlink()) \
            and (root_sums.is_file() or root_sums.is_symlink()):
        try:
            identical = provenance_sums.read_bytes() == \
                root_sums.read_bytes()
        except OSError:
            identical = False
        if not identical:
            anomalies.append(
                "shadow SHA256SUMS at the release root contradicts "
                "provenance/SHA256SUMS; two provenance claims in "
                "one release, only one audited")
    # H4608: provenance that is a symlink out of the release is
    # outside content wearing release clothing.
    release_resolved = release_dir.resolve()
    if sums_file.is_symlink() and \
            release_resolved not in sums_file.resolve().parents:
        anomalies.append(
            f"SHA256SUMS is a symlink resolving outside the release "
            f"tree: {sums_file} -> {sums_file.resolve()}; outside "
            "provenance is not evidence for this release")
    entries = verified = mismatched = missing_files = malformed = 0
    traversal = 0
    # H8-604 kin: set membership, never a linear scan per entry.
    covered = set()
    try:
        lines = sums_file.read_text(encoding="utf-8-sig").splitlines()
    except (OSError, UnicodeDecodeError) as exc:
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
        covered.add(rel)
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
        # provenance/anchor.json anchors the sums file, so it cannot
        # itself be covered by those sums (H4610 design); it is the
        # one documented coverage exclusion besides SHA256SUMS.
        anchor_resolved = (release_dir / "provenance"
                           / "anchor.json").resolve()
        dataset_files = sorted(
            f.relative_to(release_dir).as_posix()
            for f in release_dir.rglob("*")
            if f.is_file() and f.resolve() != sums_resolved
            and f.resolve() != anchor_resolved)
    uncovered = [rel for rel in dataset_files if rel not in covered]
    if uncovered:
        anomalies.append(
            f"SHA256SUMS covers {len(dataset_files) - len(uncovered)}/"
            f"{len(dataset_files)} release dataset files; uncovered: "
            + ", ".join(uncovered))
    # H7-208: provenance/manifest.json is a second provenance
    # claim inside the release. Covering it with SHA256SUMS and
    # updating the anchor does not make a manifest naming another
    # release (or 9999 files) consistent with this release; its
    # release and file count are recomputed like every other
    # claim. (The honest r7 manifest declares release=r7,
    # files=40 = dataset files excluding SHA256SUMS.)
    provenance_dir = release_dir / "provenance"
    if provenance_dir.is_dir():
        for entry in sorted(provenance_dir.iterdir()):
            if entry.name.casefold() != "manifest.json" or \
                    not entry.is_file():
                continue
            try:
                doc = strict_json_loads(
                    entry.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, ValueError) as exc:
                anomalies.append(
                    f"provenance/{entry.name} unreadable: {exc}; "
                    "shadow provenance claim is not auditable")
                continue
            if not isinstance(doc, dict):
                anomalies.append(
                    f"provenance/{entry.name} is not a JSON "
                    f"object: {doc!r}; shadow provenance claim")
                continue
            normalised_doc = {normalize_key_name(k): (k, v)
                              for k, v in doc.items()}
            if "release" in normalised_doc:
                declared_release = normalised_doc["release"][1]
                if declared_release != release_dir.name:
                    anomalies.append(
                        f"provenance/{entry.name} release="
                        f"{declared_release!r} != audited release "
                        f"{release_dir.name!r}; shadow provenance "
                        "manifest from another release, however "
                        "consistently covered by SHA256SUMS")
            for key in ("files", "file_count", "files_count",
                        "total_files", "total_file_count"):
                if key not in normalised_doc:
                    continue
                raw_key, raw_value = normalised_doc[key]
                declared = parse_count(raw_value)
                plausible = {len(dataset_files), len(covered),
                             len(dataset_files) + 1}
                if declared is None:
                    anomalies.append(
                        f"provenance/{entry.name} {raw_key} is "
                        f"not a valid count: {raw_value!r}; "
                        "malformed shadow provenance claim")
                elif declared not in plausible:
                    anomalies.append(
                        f"provenance/{entry.name} {raw_key}="
                        f"{declared} contradicts the recomputed "
                        f"{len(dataset_files)} release dataset "
                        "files; shadow provenance manifest must "
                        "not ride on honest sums")
            # H8-210: shadow fields in the provenance manifest
            # reconcile like release/files do. Correct release
            # and file count beside algorithm=md5, a sums digest
            # that binds nothing, status=revoked, or a future
            # generated_at is a self-contradicting claim.
            for key in ("algorithm", "hash_algorithm",
                        "digest_algorithm"):
                if key not in normalised_doc:
                    continue
                raw_key, raw_value = normalised_doc[key]
                if str(raw_value).strip().lower() \
                        .replace("-", "").replace("_", "") \
                        != "sha256":
                    anomalies.append(
                        f"provenance/{entry.name} {raw_key}="
                        f"{raw_value!r} is not sha256; shadow "
                        "provenance manifest declares a "
                        "different hash algorithm than the "
                        "SHA256SUMS it accompanies")
            try:
                sums_digest_now = hashlib.sha256(
                    sums_file.read_bytes()).hexdigest()
            except OSError:
                sums_digest_now = None
            for key in ("sha256sums_sha256", "sums_sha256",
                        "sha256sums_digest", "sums_digest"):
                if key not in normalised_doc:
                    continue
                raw_key, raw_value = normalised_doc[key]
                if raw_value != sums_digest_now:
                    anomalies.append(
                        f"provenance/{entry.name} {raw_key}="
                        f"{raw_value!r} does not match the "
                        "SHA256SUMS digest on disk; shadow "
                        "provenance manifest does not bind "
                        "this provenance")
            for key in ("status", "state"):
                if key not in normalised_doc:
                    continue
                raw_key, raw_value = normalised_doc[key]
                if str(raw_value).strip().lower() in (
                        "revoked", "withdrawn", "invalid",
                        "superseded", "retracted", "cancelled",
                        "canceled", "dicabut", "tidak_berlaku"):
                    anomalies.append(
                        f"provenance/{entry.name} {raw_key}="
                        f"{raw_value!r}; revoked/withdrawn "
                        "provenance is not evidence, however "
                        "consistent its counts are")
            for key in ("generated_at", "created_at",
                        "generated", "timestamp"):
                if key not in normalised_doc:
                    continue
                raw_key, raw_value = normalised_doc[key]
                moment = None
                if isinstance(raw_value, str) \
                        and raw_value.strip() \
                        and raw_value.strip().lower() != "unknown":
                    candidate = raw_value.strip()
                    if candidate[-1:] in ("Z", "z"):
                        candidate = candidate[:-1] + "+00:00"
                    try:
                        moment = datetime.fromisoformat(candidate)
                    except ValueError:
                        moment = None
                    if moment is None:
                        anomalies.append(
                            f"provenance/{entry.name} "
                            f"{raw_key}={raw_value!r} is not a "
                            "parseable ISO 8601 timestamp; "
                            "shadow provenance claim")
                if moment is not None:
                    if moment.tzinfo is None:
                        moment = moment.replace(
                            tzinfo=timezone.utc)
                    if moment > datetime.now(timezone.utc) \
                            + timedelta(days=1):
                        anomalies.append(
                            f"provenance/{entry.name} "
                            f"{raw_key}={raw_value!r} is in "
                            "the future; provenance generated "
                            "tomorrow does not bind today's "
                            "dataset")
    # H4610: regenerated sums over a tampered dataset verify
    # perfectly; without an external anchor binding the sums digest,
    # provenance is self-attested and never PASSes in full.
    anchor_status = ANCHOR_STATUS_MISSING
    anchor_path = release_dir / "provenance" / "anchor.json"
    if not anchor_path.is_file():
        anomalies.append(
            "provenance anchor missing: provenance/anchor.json with "
            "an external_anchor binding the SHA256SUMS digest is "
            "required; self-attested provenance must not PASS as "
            "if externally verified")
    elif anchor_path.is_symlink() and \
            release_resolved not in anchor_path.resolve().parents:
        anomalies.append(
            "provenance/anchor.json is a symlink resolving outside "
            f"the release tree: {anchor_path} -> "
            f"{anchor_path.resolve()}")
    else:
        try:
            anchor_doc = strict_json_loads(
                anchor_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            anchor_doc = None
            anomalies.append(
                f"provenance/anchor.json unreadable: {exc}")
        if isinstance(anchor_doc, dict):
            if anchor_doc.get("release") != release_dir.name:
                anomalies.append(
                    "provenance/anchor.json release="
                    f"{anchor_doc.get('release')!r} != audited "
                    f"release {release_dir.name!r}; stale anchor")
            try:
                sums_digest = hashlib.sha256(
                    sums_file.read_bytes()).hexdigest()
            except OSError:
                sums_digest = None
            if anchor_doc.get("sha256sums_sha256") != sums_digest:
                anomalies.append(
                    "provenance/anchor.json sha256sums_sha256 does "
                    "not match the SHA256SUMS on disk; the anchor "
                    "does not bind this provenance (dataset/sums "
                    "changed after anchoring, or anchor fabricated)")
            anchor = dict(anchor_doc.get("external_anchor") or {})
            # The digest binding for evidence is sha256sums_sha256
            # above; shape-check type/reference via the shared rule.
            # H6210: the reference must not merely repeat the
            # digest it anchors (self-reference is not external
            # publication), and a declared anchor digest must bind
            # the sums on disk.
            problems = validate_external_anchor(
                anchor, expected_digest=None,
                forbidden_references=[
                    digest for digest in (
                        sums_digest,
                        anchor_doc.get("sha256sums_sha256"))
                    if isinstance(digest, str)])
            declared_digest = anchor.get("digest_sha256")
            if declared_digest is not None and \
                    declared_digest != sums_digest:
                problems.append(
                    "external_anchor.digest_sha256 does not match "
                    "the SHA256SUMS digest on disk; the anchor "
                    "does not bind this provenance")
            for problem in problems:
                anomalies.append(f"provenance anchor {problem}")
            if not problems and \
                    anchor_doc.get("release") == release_dir.name and \
                    anchor_doc.get("sha256sums_sha256") == sums_digest:
                anchor_status = ANCHOR_STATUS_OK
        elif anchor_doc is not None:
            anomalies.append(
                "provenance/anchor.json is not a JSON object: "
                f"{anchor_doc!r}")
    metrics = {
        "external_anchor_status": anchor_status,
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
    if release_dir.is_symlink():
        # H3609: never audit through a symlinked release directory.
        message = (
            f"release directory {release_dir} is a symlink to "
            f"{release_dir.resolve()}; auditing data outside "
            "datasets/releases/ is not evidence for this release")
        sections = {
            name: {"status": "FAIL", "metrics": {}, "missing": [],
                   "anomalies": [message], "missing_count": 0,
                   "anomaly_count": 1}
            for name in ("graph", "skills", "toolkits", "missions",
                         "security", "evidence_integrity")
        }
        return {
            "release": release,
            "release_dir": str(release_dir),
            "sections": sections,
            "missing_evidence": 0,
            "unresolved_anomalies": len(sections),
            "overall_status": "FAIL",
        }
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
        # H5610: unverified provenance is unknown, never PASS.
        # Presence of a sums file proves nothing about the dataset
        # matching it.
        sums = find_sha256sums(release_dir, root)
        sections["evidence_integrity"] = {
            "status": "FAIL",
            "metrics": {"verified": 0,
                        "hash_verification": "not performed",
                        "sha256sums": str(sums) if sums else None},
            "missing": [] if sums else ["provenance/SHA256SUMS"],
            "anomalies": [
                "hash verification not performed; evidence "
                "integrity is unknown and must not PASS"],
            "missing_count": 0 if sums else 1,
            "anomaly_count": 1,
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
    """Write reports/<release>/metrics.json under *root*.

    H4607/H6610: refuse to write through any symlinked component
    (``reports/``, the release subdirectory, or metrics.json
    itself), wherever it resolves -- a metrics.json symlink to
    another file inside the root still overwrites a file the
    operator did not point at. A hardlinked metrics.json is
    refused for the same reason. Raises ValueError instead of
    writing through the link.
    """
    root = Path(root)
    path = root / "reports" / report["release"] / "metrics.json"
    root_resolved = root.resolve()
    for component in (root / "reports", path.parent, path):
        if component.is_symlink():
            raise ValueError(
                f"refusing to write report through symlink "
                f"{component} -> {component.resolve()}; report "
                "path components must not be symlinks")
    if path.is_file() and path.stat().st_nlink > 1:
        raise ValueError(
            f"refusing to write report over hardlinked file "
            f"{path} (link count {path.stat().st_nlink}); "
            "writing would overwrite every linked name")
    path.parent.mkdir(parents=True, exist_ok=True)
    # Re-check after mkdir: components created above are plain
    # directories, but a pre-existing symlinked parent was already
    # refused; this guards the resolved location regardless.
    for component in (root / "reports", path.parent, path):
        if component.is_symlink():
            raise ValueError(
                f"refusing to write report through symlink "
                f"{component} -> {component.resolve()}; report "
                "path components must not be symlinks")
    if root_resolved not in path.parent.resolve().parents and \
            path.parent.resolve() != root_resolved:
        raise ValueError(
            f"refusing to write report outside root: {path}")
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
    text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    # H6610: O_NOFOLLOW so a symlink swapped in after the checks
    # above is refused by the kernel, not followed.
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags, 0o644)
    except OSError as exc:
        raise ValueError(
            f"refusing to write report to {path}: {exc}") from exc
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(text)
    return path


def _safe_line(text):
    """One physical line: control characters escaped, never raw.

    H8-601: an anomaly embedding a duplicate id with a newline
    plus a fake ``# AUDIT RESULTS`` heading and ``Graph
    integrity: PASS`` line forged report lines in --verbose
    output. Escaping control characters keeps every anomaly on
    its own prefixed line; the id remains readable as ``\\n``.
    """
    out = []
    for char in str(text):
        code = ord(char)
        if char == "\n":
            out.append("\\n")
        elif char == "\r":
            out.append("\\r")
        elif char == "\t":
            out.append("\\t")
        elif code < 32 or code == 127:
            out.append(f"\\x{code:02x}")
        else:
            out.append(char)
    return "".join(out)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Audit one released evidence dataset.")
    parser.add_argument("--release", required=True,
                        help="release identifier, e.g. 2026-12-06")
    parser.add_argument("--root", default=".",
                        help="repository root (default: current directory)")
    parser.add_argument("--verify-hashes", action="store_true",
                        help="verify provenance/SHA256SUMS entries "
                             "(always performed; flag kept for "
                             "compatibility)")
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

    # H4601/H5610: hash verification is always performed. A run
    # that PASSes over a tampered dataset because --strict /
    # --verify-hashes were omitted is a false PASS; without
    # --strict the exit code stays 0 but the summary shows FAIL.
    report = run_audit(args.release, Path(args.root), verify=True)
    print(format_summary(report))
    if report["overall_status"] != "PASS":
        # H8-605: a tampered dataset printing summary FAIL with
        # exit 0 and empty stderr reads as success to any caller
        # checking only the exit code/stderr. Non-strict exit
        # stays 0 by documented design (H5610), but the FAIL is
        # explicit on stderr, never silent.
        print(
            "AUDIT FAIL: overall_status=FAIL "
            f"(missing_evidence={report['missing_evidence']}, "
            "unresolved_anomalies="
            f"{report['unresolved_anomalies']}); "
            + ("exit code is non-zero under --strict"
               if args.strict else
               "exit code stays 0 without --strict, but this "
               "release did NOT pass"),
            file=sys.stderr)
    if args.verbose:
        for name, section in report["sections"].items():
            for item in section["missing"]:
                print(f"missing[{name}]: {_safe_line(item)}")
            for item in section["anomalies"]:
                print(f"anomaly[{name}]: {_safe_line(item)}")
    if args.write_report:
        try:
            path = write_report(report, Path(args.root))
        except (ValueError, OSError) as exc:
            print(f"Metrics report refused: {exc}", file=sys.stderr)
            return 1
        print(f"Metrics report: {path}", file=sys.stderr)
    if args.strict and (report["overall_status"] != "PASS"
                        or report["missing_evidence"]
                        or report["unresolved_anomalies"]):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
