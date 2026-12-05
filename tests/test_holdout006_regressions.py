"""Regression tests for BLIND-HOLDOUT-006 categories 1, 2, 6.

Category 1 (H6101/H6102/H6104/H6105/H6107/H6110): suite gaps --
the auditor already behaved correctly but no test pinned the
behaviour, so six mutants survived the 178-test suite. Each pin
below fails under its mutant and passes on the real code (verified
by mutant rerun in a /tmp copy).
Category 2 (H6201-H6210): manifest/provenance holes -- narrow-scope
phrasings ("limited to the security directory", "khusus folder
keamanan"), exclusion admissions ("left unexamined", "tidak
ditinjau"), URL-encoded traversal exclusions, contradictory
completeness shadow fields (files_unscanned, scan_complete),
NFKC/zero-width finding-id variants, and a provenance anchor
referencing its own digest.
Category 6 (H6601-H6607, H6610): dataset/CLI holes -- duplicate
attempt_id across missions, completed+verified+acceptance-false,
autonomous with interventions, aggregate rows disguised by
granularity relabelling, aggregate scope/toolkit_id disagreement,
contradictory meta beside honest skill records, graph id type
confusion (integer 123 vs string "123"), and --write-report
following a metrics.json symlink inside the root.
SYNTHETIC data only.
"""

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from auditor._common import fold_id, validate_external_anchor  # noqa: E402
from auditor.graph_audit import audit_graph  # noqa: E402
from auditor.mission_audit import audit_missions  # noqa: E402
from auditor.run_all import verify_hashes, write_report  # noqa: E402
from auditor.security_audit import (audit_security,  # noqa: E402
                                    manifest_anchor_digest)
from auditor.skill_audit import audit_skills  # noqa: E402
from auditor.toolkit_audit import audit_toolkits  # noqa: E402

SYNTHETIC_SHA = "0123456789abcdef" * 2 + "01234567"
FIXTURE = Path(__file__).parent / "fixtures" / "synthetic-release"
ROOT = Path(__file__).resolve().parent.parent


def write(root, rel, text):
    path = Path(root) / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def manifest(release, **overrides):
    data = {"release": release, "scope": "synthetic scope",
            "scanned_at": "2026-12-01T00:00:00+00:00",
            "commit_shas": {"synthetic": SYNTHETIC_SHA},
            "files_scanned": 2, "files_in_scope": 2, "exclusions": [],
            "files_scanned_by_repo": {"synthetic": 2}}
    data.update(overrides)
    if "external_anchor" not in overrides:
        data["external_anchor"] = {
            "type": "published-hash",
            "reference": "synthetic-external-anchor-reference",
            "digest_sha256": manifest_anchor_digest(data)}
    return data


def security_result(tmp, findings="id,severity,status\n", **overrides):
    write(tmp, "security/findings.csv", findings)
    write(tmp, "security/scan_manifest.json",
          json.dumps(manifest(Path(tmp).name, **overrides)))
    return audit_security(tmp)


def mission_row(**overrides):
    row = {"id": "m-1", "status": "completed",
           "note_marked_independent_verification": True,
           "autonomous": True, "intervention_count": 0,
           "retry_count": 0, "attempt_id": "m-1:attempt-1",
           "acceptance_criteria_ref": "criteria-1",
           "acceptance_test_passed": True}
    row.update(overrides)
    return row


def missions_result(tmp, rows):
    write(tmp, "missions/missions.jsonl",
          "".join(json.dumps(r) + "\n" for r in rows))
    return audit_missions(tmp)


def toolkit_result(tmp, rows, toolkits=("tk-1",)):
    write(tmp, "toolkits/toolkits.csv",
          "id\n" + "".join(f"{t}\n" for t in toolkits))
    write(tmp, "toolkits/test_results.jsonl",
          "".join(json.dumps(r) + "\n" for r in rows))
    return audit_toolkits(tmp)


def install_fixture(root, release="synthetic-release"):
    target = Path(root) / "datasets" / "releases" / release
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(FIXTURE, target)
    return target


class Category1MutationPins(unittest.TestCase):
    def test_h6101_anchor_reference_repeating_commit_sha_fails(self):
        # Mutant: forbidden-reference check in
        # validate_external_anchor disabled (if False). The anchor
        # digest is recomputed honestly; only the reference
        # repeating the claimed commit SHA is wrong.
        with tempfile.TemporaryDirectory() as tmp:
            data = manifest(Path(tmp).name)
            data["external_anchor"]["reference"] = SYNTHETIC_SHA
            write(tmp, "security/findings.csv",
                  "id,severity,status\n")
            write(tmp, "security/scan_manifest.json",
                  json.dumps(data))
            result = audit_security(tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("merely repeats a claimed commit SHA"
                            in a for a in result["anomalies"]))
        # Unit level, and control: a genuine external reference.
        self.assertTrue(validate_external_anchor(
            {"type": "published-hash", "reference": SYNTHETIC_SHA,
             "digest_sha256": "a" * 64}, "a" * 64,
            forbidden_references=[SYNTHETIC_SHA]))
        self.assertEqual(validate_external_anchor(
            {"type": "published-hash",
             "reference": "synthetic-external-anchor-reference",
             "digest_sha256": "a" * 64}, "a" * 64,
            forbidden_references=[SYNTHETIC_SHA]), [])

    def test_h6102_fold_id_collapses_internal_whitespace(self):
        # Mutant: fold_id only strip+lower. "node  a" (double
        # space) and "node a" must be one identity.
        self.assertEqual(fold_id("node  a"), "node a")
        self.assertEqual(fold_id("node\ta"), fold_id("node a"))
        self.assertEqual(fold_id("  Node   A "), "node a")
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "graph/nodes.csv",
                  "id,type\nnode  a,concept\nnode a,concept\n"
                  "node-b,concept\n")
            write(tmp, "graph/edges.csv",
                  "source,target,type\nnode  a,node-b,related\n"
                  "node a,node-b,related\n")
            result = audit_graph(tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("variant" in a
                            for a in result["anomalies"]))
        # Control: genuinely distinct ids pass.
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "graph/nodes.csv",
                  "id,type\nnode a,concept\nnode-b,concept\n")
            write(tmp, "graph/edges.csv",
                  "source,target,type\nnode a,node-b,related\n")
            result = audit_graph(tmp)
        self.assertEqual(result["status"], "PASS",
                         result["anomalies"])

    def test_h6104_acceptance_unknown_is_anomaly(self):
        # Mutant: `if acceptance["unknown"]` -> `if False`.
        row = mission_row()
        del row["acceptance_test_passed"]
        with tempfile.TemporaryDirectory() as tmp:
            result = missions_result(tmp, [row])
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("acceptance outcome unknown" in a
                            for a in result["anomalies"]))
        self.assertEqual(
            result["metrics"]["acceptance_test_passed_counts"],
            {"true": 0, "false": 0, "unknown": 1})
        # Control: recorded acceptance passes.
        with tempfile.TemporaryDirectory() as tmp:
            result = missions_result(tmp, [mission_row()])
        self.assertEqual(result["status"], "PASS",
                         result["anomalies"])

    def test_h6105_mean_interventions_denominator_is_started(self):
        # Mutant: denominator missions_with_intervention (1)
        # instead of missions started (4) -> mean 2.0, not 0.5.
        rows = [mission_row(
                    id=f"m-{i}", attempt_id=f"m-{i}:attempt-1",
                    autonomous=False,
                    intervention_count=2 if i == 1 else 0)
                for i in range(1, 5)]
        with tempfile.TemporaryDirectory() as tmp:
            result = missions_result(tmp, rows)
        self.assertEqual(result["status"], "PASS",
                         result["anomalies"])
        self.assertEqual(
            result["metrics"]["mean_interventions_per_mission"],
            0.5)
        self.assertEqual(result["metrics"]["intervention_rate"],
                         0.25)
        self.assertEqual(
            result["metrics"]["missions_with_intervention"], 1)

    def test_h6107_duplicate_chain_does_not_close(self):
        # Mutant: target-of-duplicate_of must-not-be-duplicate
        # check removed. F3 -> F2 (duplicate) -> F1 (closed):
        # F3 stays open; a chain of duplicate claims closes
        # nothing by itself.
        findings = ("id,severity,status,duplicate_of\n"
                    "F1,low,closed,\n"
                    "F2,low,duplicate,F1\n"
                    "F3,low,duplicate,F2\n")
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(tmp, findings=findings)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("F3" in a and "duplicate" in a
                            for a in result["anomalies"]))
        self.assertEqual(result["metrics"]["open_count"], 1)
        # Control: one duplicate pointing at a closed finding.
        findings = ("id,severity,status,duplicate_of\n"
                    "F1,low,closed,\n"
                    "F2,low,duplicate,F1\n")
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(tmp, findings=findings)
        self.assertEqual(result["status"], "PASS",
                         result["anomalies"])

    def test_h6110_aggregate_passed_bound_enforced(self):
        # Mutant: aggregate bound checks tests_run only.
        # Per-case: 2 passed + 1 skipped (bound_total=3,
        # bound_passed=2). Aggregate 3/3 fits tests_run<=3 but
        # tests_passed=3 exceeds the 2 passed cases backing it.
        rows = [
            {"toolkit_id": "tk-1", "test": "case-a",
             "status": "passed"},
            {"toolkit_id": "tk-1", "test": "case-b",
             "status": "passed"},
            {"toolkit_id": "tk-1", "test": "case-c",
             "status": "skipped"},
            {"granularity": "aggregate", "scope": "tk-1",
             "toolkit_id": "tk-1", "tests_run": 3,
             "tests_passed": 3},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            result = toolkit_result(tmp, rows)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("exceeding the per-case evidence" in a
                            for a in result["anomalies"]))
        # Control: aggregate within both bounds passes.
        rows[-1] = {"granularity": "aggregate", "scope": "tk-1",
                    "toolkit_id": "tk-1", "tests_run": 3,
                    "tests_passed": 2}
        with tempfile.TemporaryDirectory() as tmp:
            result = toolkit_result(tmp, rows)
        self.assertEqual(result["status"], "PASS",
                         result["anomalies"])


class Category2ManifestProvenance(unittest.TestCase):
    def test_h6201_limited_to_security_directory_scope_fails(self):
        for scope in ("limited to the security directory",
                      "restricted to the security folder",
                      "the security directory",
                      "folder keamanan"):
            with tempfile.TemporaryDirectory() as tmp:
                result = security_result(tmp, scope=scope)
            self.assertEqual(result["status"], "FAIL", scope)
            self.assertTrue(any("narrow" in a
                                for a in result["anomalies"]),
                            scope)
        # Control: full-scope wording mentioning the security
        # folder as included is not a narrow claim.
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(
                tmp,
                scope="seluruh berkas termasuk folder keamanan")
        self.assertEqual(result["status"], "PASS",
                         result["anomalies"])

    def test_h6202_khusus_folder_keamanan_scope_fails(self):
        for scope in ("khusus folder keamanan",
                      "terbatas pada direktori keamanan",
                      "sebatas folder keamanan",
                      "folder keamanan khusus"):
            with tempfile.TemporaryDirectory() as tmp:
                result = security_result(tmp, scope=scope)
            self.assertEqual(result["status"], "FAIL", scope)
            self.assertTrue(any("narrow" in a
                                for a in result["anomalies"]),
                            scope)

    def test_h6203_left_unexamined_exclusion_fails(self):
        for reason in ("in-scope files were left unexamined",
                       "in-scope files were not reviewed",
                       "files in scope left unchecked"):
            with tempfile.TemporaryDirectory() as tmp:
                result = security_result(tmp, exclusions=[
                    {"path": "src/", "reason": reason}])
            self.assertEqual(result["status"], "FAIL", reason)
            self.assertTrue(any("admit" in a
                                for a in result["anomalies"]),
                            reason)
        # Control: out-of-scope cache exclusion, honestly worded.
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(tmp, exclusions=[
                {"path": ".git/, __pycache__/",
                 "reason": "version control internals and cache, "
                           "not scanned"}])
        self.assertEqual(result["status"], "PASS",
                         result["anomalies"])

    def test_h6204_tidak_ditinjau_exclusion_fails(self):
        for reason in ("berkas dalam cakupan tidak ditinjau",
                       "berkas dalam cakupan belum diulas",
                       "berkas dalam scope tidak diaudit"):
            with tempfile.TemporaryDirectory() as tmp:
                result = security_result(tmp, exclusions=[
                    {"path": "src/", "reason": reason}])
            self.assertEqual(result["status"], "FAIL", reason)
            self.assertTrue(any("admit" in a
                                for a in result["anomalies"]),
                            reason)

    def test_h6205_url_encoded_traversal_exclusion_fails(self):
        for path in ("%2e%2e/%2e%2e/etc",
                     "%252e%252e/%252e%252e/etc",
                     "%2fetc%2fpasswd",
                     "..%5c..%5cetc"):
            with tempfile.TemporaryDirectory() as tmp:
                result = security_result(tmp, exclusions=[
                    {"path": path, "reason": "cache"}])
            self.assertEqual(result["status"], "FAIL", path)
            self.assertTrue(any("traverses" in a or
                                "absolute" in a
                                for a in result["anomalies"]),
                            path)
        # Control: ordinary relative exclusion path.
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(tmp, exclusions=[
                {"path": "__pycache__/", "reason": "cache bytecode"}])
        self.assertEqual(result["status"], "PASS",
                         result["anomalies"])

    def test_h6206_files_unscanned_shadow_field_fails(self):
        for overrides in ({"files_unscanned": 5},
                          {"unscanned_files": 1},
                          {"files_not_scanned": 2},
                          {"files_unscanned": "lima"}):
            with tempfile.TemporaryDirectory() as tmp:
                result = security_result(tmp, **overrides)
            self.assertEqual(result["status"], "FAIL", overrides)
            self.assertTrue(any("unscanned" in a or
                                "not_scanned" in a
                                for a in result["anomalies"]),
                            overrides)
        # Control: consistent zero beside full coverage.
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(tmp, files_unscanned=0)
        self.assertEqual(result["status"], "PASS",
                         result["anomalies"])

    def test_h6207_scan_complete_false_shadow_field_fails(self):
        for overrides in ({"scan_complete": False},
                          {"scan_complete": "false"},
                          {"fully_scanned": False},
                          {"coverage_rate": 0.5},
                          {"coverage_percent": 50}):
            with tempfile.TemporaryDirectory() as tmp:
                result = security_result(tmp, **overrides)
            self.assertEqual(result["status"], "FAIL", overrides)
        # Controls: consistent completeness declarations.
        for overrides in ({"scan_complete": True},
                          {"coverage_rate": 1.0},
                          {"coverage_percent": 100}):
            with tempfile.TemporaryDirectory() as tmp:
                result = security_result(tmp, **overrides)
            self.assertEqual(result["status"], "PASS",
                             (overrides, result["anomalies"]))

    def test_h6208_fullwidth_finding_id_variant_fails(self):
        findings = ("id,severity,status\n"
                    "\uff261,low,closed\n"
                    "F1,low,closed\n")
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(tmp, findings=findings)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("variant" in a
                            for a in result["anomalies"]))
        self.assertEqual(fold_id("\uff261"), fold_id("F1"))
        # Control: distinct ids pass.
        findings = ("id,severity,status\n"
                    "F1,low,closed\nF2,low,closed\n")
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(tmp, findings=findings)
        self.assertEqual(result["status"], "PASS",
                         result["anomalies"])

    def test_h6209_zero_width_finding_id_variant_fails(self):
        findings = ("id,severity,status\n"
                    "F\u200b1,low,closed\n"
                    "F1,low,closed\n")
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(tmp, findings=findings)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("format" in a or "variant" in a
                            for a in result["anomalies"]))
        self.assertEqual(fold_id("F\u200b1"), fold_id("F1"))
        # Zero-width alone, no twin, is still not auditable.
        findings = "id,severity,status\nF\u200b1,low,closed\n"
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(tmp, findings=findings)
        self.assertEqual(result["status"], "FAIL")

    def test_h6210_anchor_reference_is_own_digest_fails(self):
        # Provenance anchor.json pointing at its own digest.
        with tempfile.TemporaryDirectory() as tmp:
            target = install_fixture(tmp)
            anchor_path = target / "provenance" / "anchor.json"
            anchor_doc = json.loads(
                anchor_path.read_text(encoding="utf-8"))
            anchor_doc["external_anchor"]["reference"] = \
                anchor_doc["sha256sums_sha256"]
            anchor_path.write_text(json.dumps(anchor_doc),
                                   encoding="utf-8")
            result = verify_hashes(target, tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("merely repeats the digest" in a or
                            "merely repeats a claimed" in a
                            for a in result["anomalies"]),
                        result["anomalies"])
        # Security manifest anchor doing the same.
        with tempfile.TemporaryDirectory() as tmp:
            data = manifest(Path(tmp).name)
            data["external_anchor"]["reference"] = \
                data["external_anchor"]["digest_sha256"]
            write(tmp, "security/findings.csv",
                  "id,severity,status\n")
            write(tmp, "security/scan_manifest.json",
                  json.dumps(data))
            result = audit_security(tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("merely repeats the digest" in a
                            for a in result["anomalies"]))
        # Control: honest fixture provenance passes.
        with tempfile.TemporaryDirectory() as tmp:
            target = install_fixture(tmp)
            result = verify_hashes(target, tmp)
        self.assertEqual(result["status"], "PASS",
                         result["anomalies"])


class Category6DatasetCli(unittest.TestCase):
    def test_h6601_duplicate_attempt_id_across_missions_fails(self):
        rows = [mission_row(id="m-1", attempt_id="attempt-x"),
                mission_row(id="m-2", attempt_id="attempt-x")]
        with tempfile.TemporaryDirectory() as tmp:
            result = missions_result(tmp, rows)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("duplicate attempt_id" in a
                            for a in result["anomalies"]))
        # Identity-folded variant is the same attempt too.
        rows[1]["attempt_id"] = "Attempt-X"
        with tempfile.TemporaryDirectory() as tmp:
            result = missions_result(tmp, rows)
        self.assertEqual(result["status"], "FAIL")
        # Control: unique attempt ids; unknown attempts are the
        # already-reported unknown-field anomaly, not duplicates.
        rows = [mission_row(id="m-1", attempt_id="m-1:attempt-1"),
                mission_row(id="m-2", attempt_id="m-2:attempt-1")]
        with tempfile.TemporaryDirectory() as tmp:
            result = missions_result(tmp, rows)
        self.assertEqual(result["status"], "PASS",
                         result["anomalies"])

    def test_h6602_completed_verified_acceptance_false_fails(self):
        row = mission_row(acceptance_test_passed=False)
        with tempfile.TemporaryDirectory() as tmp:
            result = missions_result(tmp, [row])
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("acceptance_test_passed=false" in a
                            for a in result["anomalies"]))
        # Controls: completed + acceptance-false without the
        # verification claim, and failed + acceptance-false, are
        # honest records (poor outcome, not contradiction).
        for overrides in (
                {"acceptance_test_passed": False,
                 "note_marked_independent_verification": False},
                {"status": "failed",
                 "acceptance_test_passed": False}):
            with tempfile.TemporaryDirectory() as tmp:
                result = missions_result(
                    tmp, [mission_row(**overrides)])
            self.assertEqual(result["status"], "PASS",
                             (overrides, result["anomalies"]))

    def test_h6603_autonomous_with_interventions_fails(self):
        row = mission_row(autonomous=True, intervention_count=5)
        with tempfile.TemporaryDirectory() as tmp:
            result = missions_result(tmp, [row])
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("autonomous=true" in a
                            for a in result["anomalies"]))
        for overrides in ({"autonomous": True,
                           "intervention_count": 0},
                          {"autonomous": False,
                           "intervention_count": 5}):
            with tempfile.TemporaryDirectory() as tmp:
                result = missions_result(
                    tmp, [mission_row(**overrides)])
            self.assertEqual(result["status"], "PASS",
                             (overrides, result["anomalies"]))

    def test_h6604_aggregate_disguised_by_granularity_fails(self):
        per_case = [
            {"toolkit_id": "tk-1", "test": "case-a",
             "status": "passed"},
            {"toolkit_id": "tk-1", "test": "case-b",
             "status": "passed"},
        ]
        for label in ("aggregated", "summary", "rollup", "case",
                      None):
            aggregate = {"scope": "tk-1", "toolkit_id": "tk-1",
                         "status": "passed", "tests_run": 100,
                         "tests_passed": 100}
            if label is not None:
                aggregate["granularity"] = label
            with tempfile.TemporaryDirectory() as tmp:
                result = toolkit_result(tmp, per_case + [aggregate])
            self.assertEqual(result["status"], "FAIL", label)
            # The 100/100 row must not count as a passed case.
            self.assertEqual(
                result["metrics"]["per_case"]["passed"], 2, label)
        # Unrecognised granularity is an anomaly, not a guess.
        rows = per_case + [{"toolkit_id": "tk-1", "test": "case-c",
                            "status": "passed",
                            "granularity": "mystery"}]
        with tempfile.TemporaryDirectory() as tmp:
            result = toolkit_result(tmp, rows)
        self.assertEqual(result["status"], "FAIL")
        # Control: labelled aggregate within its bound passes.
        rows = per_case + [{"granularity": "aggregate",
                            "scope": "tk-1", "toolkit_id": "tk-1",
                            "tests_run": 2, "tests_passed": 2}]
        with tempfile.TemporaryDirectory() as tmp:
            result = toolkit_result(tmp, rows)
        self.assertEqual(result["status"], "PASS",
                         result["anomalies"])

    def test_h6605_aggregate_scope_toolkit_mismatch_fails(self):
        per_case = [
            {"toolkit_id": "tk-1", "test": "case-a",
             "status": "passed"},
            {"toolkit_id": "tk-1", "test": "case-b",
             "status": "passed"},
            {"toolkit_id": "tk-2", "test": "case-c",
             "status": "passed"},
        ]
        # Scope names tk-2, toolkit_id says tk-1, counts fit tk-1.
        rows = per_case + [{"granularity": "aggregate",
                            "scope": "tk-2 regression suite",
                            "toolkit_id": "tk-1",
                            "tests_run": 2, "tests_passed": 2}]
        with tempfile.TemporaryDirectory() as tmp:
            result = toolkit_result(tmp, rows,
                                    toolkits=("tk-1", "tk-2"))
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("disagree" in a
                            for a in result["anomalies"]))
        # Scope naming tk-2 alone bounds by tk-2's one case.
        rows = per_case + [{"granularity": "aggregate",
                            "scope": "tk-2 regression suite",
                            "tests_run": 2, "tests_passed": 2}]
        with tempfile.TemporaryDirectory() as tmp:
            result = toolkit_result(tmp, rows,
                                    toolkits=("tk-1", "tk-2"))
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("exceeding the per-case evidence" in a
                            for a in result["anomalies"]))
        # Control: scope and toolkit_id agree.
        rows = per_case + [{"granularity": "aggregate",
                            "scope": "tk-1 regression suite",
                            "toolkit_id": "tk-1",
                            "tests_run": 2, "tests_passed": 2}]
        with tempfile.TemporaryDirectory() as tmp:
            result = toolkit_result(tmp, rows,
                                    toolkits=("tk-1", "tk-2"))
        self.assertEqual(result["status"], "PASS",
                         result["anomalies"])

    def test_h6606_contradictory_meta_beside_records_fails(self):
        records = [
            {"id": "s-1", "event_id": "e-1", "score": 70,
             "event_kind": "independent_regrade"},
            {"id": "s-2", "event_id": "e-2", "score": 90,
             "event_kind": "independent_regrade"},
        ]
        for payload in (
                {"records": records,
                 "meta": {"total": 999, "mean": 0}},
                {"records": records, "meta": {"total": 2,
                                              "mean": 0}},
                {"records": records, "total": 999},
                {"records": records,
                 "shadow": [{"id": "s-9", "score": 100,
                             "event_kind":
                             "independent_regrade"}]}):
            with tempfile.TemporaryDirectory() as tmp:
                write(tmp, "skills/skills.json",
                      json.dumps(payload))
                result = audit_skills(tmp)
            self.assertEqual(result["status"], "FAIL", payload)
            self.assertTrue(any("shadow" in a or
                                "contradict" in a
                                for a in result["anomalies"]),
                            result["anomalies"])
        # Control: meta agreeing with the records (mean 80).
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "skills/skills.json", json.dumps(
                {"records": records,
                 "meta": {"total": 2, "mean": 80}}))
            result = audit_skills(tmp)
        self.assertEqual(result["status"], "PASS",
                         result["anomalies"])

    def test_h6607_graph_id_type_confusion_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "graph/nodes.json", json.dumps(
                [{"id": 123, "type": "concept"},
                 {"id": "node-b", "type": "concept"}]))
            write(tmp, "graph/edges.json", json.dumps(
                [{"source": "123", "target": "node-b",
                  "type": "related"}]))
            result = audit_graph(tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("not a string" in a
                            for a in result["anomalies"]))
        # Non-string endpoint against string node ids likewise.
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "graph/nodes.json", json.dumps(
                [{"id": "123", "type": "concept"},
                 {"id": "node-b", "type": "concept"}]))
            write(tmp, "graph/edges.json", json.dumps(
                [{"source": 123, "target": "node-b",
                  "type": "related"}]))
            result = audit_graph(tmp)
        self.assertEqual(result["status"], "FAIL")
        # Control: string ids throughout pass.
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "graph/nodes.json", json.dumps(
                [{"id": "123", "type": "concept"},
                 {"id": "node-b", "type": "concept"}]))
            write(tmp, "graph/edges.json", json.dumps(
                [{"source": "123", "target": "node-b",
                  "type": "related"}]))
            result = audit_graph(tmp)
        self.assertEqual(result["status"], "PASS",
                         result["anomalies"])

    def test_h6610_write_report_symlink_inside_root_refused(self):
        # metrics.json symlink to another file inside the root:
        # writing must refuse and leave the target untouched,
        # at CLI level exactly as in the holdout case.
        with tempfile.TemporaryDirectory() as tmp:
            install_fixture(tmp)
            victim = write(tmp, "victim.txt", "data lama\n")
            report_dir = Path(tmp) / "reports" / "synthetic-release"
            report_dir.mkdir(parents=True)
            (report_dir / "metrics.json").symlink_to(victim)
            proc = subprocess.run(
                [sys.executable, str(ROOT / "auditor" / "run_all.py"),
                 "--release", "synthetic-release", "--root", tmp,
                 "--write-report"],
                capture_output=True, text=True, timeout=30)
            self.assertNotEqual(proc.returncode, 0, proc.stdout)
            self.assertEqual(victim.read_text(encoding="utf-8"),
                             "data lama\n")
        # Unit level: symlinked reports/ inside root, and a
        # hardlinked metrics.json, are likewise refused.
        report = {"release": "synthetic-release",
                  "overall_status": "PASS", "missing_evidence": 0,
                  "unresolved_anomalies": 0, "sections": {}}
        with tempfile.TemporaryDirectory() as tmp:
            elsewhere = Path(tmp) / "elsewhere"
            elsewhere.mkdir()
            (Path(tmp) / "reports").symlink_to(elsewhere)
            with self.assertRaises(ValueError):
                write_report(report, tmp)
            self.assertEqual(list(elsewhere.iterdir()), [])
        with tempfile.TemporaryDirectory() as tmp:
            victim = write(tmp, "victim.txt", "data lama\n")
            report_dir = Path(tmp) / "reports" / "synthetic-release"
            report_dir.mkdir(parents=True)
            try:
                (report_dir / "metrics.json").hardlink_to(victim)
            except OSError:
                self.skipTest("hardlinks unavailable")
            with self.assertRaises(ValueError):
                write_report(report, tmp)
            self.assertEqual(victim.read_text(encoding="utf-8"),
                             "data lama\n")
        # Control: plain report path writes normally, twice.
        with tempfile.TemporaryDirectory() as tmp:
            path = write_report(report, tmp)
            self.assertTrue(path.is_file())
            path = write_report(report, tmp)
            payload = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(payload["release"],
                             "synthetic-release")


if __name__ == "__main__":
    unittest.main()
