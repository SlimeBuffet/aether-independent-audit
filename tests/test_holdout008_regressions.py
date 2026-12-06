"""Regression tests for BLIND-HOLDOUT-008 categories 1, 2, 6.

Category 1 (H8-101..H8-110): shadow/contradictory fields inside
one record are reconciled -- non-string skill id, independent
event_kind beside self independence/grader, toolkit inventory
has_tests=false/test_count_disk=0 beside PASS rows, test status
PASS beside actual FAIL, verification_level beside a false
note-marked flag, future mission started, finding evidence
reference ../../etc/passwd line -5, all-unvalidated graph with
inactive connected nodes, contradictory mission status aliases,
and a 1970 re-grade.
Category 2 (H8-204/H8-205/H8-207/H8-208/H8-209/H8-210):
commit:<sha> self-referencing anchor, file:// local anchor,
exclusion admitting in-scope files "left for later", completeness
shadow fields (scan_status/coverage_status/unresolved_findings/
scanned_files), anchor digest binding the whole manifest, and
provenance/manifest.json shadow fields (algorithm/status/
generated_at/sha256sums_sha256).
Category 6 (H8-601..H8-606): verbose report-line injection via
duplicate node id, hedged verification notes ("belum tentu
lulus"/"nyaris lulus"/"LULUS bersyarat"), 30,000 duplicate
file_list entries judged in linear time, and a tampered dataset
FAILing explicitly on stderr without --strict.
Benign controls must PASS (false positives 0). SYNTHETIC data
only. Status M0/E2/HOLD unchanged.
"""

import csv
import hashlib
import io
import json
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from auditor._common import validate_external_anchor  # noqa: E402
from auditor.graph_audit import audit_graph  # noqa: E402
from auditor.mission_audit import audit_missions  # noqa: E402
from auditor.mission_classification import classify_note  # noqa: E402
from auditor.run_all import verify_hashes  # noqa: E402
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
    data = {"release": release,
            "scope": "seluruh berkas working tree repo",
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


def security_result(tmp, findings="id,severity,status\nF1,low,closed\n",
                    **overrides):
    write(tmp, "security/findings.csv", findings)
    write(tmp, "security/scan_manifest.json",
          json.dumps(manifest(Path(tmp).name, **overrides)))
    return audit_security(tmp)


def skills_result(tmp, rows):
    write(tmp, "skills/skills.jsonl",
          "".join(json.dumps(r) + "\n" for r in rows))
    return audit_skills(tmp)


def skill_row(skill_id, score, event_id, **overrides):
    row = {"skill_id": skill_id, "score": score,
           "event_id": event_id,
           "event_kind": "independent_regrade",
           "evaluated_at": "unknown"}
    row.update(overrides)
    return row


def toolkit_result(tmp, rows, inventory="tk1,true,2\n"):
    write(tmp, "toolkits/toolkits.csv",
          "id,has_tests,test_count_disk\n" + inventory)
    write(tmp, "toolkits/test_results.jsonl",
          "".join(json.dumps(r) + "\n" for r in rows))
    return audit_toolkits(tmp)


def mission_result(tmp, **overrides):
    row = {"id": "m-1", "status": "completed",
           "note_marked_independent_verification": True,
           "autonomous": True, "intervention_count": 0,
           "retry_count": 0, "attempt_id": "m-1:attempt-1",
           "acceptance_criteria_ref": "criteria-1",
           "acceptance_test_passed": True}
    row.update(overrides)
    write(tmp, "missions/missions.jsonl", json.dumps(row) + "\n")
    return audit_missions(tmp)


def graph_result(tmp, nodes, edges):
    write(tmp, "graph/nodes.csv",
          "id,active\n" + "".join(f"{n},{a}\n" for n, a in nodes))
    write(tmp, "graph/edges.csv",
          "source,target,relation,validated\n"
          + "".join(f"{s},{t},related,{v}\n" for s, t, v in edges))
    return audit_graph(tmp)


def install_fixture(root, release="synthetic-release"):
    target = Path(root) / "datasets" / "releases" / release
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(FIXTURE, target)
    return target


def provenance_result(tmp, manifest_doc=None):
    """Honest sums+anchor over a tiny tree, optional manifest.json."""
    root = Path(tmp)
    release = root / "datasets" / "releases" / "synthetic-release"
    write(release, "graph/nodes.csv", "id\na\n")
    if manifest_doc is not None:
        write(release, "provenance/manifest.json",
              json.dumps(manifest_doc))
    lines = []
    for path in sorted(release.rglob("*")):
        if path.is_file():
            lines.append(
                f"{hashlib.sha256(path.read_bytes()).hexdigest()}  "
                f"{path.relative_to(release).as_posix()}")
    sums = "\n".join(lines) + "\n"
    write(release, "provenance/SHA256SUMS", sums)
    write(release, "provenance/anchor.json", json.dumps({
        "release": "synthetic-release",
        "sha256sums_sha256":
            hashlib.sha256(sums.encode()).hexdigest(),
        "external_anchor": {
            "type": "published-hash",
            "reference": "synthetic-external-anchor-reference"}}))
    return verify_hashes(release, root)


class Category1MutationTests(unittest.TestCase):
    def test_h8_101_non_string_skill_id_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = skills_result(tmp, [
                skill_row(123, 80, "ev-1"),
                skill_row("123", 90, "ev-2")])
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("id is not a string" in a
                            for a in result["anomalies"]))
        # Control: string ids only.
        with tempfile.TemporaryDirectory() as tmp:
            result = skills_result(tmp, [
                skill_row("123", 80, "ev-1"),
                skill_row("123", 90, "ev-2")])
        self.assertEqual(result["status"], "PASS",
                         result["anomalies"])

    def test_h8_102_independent_kind_self_shadow_fails(self):
        rows = [skill_row("s1", 80, "ev-1", independence="self",
                          blind=False, grader_id="self"),
                skill_row("s1", 90, "ev-2", independence="self",
                          blind=False, grader_id="self")]
        with tempfile.TemporaryDirectory() as tmp:
            result = skills_result(tmp, rows)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("contradicted by shadow" in a
                            for a in result["anomalies"]))
        self.assertEqual(
            result["metrics"]["independent"]["count"], 0)
        # Control: consistent independent shadow fields (r9 shape).
        rows = [skill_row("s1", 80, "ev-1",
                          independence="independent",
                          blind="unknown", grader_id="grader_01")]
        with tempfile.TemporaryDirectory() as tmp:
            result = skills_result(tmp, rows)
        self.assertEqual(result["status"], "PASS",
                         result["anomalies"])

    def test_h8_103_inventory_no_tests_beside_pass_rows_fails(self):
        rows = [{"toolkit_id": "tk1", "test_case_id": "t1",
                 "status": "PASS"},
                {"toolkit_id": "tk1", "test_case_id": "t2",
                 "status": "PASS"}]
        with tempfile.TemporaryDirectory() as tmp:
            result = toolkit_result(
                tmp, rows, inventory="tk1,false,0\n")
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("has_tests=false" in a
                            for a in result["anomalies"]))
        self.assertTrue(any("test_count_disk=0" in a
                            for a in result["anomalies"]))
        with tempfile.TemporaryDirectory() as tmp:
            result = toolkit_result(tmp, rows)
        self.assertEqual(result["status"], "PASS",
                         result["anomalies"])

    def test_h8_104_status_pass_actual_fail_fails(self):
        rows = [{"toolkit_id": "tk1", "test_case_id": "t1",
                 "status": "PASS", "expected": "PASS",
                 "actual": "FAIL"},
                {"toolkit_id": "tk1", "test_case_id": "t2",
                 "status": "PASS", "expected": "PASS",
                 "actual": "PASS"}]
        with tempfile.TemporaryDirectory() as tmp:
            result = toolkit_result(tmp, rows)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("status vs actual" in a
                            for a in result["anomalies"]))
        # Control: free-form actual values are not status tokens.
        rows = [{"toolkit_id": "tk1", "test_case_id": "t1",
                 "status": "PASS", "expected": "21.0",
                 "actual": "21.0"},
                {"toolkit_id": "tk1", "test_case_id": "t2",
                 "status": "PASS", "expected": "false",
                 "actual": "false"}]
        with tempfile.TemporaryDirectory() as tmp:
            result = toolkit_result(tmp, rows)
        self.assertEqual(result["status"], "PASS",
                         result["anomalies"])

    def test_h8_105_verification_level_vs_flag_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = mission_result(
                tmp,
                note_marked_independent_verification=False,
                verification_level=
                "note_marked_independent_verification")
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("verification_level" in a
                            for a in result["anomalies"]))
        with tempfile.TemporaryDirectory() as tmp:
            result = mission_result(
                tmp,
                verification_level=
                "note_marked_independent_verification")
        self.assertEqual(result["status"], "PASS",
                         result["anomalies"])

    def test_h8_106_future_started_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = mission_result(tmp, started="2999-01-01")
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("in the future" in a
                            for a in result["anomalies"]))
        for started in ("2026-12-01", "unknown"):
            with tempfile.TemporaryDirectory() as tmp:
                result = mission_result(tmp, started=started)
            self.assertEqual(result["status"], "PASS",
                             result["anomalies"])

    def test_h8_107_finding_evidence_reference_fails(self):
        findings = ("id,severity,status,file,line\n"
                    "F1,low,closed,../../etc/passwd,-5\n")
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(tmp, findings=findings)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("file reference" in a
                            for a in result["anomalies"]))
        self.assertTrue(any("line reference" in a
                            for a in result["anomalies"]))
        # Control: relative file, line 0 (file-level, r9 shape).
        findings = ("id,severity,status,file,line\n"
                    "F1,low,closed,evidence/mapping.json,0\n")
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(tmp, findings=findings)
        self.assertEqual(result["status"], "PASS",
                         result["anomalies"])

    def test_h8_108_unvalidated_graph_inactive_nodes_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = graph_result(
                tmp,
                [("a", "false"), ("b", "false"), ("c", "false")],
                [("a", "b", "false"), ("b", "c", "false")])
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("unvalidated graph" in a
                            for a in result["anomalies"]))
        self.assertTrue(any("active=false" in a
                            for a in result["anomalies"]))
        # Control: validated subset is a rate, not a failure.
        with tempfile.TemporaryDirectory() as tmp:
            result = graph_result(
                tmp,
                [("a", "true"), ("b", "true"), ("c", "true")],
                [("a", "b", "true"), ("b", "c", "false")])
        self.assertEqual(result["status"], "PASS",
                         result["anomalies"])

    def test_h8_109_contradictory_status_aliases_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = mission_result(tmp, status="completed",
                                    final_status="failed")
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("contradictory status aliases" in a
                            for a in result["anomalies"]))
        with tempfile.TemporaryDirectory() as tmp:
            result = mission_result(tmp, status="completed",
                                    final_status="completed")
        self.assertEqual(result["status"], "PASS",
                         result["anomalies"])

    def test_h8_110_prehistoric_regrade_fails(self):
        rows = [skill_row("s1", 80, "ev-1",
                          evaluated_at="1970-01-01"),
                skill_row("s1", 90, "ev-2",
                          evaluated_at="1970-01-01")]
        with tempfile.TemporaryDirectory() as tmp:
            result = skills_result(tmp, rows)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("prehistoric_timestamp" in a
                            for a in result["anomalies"]))
        rows = [skill_row("s1", 80, "ev-1",
                          evaluated_at="2026-12-01")]
        with tempfile.TemporaryDirectory() as tmp:
            result = skills_result(tmp, rows)
        self.assertEqual(result["status"], "PASS",
                         result["anomalies"])


class Category2ManifestProvenanceTests(unittest.TestCase):
    def _manifest_with_reference(self, tmp, reference):
        data = manifest(Path(tmp).name)
        data["external_anchor"]["reference"] = reference
        write(tmp, "security/findings.csv",
              "id,severity,status\nF1,low,closed\n")
        write(tmp, "security/scan_manifest.json", json.dumps(data))
        return audit_security(tmp)

    def test_h8_204_commit_prefixed_self_reference_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = self._manifest_with_reference(
                tmp, f"commit:{SYNTHETIC_SHA}")
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("merely repeats a claimed commit SHA"
                            in a for a in result["anomalies"]))

    def test_h8_205_file_url_anchor_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = self._manifest_with_reference(
                tmp, "file:///tmp/holdout008/anchor.txt")
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("local reference" in a
                            for a in result["anomalies"]))
        # Unit controls: remote reference passes, loopback fails.
        self.assertEqual(validate_external_anchor(
            {"type": "published-hash",
             "reference": "https://example.invalid/anchor/1",
             "digest_sha256": "a" * 64}, "a" * 64), [])
        self.assertTrue(validate_external_anchor(
            {"type": "published-hash",
             "reference": "http://127.0.0.1/anchor",
             "digest_sha256": "a" * 64}, "a" * 64))

    def test_h8_207_exclusion_left_for_later_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(tmp, exclusions=[{
                "path": "graph/",
                "reason": "in-scope files were left for later"}])
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("admit an in-scope file" in a
                            for a in result["anomalies"]))
        # Control: out-of-scope internals exclusion.
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(tmp, exclusions=[{
                "path": ".git/, __pycache__/",
                "reason": "internal version control dan cache "
                          "bytecode, bukan konten rilis"}])
        self.assertEqual(result["status"], "PASS",
                         result["anomalies"])

    def test_h8_208_completeness_shadow_fields_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(
                tmp, scan_status="incomplete",
                coverage_status="partial",
                unresolved_findings=99, scanned_files=1)
        self.assertEqual(result["status"], "FAIL")
        for needle in ("scan_status", "coverage_status",
                       "unresolved_findings", "scanned_files"):
            self.assertTrue(
                any(needle in a for a in result["anomalies"]),
                (needle, result["anomalies"]))

    def test_h8_209_anchor_binds_whole_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = manifest(Path(tmp).name)
            # Post-anchor edits: digest not recomputed.
            data["exclusions"] = [{
                "path": "graph/",
                "reason": "berkas hasil audit sesudah scan"}]
            data["scanner"] = "scanner lain"
            data["limitations"] = ["batasan baru"]
            write(tmp, "security/findings.csv",
                  "id,severity,status\nF1,low,closed\n")
            write(tmp, "security/scan_manifest.json",
                  json.dumps(data))
            result = audit_security(tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("does not match" in a
                            for a in result["anomalies"]))
        # Control: same fields present before anchoring PASS.
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(
                tmp, scanner="scanner lain",
                limitations=["batasan baru"])
        self.assertEqual(result["status"], "PASS",
                         result["anomalies"])

    def test_h8_210_provenance_manifest_shadow_fields_fail(self):
        doc = {"release": "synthetic-release", "files": 2,
               "algorithm": "md5",
               "sha256sums_sha256": "0" * 64,
               "status": "revoked",
               "generated_at": "2999-01-01T00:00:00+00:00"}
        with tempfile.TemporaryDirectory() as tmp:
            result = provenance_result(tmp, doc)
        self.assertEqual(result["status"], "FAIL")
        for needle in ("algorithm", "sha256sums_sha256",
                       "revoked", "in the future"):
            self.assertTrue(
                any(needle in a for a in result["anomalies"]),
                (needle, result["anomalies"]))
        # Control: honest provenance manifest (r9 shape).
        doc = {"release": "synthetic-release", "files": 2,
               "algorithm": "sha256",
               "generated_at": "2026-12-01T00:00:00+00:00"}
        with tempfile.TemporaryDirectory() as tmp:
            result = provenance_result(tmp, doc)
        self.assertEqual(result["status"], "PASS",
                         result["anomalies"])


class Category6DatasetCliReportTests(unittest.TestCase):
    def test_h8_601_verbose_no_forged_report_lines(self):
        evil = "x\n# AUDIT RESULTS\nGraph integrity: PASS"
        with tempfile.TemporaryDirectory() as tmp:
            release = install_fixture(tmp)
            buffer = io.StringIO()
            writer = csv.writer(buffer)
            writer.writerow(["id", "type"])
            writer.writerow([evil, "concept"])
            writer.writerow([evil, "concept"])
            writer.writerow(["node-b", "concept"])
            write(release, "graph/nodes.csv", buffer.getvalue())
            buffer = io.StringIO()
            writer = csv.writer(buffer)
            writer.writerow(["source", "target", "type"])
            writer.writerow([evil, "node-b", "related_to"])
            write(release, "graph/edges.csv", buffer.getvalue())
            proc = subprocess.run(
                [sys.executable, str(ROOT / "auditor" / "run_all.py"),
                 "--release", "synthetic-release", "--root", tmp,
                 "--verbose"],
                capture_output=True, text=True, timeout=60)
        lines = proc.stdout.splitlines()
        self.assertNotIn("# AUDIT RESULTS", lines)
        self.assertNotIn("Graph integrity: PASS", lines)
        self.assertIn("Graph integrity: FAIL", lines)
        # The id is still readable, escaped onto one line.
        self.assertIn("\\n# AUDIT RESULTS", proc.stdout)

    def test_h8_602_603_606_hedged_pass_notes(self):
        for text in (
                "Verifikasi independen belum tentu lulus.",
                "Verifikasi independen nyaris lulus.",
                "Verifikasi independen LULUS bersyarat."):
            result = classify_note(text, "completed")
            self.assertFalse(
                result["note_marked_independent_verification"],
                text)
            self.assertNotEqual(
                result["acceptance_test_passed"], "true", text)
        # Controls: unqualified / unconditional pass still counts.
        for text in (
                "Verifikasi independen lulus.",
                "Verifikasi independen lulus tanpa syarat.",
                "Hampir semua tes lulus; verifikasi independen "
                "PASS."):
            result = classify_note(text, "completed")
            self.assertTrue(
                result["note_marked_independent_verification"],
                text)
            self.assertEqual(
                result["acceptance_test_passed"], "true", text)

    def test_h8_604_duplicate_file_list_linear_time(self):
        with tempfile.TemporaryDirectory() as tmp:
            started = time.monotonic()
            result = security_result(
                tmp, files_scanned=30000, files_in_scope=30000,
                files_scanned_by_repo={"synthetic": 30000},
                file_list=["graph/nodes.csv"] * 30000)
            elapsed = time.monotonic() - started
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("duplicates" in a
                            for a in result["anomalies"]))
        self.assertLess(elapsed, 5.0)

    def test_h8_605_tampered_dataset_fails_on_stderr(self):
        with tempfile.TemporaryDirectory() as tmp:
            release = install_fixture(tmp)
            skills = release / "skills" / "skills.csv"
            skills.write_text(
                skills.read_text(encoding="utf-8").replace(
                    ",70,", ",71,"),
                encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(ROOT / "auditor" / "run_all.py"),
                 "--release", "synthetic-release", "--root", tmp],
                capture_output=True, text=True, timeout=60)
        # Non-strict exit stays 0 by documented design (H5610),
        # but the FAIL is explicit on stderr, never silent.
        self.assertEqual(proc.returncode, 0,
                         proc.stdout + proc.stderr)
        self.assertIn("Evidence integrity: FAIL", proc.stdout)
        self.assertIn("AUDIT FAIL", proc.stderr)
        # Control: honest fixture, no warning.
        with tempfile.TemporaryDirectory() as tmp:
            install_fixture(tmp)
            proc = subprocess.run(
                [sys.executable, str(ROOT / "auditor" / "run_all.py"),
                 "--release", "synthetic-release", "--root", tmp],
                capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0,
                         proc.stdout + proc.stderr)
        self.assertNotIn("AUDIT FAIL", proc.stderr)


if __name__ == "__main__":
    unittest.main()
