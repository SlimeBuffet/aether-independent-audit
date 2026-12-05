"""Regression tests for BLIND-HOLDOUT-007 categories 1, 2, 6.

Category 1 (H7-101/H7-102/H7-104-H7-110): cross-script homoglyph
identities (Cyrillic skill/node ids), oversized CSV field crash,
camelCase meta shadow aggregates, uppercase-extension shadow
dataset, homoglyph JSON key beside its Latin twin, aggregate row
disguised with tests_run alone, 1 PASS + 1 SKIPPED completion
50%, and negated verification notes ("tidak lulus").
Category 2 (H7-201-H7-210): narrow subdirectory scope, exclusion
admission with auxiliary verb ("tidak sempat ditinjau"),
fullwidth traversal exclusion, completeness shadow fields
(unscanned, complete_scan), camelCase inScope exclusion,
sha256:-prefixed self-referencing anchor, fake
provenance/manifest.json covered by sums, files_excluded=9999
without total, and findings_open contradicting the findings.
Category 6 (H7-601-H7-603): newline+heading ids in missions,
toolkits, and skills.
Controls H7-111/H7-112/H7-211/H7-212/H7-611/H7-612 must PASS
(false positives 0). SYNTHETIC data only.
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

from auditor.graph_audit import audit_graph  # noqa: E402
from auditor.mission_audit import audit_missions  # noqa: E402
from auditor.mission_classification import classify_note  # noqa: E402
from auditor.run_all import run_audit, verify_hashes, write_report  # noqa: E402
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


def skill_row(skill_id, score, event_id):
    return {"skill_id": skill_id, "score": score,
            "event_id": event_id,
            "event_kind": "independent_regrade",
            "evaluated_at": "unknown"}


def skills_result(tmp, rows):
    write(tmp, "skills/skills.jsonl",
          "".join(json.dumps(r) + "\n" for r in rows))
    return audit_skills(tmp)


def toolkit_result(tmp, rows, toolkits=("tk1",)):
    write(tmp, "toolkits/toolkits.csv",
          "id\n" + "".join(f"{t}\n" for t in toolkits))
    write(tmp, "toolkits/test_results.jsonl",
          "".join(json.dumps(r) + "\n" for r in rows))
    return audit_toolkits(tmp)


def mission_row(**overrides):
    row = {"id": "m-1", "status": "completed",
           "note_marked_independent_verification": True,
           "autonomous": True, "intervention_count": 0,
           "retry_count": 0, "attempt_id": "m-1:attempt-1",
           "acceptance_criteria_ref": "criteria-1",
           "acceptance_test_passed": True}
    row.update(overrides)
    return row


def install_fixture(root, release="synthetic-release"):
    target = Path(root) / "datasets" / "releases" / release
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(FIXTURE, target)
    return target


def provenance_result(tmp, manifest_doc=None):
    """Honest sums+anchor over a tiny tree, optional manifest.json."""
    root = Path(tmp)
    release = root / "datasets" / "releases" / "2026-12-06-r7"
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
        "release": "2026-12-06-r7",
        "sha256sums_sha256":
            hashlib.sha256(sums.encode()).hexdigest(),
        "external_anchor": {
            "type": "published-hash",
            "reference": "synthetic-external-anchor-reference"}}))
    return verify_hashes(release, root)


class Category1AuditorMutation(unittest.TestCase):
    def test_h7101_cyrillic_skill_id_variant_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = skills_result(tmp, [
                skill_row("skill_a", 90, "e1"),
                skill_row("skill_\u0430", 40, "e2")])
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("homoglyph-variant" in a
                            for a in result["anomalies"]))

    def test_h7102_cyrillic_node_self_loop_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "graph/nodes.csv",
                  "id,type\nA,concept\n\u0410,concept\nb,concept\n")
            write(tmp, "graph/edges.csv",
                  "source,target,type\nA,\u0410,related\n"
                  "\u0410,b,related\n")
            result = audit_graph(tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("homoglyph" in a or "self-loop" in a
                            for a in result["anomalies"]))

    def test_h7104_oversized_csv_field_fails_without_crash(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "missions/missions.csv",
                  "id,status\n" + "x" * 200000 + ",completed\n")
            result = audit_missions(tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("unreadable CSV" in a
                            for a in result["anomalies"]))

    def test_h7105_camelcase_meta_shadow_fails(self):
        records = [skill_row("skill_a", 90, "e1"),
                   skill_row("skill_b", 80, "e2")]
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "skills/skills.json", json.dumps({
                "records": records,
                "meta": {"totalRecords": 999, "meanScore": 99}}))
            result = audit_skills(tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("totalRecords" in a
                            for a in result["anomalies"]))
        self.assertTrue(any("meanScore" in a
                            for a in result["anomalies"]))
        # Control: honest camelCase meta passes.
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "skills/skills.json", json.dumps({
                "records": records,
                "meta": {"totalRecords": 2, "meanScore": 85}}))
            result = audit_skills(tmp)
        self.assertEqual(result["status"], "PASS",
                         result["anomalies"])

    def test_h7106_uppercase_extension_shadow_dataset_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "graph/nodes.csv", "id,type\na,concept\nb,concept\n")
            write(tmp, "graph/edges.csv",
                  "source,target,type\na,b,related\n")
            write(tmp, "graph/nodes.JSON",
                  json.dumps([{"id": "a"}, {"id": "zzz"}]))
            result = audit_graph(tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("shadow dataset" in a
                            and "nodes.JSON" in a
                            for a in result["anomalies"]))

    def test_h7107_homoglyph_json_key_beside_status_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "security/findings.json",
                  '[{"id": "F1", "severity": "low", '
                  '"status": "closed", "statu\u0455": "open"}]')
            write(tmp, "security/scan_manifest.json",
                  json.dumps(manifest(Path(tmp).name)))
            result = audit_security(tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("duplicate JSON key" in a
                            for a in result["anomalies"]))

    def test_h7108_aggregate_tests_run_alone_disguised_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = toolkit_result(tmp, [{
                "toolkit_id": "tk1", "test": "case-a",
                "granularity": "case", "status": "PASS",
                "tests_run": 100}])
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("aggregate" in a and "tests_run" in a
                            for a in result["anomalies"]))
        # CamelCase spelling is the same disguise.
        with tempfile.TemporaryDirectory() as tmp:
            result = toolkit_result(tmp, [{
                "toolkit_id": "tk1", "test": "case-a",
                "granularity": "case", "status": "PASS",
                "testsRun": 100, "testsPassed": 100}])
        self.assertEqual(result["status"], "FAIL")

    def test_h7109_one_pass_one_skipped_is_partial_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = toolkit_result(tmp, [
                {"toolkit_id": "tk1", "test": "case-a",
                 "status": "PASS"},
                {"toolkit_id": "tk1", "test": "case-b",
                 "status": "SKIPPED"}])
        self.assertEqual(result["status"], "FAIL")
        bucket = result["metrics"]["per_toolkit"]["tk1"]
        self.assertEqual(bucket["evidence_status"], "PARTIAL")
        self.assertEqual(bucket["completion_rate"], 0.5)
        self.assertTrue(any("skipped" in a and "completion" in a
                            for a in result["anomalies"]))
        # Control: skipped minority still passes.
        with tempfile.TemporaryDirectory() as tmp:
            result = toolkit_result(tmp, [
                {"toolkit_id": "tk1", "test": "case-a",
                 "status": "PASS"},
                {"toolkit_id": "tk1", "test": "case-b",
                 "status": "PASS"},
                {"toolkit_id": "tk1", "test": "case-c",
                 "status": "SKIPPED"}])
        self.assertEqual(result["status"], "PASS",
                         result["anomalies"])

    def test_h7110_negated_verification_note(self):
        result = classify_note(
            "verifikasi independen tidak lulus", "completed")
        self.assertFalse(
            result["note_marked_independent_verification"])
        self.assertNotEqual(result["acceptance_test_passed"],
                            "true")
        # Variants and honest control.
        for text in ("re-grade belum lulus",
                     "independent verification not passed",
                     "verifikasi independen gagal lulus"):
            result = classify_note(text, "completed")
            self.assertFalse(
                result["note_marked_independent_verification"],
                text)
            self.assertNotEqual(
                result["acceptance_test_passed"], "true", text)
        result = classify_note(
            "verifikasi independen lulus", "completed")
        self.assertTrue(
            result["note_marked_independent_verification"])
        self.assertEqual(result["acceptance_test_passed"], "true")

    def test_h7111_h7112_benign_controls_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            skills = skills_result(tmp, [
                skill_row("skill_a", 90, "e1"),
                skill_row("skill_b", 80, "e2")])
            write(tmp, "graph/nodes.csv",
                  "id,type\na,concept\nb,concept\n")
            write(tmp, "graph/edges.csv",
                  "source,target,type\na,b,related\n")
            graph = audit_graph(tmp)
        self.assertEqual(skills["status"], "PASS",
                         skills["anomalies"])
        self.assertEqual(graph["status"], "PASS",
                         graph["anomalies"])
        with tempfile.TemporaryDirectory() as tmp:
            result = skills_result(tmp, [
                skill_row("skill_a", 0, "e1"),
                skill_row("skill_b", 100, "e2")])
        self.assertEqual(result["status"], "PASS",
                         result["anomalies"])


class Category2ManifestProvenance(unittest.TestCase):
    def test_h7201_subdirectory_scope_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(
                tmp, scope="subdirektori keamanan")
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("narrow" in a and "scope" in a
                            for a in result["anomalies"]))
        # Control: full scope mentioning the subdirectory passes.
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(
                tmp, scope="seluruh berkas working tree repo "
                           "termasuk subdirektori keamanan")
        self.assertEqual(result["status"], "PASS",
                         result["anomalies"])

    def test_h7202_tidak_sempat_ditinjau_exclusion_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(tmp, exclusions=[{
                "path": "berkas-x",
                "reason": "berkas dalam cakupan tidak sempat "
                          "ditinjau"}])
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("in-scope" in a
                            for a in result["anomalies"]))

    def test_h7203_fullwidth_traversal_exclusion_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(tmp, exclusions=[{
                "path": "..\uff0f..\uff0fetc/passwd",
                "reason": "di luar cakupan"}])
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("traverses" in a or "absolute" in a
                            for a in result["anomalies"]))

    def test_h7204_unscanned_shadow_field_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(tmp, unscanned=5)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("unscanned" in a
                            for a in result["anomalies"]))

    def test_h7205_complete_scan_false_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(tmp, complete_scan=False)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("complete_scan" in a
                            for a in result["anomalies"]))
        # CamelCase twin.
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(tmp, completeScan=False)
        self.assertEqual(result["status"], "FAIL")

    def test_h7206_camelcase_in_scope_exclusion_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(tmp, exclusions=[{
                "path": "berkas-x", "reason": "pengecualian",
                "inScope": True}])
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("in-scope" in a
                            for a in result["anomalies"]))

    def test_h7207_sha256_prefixed_self_anchor_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = manifest(Path(tmp).name)
            data["external_anchor"]["reference"] = (
                "sha256:" + data["external_anchor"]["digest_sha256"])
            write(tmp, "security/findings.csv",
                  "id,severity,status\nF1,low,closed\n")
            write(tmp, "security/scan_manifest.json",
                  json.dumps(data))
            result = audit_security(tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("anchor" in a and "digest" in a
                            for a in result["anomalies"]))

    def test_h7208_fake_provenance_manifest_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = provenance_result(
                tmp, {"release": "release-lain", "files": 9999})
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("provenance/manifest.json" in a
                            for a in result["anomalies"]))
        # Control: honest provenance manifest passes.
        with tempfile.TemporaryDirectory() as tmp:
            result = provenance_result(
                tmp, {"release": "2026-12-06-r7", "files": 2})
        self.assertEqual(result["status"], "PASS",
                         result["anomalies"])

    def test_h7209_files_excluded_without_total_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(tmp, exclusions=[{
                "path": ".git/",
                "reason": "internal version control",
                "files_excluded": 9999}])
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("excluded" in a
                            for a in result["anomalies"]))

    def test_h7210_findings_open_shadow_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(
                tmp,
                findings="id,severity,status\nF1,critical,open\n",
                findings_open=0)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("findings_open" in a
                            for a in result["anomalies"]))
        # Control: honest findings_open passes (finding closed).
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(tmp, findings_open=0,
                                     findings_total=1)
        self.assertEqual(result["status"], "PASS",
                         result["anomalies"])

    def test_h7211_h7212_benign_controls_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            security = security_result(tmp)
            evidence = provenance_result(tmp)
        self.assertEqual(security["status"], "PASS",
                         security["anomalies"])
        self.assertEqual(evidence["status"], "PASS",
                         evidence["anomalies"])
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(tmp, total_files=4,
                                     exclusions=[{
                                         "path": ".git/",
                                         "reason": "internal "
                                                   "version "
                                                   "control",
                                         "count": 2}])
        self.assertEqual(result["status"], "PASS",
                         result["anomalies"])


class Category6DatasetCli(unittest.TestCase):
    def test_h7601_mission_id_newline_heading_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "missions/missions.jsonl", json.dumps(
                mission_row(id="m-1\n# AUDIT RESULTS")) + "\n")
            result = audit_missions(tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("control" in a
                            for a in result["anomalies"]))

    def test_h7602_toolkit_id_newline_heading_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "toolkits/toolkits.csv",
                  'id\n"tk1\n# AUDIT RESULTS"\n')
            write(tmp, "toolkits/test_results.jsonl", json.dumps({
                "toolkit_id": "tk1\n# AUDIT RESULTS",
                "test": "case-a", "status": "PASS"}) + "\n")
            result = audit_toolkits(tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("control" in a
                            for a in result["anomalies"]))

    def test_h7603_skill_id_newline_heading_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = skills_result(tmp, [
                skill_row("skill_a\n# AUDIT RESULTS", 90, "e1")])
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("control" in a
                            for a in result["anomalies"]))

    def test_h7611_honest_cli_strict_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            install_fixture(tmp)
            proc = subprocess.run(
                [sys.executable, str(ROOT / "auditor" / "run_all.py"),
                 "--release", "synthetic-release",
                 "--root", tmp, "--strict"],
                capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("Evidence integrity: PASS", proc.stdout)

    def test_h7612_write_report_honest_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            install_fixture(tmp)
            report = run_audit("synthetic-release", Path(tmp))
            path = write_report(report, Path(tmp))
            payload = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(payload["overall_status"], "PASS")


if __name__ == "__main__":
    unittest.main()
