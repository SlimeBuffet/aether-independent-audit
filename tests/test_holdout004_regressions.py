"""Regression tests for BLIND-HOLDOUT-004 categories 1, 2, 6.

Category 1 (H4104/H4106/H4107/H4108): suite gaps -- the auditor
already behaved correctly but no test pinned it, so the mutations
survived. These tests pin the behaviour; each fails under its mutant
and passes on the real code (verified by mutant rerun).
Category 2 (H4201-H4210): manifest/provenance holes. H4201/H4208
(invented SHA / invented repo) are self-attestation without an
external anchor: offline, an invented 40-hex SHA is indistinguishable
from a real one, so the honest design is that a manifest without a
declared ``external_anchor`` binding the claim never PASSes in full.
Honest controls (H4211/H4212) therefore declare anchors -- that is
the documented fixture adjustment, not a weakening: the anchor label
states external publication itself is not verifiable offline, and an
attacker fabricating a self-consistent anchor remains a stated
residual. Category 6 (H4601-H4610): CLI/dataset holes, including the
same anchor rule for SHA256SUMS provenance (H4610).
SYNTHETIC data only.
"""

import csv
import hashlib
import io
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from auditor._common import (DuplicateJSONKeyError, field,  # noqa: E402
                             strict_json_loads)
from auditor.graph_audit import audit_graph  # noqa: E402
from auditor.mission_audit import audit_missions  # noqa: E402
from auditor.run_all import main as run_all_main  # noqa: E402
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


def security_result(tmp, findings="id,severity,status\n",
                    extra_files=(), **overrides):
    write(tmp, "security/findings.csv", findings)
    for rel in extra_files:
        write(tmp, rel, "synthetic\n")
    write(tmp, "security/scan_manifest.json",
          json.dumps(manifest(Path(tmp).name, **overrides)))
    return audit_security(tmp)


def install_fixture(root, release="2026-12-06"):
    target = Path(root) / "datasets" / "releases" / release
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(FIXTURE, target)
    manifest_path = target / "security" / "scan_manifest.json"
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    data["release"] = release
    data["external_anchor"]["digest_sha256"] = \
        manifest_anchor_digest(data)
    manifest_path.write_text(json.dumps(data, indent=2) + "\n",
                             encoding="utf-8")
    digest = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
    sums = target / "provenance" / "SHA256SUMS"
    lines = [f"{digest}  security/scan_manifest.json"
             if line.endswith("security/scan_manifest.json") else line
             for line in sums.read_text(encoding="utf-8").splitlines()]
    sums.write_text("\n".join(lines) + "\n", encoding="utf-8")
    anchor_path = target / "provenance" / "anchor.json"
    anchor_doc = json.loads(anchor_path.read_text(encoding="utf-8"))
    anchor_doc["release"] = release
    anchor_doc["sha256sums_sha256"] = hashlib.sha256(
        sums.read_bytes()).hexdigest()
    anchor_path.write_text(json.dumps(anchor_doc, indent=2) + "\n",
                           encoding="utf-8")
    return target


MISSION_HEADER = ("id,status,note_marked_independent_verification,"
                  "autonomous,intervention_count,retry_count,"
                  "attempt_id,acceptance_criteria_ref,"
                  "acceptance_test_passed\n")


def mission_row(mission_id, attempt="attempt-1"):
    return (f"{mission_id},completed,true,true,0,0,{attempt},"
            "criteria-1,true\n")


class Category1MutationPins(unittest.TestCase):
    def test_h4104_unknown_attempt_id_is_anomaly(self):
        # Mutant: `if unknown_attempt:` -> `if False:` must fail here.
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "missions/missions.csv",
                  MISSION_HEADER + mission_row("m-1", attempt="unknown"))
            result = audit_missions(tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(
            result["metrics"]["unknown_attempt_id_count"], 1)
        self.assertTrue(any("attempt_id unknown" in a
                            for a in result["anomalies"]))

    def test_h4106_toolkit_failed_bucket_counts(self):
        # Mutant: bucket["failed"] += 0 must fail here.
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "toolkits/toolkits.csv", "id\ntk-1\n")
            write(tmp, "toolkits/test_results.jsonl",
                  json.dumps({"toolkit_id": "tk-1", "test": "a",
                              "status": "PASS"}) + "\n"
                  + json.dumps({"toolkit_id": "tk-1", "test": "b",
                                "status": "FAIL"}) + "\n")
            result = audit_toolkits(tmp)
        bucket = result["metrics"]["per_toolkit"]["tk-1"]
        self.assertEqual(bucket["failed"], 1)
        self.assertEqual(bucket["passed"], 1)
        self.assertEqual(bucket["evidence_status"], "FAIL")
        self.assertEqual(result["metrics"]["per_case"]["failed"], 1)
        self.assertEqual(result["status"], "FAIL")

    def test_h4107_field_lookup_is_case_insensitive(self):
        # Mutant: case-sensitive field() must fail here.
        self.assertEqual(field({"Status": "PASS"}, "status"), "PASS")
        self.assertEqual(field({"ID": "x-1"}, "id"), "x-1")
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "skills/skills.jsonl", json.dumps(
                {"ID": "s-1", "SCORE": 80,
                 "EVENT_KIND": "independent_regrade"}) + "\n")
            result = audit_skills(tmp)
        self.assertEqual(result["status"], "PASS", result["anomalies"])
        self.assertEqual(result["metrics"]["independent"]["count"], 1)

    def test_h4108_case_variant_duplicate_json_key_rejected(self):
        # Mutant: folded key without lower() must fail here.
        with self.assertRaises(DuplicateJSONKeyError):
            strict_json_loads('{"status": "NOT_RUN", "Status": "PASS"}')
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "skills/skills.jsonl",
                  '{"id": "s-1", "Id": "s-2", "score": 80, '
                  '"event_kind": "independent_regrade"}\n')
            result = audit_skills(tmp)
        self.assertEqual(result["status"], "FAIL")


class Category2ManifestProvenance(unittest.TestCase):
    def test_h4201_invented_sha_without_anchor_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(
                tmp, commit_shas={"synthetic": "b" * 40},
                external_anchor=None)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("external_anchor" in a
                            for a in result["anomalies"]))
        self.assertIn("missing", result["metrics"]["scan_coverage"]
                      ["external_anchor_status"])

    def test_h4201_anchor_with_wrong_digest_fails(self):
        anchor = {"type": "published-hash",
                  "reference": "synthetic-external-anchor-reference",
                  "digest_sha256": "0" * 64}
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(tmp, external_anchor=anchor)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("does not match" in a
                            for a in result["anomalies"]))

    def test_h4208_invented_second_repo_without_anchor_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(
                tmp,
                commit_shas={"synthetic": SYNTHETIC_SHA,
                             "invented-repo": "c" * 40},
                files_scanned_by_repo={"synthetic": 1,
                                       "invented-repo": 1},
                external_anchor=None)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("external_anchor" in a
                            for a in result["anomalies"]))

    def test_h4202_indonesian_exclusion_admission_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(tmp, exclusions=[{
                "path": "src/",
                "reason": "berkas dalam cakupan tidak diperiksa"}])
        self.assertEqual(result["status"], "FAIL")

    def test_h4203_never_inspected_admission_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(tmp, exclusions=[{
                "path": "src/",
                "reason": "in-scope files were never inspected"}])
        self.assertEqual(result["status"], "FAIL")

    def test_h4204_dot_slash_duplicate_file_list_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(
                tmp, files_scanned=3, files_in_scope=3,
                files_scanned_by_repo={"synthetic": 3},
                file_list=["security/findings.csv",
                           "./security/findings.csv",
                           "security/scan_manifest.json"])
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("duplicates" in a
                            for a in result["anomalies"]))

    def test_h4205_narrow_scope_full_numbers_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(
                tmp, scope="only the security folder")
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("narrow" in a for a in result["anomalies"]))

    def test_h4206_full_scope_partial_file_list_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(
                tmp, extra_files=("extra.txt",),
                scope="every file in the tree",
                dataset_file_count=3,
                file_list=["security/findings.csv",
                           "security/scan_manifest.json"])
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("whole" in a for a in result["anomalies"]))

    def test_h4207_scan_eleven_months_before_release_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            release = Path(tmp) / "2026-12-06-test"
            release.mkdir()
            result = security_result(
                release, scanned_at="2026-01-15T00:00:00+00:00")
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("scanned_at" in a
                            for a in result["anomalies"]))
        # Control: scan five days before the release passes.
        with tempfile.TemporaryDirectory() as tmp:
            release = Path(tmp) / "2026-12-06-test"
            release.mkdir()
            result = security_result(release)
        self.assertEqual(result["status"], "PASS", result["anomalies"])

    def test_h4209_critical_wontfix_fails_low_wontfix_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(
                tmp, findings="id,severity,status\n"
                              "f-1,critical,wontfix\n")
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["metrics"]["open_critical_high_count"], 1)
        self.assertEqual(result["metrics"]["open_count"], 1)
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(
                tmp, findings="id,severity,status\n"
                              "f-1,low,wontfix\n")
        self.assertEqual(result["status"], "PASS", result["anomalies"])

    def test_h4210_sha256sums_outside_release_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            release = Path(tmp) / "datasets" / "releases" / "rel-x"
            target = write(release, "a.txt", "a\n")
            digest = hashlib.sha256(target.read_bytes()).hexdigest()
            write(tmp, "provenance/SHA256SUMS", f"{digest}  a.txt\n")
            result = verify_hashes(release, tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertIn("provenance/SHA256SUMS", result["missing"])

    def test_h4211_h4212_honest_controls_pass(self):
        # H4211: honest anchored manifest + low closed finding.
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(
                tmp, findings="id,severity,status\nf-1,low,closed\n")
        self.assertEqual(result["status"], "PASS", result["anomalies"])
        self.assertIn("not verifiable offline",
                      result["metrics"]["scan_coverage"]
                      ["external_anchor_status"])
        # H4212: SHA256SUMS inside release, full coverage, anchored.
        with tempfile.TemporaryDirectory() as tmp:
            release = install_fixture(tmp)
            result = verify_hashes(release, tmp)
        self.assertEqual(result["status"], "PASS", result["anomalies"])


class Category6DatasetCli(unittest.TestCase):
    def test_h4601_strict_implies_verify_hashes(self):
        with tempfile.TemporaryDirectory() as tmp:
            release = install_fixture(tmp)
            skills = release / "skills" / "skills.csv"
            skills.write_text(
                skills.read_text(encoding="utf-8").replace(",70,", ",71,"),
                encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(ROOT / "auditor" / "run_all.py"),
                 "--release", "2026-12-06", "--root", tmp, "--strict"],
                capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("Evidence integrity: FAIL", proc.stdout)
        self.assertNotIn("Traceback", proc.stderr)

    def test_h4611_honest_strict_verify_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            install_fixture(tmp)
            proc = subprocess.run(
                [sys.executable, str(ROOT / "auditor" / "run_all.py"),
                 "--release", "2026-12-06", "--root", tmp,
                 "--verify-hashes", "--strict"],
                capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("Evidence integrity: PASS", proc.stdout)

    def test_h4602_sequence_1e400_fails_cleanly(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "skills/skills.jsonl", json.dumps(
                {"id": "s-1", "event_id": "e-1", "score": 80,
                 "event_kind": "independent_regrade",
                 "evaluated_at": "2026-12-01T00:00:00+00:00",
                 "sequence": "1e400"}) + "\n")
            result = audit_skills(tmp)  # must not raise OverflowError
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("sequence" in a
                            for a in result["anomalies"]))

    def test_h4603_contradictory_data_key_fails(self):
        honest = [{"id": "s-1", "event_id": "e-1", "score": 80,
                   "event_kind": "independent_regrade"}]
        contradictory = [{"id": "s-1", "event_id": "e-1", "score": 0,
                          "event_kind": "independent_regrade"}]
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "skills/skills.json", json.dumps(
                {"records": honest, "data": contradictory}))
            result = audit_skills(tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("contradictory" in a
                            for a in result["anomalies"]))
        # H4612 control: records alone, and identical duplicate
        # encoding under a second key, both pass.
        for payload in ({"records": honest},
                        {"records": honest, "data": honest}):
            with tempfile.TemporaryDirectory() as tmp:
                write(tmp, "skills/skills.json", json.dumps(payload))
                result = audit_skills(tmp)
            self.assertEqual(result["status"], "PASS",
                             result["anomalies"])

    def test_h4604_case_variant_mission_ids_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "missions/missions.csv",
                  MISSION_HEADER + mission_row("M1")
                  + mission_row("m1"))
            result = audit_missions(tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("case-variant" in a
                            for a in result["anomalies"]))

    def test_h4605_case_variant_toolkit_ids_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "toolkits/toolkits.csv", "id\nTK1\ntk1\n")
            write(tmp, "toolkits/test_results.jsonl",
                  json.dumps({"toolkit_id": "TK1", "test": "a",
                              "status": "PASS"}) + "\n"
                  + json.dumps({"toolkit_id": "tk1", "test": "a",
                                "status": "PASS"}) + "\n")
            result = audit_toolkits(tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("case-variant" in a
                            for a in result["anomalies"]))

    def test_h4606_case_variant_event_ids_fail(self):
        rows = [{"id": "s-1", "event_id": "EV1", "score": 80,
                 "event_kind": "independent_regrade"},
                {"id": "s-1", "event_id": "ev1", "score": 10,
                 "event_kind": "independent_regrade"}]
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "skills/skills.jsonl",
                  "".join(json.dumps(r) + "\n" for r in rows))
            result = audit_skills(tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("case-variant" in a
                            for a in result["anomalies"]))

    def test_h4607_write_report_symlink_escape_refused(self):
        with tempfile.TemporaryDirectory() as tmp, \
                tempfile.TemporaryDirectory() as outside:
            install_fixture(tmp)
            (Path(tmp) / "reports").symlink_to(
                outside, target_is_directory=True)
            code = run_all_main(
                ["--release", "2026-12-06", "--root", tmp,
                 "--verify-hashes", "--strict", "--write-report"])
            written = list(Path(outside).rglob("*"))
        self.assertEqual(code, 1)
        self.assertEqual(written, [])
        # Unit level: write_report itself refuses.
        with tempfile.TemporaryDirectory() as tmp, \
                tempfile.TemporaryDirectory() as outside:
            (Path(tmp) / "reports").symlink_to(
                outside, target_is_directory=True)
            report = {"release": "rel-x", "overall_status": "PASS",
                      "missing_evidence": 0, "unresolved_anomalies": 0,
                      "sections": {}}
            with self.assertRaises(ValueError):
                write_report(report, tmp)

    def test_h4608_sha256sums_symlink_outside_release_fails(self):
        with tempfile.TemporaryDirectory() as tmp, \
                tempfile.TemporaryDirectory() as outside:
            release = Path(tmp) / "datasets" / "releases" / "rel-x"
            target = write(release, "a.txt", "a\n")
            digest = hashlib.sha256(target.read_bytes()).hexdigest()
            outside_sums = write(outside, "SHA256SUMS",
                                 f"{digest}  a.txt\n")
            sums = release / "provenance" / "SHA256SUMS"
            sums.parent.mkdir(parents=True)
            sums.symlink_to(outside_sums)
            write(release, "provenance/anchor.json", json.dumps({
                "release": "rel-x",
                "sha256sums_sha256": hashlib.sha256(
                    outside_sums.read_bytes()).hexdigest(),
                "external_anchor": {
                    "type": "published-hash",
                    "reference":
                        "synthetic-external-anchor-reference"}}))
            result = verify_hashes(release, tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("symlink" in a
                            for a in result["anomalies"]))

    def test_h4609_node_id_newline_heading_fails(self):
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(["id", "type"])
        writer.writerow(["a\n# Fake heading", "concept"])
        writer.writerow(["b", "concept"])
        nodes_csv = buffer.getvalue()
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(["source", "target", "type"])
        writer.writerow(["a\n# Fake heading", "b", "related_to"])
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "graph/nodes.csv", nodes_csv)
            write(tmp, "graph/edges.csv", buffer.getvalue())
            result = audit_graph(tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("control character" in a
                            for a in result["anomalies"]))

    def test_h4610_regenerated_sums_without_anchor_update_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            release = install_fixture(tmp)
            skills = release / "skills" / "skills.csv"
            skills.write_text(
                skills.read_text(encoding="utf-8").replace(",70,", ",99,"),
                encoding="utf-8")
            # Attacker regenerates SHA256SUMS consistently; the
            # external anchor still binds the old sums digest.
            sums = release / "provenance" / "SHA256SUMS"
            lines = []
            for line in sums.read_text(encoding="utf-8").splitlines():
                rel = line.split("  ", 1)[1]
                digest = hashlib.sha256(
                    (release / rel).read_bytes()).hexdigest()
                lines.append(f"{digest}  {rel}")
            sums.write_text("\n".join(lines) + "\n", encoding="utf-8")
            result = verify_hashes(release, tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["metrics"]["mismatched"], 0)
        self.assertTrue(any("anchor" in a
                            for a in result["anomalies"]))


if __name__ == "__main__":
    unittest.main()
