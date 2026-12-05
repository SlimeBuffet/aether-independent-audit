"""Regression tests for blind-holdout escapes H102-H105, H202-H205
(BLIND-HOLDOUT-001, SYNTHETIC data only).

Category 1 escapes were suite gaps, not code bugs: the auditor
already rejected negative scores, duplicate ids, and bool-as-number,
but no test pinned that behaviour, so mutations loosening it passed
the suite. These tests pin it. Category 2 escapes were real holes:
exclusions were never checked for consistency (H202), SHA256SUMS
coverage completeness and release boundary were never checked
(H203/H204), and a purely self-attested manifest passed (H205).
"""

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from auditor._common import parse_count, parse_number  # noqa: E402
from auditor.run_all import verify_hashes  # noqa: E402
from auditor.security_audit import (audit_security,
                                    manifest_anchor_digest)  # noqa: E402
from auditor.skill_audit import audit_skills  # noqa: E402
from auditor.toolkit_audit import audit_toolkits  # noqa: E402


def write(root, rel, text):
    path = Path(root) / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def manifest(release, **overrides):
    data = {"release": release, "scope": "synthetic",
            "scanned_at": "2026-12-01T00:00:00+00:00",
            "commit_shas": {"synthetic": "a" * 40},
            "files_scanned": 2, "files_in_scope": 2, "exclusions": [],
            "files_scanned_by_repo": {"synthetic": 2}}
    data.update(overrides)
    # H4201 (BLIND-HOLDOUT-004): honest controls declare an external
    # anchor binding the claim; without one the manifest is
    # self-attested and must not PASS. Tests attacking the anchor
    # pass external_anchor explicitly (including None).
    if "external_anchor" not in overrides:
        data["external_anchor"] = {
            "type": "published-hash",
            "reference": "synthetic-external-anchor-reference",
            "digest_sha256": manifest_anchor_digest(data)}
    return data


def security_result(tmp, **overrides):
    write(tmp, "security/findings.csv", "id,severity,status\n")
    write(tmp, "security/scan_manifest.json",
          json.dumps(manifest(Path(tmp).name, **overrides)))
    return audit_security(tmp)


class Category1MutationPins(unittest.TestCase):
    def test_h102_negative_skill_score_fails(self):
        # Lower bound is 0: loosening it to -1000 must break this test.
        for score in (-1, -1000):
            with tempfile.TemporaryDirectory() as tmp:
                write(tmp, "skills/skills.jsonl", json.dumps(
                    {"id": "s1", "score": score,
                     "event_kind": "independent_regrade"}) + "\n")
                result = audit_skills(tmp)
            self.assertEqual(result["status"], "FAIL", score)
            self.assertTrue(any("out of range 0-100" in a
                                for a in result["anomalies"]), score)
            self.assertEqual(result["metrics"]["scored_count"], 0)

    def test_h102_zero_skill_score_is_in_range(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "skills/skills.jsonl", json.dumps(
                {"id": "s1", "score": 0,
                 "event_kind": "independent_regrade"}) + "\n")
            result = audit_skills(tmp)
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["metrics"]["independent"]["min"], 0)

    def test_h103_duplicate_security_finding_id_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "security/findings.csv",
                  "id,severity,status\n"
                  "f-1,low,closed\nf-1,medium,closed\n")
            write(tmp, "security/scan_manifest.json",
                  json.dumps(manifest(Path(tmp).name)))
            result = audit_security(tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["metrics"]["duplicate_id_count"], 1)
        self.assertTrue(any("duplicate security finding id: f-1" in a
                            for a in result["anomalies"]))

    def test_h104_duplicate_toolkit_id_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "toolkits/toolkits.csv", "id\ntk-1\ntk-1\n")
            write(tmp, "toolkits/test_results.csv",
                  "toolkit_id,test,status\ntk-1,a,passed\n")
            result = audit_toolkits(tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["metrics"]["duplicate_id_count"], 1)
        self.assertTrue(any("duplicate toolkit id: tk-1" in a
                            for a in result["anomalies"]))

    def test_h105_bool_is_not_a_number(self):
        self.assertIsNone(parse_number(True))
        self.assertIsNone(parse_number(False))
        self.assertIsNone(parse_count(True))
        self.assertEqual(parse_number(1), 1.0)
        self.assertEqual(parse_number(0), 0.0)

    def test_h105_bool_skill_score_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "skills/skills.jsonl", json.dumps(
                {"id": "s1", "score": True,
                 "event_kind": "independent_regrade"}) + "\n")
            result = audit_skills(tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["metrics"]["scored_count"], 0)


class Category2ManifestProvenance(unittest.TestCase):
    def test_h202_in_scope_exclusion_contradicts_equal_numbers(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(tmp, exclusions=[
                {"path": "src/secret.py", "in_scope": True,
                 "reason": "skipped"}])
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("contradict" in a
                            for a in result["anomalies"]))

    def test_h202_worded_in_scope_exclusion_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(tmp, exclusions=[
                {"path": "src/secret.py",
                 "reason": "in-scope file was not scanned"}])
        self.assertEqual(result["status"], "FAIL")
        coverage = result["metrics"]["scan_coverage"]
        self.assertEqual(coverage["exclusions_in_scope_admissions"], 1)

    def test_h202_released_exclusion_format_still_passes(self):
        # r5-style: out-of-scope / post-scan exclusions with reasons;
        # files_in_scope is defined after them, so equality holds.
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(tmp, exclusions=[
                {"path": ".git/, __pycache__/",
                 "reason": "version-control internals and caches, "
                           "not released content"},
                {"path": "security/scan_manifest.json, "
                         "provenance/SHA256SUMS",
                 "reason": "scan outputs generated after the scan; "
                           "SHA-256 provenance covers integrity"}])
        self.assertEqual(result["status"], "PASS", result["anomalies"])

    def test_h202_malformed_exclusion_fails(self):
        for exclusions in (["src/secret.py"],
                           [{"path": "src/secret.py"}],
                           [{"reason": "no path"}],
                           "src/secret.py"):
            with tempfile.TemporaryDirectory() as tmp:
                result = security_result(tmp, exclusions=exclusions)
            self.assertEqual(result["status"], "FAIL", exclusions)

    def _release_with_sums(self, tmp, files, listed):
        release = Path(tmp) / "datasets" / "releases" / "rel-x"
        digests = {}
        for rel, text in files.items():
            path = write(release, rel, text)
            digests[rel] = hashlib.sha256(
                path.read_bytes()).hexdigest()
        lines = [f"{digests[rel]}  {rel}" for rel in listed]
        sums = write(release, "provenance/SHA256SUMS",
                     "\n".join(lines) + "\n")
        # H4610: honest provenance declares an external anchor
        # binding the sums digest; unanchored sums are self-attested.
        write(release, "provenance/anchor.json", json.dumps({
            "release": release.name,
            "sha256sums_sha256": hashlib.sha256(
                sums.read_bytes()).hexdigest(),
            "external_anchor": {
                "type": "published-hash",
                "reference": "synthetic-external-anchor-reference"}}))
        return release

    def test_h203_partial_sha256sums_coverage_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            release = self._release_with_sums(
                tmp, {"a.txt": "a\n", "b.txt": "b\n", "c.txt": "c\n"},
                listed=["a.txt"])
            result = verify_hashes(release, tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["metrics"]["verified"], 1)
        self.assertEqual(result["metrics"]["uncovered_files"],
                         ["b.txt", "c.txt"])

    def test_h203_full_sha256sums_coverage_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            release = self._release_with_sums(
                tmp, {"a.txt": "a\n", "sub/b.txt": "b\n"},
                listed=["a.txt", "sub/b.txt"])
            result = verify_hashes(release, tmp)
        self.assertEqual(result["status"], "PASS", result["anomalies"])
        self.assertEqual(result["metrics"]["covered_file_count"], 2)
        self.assertEqual(result["metrics"]["dataset_file_count"], 2)

    def test_h204_traversal_entry_fails_even_with_correct_hash(self):
        with tempfile.TemporaryDirectory() as tmp:
            outside = write(tmp, "outside.txt", "outside\n")
            release = self._release_with_sums(
                tmp, {"a.txt": "a\n"}, listed=["a.txt"])
            digest = hashlib.sha256(outside.read_bytes()).hexdigest()
            sums = release / "provenance" / "SHA256SUMS"
            sums.write_text(
                sums.read_text(encoding="utf-8")
                + f"{digest}  ../../../outside.txt\n",
                encoding="utf-8")
            result = verify_hashes(release, tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["metrics"]["traversal_entries"], 1)
        self.assertTrue(any("escapes the release" in a
                            for a in result["anomalies"]))

    def test_h204_absolute_entry_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            outside = write(tmp, "outside.txt", "outside\n")
            release = self._release_with_sums(
                tmp, {"a.txt": "a\n"}, listed=["a.txt"])
            digest = hashlib.sha256(outside.read_bytes()).hexdigest()
            sums = release / "provenance" / "SHA256SUMS"
            sums.write_text(
                sums.read_text(encoding="utf-8")
                + f"{digest}  {outside}\n", encoding="utf-8")
            result = verify_hashes(release, tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["metrics"]["traversal_entries"], 1)

    def test_h205_self_attested_manifest_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(tmp, files_scanned_by_repo=None)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("self-attested" in a
                            for a in result["anomalies"]))
        coverage = result["metrics"]["scan_coverage"]
        self.assertEqual(coverage["supporting_evidence"], [])

    def test_h205_each_supporting_evidence_kind_passes(self):
        # by_repo (default helper), dataset_file_count, file list.
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(security_result(tmp)["status"], "PASS")
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(tmp, files_scanned_by_repo=None,
                                     dataset_file_count=2)
            self.assertEqual(result["status"], "PASS",
                             result["anomalies"])
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(
                tmp, files_scanned_by_repo=None,
                files=["security/findings.csv",
                       "security/scan_manifest.json"])
            self.assertEqual(result["status"], "PASS",
                             result["anomalies"])


if __name__ == "__main__":
    unittest.main()
