"""Regression tests for challenge-suite false-pass mutations M03-M06,
M10, M17 and D04-001 fabricated scan manifests (SYNTHETIC data only).

Each test encodes the known-answer expectation fixed before the
challenge rerun: unknown stays unknown, invalid counts are anomalies,
overall PASS requires every section to PASS, and a scan manifest
whose claims do not match the disk must FAIL.
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from auditor._common import parse_bool, parse_count  # noqa: E402
from auditor.run_all import run_audit  # noqa: E402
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
            "files_scanned": 2, "files_in_scope": 2, "exclusions": []}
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


class MutationRegressionTests(unittest.TestCase):
    def test_m03_unknown_boolean_is_not_true(self):
        self.assertIsNone(parse_bool("maybe"))
        self.assertIsNone(parse_bool("unknown"))

    def test_m04_parse_count_rejects_negative(self):
        self.assertIsNone(parse_count(-1))
        self.assertIsNone(parse_count("-3"))
        self.assertEqual(parse_count("3"), 3)

    def test_m05_unknown_test_status_is_not_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "toolkits/toolkits.csv", "id\ntk-1\n")
            write(tmp, "toolkits/test_results.csv",
                  "toolkit_id,test,status\ntk-1,a,passed\ntk-1,b,maybe\n")
            result = audit_toolkits(tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["metrics"]["per_case"]["passed"], 1)

    def test_m06_aggregate_passed_over_run_is_anomaly(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "toolkits/toolkits.csv", "id\ntk-1\n")
            write(tmp, "toolkits/test_results.jsonl",
                  json.dumps({"toolkit_id": "tk-1", "test": "a",
                              "status": "passed"}) + "\n"
                  + json.dumps({"granularity": "aggregate", "scope": "s",
                                "tests_run": 5, "tests_passed": 6}) + "\n")
            result = audit_toolkits(tmp)
        self.assertEqual(result["status"], "FAIL")

    def test_m10_unknown_event_kind_is_anomaly(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "skills/skills.jsonl", json.dumps(
                {"id": "s1", "score": 80, "event_id": "e1",
                 "evaluated_at": "2026-01-01T00:00:00Z"}) + "\n")
            result = audit_skills(tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["metrics"]["independent"]["count"], 0)
        self.assertEqual(result["metrics"]["unknown_kind"]["count"], 1)

    def test_m17_overall_fail_when_only_one_section_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "root/datasets/releases/rel-mix/graph/nodes.csv",
                  "id\na\nb\n")
            write(tmp, "root/datasets/releases/rel-mix/graph/edges.csv",
                  "source,target\na,b\n")
            report = run_audit("rel-mix", f"{tmp}/root")
        self.assertEqual(report["sections"]["graph"]["status"], "PASS")
        self.assertEqual(report["overall_status"], "FAIL")


class FabricatedManifestTests(unittest.TestCase):
    """D04-001: manifest claims are recomputed against the disk."""

    def _security(self, tmp, **overrides):
        write(tmp, "security/findings.csv", "id,severity,status\n")
        write(tmp, "security/scan_manifest.json",
              json.dumps(manifest(Path(tmp).name, **overrides)))
        return audit_security(tmp)

    def test_honest_manifest_passes_and_reports_recomputed_count(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = self._security(tmp, dataset_file_count=2)
        self.assertEqual(result["status"], "PASS")
        coverage = result["metrics"]["scan_coverage"]
        self.assertEqual(coverage["dataset_file_count_recomputed"], 2)

    def test_fabricated_dataset_file_count_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = self._security(tmp, dataset_file_count=999)
        self.assertEqual(result["status"], "FAIL")

    def test_fabricated_file_list_entry_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = self._security(
                tmp, files=["security/findings.csv", "security/ghost.csv"])
        self.assertEqual(result["status"], "FAIL")

    def test_file_list_length_mismatch_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = self._security(
                tmp, files=["security/findings.csv",
                            "security/scan_manifest.json",
                            "security/findings.csv"])
        self.assertEqual(result["status"], "FAIL")

    def test_by_repo_sum_mismatch_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = self._security(
                tmp, files_scanned_by_repo={"a": 1, "b": 5})
        self.assertEqual(result["status"], "FAIL")


if __name__ == "__main__":
    unittest.main()
