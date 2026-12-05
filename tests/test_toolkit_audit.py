"""SYNTHETIC-data tests for the toolkit test auditor."""

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from auditor.toolkit_audit import audit_toolkits  # noqa: E402

FIXTURE = Path(__file__).parent / "fixtures" / "synthetic-release"


def write_toolkits(root, test_results=None):
    toolkits = Path(root) / "toolkits"
    toolkits.mkdir(parents=True)
    (toolkits / "toolkits.csv").write_text(
        "id,name\nsynthetic-toolkit-1,Synthetic one\n", encoding="utf-8")
    if test_results is not None:
        (toolkits / "test_results.csv").write_text(
            test_results, encoding="utf-8")
    return Path(root)


class ToolkitAuditTests(unittest.TestCase):
    def test_synthetic_fixture_pass_rate(self):
        result = audit_toolkits(FIXTURE)
        metrics = result["metrics"]
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(metrics["toolkit_count"], 2)
        self.assertEqual(metrics["per_case"]["passed"], 4)
        self.assertEqual(metrics["per_case"]["skipped"], 1)
        self.assertEqual(metrics["per_case"]["pass_rate"], 1.0)
        self.assertEqual(metrics["toolkits_without_per_case_evidence"], [])

    def test_missing_test_results_is_missing_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = audit_toolkits(write_toolkits(tmp))
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["missing_count"], 1)
        self.assertIsNone(result["metrics"]["per_case"]["pass_rate"])

    def test_failed_tests_lower_pass_rate_and_fail_audit(self):
        with tempfile.TemporaryDirectory() as tmp:
            release = write_toolkits(
                tmp,
                "toolkit_id,test,status\n"
                "synthetic-toolkit-1,synthetic-a,passed\n"
                "synthetic-toolkit-1,synthetic-b,failed\n"
                "synthetic-toolkit-1,synthetic-c,skipped\n")
            result = audit_toolkits(release)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["metrics"]["per_case"]["pass_rate"], 0.5)
        self.assertEqual(result["metrics"]["per_case"]["failed"], 1)


    def test_aggregates_not_summed_and_no_evidence_is_unknown(self):
        with tempfile.TemporaryDirectory() as tmp:
            toolkits = Path(tmp) / "toolkits"
            toolkits.mkdir(parents=True)
            (toolkits / "toolkits.csv").write_text(
                "toolkit_id\nsynthetic-toolkit-1\n"
                "synthetic-toolkit-2\n", encoding="utf-8")
            (toolkits / "test_results.jsonl").write_text(
                '{"granularity": "aggregate", "scope": "wave",'
                ' "tests_run": 102, "tests_passed": 102,'
                ' "source": "synthetic"}\n'
                '{"granularity": "aggregate", "scope": "sample",'
                ' "tests_run": 73, "tests_passed": 73,'
                ' "source": "synthetic"}\n',
                encoding="utf-8")
            result = audit_toolkits(tmp)
        metrics = result["metrics"]
        # No 102+73=175 unique-test claim; per-case rate stays null.
        self.assertEqual(len(metrics["aggregate_sources"]), 2)
        self.assertIsNone(metrics["per_case"]["pass_rate"])
        self.assertEqual(metrics["per_case"]["passed"], 0)
        self.assertEqual(
            metrics["toolkits_without_per_case_evidence"],
            ["synthetic-toolkit-1", "synthetic-toolkit-2"])
        self.assertEqual(
            metrics["per_toolkit"]["synthetic-toolkit-1"]
            ["evidence_status"], "UNKNOWN_NO_EVIDENCE")
        self.assertEqual(result["status"], "FAIL")

    def test_not_run_never_passes_toolkit_or_audit(self):
        # Negative test (evaluator P0): NOT_RUN is explicit, counted,
        # and can never yield per-toolkit or overall PASS.
        with tempfile.TemporaryDirectory() as tmp:
            release = write_toolkits(
                tmp,
                "toolkit_id,test,status\n"
                "synthetic-toolkit-1,synthetic-a,passed\n"
                "synthetic-toolkit-1,synthetic-b,NOT_RUN\n")
            result = audit_toolkits(release)
        metrics = result["metrics"]
        bucket = metrics["per_toolkit"]["synthetic-toolkit-1"]
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(metrics["per_case"]["not_run"], 1)
        self.assertEqual(bucket["not_run"], 1)
        self.assertEqual(bucket["evidence_status"], "PARTIAL")
        self.assertNotEqual(bucket["evidence_status"], "PASS")
        # Executed rate 1.0 must not hide completion 1/2.
        self.assertEqual(bucket["executed_case_pass_rate"], 1.0)
        self.assertEqual(bucket["completion_rate"], 0.5)
        self.assertEqual(metrics["per_case"]["executed_case_pass_rate"], 1.0)
        self.assertEqual(metrics["per_case"]["completion_rate"], 0.5)
        self.assertEqual(metrics["per_case"]["total_cases"], 2)

    def test_not_run_variants_and_only_not_run_is_partial(self):
        for variant in ("not_run", "not run", "not-run", "NotRun"):
            with tempfile.TemporaryDirectory() as tmp:
                release = write_toolkits(
                    tmp,
                    "toolkit_id,test,status\n"
                    f"synthetic-toolkit-1,synthetic-a,{variant}\n")
                result = audit_toolkits(release)
            bucket = result["metrics"]["per_toolkit"]["synthetic-toolkit-1"]
            self.assertEqual(bucket["not_run"], 1, variant)
            self.assertEqual(bucket["evidence_status"], "PARTIAL", variant)
            self.assertEqual(result["status"], "FAIL", variant)
            self.assertIsNone(bucket["executed_case_pass_rate"], variant)
            self.assertEqual(bucket["completion_rate"], 0.0, variant)

    def test_unknown_status_counted_and_never_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            release = write_toolkits(
                tmp,
                "toolkit_id,test,status\n"
                "synthetic-toolkit-1,synthetic-a,passed\n"
                "synthetic-toolkit-1,synthetic-b,banana\n")
            result = audit_toolkits(release)
        bucket = result["metrics"]["per_toolkit"]["synthetic-toolkit-1"]
        self.assertEqual(result["metrics"]["per_case"]["unknown"], 1)
        self.assertEqual(bucket["unknown"], 1)
        self.assertEqual(bucket["evidence_status"], "PARTIAL")
        self.assertEqual(result["status"], "FAIL")


if __name__ == "__main__":
    unittest.main()
