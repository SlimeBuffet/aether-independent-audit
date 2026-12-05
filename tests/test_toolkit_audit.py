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
        self.assertEqual(metrics["passed"], 3)
        self.assertEqual(metrics["skipped"], 1)
        self.assertEqual(metrics["pass_rate"], 1.0)

    def test_missing_test_results_is_missing_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = audit_toolkits(write_toolkits(tmp))
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["missing_count"], 1)
        self.assertIsNone(result["metrics"]["pass_rate"])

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
        self.assertEqual(result["metrics"]["pass_rate"], 0.5)
        self.assertEqual(result["metrics"]["failed"], 1)


if __name__ == "__main__":
    unittest.main()
