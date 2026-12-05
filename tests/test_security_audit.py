"""SYNTHETIC-data tests for the security evidence auditor."""

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from auditor.security_audit import audit_security  # noqa: E402

FIXTURE = Path(__file__).parent / "fixtures" / "synthetic-release"


def write_findings(root, body):
    security = Path(root) / "security"
    security.mkdir(parents=True)
    (security / "findings.csv").write_text(
        "id,title,severity,status\n" + body, encoding="utf-8")
    return Path(root)


class SecurityAuditTests(unittest.TestCase):
    def test_synthetic_fixture_counts(self):
        result = audit_security(FIXTURE)
        metrics = result["metrics"]
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(metrics["findings_count"], 2)
        self.assertEqual(metrics["by_severity"], {"low": 1, "medium": 1})
        self.assertEqual(metrics["open_count"], 0)

    def test_explicit_empty_findings_dataset_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = audit_security(write_findings(tmp, ""))
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["metrics"]["findings_count"], 0)

    def test_open_critical_finding_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            release = write_findings(
                tmp, "synthetic-1,Synthetic issue,critical,open\n")
            result = audit_security(release)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["metrics"]["open_critical_high_count"], 1)

    def test_missing_dataset_fails_without_crashing(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = audit_security(tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["missing_count"], 1)


if __name__ == "__main__":
    unittest.main()
