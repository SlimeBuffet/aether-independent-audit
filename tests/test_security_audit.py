"""SYNTHETIC-data tests for the security evidence auditor."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from auditor.security_audit import (audit_security,
                                    manifest_anchor_digest)  # noqa: E402

FIXTURE = Path(__file__).parent / "fixtures" / "synthetic-release"


def write_findings(root, body):
    security = Path(root) / "security"
    security.mkdir(parents=True)
    (security / "findings.csv").write_text(
        "id,title,severity,status\n" + body, encoding="utf-8")
    return Path(root)


def write_manifest(root, **overrides):
    manifest = {"release": Path(root).name, "scope": "synthetic",
                "scanned_at": "2026-12-01T00:00:00+00:00",
                "files_scanned": 2, "files_in_scope": 2,
                "exclusions": [],
                # H2204: all-zero null SHA is rejected; synthetic pin.
                "commit_shas": {"synthetic": "0123456789abcdef" * 2
                                + "01234567"},
                # H205: supporting evidence beyond self-attested totals.
                "files_scanned_by_repo": {"synthetic": 2}}
    manifest.update(overrides)
    # H4201: honest controls declare an external anchor (see
    # test_holdout004_regressions for the anchor attacks).
    if "external_anchor" not in overrides:
        manifest["external_anchor"] = {
            "type": "published-hash",
            "reference": "synthetic-external-anchor-reference",
            "digest_sha256": manifest_anchor_digest(manifest)}
    (Path(root) / "security" / "scan_manifest.json").write_text(
        json.dumps(manifest), encoding="utf-8")


class SecurityAuditTests(unittest.TestCase):
    def test_synthetic_fixture_counts(self):
        result = audit_security(FIXTURE)
        metrics = result["metrics"]
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(metrics["findings_count"], 2)
        self.assertEqual(metrics["by_severity"], {"low": 1, "medium": 1})
        self.assertEqual(metrics["open_count"], 0)

    def test_explicit_empty_findings_dataset_passes(self):
        # Empty findings PASS only with complete scan coverage evidence.
        with tempfile.TemporaryDirectory() as tmp:
            release = write_findings(tmp, "")
            write_manifest(tmp)
            result = audit_security(release)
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


    def test_partial_scan_coverage_fails_despite_zero_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            release = write_findings(tmp, "")
            write_manifest(tmp, files_scanned=14, files_in_scope=16)
            result = audit_security(release)
        self.assertEqual(result["status"], "FAIL")
        coverage = result["metrics"]["scan_coverage"]
        self.assertEqual(coverage["files_scanned"], 14)
        self.assertEqual(coverage["coverage_rate"], 0.875)

    def test_missing_scan_manifest_fails_unscoped(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = audit_security(write_findings(tmp, ""))
        self.assertEqual(result["status"], "FAIL")
        self.assertFalse(
            result["metrics"]["scan_coverage"]["manifest_present"])

    def test_stale_manifest_from_previous_release_fails(self):
        # Regression (r3): manifest.release=r2 audited as r3 passed.
        with tempfile.TemporaryDirectory() as tmp:
            release = write_findings(tmp, "")
            write_manifest(tmp, release="2026-12-06-r2")
            result = audit_security(release)
        self.assertEqual(result["status"], "FAIL")
        coverage = result["metrics"]["scan_coverage"]
        self.assertTrue(coverage["stale"])
        self.assertTrue(any("STALE" in a for a in result["anomalies"]))

    def test_manifest_without_commit_shas_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            release = write_findings(tmp, "")
            write_manifest(tmp, commit_shas={})
            result = audit_security(release)
        self.assertEqual(result["status"], "FAIL")

    def test_manifest_with_malformed_commit_sha_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            release = write_findings(tmp, "")
            write_manifest(tmp, commit_shas={"synthetic": "not-a-sha"})
            result = audit_security(release)
        self.assertEqual(result["status"], "FAIL")


if __name__ == "__main__":
    unittest.main()
