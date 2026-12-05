"""SYNTHETIC-data tests for the run_all CLI and hash verification."""

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from auditor.run_all import format_summary, run_audit
from auditor.security_audit import manifest_anchor_digest  # noqa: E402

FIXTURE = Path(__file__).parent / "fixtures" / "synthetic-release"
RELEASE = "2026-12-06"


def install_fixture(root):
    """Copy the SYNTHETIC fixture in as datasets/releases/<RELEASE>."""
    target = Path(root) / "datasets" / "releases" / RELEASE
    target.parent.mkdir(parents=True)
    shutil.copytree(FIXTURE, target)
    # Manifest must name the release it is installed as (r4 stale rule);
    # refresh its SHA256SUMS entry to match.
    manifest_path = target / "security" / "scan_manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["release"] = RELEASE
    # H4201/H4610: renaming the release rebinds its external anchors.
    manifest["external_anchor"]["digest_sha256"] = \
        manifest_anchor_digest(manifest)
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n",
                             encoding="utf-8")
    digest = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
    sums = target / "provenance" / "SHA256SUMS"
    lines = [f"{digest}  security/scan_manifest.json"
             if line.endswith("security/scan_manifest.json") else line
             for line in sums.read_text(
                 encoding="utf-8").splitlines()]
    sums.write_text("\n".join(lines) + "\n", encoding="utf-8")
    anchor_path = target / "provenance" / "anchor.json"
    anchor_doc = json.loads(anchor_path.read_text(encoding="utf-8"))
    anchor_doc["release"] = RELEASE
    anchor_doc["sha256sums_sha256"] = hashlib.sha256(
        sums.read_bytes()).hexdigest()
    anchor_path.write_text(json.dumps(anchor_doc, indent=2) + "\n",
                           encoding="utf-8")
    return target


def run_cli(root, *extra):
    return subprocess.run(
        [sys.executable, str(ROOT / "auditor" / "run_all.py"),
         "--release", RELEASE, "--root", str(root),
         "--verify-hashes", "--strict", *extra],
        capture_output=True, text=True, timeout=60)


class RunAllTests(unittest.TestCase):
    def test_synthetic_release_passes_strict_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            install_fixture(tmp)
            proc = run_cli(tmp, "--write-report")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stdout.strip().splitlines(), [
                "AUDIT RESULTS",
                "Graph integrity: PASS",
                "Skill score audit: PASS",
                "Toolkit test audit: PASS",
                "Mission audit: PASS",
                "Security evidence: PASS",
                "Evidence integrity: PASS",
                "Missing evidence: 0",
                "Unresolved anomalies: 0",
            ])
            metrics_path = (Path(tmp) / "reports" / RELEASE
                            / "metrics.json")
            payload = json.loads(metrics_path.read_text(encoding="utf-8"))
            self.assertEqual(payload["overall_status"], "PASS")
            self.assertEqual(
                payload["metrics"]["missions"]["note_marked_independent_verification_rate"],
                0.5)
            self.assertEqual(
                payload["metrics"]["evidence_integrity"]["verified"], 9)

    def test_missing_release_fails_without_crashing(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = run_cli(tmp)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("Graph integrity: FAIL", proc.stdout)
        self.assertIn("Evidence integrity: FAIL", proc.stdout)
        self.assertNotIn("Traceback", proc.stderr)
        missing_line = [line for line in proc.stdout.splitlines()
                        if line.startswith("Missing evidence:")][0]
        self.assertGreater(int(missing_line.split(":")[1]), 0)

    def test_tampered_file_breaks_evidence_integrity(self):
        with tempfile.TemporaryDirectory() as tmp:
            release_dir = install_fixture(tmp)
            skills = release_dir / "skills" / "skills.csv"
            skills.write_text(
                skills.read_text(encoding="utf-8").replace(",70,", ",71,"),
                encoding="utf-8")
            report = run_audit(RELEASE, tmp, verify=True)
        self.assertEqual(
            report["sections"]["evidence_integrity"]["status"], "FAIL")
        self.assertEqual(
            report["sections"]["evidence_integrity"]["metrics"]
            ["mismatched"], 1)
        self.assertIn("Evidence integrity: FAIL", format_summary(report))

    def test_non_strict_missing_release_still_reports(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = subprocess.run(
                [sys.executable, str(ROOT / "auditor" / "run_all.py"),
                 "--release", RELEASE, "--root", tmp],
                capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(proc.stdout.startswith("AUDIT RESULTS"))


if __name__ == "__main__":
    unittest.main()
