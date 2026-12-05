"""SYNTHETIC-data tests for conservative mission-note classification.

Regression tests for the external-evaluation findings: a failed
re-grade must never count as verification, and a note mentioning both
PASS and FAIL has unknown acceptance, never PASS by check order.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from auditor.mission_classification import classify_note  # noqa: E402


class MissionClassificationTests(unittest.TestCase):
    def test_failed_regrade_never_counts_as_verification(self):
        result = classify_note(
            "Pekerjaan selesai, kemudian re-grade independen "
            "menyatakan GAGAL.", "completed")
        self.assertTrue(result["independent_verification_mentioned"])
        self.assertFalse(result["note_marked_independent_verification"])
        self.assertEqual(result["acceptance_test_passed"], "false")
        self.assertEqual(result["verification_level"], "self_reported")

    def test_pass_and_fail_together_is_unknown_acceptance(self):
        result = classify_note(
            "Verifikasi independen: sebagian PASS, sebagian FAIL.",
            "completed")
        self.assertEqual(result["acceptance_test_passed"], "unknown")
        self.assertFalse(result["note_marked_independent_verification"])

    def test_no_outcome_mentioned_is_unknown(self):
        result = classify_note("Misi selesai dikerjakan.", "completed")
        self.assertEqual(result["acceptance_test_passed"], "unknown")
        self.assertFalse(result["note_marked_independent_verification"])
        self.assertEqual(result["verification_level"], "self_reported")

    def test_mention_without_failure_is_note_marked_only(self):
        result = classify_note(
            "Re-grade independen 87/100, verifier PASS.", "completed")
        self.assertTrue(result["note_marked_independent_verification"])
        self.assertEqual(result["acceptance_test_passed"], "true")
        self.assertEqual(
            result["verification_level"],
            "note_marked_independent_verification")

    def test_uncompleted_mission_never_note_marked(self):
        result = classify_note(
            "Re-grade independen PASS.", "running")
        self.assertFalse(result["note_marked_independent_verification"])
        self.assertEqual(result["verification_level"], "unknown")

    def test_empty_note_is_unknown(self):
        result = classify_note("", "completed")
        self.assertEqual(result["acceptance_test_passed"], "unknown")
        self.assertEqual(result["verification_level"], "unknown")


if __name__ == "__main__":
    unittest.main()
