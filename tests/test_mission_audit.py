"""SYNTHETIC-data tests for the mission auditor."""

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from auditor.mission_audit import audit_missions  # noqa: E402

FIXTURE = Path(__file__).parent / "fixtures" / "synthetic-release"
HEADER = ("id,status,note_marked_independent_verification,autonomous,"
          "intervention_count,retry_count,attempt_id,"
          "acceptance_criteria_ref,acceptance_test_passed\n")


class MissionAuditTests(unittest.TestCase):
    def test_synthetic_fixture_rates_use_started_denominator(self):
        result = audit_missions(FIXTURE)
        metrics = result["metrics"]
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(metrics["missions_started"], 4)
        self.assertEqual(metrics["completion_rate"], 0.75)
        self.assertEqual(metrics["note_marked_independent_verification_rate"], 0.5)
        self.assertEqual(metrics["autonomous_rate"], 0.5)
        self.assertEqual(metrics["intervention_rate"], 0.5)
        self.assertEqual(metrics["retry_rate"], 0.5)
        self.assertEqual(metrics["retry_total"], 3)

    def test_unknown_outcomes_stay_in_denominator(self):
        with tempfile.TemporaryDirectory() as tmp:
            missions = Path(tmp) / "missions"
            missions.mkdir()
            (missions / "missions.csv").write_text(
                HEADER
                + "synthetic-1,completed,true,true,0,0,a1,c1,true\n"
                + "synthetic-2,completed,true,false,1,0,a2,c2,true\n"
                + "synthetic-3,failed,false,false,0,1,a3,c3,false\n"
                + "synthetic-4,unknown,false,false,0,0,a4,c4,unknown\n",
                encoding="utf-8")
            result = audit_missions(tmp)
        metrics = result["metrics"]
        self.assertEqual(result["status"], "FAIL")  # unresolved anomaly
        self.assertEqual(metrics["unknown"], 1)
        # 2 note-marked verifications out of 4 started, not out of 3 resolved.
        self.assertEqual(metrics["note_marked_independent_verification_rate"], 0.5)
        self.assertEqual(metrics["completion_rate"], 0.5)

    def test_missing_dataset_fails_without_crashing(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = audit_missions(tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["missing_count"], 1)
        self.assertEqual(result["metrics"]["missions_started"], 0)


if __name__ == "__main__":
    unittest.main()
