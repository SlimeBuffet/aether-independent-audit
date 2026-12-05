"""SYNTHETIC-data tests for the skill score auditor."""

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from auditor.skill_audit import audit_skills  # noqa: E402

FIXTURE = Path(__file__).parent / "fixtures" / "synthetic-release"


class SkillAuditTests(unittest.TestCase):
    def test_synthetic_fixture_statistics(self):
        result = audit_skills(FIXTURE)
        metrics = result["metrics"]
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(metrics["skill_count"], 3)
        self.assertEqual(metrics["mean"], 80)
        self.assertEqual(metrics["median"], 80)
        self.assertEqual(metrics["min"], 70)
        self.assertEqual(metrics["max"], 90)
        self.assertEqual(metrics["distribution"]["70-79"], 1)
        self.assertEqual(metrics["distribution"]["80-89"], 1)
        self.assertEqual(metrics["distribution"]["90-100"], 1)

    def test_missing_dataset_fails_without_crashing(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = audit_skills(tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["missing_count"], 1)
        self.assertIsNone(result["metrics"]["mean"])

    def test_invalid_scores_are_anomalies_multiple_events_allowed(self):
        with tempfile.TemporaryDirectory() as tmp:
            skills = Path(tmp) / "skills"
            skills.mkdir()
            (skills / "skills.jsonl").write_text(
                '{"id": "synthetic-1", "score": 50}\n'
                '{"id": "synthetic-1", "score": 101}\n'
                '{"id": "synthetic-2", "score": "not-a-number"}\n',
                encoding="utf-8")
            result = audit_skills(tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["metrics"]["skill_count"], 2)
        self.assertEqual(result["metrics"]["event_count"], 3)
        self.assertEqual(result["metrics"]["invalid_score_count"], 2)
        self.assertEqual(result["metrics"]["mean"], 50)


if __name__ == "__main__":
    unittest.main()
