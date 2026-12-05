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
        self.assertEqual(metrics["independent"]["mean"], 80)
        self.assertEqual(metrics["independent"]["median"], 80)
        self.assertEqual(metrics["independent"]["min"], 70)
        self.assertEqual(metrics["independent"]["max"], 90)
        deduped = metrics["independent_deduped_latest_per_skill"]
        self.assertEqual(deduped["mean"], 80)
        self.assertEqual(deduped["distribution"]["70-79"], 1)
        self.assertEqual(deduped["distribution"]["80-89"], 1)
        self.assertEqual(deduped["distribution"]["90-100"], 1)
        self.assertEqual(metrics["non_independent"]["count"], 0)

    def test_missing_dataset_fails_without_crashing(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = audit_skills(tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["missing_count"], 1)
        self.assertIsNone(result["metrics"]["independent"]["mean"])

    def test_invalid_scores_are_anomalies_multiple_events_allowed(self):
        with tempfile.TemporaryDirectory() as tmp:
            skills = Path(tmp) / "skills"
            skills.mkdir()
            (skills / "skills.jsonl").write_text(
                '{"id": "synthetic-1", "score": 50,'
                ' "event_kind": "independent_regrade"}\n'
                '{"id": "synthetic-1", "score": 101,'
                ' "event_kind": "independent_regrade"}\n'
                '{"id": "synthetic-2", "score": "not-a-number",'
                ' "event_kind": "independent_regrade"}\n',
                encoding="utf-8")
            result = audit_skills(tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["metrics"]["skill_count"], 2)
        self.assertEqual(result["metrics"]["event_count"], 3)
        self.assertEqual(result["metrics"]["invalid_score_count"], 2)
        self.assertEqual(result["metrics"]["independent"]["mean"], 50)


    def test_independent_and_non_independent_never_combined(self):
        with tempfile.TemporaryDirectory() as tmp:
            skills = Path(tmp) / "skills"
            skills.mkdir()
            (skills / "skills.jsonl").write_text(
                '{"id": "synthetic-1", "score": 80,'
                ' "event_kind": "independent_regrade"}\n'
                '{"id": "synthetic-1", "score": 90,'
                ' "event_kind": "independent_regrade_sample"}\n'
                '{"id": "synthetic-2", "score": 60,'
                ' "event_kind": "team_internal_regrade"}\n'
                '{"id": "synthetic-3", "score": 50,'
                ' "event_kind": "provisional_self_regrade"}\n',
                encoding="utf-8")
            result = audit_skills(tmp)
        metrics = result["metrics"]
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(metrics["independent"]["count"], 2)
        self.assertEqual(metrics["independent"]["mean"], 85)
        # Dedupe: latest independent event per skill (90, not 80/90 avg).
        deduped = metrics["independent_deduped_latest_per_skill"]
        self.assertEqual(deduped["count"], 1)
        self.assertEqual(deduped["mean"], 90)
        self.assertEqual(metrics["non_independent"]["count"], 2)
        self.assertEqual(metrics["non_independent"]["mean"], 55)
        self.assertIn("warning", metrics["all_events_mixed_kinds"])


if __name__ == "__main__":
    unittest.main()
