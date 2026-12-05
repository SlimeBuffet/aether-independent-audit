"""SYNTHETIC-data tests for evaluated_at-based skill deduplication.

Release 2026-12-06-r3 rules under test: newest evaluated_at wins
regardless of file order; timestamp ties break by larger sequence,
then lexicographically largest event_id; invalid timestamps are
rejected as explicit invalid_timestamp anomalies and excluded from
deduplication; unknown/absent evaluated_at falls back to labelled
file order (no invented date); ISO 8601 offsets and Z are honoured.
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from auditor.skill_audit import audit_skills, parse_evaluated_at  # noqa: E402


def _audit(events):
    """Audit synthetic independent re-grade events (list of dicts)."""
    with tempfile.TemporaryDirectory() as tmp:
        skills = Path(tmp) / "skills"
        skills.mkdir()
        lines = []
        for event in events:
            record = {"event_kind": "independent_regrade"}
            record.update(event)
            lines.append(json.dumps(record))
        (skills / "skills.jsonl").write_text(
            "\n".join(lines) + "\n", encoding="utf-8")
        return audit_skills(tmp)


def _deduped(result):
    return result["metrics"]["independent_deduped_latest_per_skill"]


class DedupeTimestampTests(unittest.TestCase):
    def test_newest_timestamp_wins_despite_reversed_file_order(self):
        # Newest event first in the file, older event last: file
        # order would pick 60, timestamp order must pick 90.
        result = _audit([
            {"skill_id": "synthetic-1", "event_id": "ev-new",
             "score": 90, "evaluated_at": "2026-12-02T10:00:00Z",
             "sequence": 1},
            {"skill_id": "synthetic-1", "event_id": "ev-old",
             "score": 60, "evaluated_at": "2026-12-01T10:00:00Z",
             "sequence": 2},
        ])
        self.assertEqual(result["status"], "PASS")
        deduped = _deduped(result)
        self.assertEqual(deduped["count"], 1)
        self.assertEqual(deduped["mean"], 90)
        self.assertEqual(
            deduped["selected_event_ids"], {"synthetic-1": "ev-new"})
        self.assertEqual(deduped["basis"], "timestamp")
        self.assertEqual(deduped["n_with_evaluated_at"], 2)
        self.assertEqual(deduped["n_unknown_evaluated_at"], 0)
        self.assertEqual(deduped["n_invalid_timestamp"], 0)

    def test_timestamp_tie_breaks_by_larger_sequence(self):
        # Same instant; larger sequence wins even though it appears
        # earlier in the file and has the smaller event_id.
        result = _audit([
            {"skill_id": "synthetic-1", "event_id": "ev-a",
             "score": 90, "evaluated_at": "2026-12-01T10:00:00Z",
             "sequence": 7},
            {"skill_id": "synthetic-1", "event_id": "ev-z",
             "score": 60, "evaluated_at": "2026-12-01T10:00:00Z",
             "sequence": 3},
        ])
        deduped = _deduped(result)
        self.assertEqual(deduped["mean"], 90)
        self.assertEqual(
            deduped["selected_event_ids"], {"synthetic-1": "ev-a"})

    def test_sequence_tie_breaks_by_lexicographically_largest_event_id(self):
        # Same instant, same sequence: lexicographically largest
        # event_id wins, deterministically, even earlier in file.
        result = _audit([
            {"skill_id": "synthetic-1", "event_id": "ev-z",
             "score": 90, "evaluated_at": "2026-12-01T10:00:00Z",
             "sequence": 5},
            {"skill_id": "synthetic-1", "event_id": "ev-a",
             "score": 60, "evaluated_at": "2026-12-01T10:00:00Z",
             "sequence": 5},
        ])
        deduped = _deduped(result)
        self.assertEqual(deduped["mean"], 90)
        self.assertEqual(
            deduped["selected_event_ids"], {"synthetic-1": "ev-z"})
        # Deterministic: reversing file order changes nothing.
        reversed_result = _audit([
            {"skill_id": "synthetic-1", "event_id": "ev-a",
             "score": 60, "evaluated_at": "2026-12-01T10:00:00Z",
             "sequence": 5},
            {"skill_id": "synthetic-1", "event_id": "ev-z",
             "score": 90, "evaluated_at": "2026-12-01T10:00:00Z",
             "sequence": 5},
        ])
        self.assertEqual(_deduped(reversed_result)["mean"], 90)

    def test_invalid_timestamp_rejected_as_anomaly_and_excluded(self):
        result = _audit([
            {"skill_id": "synthetic-1", "event_id": "ev-good",
             "score": 80, "evaluated_at": "2026-12-01T10:00:00Z",
             "sequence": 1},
            {"skill_id": "synthetic-1", "event_id": "ev-bad",
             "score": 99, "evaluated_at": "not-a-date",
             "sequence": 2},
        ])
        # Structural FAIL, explicit anomaly, event recorded.
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("invalid_timestamp" in a
                            for a in result["anomalies"]))
        self.assertEqual(result["metrics"]["invalid_timestamp_count"], 1)
        recorded = result["metrics"]["invalid_timestamp_events"]
        self.assertEqual(recorded[0]["event_id"], "ev-bad")
        self.assertEqual(recorded[0]["error"], "invalid_timestamp")
        # Excluded from dedupe (80 wins, not 99) but still counted
        # in the independent descriptive statistics.
        deduped = _deduped(result)
        self.assertEqual(deduped["mean"], 80)
        self.assertEqual(deduped["n_invalid_timestamp"], 1)
        self.assertEqual(deduped["n_with_evaluated_at"], 1)
        self.assertEqual(result["metrics"]["independent"]["count"], 2)
        self.assertEqual(result["metrics"]["independent"]["mean"], 89.5)

    def test_non_string_timestamp_is_invalid(self):
        result = _audit([
            {"skill_id": "synthetic-1", "event_id": "ev-num",
             "score": 80, "evaluated_at": 1767225600, "sequence": 1},
        ])
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(_deduped(result)["n_invalid_timestamp"], 1)
        self.assertEqual(_deduped(result)["count"], 0)

    def test_unknown_evaluated_at_falls_back_to_labeled_file_order(self):
        result = _audit([
            {"skill_id": "synthetic-1", "event_id": "ev-1",
             "score": 70, "evaluated_at": "unknown", "sequence": 1},
            {"skill_id": "synthetic-1", "event_id": "ev-2",
             "score": 85, "evaluated_at": "unknown", "sequence": 2},
            # Absent evaluated_at is unknown too.
            {"skill_id": "synthetic-2", "event_id": "ev-3",
             "score": 75, "sequence": 3},
        ])
        # Unknown is labelled, not an anomaly: dataset still PASSes
        # structural validity, events still count in statistics.
        self.assertEqual(result["status"], "PASS")
        deduped = _deduped(result)
        self.assertEqual(deduped["basis"], "file-order-labeled")
        self.assertIn("file-order-labeled (evaluated_at unknown)",
                      deduped["deduplication_policy"])
        self.assertEqual(deduped["n_with_evaluated_at"], 0)
        self.assertEqual(deduped["n_unknown_evaluated_at"], 3)
        self.assertEqual(deduped["n_invalid_timestamp"], 0)
        # File order: last event per skill wins (85 and 75).
        self.assertEqual(deduped["count"], 2)
        self.assertEqual(deduped["mean"], 80)
        self.assertEqual(deduped["selected_event_ids"],
                         {"synthetic-1": "ev-2", "synthetic-2": "ev-3"})
        self.assertEqual(result["metrics"]["independent"]["count"], 3)

    def test_mixed_timestamp_and_unknown_is_mixed_labeled(self):
        result = _audit([
            # synthetic-1: fully timestamped, newest wins by time.
            {"skill_id": "synthetic-1", "event_id": "ev-new",
             "score": 90, "evaluated_at": "2026-12-02T10:00:00Z",
             "sequence": 1},
            {"skill_id": "synthetic-1", "event_id": "ev-old",
             "score": 60, "evaluated_at": "2026-12-01T10:00:00Z",
             "sequence": 2},
            # synthetic-2: unknown timestamp, file-order fallback.
            {"skill_id": "synthetic-2", "event_id": "ev-u1",
             "score": 70, "evaluated_at": "unknown", "sequence": 3},
            {"skill_id": "synthetic-2", "event_id": "ev-u2",
             "score": 80, "evaluated_at": "unknown", "sequence": 4},
        ])
        self.assertEqual(result["status"], "PASS")
        deduped = _deduped(result)
        self.assertEqual(deduped["basis"], "mixed-labeled")
        self.assertIn("mixed-labeled", deduped["deduplication_policy"])
        self.assertEqual(deduped["n_with_evaluated_at"], 2)
        self.assertEqual(deduped["n_unknown_evaluated_at"], 2)
        self.assertEqual(deduped["selected_event_ids"],
                         {"synthetic-1": "ev-new", "synthetic-2": "ev-u2"})
        self.assertEqual(deduped["mean"], 85)

    def test_iso8601_offsets_and_z_are_honoured(self):
        # 12:00 at +07:00 is 05:00 UTC, earlier than 06:00Z, even
        # though the wall-clock reading and file position are later.
        result = _audit([
            {"skill_id": "synthetic-1", "event_id": "ev-zulu",
             "score": 90, "evaluated_at": "2026-12-01T06:00:00Z",
             "sequence": 1},
            {"skill_id": "synthetic-1", "event_id": "ev-offset",
             "score": 60, "evaluated_at": "2026-12-01T12:00:00+07:00",
             "sequence": 2},
        ])
        deduped = _deduped(result)
        self.assertEqual(deduped["mean"], 90)
        self.assertEqual(
            deduped["selected_event_ids"], {"synthetic-1": "ev-zulu"})
        # Equal instants written with different offsets tie, then
        # sequence decides.
        tied = _audit([
            {"skill_id": "synthetic-1", "event_id": "ev-a",
             "score": 70, "evaluated_at": "2026-12-01T13:00:00+07:00",
             "sequence": 1},
            {"skill_id": "synthetic-1", "event_id": "ev-b",
             "score": 95, "evaluated_at": "2026-12-01T06:00:00Z",
             "sequence": 2},
        ])
        self.assertEqual(_deduped(tied)["mean"], 95)

    def test_parse_evaluated_at_classification(self):
        self.assertEqual(parse_evaluated_at(None)[0], "unknown")
        self.assertEqual(parse_evaluated_at("")[0], "unknown")
        self.assertEqual(parse_evaluated_at("unknown")[0], "unknown")
        self.assertEqual(
            parse_evaluated_at("2026-12-01T10:00:00Z")[0], "valid")
        self.assertEqual(
            parse_evaluated_at("2026-12-01T10:00:00+07:00")[0], "valid")
        self.assertEqual(parse_evaluated_at("2026-12-01")[0], "valid")
        self.assertEqual(parse_evaluated_at("2026-13-01")[0], "invalid")
        self.assertEqual(parse_evaluated_at("yesterday")[0], "invalid")
        self.assertEqual(parse_evaluated_at(1767225600)[0], "invalid")
        self.assertEqual(parse_evaluated_at(True)[0], "invalid")


if __name__ == "__main__":
    unittest.main()
