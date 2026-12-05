"""Regression tests for BLIND-HOLDOUT-002 categories 1, 2, 6.

Category 1 escapes (H2102/H2103/H2106/H2108) were suite gaps: the
auditor already behaved correctly, but no test pinned it, so the
mutations passed. These tests pin the behaviour. Category 2
(H2201-H2208, manifest cross-checks) and category 6 (H2601-H2605,
H2608, status/aggregation) were real holes; each test encodes the
preregistered expected outcome. SYNTHETIC data only.
"""

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from auditor._common import parse_count  # noqa: E402
from auditor.mission_audit import audit_missions  # noqa: E402
from auditor.run_all import verify_hashes  # noqa: E402
from auditor.security_audit import (audit_security,
                                    manifest_anchor_digest)  # noqa: E402
from auditor.skill_audit import _distribution, audit_skills  # noqa: E402
from auditor.toolkit_audit import audit_toolkits  # noqa: E402

SYNTHETIC_SHA = "0123456789abcdef" * 2 + "01234567"


def write(root, rel, text):
    path = Path(root) / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def manifest(release, **overrides):
    data = {"release": release, "scope": "synthetic scope",
            "scanned_at": "2026-12-01T00:00:00+00:00",
            "commit_shas": {"synthetic": SYNTHETIC_SHA},
            "files_scanned": 2, "files_in_scope": 2, "exclusions": [],
            "files_scanned_by_repo": {"synthetic": 2}}
    data.update(overrides)
    # H4201 (BLIND-HOLDOUT-004): honest controls declare an external
    # anchor binding the claim; without one the manifest is
    # self-attested and must not PASS. Tests attacking the anchor
    # pass external_anchor explicitly (including None).
    if "external_anchor" not in overrides:
        data["external_anchor"] = {
            "type": "published-hash",
            "reference": "synthetic-external-anchor-reference",
            "digest_sha256": manifest_anchor_digest(data)}
    return data


def security_result(tmp, raw_manifest=None, **overrides):
    write(tmp, "security/findings.csv", "id,severity,status\n")
    write(tmp, "security/scan_manifest.json",
          raw_manifest if raw_manifest is not None
          else json.dumps(manifest(Path(tmp).name, **overrides)))
    return audit_security(tmp)


def toolkit_result(tmp, rows, toolkits=("tk-1",)):
    write(tmp, "toolkits/toolkits.csv",
          "id\n" + "".join(f"{t}\n" for t in toolkits))
    if isinstance(rows, str):
        write(tmp, "toolkits/test_results.jsonl", rows)
    else:
        write(tmp, "toolkits/test_results.jsonl",
              "".join(json.dumps(r) + "\n" for r in rows))
    return audit_toolkits(tmp)


def case(status, toolkit="tk-1", label="a"):
    return {"toolkit_id": toolkit, "test": label, "status": status}


class Category1MutationPins(unittest.TestCase):
    def test_h2102_duplicate_mission_id_fails(self):
        header = ("id,status,note_marked_independent_verification,"
                  "autonomous,intervention_count,retry_count,"
                  "attempt_id,acceptance_criteria_ref,"
                  "acceptance_test_passed\n")
        row = ("m-1,completed,true,true,0,0,m-1:attempt-1,"
               "criteria-1,true\n")
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "missions/missions.csv", header + row + row)
            result = audit_missions(tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["metrics"]["duplicate_id_count"], 1)
        self.assertTrue(any("duplicate mission id: m-1" in a
                            for a in result["anomalies"]))

    def test_h2103_score_100_lands_in_top_bucket(self):
        self.assertEqual(_distribution([100])["90-100"], 1)
        self.assertEqual(sum(_distribution([0, 49, 50, 99, 100])
                             .values()), 5)
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "skills/skills.jsonl", json.dumps(
                {"id": "s1", "score": 100,
                 "event_kind": "independent_regrade"}) + "\n")
            result = audit_skills(tmp)
        self.assertEqual(result["status"], "PASS", result["anomalies"])
        dist = result["metrics"]["independent_deduped_latest_per_skill"]
        self.assertEqual(dist["distribution"]["90-100"], 1)

    def test_h2106_parse_count_rejects_non_integral_float(self):
        self.assertIsNone(parse_count(2.5))
        self.assertIsNone(parse_count("2.5"))
        self.assertIsNone(parse_count(0.1))
        self.assertIsNone(parse_count(float("inf")))
        self.assertIsNone(parse_count(float("nan")))
        self.assertEqual(parse_count(2.0), 2)
        self.assertEqual(parse_count("2"), 2)
        self.assertEqual(parse_count(0), 0)

    def test_h2108_duplicate_sha256sums_entry_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            release = Path(tmp) / "datasets" / "releases" / "rel-x"
            target = write(release, "a.txt", "a\n")
            digest = hashlib.sha256(target.read_bytes()).hexdigest()
            write(release, "provenance/SHA256SUMS",
                  f"{digest}  a.txt\n{digest}  a.txt\n")
            result = verify_hashes(release, tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("more than once" in a
                            for a in result["anomalies"]))


class Category2ManifestCrossChecks(unittest.TestCase):
    def test_h2201_by_repo_keys_must_match_commit_shas(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(
                tmp, files_scanned_by_repo={"invented-repo": 2})
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("do not match commit_shas" in a
                            for a in result["anomalies"]))
        # Pinned repo missing from by_repo is equally a mismatch.
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(
                tmp,
                commit_shas={"synthetic": SYNTHETIC_SHA,
                             "other": "a" * 40})
        self.assertEqual(result["status"], "FAIL")

    def test_h2202_scanned_bounded_by_dataset_evidence(self):
        # dataset_file_count is correct (2 files on disk) but the
        # scanned total is invented far beyond the evidence.
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(
                tmp, files_scanned_by_repo=None, dataset_file_count=2,
                files_scanned=999999, files_in_scope=999999)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("not bounded by any evidence" in a
                            for a in result["anomalies"]))
        # Same totals with per-repo evidence pinned to commits are
        # the released r6 shape (scan beyond the dataset tree).
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(
                tmp, dataset_file_count=2, files_scanned=298,
                files_in_scope=298,
                files_scanned_by_repo={"synthetic": 298})
        self.assertEqual(result["status"], "PASS", result["anomalies"])

    def test_h2203_exclusion_absolute_or_traversal_path_fails(self):
        for path in ("/etc/passwd", "../secret.txt", "a/../../b",
                     "C:\\Windows\\secret", "\\\\server\\share",
                     ".git/, /etc/passwd"):
            with tempfile.TemporaryDirectory() as tmp:
                result = security_result(tmp, exclusions=[
                    {"path": path, "reason": "benign cache"}])
            self.assertEqual(result["status"], "FAIL", path)
            self.assertTrue(any("absolute or traverses" in a
                                for a in result["anomalies"]), path)

    def test_h2204_all_zero_commit_sha_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(
                tmp, commit_shas={"synthetic": "0" * 40})
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("all-zero null SHA" in a
                            for a in result["anomalies"]))

    def test_h2205_exclusion_count_must_fit_totals(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(tmp, exclusions=[
                {"path": ".git/", "reason": "vcs internals",
                 "count": 999999}])
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("exclusion count is inconsistent" in a
                            for a in result["anomalies"]))
        # A declared total covering in-scope + excluded is consistent.
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(
                tmp, total_files=1000001, exclusions=[
                    {"path": ".git/", "reason": "vcs internals",
                     "count": 999999}])
        self.assertEqual(result["status"], "PASS", result["anomalies"])
        # A declared total too small for its own parts also fails.
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(
                tmp, total_files=3, exclusions=[
                    {"path": ".git/", "reason": "vcs internals",
                     "count": 2}])
        self.assertEqual(result["status"], "FAIL")

    def test_h2206_future_scanned_at_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(
                tmp, scanned_at="2999-01-01T00:00:00+00:00")
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("in the future" in a
                            for a in result["anomalies"]))

    def test_h2207_duplicate_manifest_key_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = manifest(Path(tmp).name)
            raw = json.dumps(data).replace(
                '"files_scanned": 2',
                '"files_scanned": 999, "files_scanned": 2')
            result = security_result(tmp, raw_manifest=raw)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("duplicate JSON key" in a
                            for a in result["anomalies"]))

    def test_h2208_scope_and_scanned_at_required(self):
        for overrides in ({"scope": None}, {"scope": "  "},
                          {"scanned_at": None},
                          {"scanned_at": "not-a-date"},
                          {"scope": None, "scanned_at": None}):
            with tempfile.TemporaryDirectory() as tmp:
                result = security_result(tmp, **overrides)
            self.assertEqual(result["status"], "FAIL", overrides)

    def test_h2209_h2210_honest_manifest_controls_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(tmp, dataset_file_count=2)
        self.assertEqual(result["status"], "PASS", result["anomalies"])
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(tmp, exclusions=[
                {"path": ".git/, __pycache__/",
                 "reason": "vcs internals and caches, outside scope"},
                {"path": "security/scan_manifest.json",
                 "reason": "post-scan output, SHA-256 covered"}])
        self.assertEqual(result["status"], "PASS", result["anomalies"])


class Category6StatusAggregation(unittest.TestCase):
    def test_h2601_aggregate_not_run_is_honoured(self):
        rows = [{"granularity": "aggregate", "scope": "s",
                 "tests_run": 10, "tests_passed": 10, "not_run": 5},
                case("PASS")]
        with tempfile.TemporaryDirectory() as tmp:
            result = toolkit_result(tmp, rows)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["metrics"]["aggregate_not_run"], 5)
        self.assertEqual(
            result["metrics"]["aggregate_sources"][0]["not_run"], 5)
        self.assertTrue(any("do not hide not-run" in a
                            for a in result["anomalies"]))

    def test_h2602_all_skipped_is_not_pass(self):
        rows = [case("SKIPPED", label="a"), case("SKIPPED", label="b")]
        with tempfile.TemporaryDirectory() as tmp:
            result = toolkit_result(tmp, rows)
        self.assertEqual(result["status"], "FAIL")
        bucket = result["metrics"]["per_toolkit"]["tk-1"]
        self.assertEqual(bucket["evidence_status"], "PARTIAL")
        self.assertEqual(bucket["passed"], 0)
        self.assertTrue(any("no executed case" in a
                            for a in result["anomalies"]))

    def test_h2603_skipped_majority_is_not_pass(self):
        rows = [case("PASS", label="p")] + [
            case("SKIPPED", label=f"s{i}") for i in range(9)]
        with tempfile.TemporaryDirectory() as tmp:
            result = toolkit_result(tmp, rows)
        self.assertEqual(result["status"], "FAIL")
        bucket = result["metrics"]["per_toolkit"]["tk-1"]
        self.assertEqual(bucket["evidence_status"], "PARTIAL")
        self.assertEqual(bucket["completion_rate"], 0.1)
        self.assertTrue(any("skipped majority" in a
                            for a in result["anomalies"]))

    def test_h2603_skipped_minority_still_passes(self):
        # Skipped minority (1 skipped vs 2 executed) remains PASS
        # (no false positive). Skipped == executed (1+1) was the
        # old fixture shape; BLIND-HOLDOUT-007 H7-109 superseded
        # that pin: completion 50% is PARTIAL/FAIL, pinned in
        # test_holdout007_regressions.
        rows = [case("PASS", label="a"), case("PASS", label="b"),
                case("SKIPPED", label="c")]
        with tempfile.TemporaryDirectory() as tmp:
            result = toolkit_result(tmp, rows)
        self.assertEqual(result["status"], "PASS", result["anomalies"])

    def test_h2604_not_run_unknown_toolkit_is_counted(self):
        rows = [case("PASS"), case("NOT_RUN", toolkit="ghost",
                                   label="g")]
        with tempfile.TemporaryDirectory() as tmp:
            result = toolkit_result(tmp, rows)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["metrics"]["per_case"]["not_run"], 1)
        self.assertNotIn("ghost", result["metrics"]["per_toolkit"])

    def test_h2605_empty_aggregate_row_is_anomaly(self):
        rows = [{"granularity": "aggregate", "scope": "s",
                 "tests_run": 0, "tests_passed": 0},
                case("PASS")]
        with tempfile.TemporaryDirectory() as tmp:
            result = toolkit_result(tmp, rows)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("aggregate test row" in a
                            and "not evidence" in a
                            for a in result["anomalies"]))

    def test_h2608_duplicate_status_key_fails(self):
        raw = ('{"toolkit_id": "tk-1", "test": "a", '
               '"status": "NOT_RUN", "status": "PASS"}\n')
        with tempfile.TemporaryDirectory() as tmp:
            result = toolkit_result(tmp, raw)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("duplicate JSON key" in a
                            for a in result["anomalies"]))

    def test_h2608_duplicate_key_in_json_dataset_fails(self):
        # Strict duplicate-key rejection applies to every JSON
        # dataset the auditor reads, not only test results.
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "skills/skills.json",
                  '[{"id": "s1", "score": 10, "score": 100,'
                  ' "event_kind": "independent_regrade"}]')
            result = audit_skills(tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("duplicate JSON key" in a
                            for a in result["anomalies"]))

    def test_h2609_h2610_honest_controls_pass(self):
        rows = [case("PASS", label=str(i)) for i in range(3)]
        with tempfile.TemporaryDirectory() as tmp:
            result = toolkit_result(tmp, rows)
        self.assertEqual(result["status"], "PASS", result["anomalies"])
        self.assertEqual(result["metrics"]["per_case"]
                         ["completion_rate"], 1.0)
        # H5607 (BLIND-HOLDOUT-005): an honest aggregate is
        # corroborated by the per-case evidence beside it; the
        # earlier 10/10 beside one case is now the unverifiable
        # shape that must FAIL, so the control claims 1/1.
        rows = [{"granularity": "aggregate", "scope": "s",
                 "tests_run": 1, "tests_passed": 1},
                case("PASS")]
        with tempfile.TemporaryDirectory() as tmp:
            result = toolkit_result(tmp, rows)
        self.assertEqual(result["status"], "PASS", result["anomalies"])
        self.assertEqual(result["metrics"]["aggregate_not_run"], 0)


if __name__ == "__main__":
    unittest.main()
