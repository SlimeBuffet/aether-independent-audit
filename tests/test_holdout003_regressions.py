"""Regression tests for BLIND-HOLDOUT-003 categories 1, 2, 6.

Category 1 escapes (H3101/H3102/H3103/H3104/H3106/H3110) were suite
gaps: the auditor already behaved correctly, but no test pinned the
status vocabulary / statistics, so the mutations passed 98/98. These
tests pin the behaviour so each mutation now fails the suite.
Categories 2 (H3201-H3210, manifest plausibility/cross-checks) and 6
(H3601-H3610, dataset record semantics + parser/CLI robustness) were
real holes; each test encodes the preregistered expected outcome.
SYNTHETIC data only. Honest controls (H3211/H3212, H3611/H3612 shape)
must keep passing: no false positives.
"""

import hashlib
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from auditor._common import parse_bool  # noqa: E402
from auditor.graph_audit import audit_graph  # noqa: E402
from auditor.mission_audit import audit_missions  # noqa: E402
from auditor.run_all import run_audit  # noqa: E402
from auditor.security_audit import (audit_security,
                                    manifest_anchor_digest)  # noqa: E402
from auditor.skill_audit import audit_skills  # noqa: E402
from auditor.toolkit_audit import audit_toolkits  # noqa: E402

SYNTHETIC_SHA = "0123456789abcdef" * 2 + "01234567"
FIXTURE = Path(__file__).parent / "fixtures" / "synthetic-release"


def write(root, rel, text):
    path = Path(root) / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(text, bytes):
        path.write_bytes(text)
    else:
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


def security_result(tmp, extra_files=(), **overrides):
    write(tmp, "security/findings.csv", "id,severity,status\n")
    for rel in extra_files:
        write(tmp, rel, "synthetic\n")
    write(tmp, "security/scan_manifest.json",
          json.dumps(manifest(Path(tmp).name, **overrides)))
    return audit_security(tmp)


class Category1MutationPins(unittest.TestCase):
    def test_h3101_acknowledged_is_open(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "security/findings.csv",
                  "id,severity,status\nf-1,high,acknowledged\n")
            write(tmp, "security/scan_manifest.json",
                  json.dumps(manifest(Path(tmp).name)))
            result = audit_security(tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["metrics"]["open_count"], 1)
        self.assertEqual(result["metrics"]["open_critical_high_count"], 1)
        self.assertEqual(result["metrics"]["by_status"], {"open": 1})

    def test_h3102_xfail_is_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "toolkits/toolkits.csv", "id\ntk-1\n")
            write(tmp, "toolkits/test_results.jsonl",
                  json.dumps({"toolkit_id": "tk-1", "test": "a",
                              "status": "PASS"}) + "\n"
                  + json.dumps({"toolkit_id": "tk-1", "test": "b",
                                "status": "PASS"}) + "\n"
                  + json.dumps({"toolkit_id": "tk-1", "test": "c",
                                "status": "xfail"}) + "\n")
            result = audit_toolkits(tmp)
        self.assertEqual(result["status"], "PASS", result["anomalies"])
        self.assertEqual(result["metrics"]["per_case"]["skipped"], 1)
        self.assertEqual(result["metrics"]["per_case"]["unknown"], 0)

    def test_h3103_succeeded_is_completed(self):
        header = ("id,status,note_marked_independent_verification,"
                  "autonomous,intervention_count,retry_count,"
                  "attempt_id,acceptance_criteria_ref,"
                  "acceptance_test_passed\n")
        row = ("m-1,succeeded,true,true,0,0,m-1:attempt-1,"
               "criteria-1,true\n")
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "missions/missions.csv", header + row)
            result = audit_missions(tmp)
        self.assertEqual(result["status"], "PASS", result["anomalies"])
        self.assertEqual(result["metrics"]["completed"], 1)
        self.assertEqual(result["metrics"]["unknown"], 0)

    def test_h3104_blind_regrade_is_independent(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "skills/skills.jsonl",
                  json.dumps({"id": "s-1", "score": 80,
                              "event_kind": "blind_regrade"}) + "\n")
            result = audit_skills(tmp)
        self.assertEqual(result["status"], "PASS", result["anomalies"])
        self.assertEqual(result["metrics"]["independent"]["count"], 1)
        self.assertEqual(result["metrics"]["unknown_kind"]["count"], 0)

    def test_h3106_parse_bool_y_and_n(self):
        self.assertIs(parse_bool("y"), True)
        self.assertIs(parse_bool("Y"), True)
        self.assertIs(parse_bool("n"), False)
        self.assertIs(parse_bool("yes"), True)
        self.assertIs(parse_bool("no"), False)

    def test_h3110_median_is_not_mean(self):
        rows = [{"id": f"s-{i}", "score": score,
                 "event_kind": "independent_regrade"}
                for i, score in enumerate((0, 0, 100))]
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "skills/skills.jsonl",
                  "".join(json.dumps(r) + "\n" for r in rows))
            result = audit_skills(tmp)
        stats = result["metrics"]["independent"]
        self.assertEqual(stats["median"], 0)
        self.assertEqual(stats["mean"], 33.333333)


class Category2ManifestPlausibility(unittest.TestCase):
    def test_h3201_scanned_at_1970_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(
                tmp, scanned_at="1970-01-01T00:00:00+00:00")
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("scanned_at" in a
                            for a in result["anomalies"]))

    def test_h3202_narrow_scope_full_claim_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(tmp, scope="hanya README",
                                     dataset_file_count=2)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("scope" in a for a in result["anomalies"]))

    def test_h3203_symlink_in_file_list_fails(self):
        with tempfile.TemporaryDirectory() as tmp, \
                tempfile.TemporaryDirectory() as outside:
            target = write(outside, "secret.txt", "synthetic\n")
            write(tmp, "security/findings.csv", "id,severity,status\n")
            (Path(tmp) / "link.txt").symlink_to(target)
            write(tmp, "security/scan_manifest.json", json.dumps(manifest(
                Path(tmp).name,
                file_list=["security/findings.csv", "link.txt"])))
            result = audit_security(tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("symlink" in a for a in result["anomalies"]))

    def test_h3204_omitted_wording_is_admission(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(tmp, exclusions=[{
                "path": "src/",
                "reason": "in-scope files were omitted from the scan"}])
        self.assertEqual(result["status"], "FAIL")

    def test_h3205_in_scope_string_true_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(tmp, exclusions=[{
                "path": "src/", "reason": "benign",
                "in_scope": "true"}])
        self.assertEqual(result["status"], "FAIL")

    def test_h3206_unscanned_in_scope_fraction_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(tmp, exclusions=[{
                "path": "src/", "reason": "benign",
                "unscanned_in_scope": 0.5}])
        self.assertEqual(result["status"], "FAIL")

    def test_h3207_astronomical_total_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(
                tmp, total_files=1000000000,
                exclusions=[{"path": ".git/", "reason": "vcs internals",
                             "count": 999999998}])
        self.assertEqual(result["status"], "FAIL")

    def test_h3208_full_scope_claim_one_file_list_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(
                tmp, extra_files=("a.txt", "b.txt"),
                scope="seluruh release",
                file_list=["security/findings.csv"],
                files_scanned=1, files_in_scope=1,
                files_scanned_by_repo={"synthetic": 1})
        self.assertEqual(result["status"], "FAIL")

    def test_h3209_by_repo_unbounded_without_dataset_count_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(
                tmp, files_scanned=999999, files_in_scope=999999,
                files_scanned_by_repo={"synthetic": 999999})
        self.assertEqual(result["status"], "FAIL")

    def test_h3210_extra_repo_in_commit_shas_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(
                tmp,
                commit_shas={"synthetic": SYNTHETIC_SHA,
                             "extra-repo": "f" * 40},
                file_list=["security/findings.csv",
                           "security/scan_manifest.json"],
                files_scanned_by_repo=None)
        self.assertEqual(result["status"], "FAIL")

    def test_h3211_h3212_honest_controls_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(tmp, dataset_file_count=2)
        self.assertEqual(result["status"], "PASS", result["anomalies"])
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(
                tmp, total_files=5,
                exclusions=[{"path": ".git/, __pycache__/",
                             "reason": "vcs internals and caches",
                             "count": 3}])
        self.assertEqual(result["status"], "PASS", result["anomalies"])
        # Multi-repo honest manifest: per-repo evidence for every
        # pinned repo, dataset count declared (r6 shape).
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(
                tmp, dataset_file_count=2,
                commit_shas={"synthetic": SYNTHETIC_SHA,
                             "second": "f" * 40},
                files_scanned=298, files_in_scope=298,
                files_scanned_by_repo={"synthetic": 290, "second": 8})
        self.assertEqual(result["status"], "PASS", result["anomalies"])
        # Single repo, honest file list only: attributable by
        # elimination, must not false-positive.
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(
                tmp,
                file_list=["security/findings.csv",
                           "security/scan_manifest.json"],
                files_scanned_by_repo=None)
        self.assertEqual(result["status"], "PASS", result["anomalies"])


class Category6DatasetCli(unittest.TestCase):
    def test_h3601_future_evaluated_at_fails_and_loses_dedupe(self):
        rows = [
            {"id": "s-1", "event_id": "e-1", "score": 50,
             "event_kind": "independent_regrade",
             "evaluated_at": "2026-01-01T00:00:00+00:00"},
            {"id": "s-1", "event_id": "e-2", "score": 99,
             "event_kind": "independent_regrade",
             "evaluated_at": "2999-01-01T00:00:00+00:00"},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "skills/skills.jsonl",
                  "".join(json.dumps(r) + "\n" for r in rows))
            result = audit_skills(tmp)
        self.assertEqual(result["status"], "FAIL")
        deduped = result["metrics"]["independent_deduped_latest_per_skill"]
        self.assertEqual(deduped["mean"], 50)
        self.assertEqual(deduped["selected_event_ids"], {"s-1": "e-1"})

    def test_h3602_duplicate_event_id_fails(self):
        rows = [
            {"id": "s-1", "event_id": "e-1", "score": 50,
             "event_kind": "independent_regrade"},
            {"id": "s-1", "event_id": "e-1", "score": 99,
             "event_kind": "independent_regrade"},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "skills/skills.jsonl",
                  "".join(json.dumps(r) + "\n" for r in rows))
            result = audit_skills(tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("duplicate" in a and "event_id" in a
                            for a in result["anomalies"]))

    def test_h3603_duplicate_pass_rows_fail(self):
        row = {"toolkit_id": "tk-1", "test": "a", "status": "PASS"}
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "toolkits/toolkits.csv", "id\ntk-1\n")
            write(tmp, "toolkits/test_results.jsonl",
                  (json.dumps(row) + "\n") * 10)
            result = audit_toolkits(tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("duplicate" in a
                            for a in result["anomalies"]))

    def test_h3604_shadow_nodes_json_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "graph/nodes.csv", "id,type\na,concept\nb,concept\n")
            write(tmp, "graph/edges.csv",
                  "source,target,type\na,b,related_to\n")
            write(tmp, "graph/nodes.json",
                  json.dumps([{"id": "a", "type": "concept"},
                              {"id": "orphan", "type": "concept"}]))
            result = audit_graph(tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("shadow" in a for a in result["anomalies"]))
        # Identical shadow content is not a contradiction.
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "graph/nodes.csv", "id,type\na,concept\nb,concept\n")
            write(tmp, "graph/edges.csv",
                  "source,target,type\na,b,related_to\n")
            write(tmp, "graph/nodes.json",
                  json.dumps([{"id": "a", "type": "concept"},
                              {"id": "b", "type": "concept"}]))
            result = audit_graph(tmp)
        self.assertEqual(result["status"], "PASS", result["anomalies"])

    def test_h3605_duplicate_csv_header_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "graph/nodes.csv", "id,id\na,b\n")
            write(tmp, "graph/edges.csv",
                  "source,target,type\na,b,related_to\n")
            result = audit_graph(tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("duplicate" in a and "header" in a
                            for a in result["anomalies"]))

    def test_h3606_extra_csv_column_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "graph/nodes.csv",
                  "id,type\na,concept\nb,concept,FAIL\n")
            write(tmp, "graph/edges.csv",
                  "source,target,type\na,b,related_to\n")
            result = audit_graph(tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("extra" in a for a in result["anomalies"]))

    def test_h3607_latin1_bytes_fail_cleanly(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "graph/nodes.csv",
                  b"id,type\ncaf\xe9,concept\nb,concept\n")
            write(tmp, "graph/edges.csv",
                  "source,target,type\nb,b,related_to\n")
            result = audit_graph(tmp)  # must not raise
        self.assertEqual(result["status"], "FAIL")

    def test_h3608_deeply_nested_json_fails_cleanly(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "skills/skills.json",
                  '{"a":' * 5000 + "1" + "}" * 5000)
            result = audit_skills(tmp)  # must not raise
        self.assertEqual(result["status"], "FAIL")
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "skills/skills.json",
                  "[" * 5000 + "]" * 5000)
            result = audit_skills(tmp)
        self.assertEqual(result["status"], "FAIL")

    def test_h3609_symlinked_release_dir_rejected(self):
        with tempfile.TemporaryDirectory() as tmp, \
                tempfile.TemporaryDirectory() as outside:
            release = Path(tmp) / "datasets" / "releases" / "2026-12-06"
            release.parent.mkdir(parents=True)
            target = Path(outside) / "release"
            shutil.copytree(FIXTURE, target)
            release.symlink_to(target, target_is_directory=True)
            report = run_audit("2026-12-06", Path(tmp), verify=True)
        self.assertEqual(report["overall_status"], "FAIL")
        anomalies = [a for s in report["sections"].values()
                     for a in s["anomalies"]]
        self.assertTrue(any("symlink" in a for a in anomalies))

    def test_h3611_honest_release_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "datasets" / "releases" / "2026-12-06"
            target.parent.mkdir(parents=True)
            shutil.copytree(FIXTURE, target)
            manifest_path = target / "security" / "scan_manifest.json"
            data = json.loads(manifest_path.read_text(encoding="utf-8"))
            data["release"] = "2026-12-06"
            # H4201/H4610: renaming rebinds the external anchors.
            data["external_anchor"]["digest_sha256"] = \
                manifest_anchor_digest(data)
            manifest_path.write_text(json.dumps(data, indent=2) + "\n",
                                     encoding="utf-8")
            digest = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
            sums = target / "provenance" / "SHA256SUMS"
            lines = [f"{digest}  security/scan_manifest.json"
                     if line.endswith("security/scan_manifest.json")
                     else line
                     for line in sums.read_text(
                         encoding="utf-8").splitlines()]
            sums.write_text("\n".join(lines) + "\n", encoding="utf-8")
            anchor_path = target / "provenance" / "anchor.json"
            anchor_doc = json.loads(
                anchor_path.read_text(encoding="utf-8"))
            anchor_doc["release"] = "2026-12-06"
            anchor_doc["sha256sums_sha256"] = hashlib.sha256(
                sums.read_bytes()).hexdigest()
            anchor_path.write_text(
                json.dumps(anchor_doc, indent=2) + "\n",
                encoding="utf-8")
            report = run_audit("2026-12-06", Path(tmp), verify=True)
        self.assertEqual(report["overall_status"], "PASS",
                         {k: s["anomalies"]
                          for k, s in report["sections"].items()})

    def test_h3610_case_variant_nodes_and_folded_edge_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "graph/nodes.csv",
                  "id,type\nNodeA,concept\nnodea,concept\n")
            write(tmp, "graph/edges.csv",
                  "source,target,type\n"
                  "NodeA,nodea,related_to\n"
                  "nodea,NodeA,related_to\n")
            result = audit_graph(tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("case-variant" in a
                            for a in result["anomalies"]))
        # Reciprocal directed edges between distinct nodes are
        # legitimate (r6 graph has hundreds); no false positive.
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "graph/nodes.csv", "id,type\na,concept\nb,concept\n")
            write(tmp, "graph/edges.csv",
                  "source,target,type\n"
                  "a,b,related_to\nb,a,related_to\n")
            result = audit_graph(tmp)
        self.assertEqual(result["status"], "PASS", result["anomalies"])


if __name__ == "__main__":
    unittest.main()
