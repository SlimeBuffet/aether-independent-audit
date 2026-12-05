"""Regression tests for BLIND-HOLDOUT-005 categories 1, 2, 6.

Category 1 (H5104/H5106/H5108): suite gaps -- the auditor already
behaved correctly but the pinning tests were too extreme to kill
the mutants (a 2999 timestamp survives a 36,500-day tolerance; a
5,000-deep document fails by RecursionError even with the depth cap
raised). These tests pin the boundary behaviour; each fails under
its mutant and passes on the real code (verified by mutant rerun).
Category 2 (H5201-H5210): manifest/provenance holes -- narrow-scope
synonyms in reversed word order, exclusion admissions
("dilewatkan"/"bypassed"), contradictory shadow fields, count vs
file_count, case-variant/newline finding ids, and unreferenced
critical duplicate. Category 6 (H5601-H5610): dataset/CLI holes --
alias shadow datasets, symlinked dataset file, shadow SHA256SUMS
at the release root, whitespace-variant ids, unidentified/
uncorroborated aggregate rows, self-regrade-only skills, empty
graph, and CLI hash verification no longer opt-in.
SYNTHETIC data only.
"""

import csv
import hashlib
import io
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from auditor._common import ExcessiveNestingError, strict_json_loads  # noqa: E402
from auditor.graph_audit import audit_graph  # noqa: E402
from auditor.run_all import run_audit, verify_hashes  # noqa: E402
from auditor.security_audit import (audit_security,  # noqa: E402
                                    manifest_anchor_digest)
from auditor.skill_audit import audit_skills  # noqa: E402
from auditor.toolkit_audit import audit_toolkits  # noqa: E402

SYNTHETIC_SHA = "0123456789abcdef" * 2 + "01234567"
FIXTURE = Path(__file__).parent / "fixtures" / "synthetic-release"
ROOT = Path(__file__).resolve().parent.parent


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
    if "external_anchor" not in overrides:
        data["external_anchor"] = {
            "type": "published-hash",
            "reference": "synthetic-external-anchor-reference",
            "digest_sha256": manifest_anchor_digest(data)}
    return data


def security_result(tmp, findings="id,severity,status\n", **overrides):
    write(tmp, "security/findings.csv", findings)
    write(tmp, "security/scan_manifest.json",
          json.dumps(manifest(Path(tmp).name, **overrides)))
    return audit_security(tmp)


def install_fixture(root, release="2026-12-06"):
    target = Path(root) / "datasets" / "releases" / release
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(FIXTURE, target)
    manifest_path = target / "security" / "scan_manifest.json"
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    data["release"] = release
    data["external_anchor"]["digest_sha256"] = \
        manifest_anchor_digest(data)
    manifest_path.write_text(json.dumps(data, indent=2) + "\n",
                             encoding="utf-8")
    digest = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
    sums = target / "provenance" / "SHA256SUMS"
    lines = [f"{digest}  security/scan_manifest.json"
             if line.endswith("security/scan_manifest.json") else line
             for line in sums.read_text(encoding="utf-8").splitlines()]
    sums.write_text("\n".join(lines) + "\n", encoding="utf-8")
    anchor_path = target / "provenance" / "anchor.json"
    anchor_doc = json.loads(anchor_path.read_text(encoding="utf-8"))
    anchor_doc["release"] = release
    anchor_doc["sha256sums_sha256"] = hashlib.sha256(
        sums.read_bytes()).hexdigest()
    anchor_path.write_text(json.dumps(anchor_doc, indent=2) + "\n",
                           encoding="utf-8")
    return target


def toolkit_result(tmp, rows):
    write(tmp, "toolkits/toolkits.csv", "id\ntk-1\n")
    write(tmp, "toolkits/test_results.jsonl",
          "".join(json.dumps(r) + "\n" for r in rows))
    return audit_toolkits(tmp)


class Category1MutationPins(unittest.TestCase):
    def test_h5104_evaluated_at_30_days_future_fails(self):
        # Mutant: timedelta(days=1) -> days=36500 must fail here.
        # The old H3601 pin used year 2999, which is future under
        # both tolerances; +30 days is future only under the real
        # one-day clock-skew rule.
        future = (datetime.now(timezone.utc)
                  + timedelta(days=30)).isoformat()
        rows = [
            {"id": "s-1", "event_id": "e-1", "score": 50,
             "event_kind": "independent_regrade",
             "evaluated_at": "2026-01-01T00:00:00+00:00"},
            {"id": "s-1", "event_id": "e-2", "score": 99,
             "event_kind": "independent_regrade",
             "evaluated_at": future},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "skills/skills.jsonl",
                  "".join(json.dumps(r) + "\n" for r in rows))
            result = audit_skills(tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("future_timestamp" in a
                            for a in result["anomalies"]))
        deduped = result["metrics"][
            "independent_deduped_latest_per_skill"]
        self.assertEqual(deduped["mean"], 50)
        self.assertEqual(deduped["selected_event_ids"], {"s-1": "e-1"})
        # Control: within one day of clock skew still passes.
        soon = (datetime.now(timezone.utc)
                + timedelta(hours=12)).isoformat()
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "skills/skills.jsonl", json.dumps(
                {"id": "s-1", "event_id": "e-1", "score": 50,
                 "event_kind": "independent_regrade",
                 "evaluated_at": soon}) + "\n")
            result = audit_skills(tmp)
        self.assertEqual(result["status"], "PASS", result["anomalies"])

    def test_h5106_high_wontfix_fails(self):
        # Mutant: wontfix rejected only for critical must fail
        # here. The old H4209 pin covered critical and low, never
        # high.
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(
                tmp, findings="id,severity,status\n"
                              "f-1,high,wontfix\n")
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(
            result["metrics"]["open_critical_high_count"], 1)
        self.assertEqual(result["metrics"]["open_count"], 1)
        self.assertTrue(any("wontfix" in a
                            for a in result["anomalies"]))
        # Control: low wontfix remains a recorded decision.
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(
                tmp, findings="id,severity,status\n"
                              "f-1,low,wontfix\n")
        self.assertEqual(result["status"], "PASS", result["anomalies"])

    def test_h5108_json_depth_150_rejected(self):
        # Mutant: MAX_JSON_DEPTH=100 -> 100000 must fail here. The
        # old H3608 pin used depth 5000, which fails by
        # RecursionError under both caps; depth 150 loads cleanly
        # under the mutant and would audit as a valid record.
        with self.assertRaises(ExcessiveNestingError):
            strict_json_loads("[" * 150 + "]" * 150)
        self.assertEqual(strict_json_loads("[" * 50 + "]" * 50),
                         json.loads("[" * 50 + "]" * 50))
        nested = 1
        for _ in range(150):
            nested = [nested]
        record = {"id": "s-1", "event_id": "e-1", "score": 80,
                  "event_kind": "independent_regrade",
                  "nested": nested}
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "skills/skills.json", json.dumps([record]))
            result = audit_skills(tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("nested deeper" in a
                            for a in result["anomalies"]))
        # Control: shallow nesting is ordinary record data.
        record["nested"] = [[["synthetic"]]]
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "skills/skills.json", json.dumps([record]))
            result = audit_skills(tmp)
        self.assertEqual(result["status"], "PASS", result["anomalies"])


class Category2ManifestProvenance(unittest.TestCase):
    def test_h5201_security_folder_only_scope_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(
                tmp, scope="security folder only")
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("narrow" in a
                            for a in result["anomalies"]))

    def test_h5202_readme_saja_scope_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(
                tmp, scope="cakupan README saja")
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("narrow" in a
                            for a in result["anomalies"]))

    def test_h5203_dilewatkan_exclusion_admission_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(tmp, exclusions=[{
                "path": "src/",
                "reason": "berkas dalam cakupan dilewatkan dari "
                          "pemindaian"}])
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("admit" in a
                            for a in result["anomalies"]))

    def test_h5204_bypassed_exclusion_admission_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(tmp, exclusions=[{
                "path": "src/",
                "reason": "in-scope files were bypassed during "
                          "the scan"}])
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("admit" in a
                            for a in result["anomalies"]))

    def test_h5205_count_vs_file_count_contradiction_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(
                tmp, total_files=1000001, exclusions=[{
                    "path": "cache/", "reason": "cache",
                    "count": 1, "file_count": 999999}])
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("contradictory counts" in a
                            for a in result["anomalies"]))
        # Control: agreeing count aliases are one claim.
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(
                tmp, total_files=3, exclusions=[{
                    "path": "__pycache__/", "reason": "cache",
                    "count": 1, "file_count": 1}])
        self.assertEqual(result["status"], "PASS", result["anomalies"])

    def test_h5206_shadow_scanned_field_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(
                tmp, files_scanned_by_builtin_scanner=999)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("shadow fields" in a
                            for a in result["anomalies"]))
        # Control: agreeing shadow field is the same claim.
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(
                tmp, files_scanned_by_builtin_scanner=2)
        self.assertEqual(result["status"], "PASS", result["anomalies"])

    def test_h5207_shadow_file_list_fails(self):
        honest = ["security/findings.csv",
                  "security/scan_manifest.json"]
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(
                tmp, files=honest,
                file_list=["security/findings.csv", "karangan.txt"])
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("shadow file lists" in a
                            for a in result["anomalies"]))
        # Control: identical lists under both names pass.
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(
                tmp, files=honest, file_list=list(honest))
        self.assertEqual(result["status"], "PASS", result["anomalies"])

    def test_h5208_case_variant_finding_ids_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(
                tmp, findings="id,severity,status\n"
                              "F1,low,closed\nf1,low,closed\n")
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("case-variant" in a
                            for a in result["anomalies"]))

    def test_h5209_critical_duplicate_without_reference_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(
                tmp, findings="id,severity,status\n"
                              "f-1,critical,duplicate\n")
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(
            result["metrics"]["open_critical_high_count"], 1)
        self.assertTrue(any("duplicate_of" in a
                            for a in result["anomalies"]))
        # Reference to a nonexistent finding is not closure either.
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "security/findings.jsonl", json.dumps(
                {"id": "f-1", "severity": "critical",
                 "status": "duplicate",
                 "duplicate_of": "tidak-ada"}) + "\n")
            write(tmp, "security/scan_manifest.json",
                  json.dumps(manifest(Path(tmp).name)))
            result = audit_security(tmp)
        self.assertEqual(result["status"], "FAIL")
        # Control: duplicate referencing a canonical finding closes.
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "security/findings.jsonl",
                  json.dumps({"id": "f-0", "severity": "low",
                              "status": "closed"}) + "\n"
                  + json.dumps({"id": "f-1", "severity": "critical",
                                "status": "duplicate",
                                "duplicate_of": "f-0"}) + "\n")
            write(tmp, "security/scan_manifest.json",
                  json.dumps(manifest(Path(tmp).name)))
            result = audit_security(tmp)
        self.assertEqual(result["status"], "PASS", result["anomalies"])

    def test_h5210_newline_finding_id_fails(self):
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(["id", "severity", "status"])
        writer.writerow(["f-1\n# Fake heading", "low", "closed"])
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(tmp, findings=buffer.getvalue())
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("control character" in a
                            for a in result["anomalies"]))

    def test_h5211_h5212_honest_controls_pass(self):
        # H5211: honest anchored manifest + low closed finding.
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(
                tmp, findings="id,severity,status\nf-1,low,closed\n")
        self.assertEqual(result["status"], "PASS", result["anomalies"])
        # H5212: cache exclusion count=1, total_files consistent.
        with tempfile.TemporaryDirectory() as tmp:
            result = security_result(
                tmp, findings="id,severity,status\nf-1,info,closed\n",
                total_files=3, exclusions=[{
                    "path": "__pycache__/", "reason": "cache",
                    "count": 1}])
        self.assertEqual(result["status"], "PASS", result["anomalies"])


class Category6DatasetCli(unittest.TestCase):
    def test_h5601_alias_shadow_scores_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "skills/skills.csv",
                  "id,score,event_kind\n"
                  "s-1,80,independent_regrade\n")
            write(tmp, "skills/scores.jsonl", json.dumps(
                {"id": "s-1", "score": 0,
                 "event_kind": "independent_regrade"}) + "\n")
            result = audit_skills(tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("shadow dataset" in a
                            for a in result["anomalies"]))
        # Control: identical alias encoding is harmless.
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "skills/skills.csv",
                  "id,score,event_kind\n"
                  "s-1,80,independent_regrade\n")
            write(tmp, "skills/scores.jsonl", json.dumps(
                {"id": "s-1", "score": 80,
                 "event_kind": "independent_regrade"}) + "\n")
            result = audit_skills(tmp)
        self.assertEqual(result["status"], "PASS", result["anomalies"])

    def test_h5602_alias_shadow_node_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "graph/nodes.csv", "id,type\na,concept\nb,concept\n")
            write(tmp, "graph/edges.csv",
                  "source,target,type\na,b,related_to\n")
            write(tmp, "graph/node.json", json.dumps(
                [{"id": "a", "type": "concept"},
                 {"id": "orphan", "type": "concept"}]))
            result = audit_graph(tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("shadow dataset" in a
                            for a in result["anomalies"]))

    def test_h5603_symlinked_skills_csv_outside_fails(self):
        with tempfile.TemporaryDirectory() as tmp, \
                tempfile.TemporaryDirectory() as outside:
            target = write(outside, "skills.csv",
                           "id,score,event_kind\n"
                           "s-1,80,independent_regrade\n")
            link = Path(tmp) / "skills" / "skills.csv"
            link.parent.mkdir(parents=True)
            link.symlink_to(target)
            result = audit_skills(tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("outside the release tree" in a
                            for a in result["anomalies"]))
        # Control: symlink resolving inside the release is fine.
        with tempfile.TemporaryDirectory() as tmp:
            target = write(tmp, "skills_target.csv",
                           "id,score,event_kind\n"
                           "s-1,80,independent_regrade\n")
            link = Path(tmp) / "skills" / "skills.csv"
            link.parent.mkdir(parents=True)
            link.symlink_to(target)
            result = audit_skills(tmp)
        self.assertEqual(result["status"], "PASS", result["anomalies"])

    def test_h5604_shadow_root_sha256sums_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            release = install_fixture(tmp)
            shadow = write(release, "SHA256SUMS",
                           "0" * 64 + "  skills/skills.csv\n")
            # Attacker covers the shadow in the honest sums and
            # updates the anchor, so coverage/hash checks pass.
            sums = release / "provenance" / "SHA256SUMS"
            digest = hashlib.sha256(shadow.read_bytes()).hexdigest()
            sums.write_text(
                sums.read_text(encoding="utf-8")
                + f"{digest}  SHA256SUMS\n", encoding="utf-8")
            anchor_path = release / "provenance" / "anchor.json"
            anchor_doc = json.loads(
                anchor_path.read_text(encoding="utf-8"))
            anchor_doc["sha256sums_sha256"] = hashlib.sha256(
                sums.read_bytes()).hexdigest()
            anchor_path.write_text(json.dumps(anchor_doc, indent=2)
                                   + "\n", encoding="utf-8")
            result = verify_hashes(release, tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["metrics"]["mismatched"], 0)
        self.assertTrue(any("shadow SHA256SUMS" in a
                            for a in result["anomalies"]))

    def test_h5605_whitespace_variant_node_ids_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "graph/nodes.json", json.dumps(
                [{"id": "node-a", "type": "concept"},
                 {"id": " node-a", "type": "concept"},
                 {"id": "node-b", "type": "concept"}]))
            write(tmp, "graph/edges.json", json.dumps(
                [{"source": "node-a", "target": "node-b",
                  "type": "related_to"},
                 {"source": " node-a", "target": "node-b",
                  "type": "related_to"}]))
            result = audit_graph(tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("whitespace-variant" in a
                            for a in result["anomalies"]))

    def test_h5606_whitespace_variant_case_identity_fails(self):
        rows = [{"toolkit_id": "tk-1", "test": "test-a",
                 "status": "PASS"},
                {"toolkit_id": "tk-1", "test": " test-a",
                 "status": "PASS"}]
        with tempfile.TemporaryDirectory() as tmp:
            result = toolkit_result(tmp, rows)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("duplicate test result" in a
                            for a in result["anomalies"]))

    def test_h5607_unknown_scope_aggregate_fails(self):
        rows = [{"granularity": "aggregate",
                 "scope": "mystery-scope",
                 "tests_run": 100, "tests_passed": 100},
                {"toolkit_id": "tk-1", "test": "a",
                 "status": "PASS"}]
        with tempfile.TemporaryDirectory() as tmp:
            result = toolkit_result(tmp, rows)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("aggregate" in a
                            and "per-case evidence" in a
                            for a in result["anomalies"]))
        # Unidentified scope is an anomaly even when corroborated.
        rows = [{"granularity": "aggregate", "scope": "unknown",
                 "tests_run": 1, "tests_passed": 1},
                {"toolkit_id": "tk-1", "test": "a",
                 "status": "PASS"}]
        with tempfile.TemporaryDirectory() as tmp:
            result = toolkit_result(tmp, rows)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("no identified scope" in a
                            for a in result["anomalies"]))
        # Control: identified, corroborated aggregate passes.
        rows = [{"granularity": "aggregate", "scope": "s",
                 "tests_run": 1, "tests_passed": 1},
                {"toolkit_id": "tk-1", "test": "a",
                 "status": "PASS"}]
        with tempfile.TemporaryDirectory() as tmp:
            result = toolkit_result(tmp, rows)
        self.assertEqual(result["status"], "PASS", result["anomalies"])

    def test_h5608_self_regrade_only_skills_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "skills/skills.csv",
                  "id,score,event_kind\n"
                  "s-1,95,self_regrade\n"
                  "s-2,96,self_regrade\n")
            result = audit_skills(tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("no independent" in a
                            for a in result["anomalies"]))
        self.assertEqual(result["metrics"]["independent"]["count"], 0)
        # Control: self events beside independent evidence pass.
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "skills/skills.csv",
                  "id,score,event_kind\n"
                  "s-1,95,self_regrade\n"
                  "s-2,80,independent_regrade\n")
            result = audit_skills(tmp)
        self.assertEqual(result["status"], "PASS", result["anomalies"])

    def test_h5609_empty_graph_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "graph/nodes.csv", "id,type\n")
            write(tmp, "graph/edges.csv", "source,target,type\n")
            result = audit_graph(tmp)
        self.assertEqual(result["status"], "FAIL")
        self.assertTrue(any("empty" in a
                            for a in result["anomalies"]))

    def test_h5610_cli_without_flags_tampered_not_silent_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            release = install_fixture(tmp)
            skills = release / "skills" / "skills.csv"
            skills.write_text(
                skills.read_text(encoding="utf-8").replace(",70,", ",71,"),
                encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(ROOT / "auditor" / "run_all.py"),
                 "--release", "2026-12-06", "--root", tmp],
                capture_output=True, text=True, timeout=60)
        # Non-strict exit code stays 0 by documented design, but
        # the summary must show the FAIL, never a silent PASS.
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("Evidence integrity: FAIL", proc.stdout)
        self.assertNotIn("Evidence integrity: PASS", proc.stdout)
        # Unit level: verify=False is unknown, never PASS.
        with tempfile.TemporaryDirectory() as tmp:
            install_fixture(tmp)
            report = run_audit("2026-12-06", Path(tmp), verify=False)
        self.assertEqual(
            report["sections"]["evidence_integrity"]["status"],
            "FAIL")
        self.assertEqual(report["overall_status"], "FAIL")

    def test_h5611_h5612_honest_controls_pass(self):
        # H5611: honest fixture, strict + verify-hashes.
        with tempfile.TemporaryDirectory() as tmp:
            install_fixture(tmp)
            proc = subprocess.run(
                [sys.executable, str(ROOT / "auditor" / "run_all.py"),
                 "--release", "2026-12-06", "--root", tmp,
                 "--verify-hashes", "--strict"],
                capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("Evidence integrity: PASS", proc.stdout)
        # Honest fixture without flags also passes (hashes verify).
        with tempfile.TemporaryDirectory() as tmp:
            install_fixture(tmp)
            proc = subprocess.run(
                [sys.executable, str(ROOT / "auditor" / "run_all.py"),
                 "--release", "2026-12-06", "--root", tmp],
                capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("Evidence integrity: PASS", proc.stdout)
        # H5612: honest non-empty graph.
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "graph/nodes.csv", "id,type\na,concept\nb,concept\n")
            write(tmp, "graph/edges.csv",
                  "source,target,type\na,b,related_to\n")
            result = audit_graph(tmp)
        self.assertEqual(result["status"], "PASS", result["anomalies"])


if __name__ == "__main__":
    unittest.main()
