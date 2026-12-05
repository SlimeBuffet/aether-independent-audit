"""SYNTHETIC-data tests for the graph auditor (unittest, stdlib)."""

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from auditor.graph_audit import audit_graph  # noqa: E402

FIXTURE = Path(__file__).parent / "fixtures" / "synthetic-release"


def write_release(root, nodes, edges):
    graph = Path(root) / "graph"
    graph.mkdir(parents=True)
    (graph / "nodes.csv").write_text(nodes, encoding="utf-8")
    (graph / "edges.csv").write_text(edges, encoding="utf-8")
    return Path(root)


class GraphAuditTests(unittest.TestCase):
    def test_synthetic_fixture_passes(self):
        result = audit_graph(FIXTURE)
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["metrics"]["node_count"], 3)
        self.assertEqual(result["metrics"]["edge_count"], 2)
        self.assertEqual(result["metrics"]["orphan_count"], 0)

    def test_missing_dataset_fails_without_crashing(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = audit_graph(Path(tmp) / "no-such-release")
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["missing_count"], 2)

    def test_duplicates_orphans_invalid_and_self_loops(self):
        with tempfile.TemporaryDirectory() as tmp:
            release = write_release(
                tmp,
                "id,type\nsynthetic-a,concept\nsynthetic-a,concept\n"
                "synthetic-b,concept\nsynthetic-orphan,concept\n",
                "source,target,type\nsynthetic-a,synthetic-b,rel\n"
                "synthetic-a,synthetic-b,rel\n"
                "synthetic-a,synthetic-a,rel\n"
                "synthetic-a,synthetic-missing,rel\n")
            result = audit_graph(release)
        metrics = result["metrics"]
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(metrics["duplicate_node_id_count"], 1)
        self.assertEqual(metrics["duplicate_edge_count"], 1)
        self.assertEqual(metrics["self_loop_count"], 1)
        self.assertEqual(metrics["invalid_edge_count"], 1)
        self.assertEqual(metrics["orphan_count"], 1)
        self.assertGreaterEqual(result["anomaly_count"], 5)


    def test_node_type_and_relation_type_columns_are_read(self):
        # Regression: released datasets use node_type/relation_type;
        # the auditor must not report every type as "unknown".
        with tempfile.TemporaryDirectory() as tmp:
            release = write_release(
                tmp,
                "node_id,node_type\nsynthetic-a,skill\n"
                "synthetic-b,candidate\n",
                "edge_id,source_id,relation_type,target_id\n"
                "e1,synthetic-a,references,synthetic-b\n")
            result = audit_graph(release)
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["metrics"]["node_types"],
                         {"candidate": 1, "skill": 1})
        self.assertEqual(result["metrics"]["edge_types"],
                         {"references": 1})


if __name__ == "__main__":
    unittest.main()
