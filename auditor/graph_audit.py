"""Graph integrity audit: counts, orphans, duplicates, invalid
references, and self-loops, recomputed from the released records."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

try:  # package import (python -m auditor.run_all) and script import
    from ._common import field, load_domain, rate, result
except ImportError:  # pragma: no cover - exercised via CLI script path
    from _common import field, load_domain, rate, result


def audit_graph(release_dir):
    """Audit ``<release_dir>/graph`` and return a result dict.

    PASS means: node and edge datasets are present and readable, every
    node has a unique id, every edge references known nodes, and there
    are no duplicate edges, self-loops, or orphan nodes. It does not
    mean the graph content itself is correct.
    """
    release_dir = Path(release_dir)
    nodes, node_missing, anomalies = load_domain(
        release_dir, "graph", ("nodes", "node"))
    edges, edge_missing, edge_errors = load_domain(
        release_dir, "graph", ("edges", "edge", "relations", "links"))
    missing = node_missing + edge_missing
    anomalies = list(anomalies) + list(edge_errors)

    node_ids = []
    node_types = Counter()
    for index, node in enumerate(nodes):
        node_id = field(node, "id", "node_id", "name")
        if node_id is None:
            anomalies.append(f"graph node #{index} has no id")
            continue
        node_ids.append(str(node_id))
        node_type = field(node, "node_type", "type", "kind", "category", default="unknown")
        node_types[str(node_type)] += 1

    id_counts = Counter(node_ids)
    duplicate_node_ids = sorted(i for i, c in id_counts.items() if c > 1)
    for node_id in duplicate_node_ids:
        anomalies.append(f"duplicate graph node id: {node_id}")
    known_ids = set(node_ids)

    edge_keys = []
    edge_types = Counter()
    connected = set()
    invalid_edges = 0
    self_loops = 0
    for index, edge in enumerate(edges):
        source = field(edge, "source", "source_id", "from", "src")
        target = field(edge, "target", "target_id", "to", "dst")
        relation = field(edge, "relation_type", "type", "relation", "relationship",
                         "label", default="unknown")
        if source is None or target is None:
            invalid_edges += 1
            anomalies.append(f"graph edge #{index} lacks source/target")
            continue
        source, target, relation = str(source), str(target), str(relation)
        edge_types[relation] += 1
        edge_keys.append((source, target, relation))
        if source == target:
            self_loops += 1
            anomalies.append(f"graph self-loop on node: {source}")
        unknown = [n for n in (source, target) if n not in known_ids]
        if unknown:
            invalid_edges += 1
            anomalies.append(
                f"graph edge #{index} references unknown node(s): "
                + ", ".join(sorted(set(unknown))))
        else:
            connected.add(source)
            connected.add(target)

    edge_counts = Counter(edge_keys)
    duplicate_edges = sorted(k for k, c in edge_counts.items() if c > 1)
    for source, target, relation in duplicate_edges:
        anomalies.append(
            f"duplicate graph edge: {source} -[{relation}]-> {target}")

    orphan_ids = sorted(known_ids - connected) if not missing else []
    for node_id in orphan_ids:
        anomalies.append(f"orphan graph node (no edges): {node_id}")

    metrics = {
        "node_count": len(node_ids),
        "unique_node_count": len(known_ids),
        "edge_count": len(edges),
        "orphan_count": len(orphan_ids),
        "orphan_rate": rate(len(orphan_ids), len(known_ids)),
        "duplicate_node_id_count": len(duplicate_node_ids),
        "duplicate_edge_count": len(duplicate_edges),
        "invalid_edge_count": invalid_edges,
        "self_loop_count": self_loops,
        "node_types": dict(sorted(node_types.items())),
        "edge_types": dict(sorted(edge_types.items())),
    }
    passed = not missing and not anomalies
    return result(passed, metrics, missing, anomalies)
