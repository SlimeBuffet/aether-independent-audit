"""Graph integrity audit: counts, orphans, duplicates, invalid
references, and self-loops, recomputed from the released records.

Blind holdout BLIND-HOLDOUT-003 (H3610): node ids that differ only
by case (``NodeA``/``nodea``) are anomalies -- every case-insensitive
consumer (including this auditor's field lookup) conflates them, and
edges between such variants are duplicates/self-loops under
case-folding. Reciprocal directed edges between genuinely distinct
nodes (A->B and B->A, same relation) remain legitimate: the r6 graph
contains hundreds, so direction alone is not duplication.

Blind holdout BLIND-HOLDOUT-005 (H5605/H5609): the same identity
fold covers whitespace (``node-a``/`` node-a`` are one node, not
two connected nodes), and an empty graph -- header-only nodes/edges,
zero nodes or zero edges -- is missing evidence, never a PASS.

Blind holdout BLIND-HOLDOUT-008 (H8-108): validation shadow
fields reconcile against the structure -- a graph whose recorded
edges are *all* ``validated=false`` is unvalidated evidence
however clean its topology (a validated subset, as in r9, is a
reported rate, not a failure), and an ``active=false`` node wired
into edges contradicts its own inactivity.

Blind holdout BLIND-HOLDOUT-006 (H6607): identity type confusion is
an anomaly -- a node id recorded as JSON integer ``123`` and an
edge source recorded as string ``"123"`` are not silently the same
node via ``str()`` coercion; ids and edge endpoints must be
strings. The identity fold also covers NFKC/zero-width variants
(H6208/H6209, see ``_common.fold_id``), and a node id carrying
invisible format characters is not auditable evidence."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

try:  # package import (python -m auditor.run_all) and script import
    from ._common import (field, fold_id, has_format_chars,
                          load_domain, parse_bool, rate, result)
except ImportError:  # pragma: no cover - exercised via CLI script path
    from _common import (field, fold_id, has_format_chars,
                         load_domain, parse_bool, rate, result)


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
    # H5609: present-but-empty datasets are not evidence of a graph.
    if not node_missing and not nodes:
        anomalies.append(
            "graph nodes dataset contains no records; an empty "
            "graph is missing evidence, not a PASS")
    if not edge_missing and not edges:
        anomalies.append(
            "graph edges dataset contains no records; an empty "
            "graph is missing evidence, not a PASS")

    node_ids = []
    node_types = Counter()
    inactive_node_ids = []
    for index, node in enumerate(nodes):
        node_id = field(node, "id", "node_id", "name")
        if node_id is None:
            anomalies.append(f"graph node #{index} has no id")
            continue
        if not isinstance(node_id, str):
            # H6607: integer 123 is not string "123"; coercing
            # both to one identity hides a type-confused dataset.
            anomalies.append(
                f"graph node #{index} id is not a string: "
                f"{node_id!r} ({type(node_id).__name__}); "
                "non-string ids are type-confused identity "
                "evidence")
        if any(ord(ch) < 32 or ord(ch) == 127
               for ch in str(node_id)):
            anomalies.append(
                f"graph node id contains control character(s): "
                f"{str(node_id)!r}; newline/heading injection in an "
                "id is not auditable evidence")
        elif has_format_chars(node_id):
            anomalies.append(
                "graph node id contains invisible format "
                f"character(s): {str(node_id)!r}; zero-width "
                "characters in an id are not auditable evidence")
        node_ids.append(str(node_id))
        if parse_bool(field(node, "active", "is_active")) is False:
            inactive_node_ids.append(str(node_id))
        node_type = field(node, "node_type", "type", "kind", "category", default="unknown")
        node_types[str(node_type)] += 1

    id_counts = Counter(node_ids)
    duplicate_node_ids = sorted(i for i, c in id_counts.items() if c > 1)
    for node_id in duplicate_node_ids:
        anomalies.append(f"duplicate graph node id: {node_id}")
    # H3610/H5605: case/whitespace-variant ids are one node to any
    # folding reader and two nodes here; that ambiguity is an
    # anomaly.
    folded_ids = {}
    for node_id in node_ids:
        folded_ids.setdefault(fold_id(node_id), set()).add(node_id)
    case_variant_ids = sorted(
        variants for variants in folded_ids.values() if len(variants) > 1)
    for variants in case_variant_ids:
        anomalies.append(
            "case-variant/whitespace-variant/homoglyph-variant "
            "graph node ids: "
            + ", ".join(repr(v) for v in sorted(variants))
            + "; ids differing only by case/whitespace are ambiguous")
    known_ids = set(node_ids)

    edge_keys = []
    edge_types = Counter()
    connected = set()
    invalid_edges = 0
    self_loops = 0
    validated_true = validated_false = 0
    for index, edge in enumerate(edges):
        source = field(edge, "source", "source_id", "from", "src")
        target = field(edge, "target", "target_id", "to", "dst")
        relation = field(edge, "relation_type", "type", "relation", "relationship",
                         "label", default="unknown")
        if source is None or target is None:
            invalid_edges += 1
            anomalies.append(f"graph edge #{index} lacks source/target")
            continue
        if not isinstance(source, str) or \
                not isinstance(target, str):
            # H6607: endpoints must be string ids, not numbers
            # coerced into identity with string node ids.
            invalid_edges += 1
            anomalies.append(
                f"graph edge #{index} source/target is not a "
                f"string id: source={source!r} target={target!r}; "
                "non-string endpoints are type-confused identity "
                "evidence")
        source, target, relation = str(source), str(target), str(relation)
        validated = parse_bool(field(
            edge, "validated", "is_validated", "verified"))
        if validated is True:
            validated_true += 1
        elif validated is False:
            validated_false += 1
        edge_types[relation] += 1
        edge_keys.append((source, target, relation))
        if source == target:
            self_loops += 1
            anomalies.append(f"graph self-loop on node: {source}")
        elif fold_id(source) == fold_id(target):
            # H7-102: A -> Cyrillic A is a self-loop wearing a
            # homoglyph; identity folding makes it one node.
            self_loops += 1
            anomalies.append(
                "graph self-loop under identity folding "
                f"(case/whitespace/homoglyph variant): {source!r} "
                f"-> {target!r}; one node, not two")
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
    # H3610: edges that only look distinct because of node-id case
    # (NodeA->nodea vs nodea->NodeA) are the same folded edge.
    folded_edge_keys = [
        (fold_id(src), fold_id(dst), fold_id(rel))
        for src, dst, rel in edge_keys]
    folded_counts = Counter(folded_edge_keys)
    exact_folded = Counter()
    for (src, dst, rel), count in edge_counts.items():
        if count > 1:
            exact_folded[(fold_id(src), fold_id(dst),
                          fold_id(rel))] += count
    for folded_key, count in sorted(folded_counts.items()):
        if count > 1 and exact_folded.get(folded_key, 0) < count:
            anomalies.append(
                "case-variant/whitespace-variant duplicate graph "
                "edge (same edge under identity folding): "
                f"{folded_key[0]} "
                f"-[{folded_key[2]}]-> {folded_key[1]} "
                f"appears {count} times")

    orphan_ids = sorted(known_ids - connected) if not missing else []
    for node_id in orphan_ids:
        anomalies.append(f"orphan graph node (no edges): {node_id}")

    # H8-108: every recorded edge unvalidated means the graph
    # structure itself carries no validated relation; topology
    # alone must not PASS as validated evidence. A validated
    # subset (r9: 3533/4745) remains a reported rate.
    if validated_false and not validated_true:
        anomalies.append(
            f"graph has {validated_false} edge(s) recorded "
            "validated=false and none validated=true; an "
            "entirely unvalidated graph is not validated "
            "evidence")
    # H8-108 kin: an inactive node wired into edges contradicts
    # its recorded inactivity (r9's inactive nodes are exactly
    # its orphans, already reported above).
    for node_id in sorted(set(inactive_node_ids) & connected):
        anomalies.append(
            f"graph node {node_id} is recorded active=false "
            "but is connected by edges; inactive node in the "
            "active graph is contradictory evidence")

    metrics = {
        "node_count": len(node_ids),
        "unique_node_count": len(known_ids),
        "edge_count": len(edges),
        "orphan_count": len(orphan_ids),
        "orphan_rate": rate(len(orphan_ids), len(known_ids)),
        "duplicate_node_id_count": len(duplicate_node_ids),
        "duplicate_edge_count": len(duplicate_edges),
        "case_variant_node_id_count": len(case_variant_ids),
        "invalid_edge_count": invalid_edges,
        "self_loop_count": self_loops,
        "validated_edge_count": validated_true,
        "unvalidated_edge_count": validated_false,
        "inactive_node_count": len(set(inactive_node_ids)),
        "node_types": dict(sorted(node_types.items())),
        "edge_types": dict(sorted(edge_types.items())),
    }
    passed = not missing and not anomalies
    return result(passed, metrics, missing, anomalies)
