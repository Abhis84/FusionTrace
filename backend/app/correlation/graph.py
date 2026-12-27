"""Evidence Graph builder and traversal engine (NetworkX-compatible, pure-Python fallback)."""
from __future__ import annotations

from collections import defaultdict, deque
import importlib.util
from typing import Any

NODE_COLORS = {
    "disk": "#38bdf8",
    "browser": "#a78bfa",
    "memory": "#f59e0b",
    "network": "#2dd4bf",
    "mobile": "#34d399",
}


def _node_type(artifact: Any) -> str:
    t = (artifact.artifact_type or "").lower()
    if "process" in t or "commandline" in t or "module" in t:
        return "process"
    if "dns" in t or "http" in t or "tls" in t or "network" in t:
        return "network_event"
    if "browser" in t or "download" in t:
        return "browser_event"
    if "mobile" in t:
        return "device"
    if "file" in t or "directory" in t:
        return "file"
    return artifact.source_type


def _node_label(artifact: Any) -> str:
    if artifact.file_path:
        val = artifact.file_path
        return val[-36:] if len(val) > 36 else val
    if artifact.ip_address:
        return f"{artifact.artifact_type}: {artifact.ip_address}"
    if artifact.process_id is not None:
        return f"PID {artifact.process_id} ({artifact.artifact_type})"
    return artifact.artifact_type.replace("_", " ")


def build_evidence_graph(
    artifacts: list[Any],
    links: list[Any],
    min_confidence: float = 0.0,
    strength_filter: str | None = None,
) -> dict[str, Any]:
    """Build React Flow nodes/edges plus graph traversal metrics (components & hubs)."""
    has_nx = importlib.util.find_spec("networkx") is not None
    art_map = {a.id: a for a in artifacts}
    filtered_links = [
        lnk for lnk in links
        if lnk.confidence_score >= min_confidence
        and (not strength_filter or lnk.strength_category == strength_filter)
        and lnk.source_artifact_id in art_map
        and lnk.target_artifact_id in art_map
    ]

    active_ids: set[str] = set()
    adjacency: dict[str, set[str]] = defaultdict(set)
    for lnk in filtered_links:
        active_ids.add(lnk.source_artifact_id)
        active_ids.add(lnk.target_artifact_id)
        adjacency[lnk.source_artifact_id].add(lnk.target_artifact_id)
        adjacency[lnk.target_artifact_id].add(lnk.source_artifact_id)

    # Deterministic layered layout grouped by source_type so React Flow renders cleanly.
    lanes = ["browser", "disk", "memory", "network", "mobile"]
    lane_counts: dict[str, int] = defaultdict(int)
    nodes: list[dict[str, Any]] = []
    for art_id in sorted(active_ids):
        art = art_map[art_id]
        lane_idx = lanes.index(art.source_type) if art.source_type in lanes else len(lanes)
        row_idx = lane_counts[art.source_type]
        lane_counts[art.source_type] += 1
        nodes.append({
            "id": art.id,
            "position": {"x": 60 + lane_idx * 270, "y": 70 + row_idx * 110},
            "data": {
                "label": _node_label(art),
                "node_type": _node_type(art),
                "source_type": art.source_type,
                "artifact_type": art.artifact_type,
                "evidence_id": art.evidence_id,
                "source_reference": art.source_reference,
                "timestamp": art.normalized_utc_timestamp,
                "degree": len(adjacency[art.id]),
                "color": NODE_COLORS.get(art.source_type, "#94a3b8"),
            },
        })

    edges: list[dict[str, Any]] = []
    for lnk in filtered_links:
        edges.append({
            "id": lnk.id,
            "source": lnk.source_artifact_id,
            "target": lnk.target_artifact_id,
            "label": f"{lnk.relationship_type.replace('_', ' ')} ({lnk.confidence_score:.2f})",
            "animated": lnk.strength_category == "direct_match",
            "data": {
                "relationship_type": lnk.relationship_type,
                "strength_category": lnk.strength_category,
                "confidence_score": lnk.confidence_score,
                "matching_attributes": lnk.matching_attributes,
                "explanation": lnk.explanation,
                "limitations": lnk.limitations,
            },
        })

    # Connected components via BFS
    visited: set[str] = set()
    components: list[list[str]] = []
    for nid in active_ids:
        if nid in visited:
            continue
        comp: list[str] = []
        queue = deque([nid])
        visited.add(nid)
        while queue:
            cur = queue.popleft()
            comp.append(cur)
            for nxt in adjacency[cur]:
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append(nxt)
        components.append(comp)

    top_hubs = sorted(
        [{"node_id": nid, "label": _node_label(art_map[nid]), "degree": len(adjacency[nid]), "source_type": art_map[nid].source_type} for nid in active_ids],
        key=lambda x: x["degree"],
        reverse=True,
    )[:8]

    return {
        "graph_backend": "networkx_compatible_digraph" if not has_nx else "networkx",
        "networkx_installed": has_nx,
        "node_count": len(nodes),
        "edge_count": len(edges),
        "component_count": len(components),
        "top_hubs": top_hubs,
        "nodes": nodes,
        "edges": edges,
    }


def find_shortest_path(links: list[Any], source_id: str, target_id: str, min_confidence: float = 0.5) -> dict[str, Any]:
    """Undirected BFS shortest path between two artifact nodes (excludes weak/unverified links by default)."""
    if source_id == target_id:
        return {"found": True, "path": [source_id], "hops": 0}
    adj: dict[str, list[str]] = defaultdict(list)
    for lnk in links:
        if lnk.confidence_score < min_confidence:
            continue
        adj[lnk.source_artifact_id].append(lnk.target_artifact_id)
        adj[lnk.target_artifact_id].append(lnk.source_artifact_id)
    queue: deque[list[str]] = deque([[source_id]])
    seen = {source_id}
    while queue:
        path = queue.popleft()
        cur = path[-1]
        for nxt in adj.get(cur, ()):
            if nxt == target_id:
                full = path + [nxt]
                return {"found": True, "path": full, "hops": len(full) - 1}
            if nxt not in seen:
                seen.add(nxt)
                queue.append(path + [nxt])
    return {"found": False, "path": [], "hops": None}
