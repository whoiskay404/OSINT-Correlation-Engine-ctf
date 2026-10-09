"""Relationship graph construction and export.

Loads entities and relations out of a case database, computes degrees,
communities and shortest paths, and exports to DOT (Graphviz), GraphML
(yEd), Mermaid or JSON.

``networkx`` is used when present; without it the module falls back to a small
built-in graph implementation so ``osint graph`` still works on a bare box.
"""

from __future__ import annotations

import json
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

#: Node colour per entity kind, shared by every exporter.
KIND_COLORS = {
    "domain": "#4c8bf5",
    "subdomain": "#7fb3f5",
    "ip": "#f5a623",
    "nameserver": "#8e8e93",
    "mx": "#f5cd6b",
    "url": "#2ecc71",
    "email": "#9b59b6",
    "username": "#e056fd",
    "person": "#ff7f50",
    "organization": "#a0522d",
    "certificate": "#34495e",
    "filename": "#7f8c8d",
    "hash": "#c0392b",
    "flag": "#e74c3c",
    "note": "#95a5a6",
}

#: Relation kinds treated as directional when drawing.
DIRECTED = {
    "resolves_to",
    "subdomain_of",
    "nameserver_of",
    "mail_for",
    "cert_issued_by",
    "cert_covers",
    "hosted_on",
    "links_to",
    "registered_by",
    "registered_email",
    "observed_in",
}


@dataclass
class Node:
    id: int
    kind: str
    value: str
    tags: str = ""
    note: str = ""
    degree: int = 0
    first_seen: str = ""
    last_seen: str = ""
    community: int = 0


@dataclass
class Edge:
    src: int
    dst: int
    kind: str
    confidence: float = 1.0
    evidence: str = ""


@dataclass
class Graph:
    nodes: dict[int, Node] = field(default_factory=dict)
    edges: list[Edge] = field(default_factory=list)
    _adjacency: dict[int, dict[int, list[str]]] = field(default_factory=dict, repr=False)

    # -- construction --------------------------------------------------
    def add_node(self, node: Node) -> None:
        self.nodes[node.id] = node
        self._adjacency.setdefault(node.id, {})

    def add_edge(self, edge: Edge) -> None:
        self.edges.append(edge)
        self._adjacency.setdefault(edge.src, {}).setdefault(edge.dst, []).append(edge.kind)
        self._adjacency.setdefault(edge.dst, {}).setdefault(edge.src, []).append(edge.kind)
        self.nodes.setdefault(edge.src, Node(edge.src, "?", "?")).degree += 1
        self.nodes.setdefault(edge.dst, Node(edge.dst, "?", "?")).degree += 1

    def finalize(self) -> None:
        for node_id, peers in self._adjacency.items():
            if node_id in self.nodes:
                self.nodes[node_id].degree = len(peers)

    # -- queries -------------------------------------------------------
    def node_by_value(self, value: str) -> Node | None:
        needle = value.strip().lower()
        for node in self.nodes.values():
            if node.value.lower() == needle:
                return node
        return None

    def neighbors(self, node_id: int) -> list[tuple[int, str]]:
        out: list[tuple[int, str]] = []
        for peer, kinds in self._adjacency.get(node_id, {}).items():
            for kind in kinds:
                out.append((peer, kind))
        return sorted(out, key=lambda item: (self.nodes.get(item[0], Node(0, "", "")).value, item[1]))

    def shortest_path(self, src: int, dst: int) -> list[int]:
        """Breadth-first path between two node ids. Empty when unreachable."""
        if src not in self.nodes or dst not in self.nodes:
            return []
        if src == dst:
            return [src]
        previous: dict[int, int] = {src: -1}
        queue: deque[int] = deque([src])
        while queue:
            current = queue.popleft()
            for peer in self._adjacency.get(current, {}):
                if peer in previous:
                    continue
                previous[peer] = current
                if peer == dst:
                    path = [dst]
                    while previous[path[-1]] != -1:
                        path.append(previous[path[-1]])
                    return list(reversed(path))
                queue.append(peer)
        return []

    def degree_ranking(self, limit: int = 20) -> list[Node]:
        return sorted(self.nodes.values(), key=lambda node: (-node.degree, node.kind, node.value))[:limit]

    def kinds(self) -> dict[str, int]:
        counts: dict[str, int] = defaultdict(int)
        for node in self.nodes.values():
            counts[node.kind] += 1
        return dict(sorted(counts.items(), key=lambda item: -item[1]))

    def label(self, node_id: int) -> str:
        node = self.nodes.get(node_id)
        return node.value if node else str(node_id)

    # -- analysis ------------------------------------------------------
    def communities(self, resolution: float = 1.0) -> None:
        """Label each node with a community id (label propagation)."""
        if not self.nodes:
            return
        if _has_networkx():
            self._communities_networkx(resolution)
        else:
            self._communities_builtin()
        sizes: dict[int, int] = defaultdict(int)
        for node in self.nodes.values():
            sizes[node.community] += 1
        # Renumber so community 0 is the largest.
        remap = {
            old: new
            for new, (old, _) in enumerate(sorted(sizes.items(), key=lambda item: -item[1]))
        }
        for node in self.nodes.values():
            node.community = remap.get(node.community, 0)

    def _communities_builtin(self) -> None:
        for node in self.nodes.values():
            node.community = 0
        labels = {node_id: node_id for node_id in self.nodes}
        for _ in range(20):
            changed = False
            for node_id in list(self.nodes):
                tally: dict[int, int] = defaultdict(int)
                for peer in self._adjacency.get(node_id, {}):
                    tally[labels[peer]] += 1
                if not tally:
                    continue
                best = max(tally.values())
                winner = min(label for label, count in tally.items() if count == best)
                if winner != labels[node_id]:
                    labels[node_id] = winner
                    changed = True
            if not changed:
                break
        for node_id, label in labels.items():
            self.nodes[node_id].community = label

    def _communities_networkx(self, resolution: float) -> None:
        import networkx as nx

        graph = nx.Graph()
        for node_id, node in self.nodes.items():
            graph.add_node(node_id, kind=node.kind, value=node.value)
        for edge in self.edges:
            if edge.src in graph and edge.dst in graph:
                graph.add_edge(edge.src, edge.dst, kind=edge.kind)
        try:
            found = nx.community.louvain_communities(graph, resolution=resolution, seed=42)
        except Exception:  # noqa: BLE001 - fall back to connected components
            found = list(nx.connected_components(graph))
        for index, members in enumerate(found):
            for node_id in members:
                self.nodes[node_id].community = index

    def centrality(self, limit: int = 15) -> list[tuple[int, float]]:
        """Betweenness centrality -- the pivots worth investigating first."""
        if not self.nodes:
            return []
        if _has_networkx():
            import networkx as nx

            graph = nx.Graph()
            graph.add_nodes_from(self.nodes)
            graph.add_edges_from((edge.src, edge.dst) for edge in self.edges)
            scores = nx.betweenness_centrality(graph)
            ranked = sorted(scores.items(), key=lambda item: -item[1])
            return [(node_id, round(score, 5)) for node_id, score in ranked[:limit]]
        return [(node.degree, float(node.degree)) for node in self.degree_ranking(limit)]


def _has_networkx() -> bool:
    try:
        import networkx  # noqa: F401
    except ImportError:
        return False
    return True


# -- loading -------------------------------------------------------------
def load(db, *, kinds: tuple[str, ...] | None = None, min_degree: int = 0) -> Graph:
    """Build a :class:`Graph` from a case database."""
    graph = Graph()
    rows = db.list_entities()
    for row in rows:
        if kinds and row["kind"] not in kinds:
            continue
        graph.add_node(
            Node(
                id=row["id"],
                kind=row["kind"],
                value=row["value"],
                tags=row["tags"],
                note=row["note"],
                first_seen=row["first_seen"],
                last_seen=row["last_seen"],
            )
        )
    for row in db.list_relations():
        if row["src_id"] not in graph.nodes or row["dst_id"] not in graph.nodes:
            continue
        graph.add_edge(
            Edge(
                src=row["src_id"],
                dst=row["dst_id"],
                kind=row["kind"],
                confidence=row["confidence"],
                evidence=row["evidence"],
            )
        )
    graph.finalize()
    if min_degree:
        keep = {node.id for node in graph.nodes.values() if node.degree >= min_degree}
        graph = _induced(graph, keep)
    graph.communities()
    return graph


def _induced(graph: Graph, keep: set[int]) -> Graph:
    out = Graph()
    for node_id, node in graph.nodes.items():
        if node_id in keep:
            out.add_node(node)
    for edge in graph.edges:
        if edge.src in keep and edge.dst in keep:
            out.add_edge(edge)
    out.finalize()
    return out


def expand_neighbourhood(graph: Graph, node_id: int, depth: int = 1) -> Graph:
    """The node plus everything within ``depth`` hops."""
    keep = {node_id}
    frontier = {node_id}
    for _ in range(depth):
        nxt: set[int] = set()
        for current in frontier:
            for peer, _ in graph.neighbors(current):
                if peer not in keep:
                    nxt.add(peer)
        keep |= nxt
        frontier = nxt
    return _induced(graph, keep)


# -- rendering -----------------------------------------------------------
def render_dot(graph: Graph, *, title: str = "OSINT correlation graph") -> str:
    """Graphviz DOT. Output is written to a file -- never passed to a shell."""
    lines = [f'digraph "{_escape(title)}" {{', "  rankdir=LR;", "  node [shape=box, style=rounded];"]
    for node in sorted(graph.nodes.values(), key=lambda item: (item.kind, item.value)):
        color = KIND_COLORS.get(node.kind, "#cccccc")
        label = _escape(node.value)
        if node.degree:
            label += f"\\n({node.degree})"
        lines.append(
            f'  n{node.id} [label="{label}", color="{color}", '
            f'fillcolor="{_shade(color)}", style="rounded,filled"];'
        )
    for edge in graph.edges:
        lines.append(
            f'  n{edge.src} -> n{edge.dst} [label="{_escape(edge.kind)}", '
            f'penwidth={0.5 + edge.confidence}, fontsize=9];'
        )
    lines.append("}")
    return "\n".join(lines)


def render_mermaid(graph: Graph, *, max_nodes: int = 60) -> str:
    """Mermaid flowchart, capped so the output stays readable."""
    nodes = sorted(graph.nodes.values(), key=lambda item: -item.degree)[:max_nodes]
    ids = {node.id for node in nodes}
    lines = ["```mermaid", "graph LR"]
    alias: dict[int, str] = {}
    for index, node in enumerate(nodes):
        alias[node.id] = f"n{index}"
        label = node.value.replace('"', "'")[:40]
        lines.append(f'  {alias[node.id]}["{label}<br/>{node.kind}"]')
    for edge in graph.edges:
        if edge.src in ids and edge.dst in ids:
            lines.append(f"  {alias[edge.src]} -->|{edge.kind}| {alias[edge.dst]}")
    lines.append("```")
    return "\n".join(lines)


def render_graphml(graph: Graph) -> str:
    import xml.etree.ElementTree as ET

    ns = "http://graphml.graphdrawing.org/xmlns"
    ET.register_namespace("", ns)
    root = ET.Element(f"{{{ns}}}graphml")
    key = ET.SubElement(root, f"{{{ns}}}key")
    key.set("id", "kind")
    key.set("for", "node")
    key.set("attr.name", "kind")
    key.set("attr.type", "string")
    ET.SubElement(key, f"{{{ns}}}default").text = "unknown"
    key2 = ET.SubElement(root, f"{{{ns}}}key")
    key2.set("id", "value")
    key2.set("for", "node")
    key2.set("attr.name", "value")
    key2.set("attr.type", "string")
    key3 = ET.SubElement(root, f"{{{ns}}}key")
    key3.set("id", "rel")
    key3.set("for", "edge")
    key3.set("attr.name", "relation")
    key3.set("attr.type", "string")

    container = ET.SubElement(root, f"{{{ns}}}graph")
    container.set("edgedefault", "directed")
    for node in sorted(graph.nodes.values(), key=lambda item: item.id):
        element = ET.SubElement(container, f"{{{ns}}}node")
        element.set("id", f"n{node.id}")
        for attr_id, value in (("kind", node.kind), ("value", node.value)):
            data = ET.SubElement(element, f"{{{ns}}}data")
            data.set("key", attr_id)
            data.text = value
    for index, edge in enumerate(graph.edges):
        element = ET.SubElement(container, f"{{{ns}}}edge")
        element.set("id", f"e{index}")
        element.set("source", f"n{edge.src}")
        element.set("target", f"n{edge.dst}")
        data = ET.SubElement(element, f"{{{ns}}}data")
        data.set("key", "rel")
        data.text = edge.kind
    return ET.tostring(root, encoding="unicode")


def render_json(graph: Graph, *, with_scores: bool = True) -> str:
    payload: dict[str, Any] = {
        "nodes": [
            {
                "id": node.id,
                "kind": node.kind,
                "value": node.value,
                "degree": node.degree,
                "community": node.community,
                "tags": node.tags,
                "note": node.note,
                "first_seen": node.first_seen,
                "last_seen": node.last_seen,
            }
            for node in sorted(graph.nodes.values(), key=lambda item: item.id)
        ],
        "edges": [
            {
                "src": edge.src,
                "dst": edge.dst,
                "kind": edge.kind,
                "confidence": edge.confidence,
            }
            for edge in graph.edges
        ],
    }
    if with_scores:
        payload["centrality"] = [
            {"id": node_id, "value": graph.label(node_id), "score": score}
            for node_id, score in graph.centrality()
        ]
    return json.dumps(payload, indent=2)


def _shorten(text: str, width: int) -> str:
    """Truncate ``text`` with a visible ellipsis.

    A silently clipped pivot is a liability: ``https://portal.example.com/l``
    and ``https://portal.example.com/login`` are different hosts and must not
    look identical in a pivot listing.
    """
    if len(text) <= width:
        return text
    return text[: width - 3].rstrip() + "..."


def render_text(graph: Graph, *, limit: int = 40, top: int = 15) -> str:
    """Terminal-friendly summary: hubs, clusters and kind counts."""
    lines: list[str] = []
    counts = graph.kinds()
    lines.append(
        f"{len(graph.nodes)} entities, {len(graph.edges)} relations across "
        f"{len(counts)} kinds"
    )
    lines.append("")
    lines.append("Kinds: " + ", ".join(f"{kind}={count}" for kind, count in counts.items()))

    lines.append("")
    lines.append("Top pivots by degree:")
    for node in graph.degree_ranking(top):
        lines.append(
            f"  {node.degree:>3}  [{node.kind:<12}] {node.value[:60]}"
            + (f"   (community {node.community})" if node.community else "")
        )

    clusters: dict[int, list[str]] = defaultdict(list)
    for node in graph.nodes.values():
        clusters[node.community].append(f"[{node.kind}] {_shorten(node.value, 40)}")
    multi = {key: values for key, values in clusters.items() if len(values) > 1}
    if multi:
        lines.append("")
        lines.append("Clusters (suspected actors / infrastructure groups):")
        for key, values in sorted(multi.items())[:limit]:
            lines.append(f"  cluster {key} ({len(values)}):")
            for value in sorted(values)[:12]:
                lines.append(f"    - {value}")

    lines.append("")
    lines.append("Strongest paths between pivots:")
    seen: set[tuple[int, int]] = set()
    shown = 0
    ranked = graph.degree_ranking(top)
    for i, left in enumerate(ranked):
        for right in ranked[i + 1 :]:
            pair = (min(left.id, right.id), max(left.id, right.id))
            if pair in seen:
                continue
            seen.add(pair)
            path = graph.shortest_path(left.id, right.id)
            if 2 < len(path) <= 5:
                chain = " -> ".join(_shorten(graph.label(node_id), 32) for node_id in path)
                lines.append(f"  {chain}")
                shown += 1
                if shown >= 10:
                    break
        if shown >= 10:
            break
    if not shown:
        lines.append("  (no short paths between the top pivots)")
    return "\n".join(lines)


def export(graph: Graph, path: str | Path, fmt: str = "") -> Path:
    """Write an export to ``path``, inferring the format from the extension."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    choice = (fmt or target.suffix.lstrip(".") or "json").lower()
    renderers = {
        "dot": lambda: render_dot(graph),
        "gv": lambda: render_dot(graph),
        "graphml": render_graphml,
        "mmd": lambda: render_mermaid(graph),
        "mermaid": lambda: render_mermaid(graph),
        "json": lambda: render_json(graph),
        "txt": lambda: render_text(graph),
        "text": lambda: render_text(graph),
    }
    if choice not in renderers:
        raise ValueError(f"unknown export format {choice!r}; use one of {sorted(renderers)}")
    target.write_text(renderers[choice](), encoding="utf-8")
    return target


def _escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


def _shade(hex_color: str, amount: float = 0.88) -> str:
    try:
        red = int(hex_color[1:3], 16)
        green = int(hex_color[3:5], 16)
        blue = int(hex_color[5:7], 16)
    except (ValueError, IndexError):
        return "#f4f4f4"
    blend = lambda channel: int(channel * amount + 255 * (1 - amount))  # noqa: E731
    return f"#{blend(red):02x}{blend(green):02x}{blend(blue):02x}"
