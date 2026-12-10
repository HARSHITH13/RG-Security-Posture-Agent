"""GraphService (Phase 3.6): focus view, blast radius, attack paths and who-to-notify over graph_node / graph_edge.

Every query runs on a connection from ``app.db.session.scoped`` so RLS trims nodes and edges to the caller's tenant
and resource groups. Traversal directions per relation are data (``traversal_rule``). Walks are breadth-first, one
indexed query per level, with a global visited set and a depth cap (no path explosion on hub nodes).

``at`` (optional) evaluates the graph as it was at that time (``valid_from <= at < valid_to``).
"""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import Connection, text

MAX_DEPTH = 6
MAX_WALK_NODES = 5000
TERMINAL_TYPES = ("repo", "rg", "resource")
SEVERITY_WEIGHT = {"critical": 1.0, "high": 0.8, "medium": 0.5, "low": 0.2}
CONFIDENCE_WEIGHT = {"high": 1.0, "medium": 0.7, "low": 0.4}
# Order in which node types are kept when a view must be truncated.
TYPE_PRIORITY = {t: i for i, t in enumerate(
    ["advisory", "cve", "component", "module", "resource", "repo", "rg", "team", "finding", "owasp", "st011",
     "subscription", "tenant"])}
DEFAULT_VIEW_ADVISORIES = 25


def _node_out(r: Any) -> dict[str, Any]:
    props = dict(r["props"] or {})
    out = {"id": r["natural_key"], "type": r["type"], "label": r["label"], "props": props}
    if r["type"] == "advisory":
        out["zero_day"] = bool(props.get("zero_day"))
    return out


def _edge_out(r: Any, key_of: dict[UUID, str]) -> dict[str, Any]:
    return {"from": key_of[r["src_id"]], "to": key_of[r["dst_id"]], "rel": r["rel"], "confidence": r["confidence"],
            "evidence": dict(r["evidence"] or {}), "first_seen": r["first_seen"], "last_seen": r["last_seen"]}


def _nodes(conn: Connection, ids: list[UUID]) -> dict[UUID, Any]:
    if not ids:
        return {}
    rows = conn.execute(text("SELECT id, natural_key, type, label, props FROM graph_node WHERE id = ANY(:ids)"),
                        {"ids": ids}).mappings().all()
    return {r["id"]: r for r in rows}


def _edges_between(conn: Connection, ids: list[UUID], at: datetime | None) -> list[Any]:
    if not ids:
        return []
    return list(conn.execute(text(
        "SELECT e.id, e.src_id, e.dst_id, e.rel, e.confidence, e.evidence, e.first_seen, e.last_seen FROM graph_edge e"
        " WHERE graph_valid_at(e.valid_from, e.valid_to, :at) AND e.src_id = ANY(:ids) AND e.dst_id = ANY(:ids)"
        " ORDER BY e.rel, e.id"),
        {"ids": ids, "at": at}).mappings().all())


def resolve(conn: Connection, natural_key: str, at: datetime | None = None) -> list[UUID]:
    """Node ids for a focus key. A CVE resolves to the advisories that identify it."""
    rows = conn.execute(text(
        "SELECT n.id, n.type FROM graph_node n WHERE n.natural_key = :k"
        " AND graph_valid_at(n.valid_from, n.valid_to, :at)"), {"k": natural_key, "at": at}).all()
    ids = [r[0] for r in rows]
    if rows and rows[0][1] == "cve":
        ids = [r[0] for r in conn.execute(text(
            "SELECT e.src_id FROM graph_edge e WHERE e.rel = 'identifies' AND e.dst_id = ANY(:ids)"
            " AND graph_valid_at(e.valid_from, e.valid_to, :at)"),
            {"ids": ids, "at": at}).all()]
    return ids


def _rules(conn: Connection, purpose: str) -> tuple[list[str], list[str]]:
    rows = conn.execute(text("SELECT rel, direction FROM traversal_rule WHERE purpose = :p"), {"p": purpose}).all()
    return [r for r, d in rows if d == "fwd"], [r for r, d in rows if d == "rev"]


def walk(conn: Connection, start: list[UUID], *, purpose: str = "blast_radius", at: datetime | None = None,
         max_depth: int = MAX_DEPTH) -> tuple[dict[UUID, tuple[UUID, Any] | None], dict[UUID, Any]]:
    """Directed BFS following ``traversal_rule``. Returns parent links (node -> (prev node, edge)) and edges used."""
    fwd, rev = _rules(conn, purpose)
    parent: dict[UUID, tuple[UUID, Any] | None] = dict.fromkeys(start)
    edges: dict[UUID, Any] = {}
    frontier = list(start)
    for _ in range(max_depth):
        if not frontier or len(parent) >= MAX_WALK_NODES:
            break
        rows = conn.execute(text(
            "SELECT e.id, e.src_id, e.dst_id, e.rel, e.confidence, e.evidence, e.first_seen, e.last_seen"
            " FROM graph_edge e WHERE graph_valid_at(e.valid_from, e.valid_to, :at)"
            " AND ((e.rel = ANY(:fwd) AND e.src_id = ANY(:f))"
            " OR (e.rel = ANY(:rev) AND e.dst_id = ANY(:f))) ORDER BY e.id"),
            {"fwd": fwd, "rev": rev, "f": frontier, "at": at}).mappings().all()
        in_frontier = set(frontier)
        nxt: list[UUID] = []
        for e in rows:
            steps = []
            if e["rel"] in fwd and e["src_id"] in in_frontier:
                steps.append((e["src_id"], e["dst_id"]))
            if e["rel"] in rev and e["dst_id"] in in_frontier:
                steps.append((e["dst_id"], e["src_id"]))
            for prev, node in steps:
                edges[e["id"]] = e
                if node not in parent:
                    parent[node] = (prev, e)
                    nxt.append(node)
        frontier = nxt
    return parent, edges


def _chain(parent: dict[UUID, tuple[UUID, Any] | None], node: UUID) -> tuple[list[UUID], list[Any]]:
    nodes, edges = [node], []
    step = parent.get(node)
    while step is not None:
        prev, edge = step
        nodes.append(prev)
        edges.append(edge)
        step = parent.get(prev)
    return nodes[::-1], edges[::-1]


def _paths(parent: dict[UUID, tuple[UUID, Any] | None], nodes: dict[UUID, Any], limit: int = 50
           ) -> list[list[UUID]]:
    terminals = [n for n, r in nodes.items() if r["type"] in TERMINAL_TYPES and parent.get(n) is not None]
    terminals.sort(key=lambda n: (TYPE_PRIORITY.get(nodes[n]["type"], 99), nodes[n]["label"]))
    return [_chain(parent, t)[0] for t in terminals[:limit]]


def who_to_notify(conn: Connection, node_ids: list[UUID], at: datetime | None = None) -> list[dict[str, Any]]:
    """Teams owning any of the nodes (ownership table, RG ``owner`` tag, manual inventory owner)."""
    if not node_ids:
        return []
    rows = conn.execute(text(
        "SELECT t.natural_key, t.label, t.props, d.natural_key AS target, e.source FROM graph_edge e"
        " JOIN graph_node t ON t.id = e.src_id JOIN graph_node d ON d.id = e.dst_id"
        " WHERE e.rel = 'owns' AND e.dst_id = ANY(:ids) AND graph_valid_at(e.valid_from, e.valid_to, :at)"
        " ORDER BY t.label, d.natural_key"),
        {"ids": node_ids, "at": at}).mappings().all()
    teams: dict[str, dict[str, Any]] = {}
    for r in rows:
        team = teams.setdefault(r["natural_key"], {"id": r["natural_key"], "label": r["label"],
                                                   "contact": (r["props"] or {}).get("contact"), "owns": [],
                                                   "sources": []})
        team["owns"].append(r["target"])
        if r["source"] not in team["sources"]:
            team["sources"].append(r["source"])
    return list(teams.values())


def blast_radius(conn: Connection, focus: str, at: datetime | None = None) -> dict[str, Any] | None:
    """Advisory / CVE / component -> affected components, modules, repos, resources, RGs, owners and paths."""
    start = resolve(conn, focus, at)
    if not start:
        return None
    parent, _ = walk(conn, start, at=at)
    nodes = _nodes(conn, list(parent))
    key_of = {i: r["natural_key"] for i, r in nodes.items()}

    def items(type_: str) -> list[dict[str, str]]:
        return sorted(({"id": r["natural_key"], "label": r["label"]} for r in nodes.values() if r["type"] == type_),
                      key=lambda x: x["label"])

    paths = []
    for path in _paths(parent, nodes):
        if not all(n in key_of for n in path):  # a hop through a node outside the caller's RGs
            continue
        _, edges = _chain(parent, path[-1])
        paths.append({"nodes": [key_of[n] for n in path],
                      "edges": [_edge_out(e, key_of) for e in edges]})
    owned = [i for i, r in nodes.items() if r["type"] in ("repo", "rg", "resource", "module")]
    return {"focus": focus, "advisories": items("advisory"), "components": items("component"),
            "modules": items("module"), "repos": items("repo"), "resources": items("resource"), "rgs": items("rg"),
            "teams": who_to_notify(conn, owned, at), "paths": paths}


def _neighbourhood(conn: Connection, start: list[UUID], depth: int, at: datetime | None, limit: int
                   ) -> tuple[list[UUID], int]:
    """Undirected BFS (focus view). Keeps nodes level by level in type priority order; counts what was cut."""
    seen: dict[UUID, Any] = _nodes(conn, start)
    order = list(seen)
    frontier = list(seen)
    truncated = 0
    for _ in range(depth):
        if not frontier:
            break
        rows = conn.execute(text(
            "SELECT e.src_id, e.dst_id FROM graph_edge e WHERE graph_valid_at(e.valid_from, e.valid_to, :at)"
            " AND (e.src_id = ANY(:f) OR e.dst_id = ANY(:f))"), {"f": frontier, "at": at}).all()
        candidates = {n for src, dst in rows for n in (src, dst) if n not in seen}
        found = _nodes(conn, list(candidates))
        ranked = sorted(found, key=lambda n: (TYPE_PRIORITY.get(found[n]["type"], 99), found[n]["label"]))
        room = max(0, limit - len(order))
        keep, cut = ranked[:room], ranked[room:]
        truncated += len(cut)
        for n in keep:
            seen[n] = found[n]
            order.append(n)
        frontier = keep
    return order, truncated


def focus_view(conn: Connection, focus: str, *, depth: int = 2, at: datetime | None = None, limit: int = 200
               ) -> dict[str, Any] | None:
    start = resolve(conn, focus, at)
    if not start:
        return None
    ids, truncated = _neighbourhood(conn, start, depth, at, limit)
    nodes = _nodes(conn, ids)
    key_of = {i: r["natural_key"] for i, r in nodes.items()}
    paths: list[list[str]] = []
    if nodes[start[0]]["type"] in ("advisory", "component"):
        parent, _ = walk(conn, start, at=at)
        paths = [[key_of[n] for n in p] for p in _paths(parent, _nodes(conn, list(parent))) if all(n in key_of for n in p)]
    return {"nodes": [_node_out(nodes[i]) for i in ids],
            "edges": [_edge_out(e, key_of) for e in _edges_between(conn, ids, at)], "paths": paths,
            "truncated": truncated}


def default_view(conn: Connection, *, at: datetime | None = None, limit: int = 200) -> dict[str, Any]:
    """Overview: blast radius of the most relevant advisories, all modules/repos and high/critical findings."""
    advisories = [r[0] for r in conn.execute(text(
        "SELECT n.id FROM graph_node n WHERE n.type = 'advisory' AND graph_valid_at(n.valid_from, n.valid_to, :at)"
        " ORDER BY COALESCE((n.props->>'zero_day')::boolean, false) DESC,"
        " CASE n.props->>'severity' WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END,"
        " n.label LIMIT :n"), {"at": at, "n": DEFAULT_VIEW_ADVISORIES}).all()]
    parent, _ = walk(conn, advisories, at=at) if advisories else ({}, {})
    extra = [r[0] for r in conn.execute(text(
        "SELECT n.id FROM graph_node n WHERE graph_valid_at(n.valid_from, n.valid_to, :at) AND (n.type IN ('module', 'repo')"
        " OR (n.type = 'finding' AND n.props->>'severity' IN ('critical', 'high')))"), {"at": at}).all()]
    candidates = _nodes(conn, list({*parent, *extra}))
    candidates = {i: r for i, r in candidates.items() if r["type"] != "subscription"}
    ranked = sorted(candidates, key=lambda n: (TYPE_PRIORITY.get(candidates[n]["type"], 99), candidates[n]["label"]))
    ids = ranked[:limit]
    key_of = {i: candidates[i]["natural_key"] for i in ids}
    walked = {i: r for i, r in candidates.items() if i in parent}
    paths = [[key_of[n] for n in p] for p in _paths(parent, walked) if all(n in key_of for n in p)]
    return {"nodes": [_node_out(candidates[i]) for i in ids],
            "edges": [_edge_out(e, key_of) for e in _edges_between(conn, ids, at)], "paths": paths,
            "truncated": len(ranked) - len(ids)}


def attack_paths(conn: Connection, rg_id: UUID | None = None, at: datetime | None = None, limit: int = 50
                 ) -> list[dict[str, Any]]:
    """internet-facing resource -runs_or_uses-> component <-affects- advisory, and a data store in the same RG.

    Modules in repos linked to that RG which depend on the same component (with their open findings) are attached as
    supporting evidence. Score = advisory severity weight x weakest edge confidence (explainable, 0..1).
    """
    rows = conn.execute(text(
        "SELECT adv.natural_key AS adv, adv.label AS adv_label, adv.props->>'severity' AS severity,"
        " comp.natural_key AS comp, ent.natural_key AS entry, rg.natural_key AS rg, st.natural_key AS store,"
        " ea.confidence AS c_aff, ea.evidence AS ev_aff, ru.confidence AS c_run, ru.evidence AS ev_run,"
        " ce.evidence AS ev_entry_rg, cs.evidence AS ev_store_rg,"
        " ARRAY(SELECT DISTINCT m.natural_key FROM graph_edge dep JOIN graph_node m ON m.id = dep.src_id"
        "   JOIN graph_edge rc ON rc.dst_id = m.id AND rc.rel = 'contains'"
        "   JOIN graph_edge lk ON lk.src_id = rc.src_id AND lk.rel = 'linked_to' AND lk.dst_id = rg.id"
        "   WHERE dep.dst_id = comp.id AND dep.rel = 'depends_on'"
        "   AND graph_valid_at(dep.valid_from, dep.valid_to, :at) AND graph_valid_at(rc.valid_from, rc.valid_to, :at)"
        "   AND graph_valid_at(lk.valid_from, lk.valid_to, :at) ORDER BY 1) AS modules"
        " FROM graph_node ent"
        " JOIN graph_edge ru ON ru.src_id = ent.id AND ru.rel = 'runs_or_uses'"
        "  AND graph_valid_at(ru.valid_from, ru.valid_to, :at)"
        " JOIN graph_edge ea ON ea.dst_id = ru.dst_id AND ea.rel = 'affects'"
        "  AND graph_valid_at(ea.valid_from, ea.valid_to, :at)"
        " JOIN graph_node adv ON adv.id = ea.src_id JOIN graph_node comp ON comp.id = ru.dst_id"
        " JOIN graph_edge ce ON ce.dst_id = ent.id AND ce.rel = 'contains'"
        "  AND graph_valid_at(ce.valid_from, ce.valid_to, :at)"
        " JOIN graph_node rg ON rg.id = ce.src_id AND rg.type = 'rg'"
        " JOIN graph_edge cs ON cs.src_id = rg.id AND cs.rel = 'contains' AND cs.dst_id <> ent.id"
        "  AND graph_valid_at(cs.valid_from, cs.valid_to, :at)"
        " JOIN graph_node st ON st.id = cs.dst_id AND st.type = 'resource'"
        "  AND COALESCE((st.props->>'is_data_store')::boolean, false)"
        " WHERE ent.type = 'resource' AND graph_valid_at(ent.valid_from, ent.valid_to, :at)"
        " AND COALESCE((ent.props->>'internet_facing')::boolean, false)"
        " AND (CAST(:rg AS uuid) IS NULL OR CAST(:rg AS uuid) = ANY(rg.rg_ids))"
        " ORDER BY adv.natural_key, ent.natural_key, st.natural_key LIMIT 500"),
        {"rg": rg_id, "at": at}).mappings().all()
    module_keys = sorted({m for r in rows for m in r["modules"]})
    findings: dict[str, list[str]] = {}
    if module_keys:
        for m, f in conn.execute(text(
                "SELECT m.natural_key, f.natural_key FROM graph_edge h JOIN graph_node m ON m.id = h.src_id"
                " JOIN graph_node f ON f.id = h.dst_id WHERE h.rel = 'has'"
                " AND graph_valid_at(h.valid_from, h.valid_to, :at) AND m.natural_key = ANY(:mods) ORDER BY 2"),
                {"mods": module_keys, "at": at}).all():
            findings.setdefault(m, []).append(f)
    out: list[dict[str, Any]] = []
    for r in rows:
        weakest = min(CONFIDENCE_WEIGHT.get(c or "", 0.7) for c in (r["c_aff"], r["c_run"]))
        score = round(SEVERITY_WEIGHT.get(r["severity"] or "", 0.5) * weakest, 3)
        out.append({
            "path": [r["adv"], r["comp"], r["entry"], r["rg"], r["store"]],
            "score": score,
            "advisory": {"id": r["adv"], "label": r["adv_label"], "severity": r["severity"]},
            "evidence": [
                {"from": r["adv"], "to": r["comp"], "rel": "affects", "confidence": r["c_aff"],
                 "evidence": dict(r["ev_aff"] or {})},
                {"from": r["entry"], "to": r["comp"], "rel": "runs_or_uses", "confidence": r["c_run"],
                 "evidence": dict(r["ev_run"] or {})},
                {"from": r["rg"], "to": r["entry"], "rel": "contains", "confidence": "high",
                 "evidence": dict(r["ev_entry_rg"] or {})},
                {"from": r["rg"], "to": r["store"], "rel": "contains", "confidence": "high",
                 "evidence": dict(r["ev_store_rg"] or {})},
            ],
            "modules": list(r["modules"]),
            "findings": sorted({f for m in r["modules"] for f in findings.get(m, [])}),
        })
    out.sort(key=lambda p: (-p["score"], p["path"]))
    return out[:limit]
