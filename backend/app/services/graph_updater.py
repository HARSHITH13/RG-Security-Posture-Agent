"""Graph updater (Phase 3.5): materialises graph_node / graph_edge from the relational tables of one tenant.

The desired graph is rebuilt from source-of-truth rows and diffed against the current graph:
- new nodes/edges are inserted, existing ones refreshed (``last_seen``, evidence, ``rg_ids``);
- nodes/edges that disappeared get ``valid_to = now`` and are kept, so ``GET /api/graph?at=`` can show history.

``rg_ids`` propagation: every node and edge carries the RGs through which it is visible, so RLS on graph_node /
graph_edge trims the graph to the caller's scope exactly like the relational tables.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy import Connection, text

from app.db.session import scoped
from app.observability.logging import get_logger

log = get_logger(__name__)


@dataclass
class NodeSpec:
    type: str
    label: str
    props: dict[str, Any] = field(default_factory=dict)
    rg_ids: set[UUID] = field(default_factory=set)


@dataclass
class EdgeSpec:
    confidence: str | None
    evidence: dict[str, Any]
    source: str
    rg_ids: set[UUID] = field(default_factory=set)


EdgeKey = tuple[str, str, str]  # (src natural key, dst natural key, rel)


class DesiredGraph:
    def __init__(self) -> None:
        self.nodes: dict[str, NodeSpec] = {}
        self.edges: dict[EdgeKey, EdgeSpec] = {}

    def node(self, key: str, type_: str, label: str, rg_ids: set[UUID] | list[UUID], **props: Any) -> str:
        spec = self.nodes.get(key)
        if spec is None:
            spec = self.nodes[key] = NodeSpec(type_, label[:300])
        for k, v in props.items():
            if v is None:
                continue
            # Boolean flags (internet_facing, is_data_store, zero_day) combine across rows; row order must not matter.
            spec.props[k] = bool(spec.props.get(k)) or v if isinstance(v, bool) else v
        spec.rg_ids.update(rg_ids)
        return key

    def edge(self, src: str, dst: str, rel: str, rg_ids: set[UUID] | list[UUID], *, source: str,
             confidence: str | None = "high", evidence: dict[str, Any] | None = None) -> None:
        spec = self.edges.get((src, dst, rel))
        if spec is None:
            spec = self.edges[(src, dst, rel)] = EdgeSpec(confidence, evidence or {}, source)
        spec.rg_ids.update(rg_ids)

    def prune(self) -> None:
        """Drop nodes visible through no RG and edges whose endpoints are missing."""
        self.nodes = {k: n for k, n in self.nodes.items() if n.rg_ids}
        self.edges = {k: e for k, e in self.edges.items() if e.rg_ids and k[0] in self.nodes and k[1] in self.nodes}


def _rg_key(arm_id: str) -> str:
    return f"rg:{arm_id.lower()}"


def _team(g: DesiredGraph, name: str, rg_ids: set[UUID] | list[UUID], contact: str | None = None) -> str:
    return g.node(f"team:{name.strip().lower()}", "team", name.strip(), rg_ids, contact=contact)


def build_desired(conn: Connection) -> DesiredGraph:
    """Desired graph for the tenant in the connection's RLS context (trusted worker: all RGs)."""
    g = DesiredGraph()
    rg_key_by_id: dict[UUID, str] = {}
    repo_key_by_id: dict[UUID, str] = {}
    module_key_by_id: dict[UUID, str] = {}
    resource_key_by_id: dict[UUID, str] = {}

    for r in conn.execute(text(
            "SELECT rg.id, rg.arm_id, rg.name, rg.region, rg.tags, s.arm_id AS sub_arm, s.name AS sub_name"
            " FROM resource_group rg LEFT JOIN subscription s ON s.id = rg.subscription_id")).mappings():
        rgs = [r["id"]]
        key = rg_key_by_id[r["id"]] = g.node(_rg_key(r["arm_id"]), "rg", r["name"], rgs, rg_id=str(r["id"]),
                                             region=r["region"])
        if r["sub_arm"]:
            sub = g.node(f"subscription:{r['sub_arm'].lower()}", "subscription", r["sub_name"], rgs)
            g.edge(sub, key, "contains", rgs, source="arm", evidence={"source": "arm"})
        owner = (r["tags"] or {}).get("owner")
        if isinstance(owner, str) and owner.strip():
            g.edge(_team(g, owner, rgs), key, "owns", rgs, source="tag", evidence={"source": f"tag owner={owner}"})

    for r in conn.execute(text(
            "SELECT id, rg_id, arm_id, type, name, kind, sku, internet_facing, is_data_store, rg_ids"
            " FROM azure_resource")).mappings():
        key = resource_key_by_id[r["id"]] = g.node(
            f"resource:{r['arm_id'].lower()}", "resource", r["name"], r["rg_ids"], resource_type=r["type"],
            kind=r["kind"], sku=r["sku"], internet_facing=r["internet_facing"], is_data_store=r["is_data_store"])
        if r["rg_id"] in rg_key_by_id:
            g.edge(rg_key_by_id[r["rg_id"]], key, "contains", [r["rg_id"]], source="arm", evidence={"source": "arm"})

    for r in conn.execute(text(
            "SELECT repo.id, repo.display_name, repo.rg_ids, cs.kind, cs.ref FROM repository repo"
            " JOIN code_source cs ON cs.id = repo.code_source_id")).mappings():
        key = repo_key_by_id[r["id"]] = g.node(f"repo:{r['id']}", "repo", r["display_name"], r["rg_ids"],
                                               source_kind=r["kind"])
        for rg_id in r["rg_ids"]:
            if rg_id in rg_key_by_id:
                g.edge(key, rg_key_by_id[rg_id], "linked_to", [rg_id], source="onboarding",
                       evidence={"source": "code_source", "kind": r["kind"]})

    for r in conn.execute(text("SELECT id, repository_id, name, path, language, rg_ids FROM module")).mappings():
        key = module_key_by_id[r["id"]] = g.node(f"module:{r['id']}", "module", r["name"], r["rg_ids"],
                                                 path=r["path"], language=r["language"])
        if r["repository_id"] in repo_key_by_id:
            g.edge(repo_key_by_id[r["repository_id"]], key, "contains", r["rg_ids"], source="scan",
                   evidence={"path": r["path"]})

    for r in conn.execute(text(
            "SELECT cu.version, cu.version_source, cu.module_id, cu.resource_id, cu.resource_name, cu.owner_team,"
            " cu.direct, cu.evidence, cu.rg_ids, c.purl, c.name, c.ecosystem FROM component_use cu"
            " JOIN component c ON c.id = cu.component_id WHERE cu.status = 'present'")).mappings():
        rgs, ev = r["rg_ids"], dict(r["evidence"] or {})
        comp = g.node(f"component:{r['purl']}@{r['version'] or '*'}", "component",
                      f"{r['name']} {r['version']}" if r["version"] else r["name"], rgs, purl=r["purl"],
                      ecosystem=r["ecosystem"], version=r["version"])
        confidence = "high" if r["version_source"] in ("lockfile", "arm", "manual") else "medium"
        use_evidence = {"file": ev.get("file"), "line": ev.get("line"), "version": r["version"],
                        "version_source": r["version_source"], "direct": r["direct"]}
        if r["module_id"] in module_key_by_id:
            g.edge(module_key_by_id[r["module_id"]], comp, "depends_on", rgs, source="scan", confidence=confidence,
                   evidence=use_evidence)
            continue
        if r["resource_id"] in resource_key_by_id:
            res = resource_key_by_id[r["resource_id"]]
        elif r["resource_name"]:
            # Manual inventory systems (rgplus-inventory.yaml) belong to the declaring repository and live in its RGs.
            res = g.node(f"resource:manual:{ev.get('repository_id', '')}:{r['resource_name'].lower()}", "resource",
                         r["resource_name"], rgs,
                         source="manual_inventory", internet_facing=bool(ev.get("internet_facing", False)),
                         is_data_store=bool(ev.get("data_store", False)))
            for rg_id in rgs:
                if rg_id in rg_key_by_id:
                    g.edge(rg_key_by_id[rg_id], res, "contains", [rg_id], source="manual_inventory",
                           evidence={"source": "manual_inventory", "file": ev.get("file")})
        else:
            continue
        g.edge(res, comp, "runs_or_uses", rgs, source="inventory", confidence=confidence, evidence=use_evidence)
        if r["owner_team"]:
            g.edge(_team(g, r["owner_team"], rgs), res, "owns", rgs, source="inventory",
                   evidence={"source": "inventory owner", "file": ev.get("file")})

    for r in conn.execute(text(
            "SELECT f.id, f.module_id, f.rule_id, f.severity, f.confidence, f.file, f.line, f.scan_run_id, f.rg_ids,"
            " r.title, r.area, r.st011_id, r.owasp_id, o.name AS owasp_name FROM finding f"
            " JOIN rule r ON r.id = f.rule_id LEFT JOIN owasp_category o ON o.id = r.owasp_id"
            " WHERE f.status = 'open'")).mappings():
        if r["module_id"] not in module_key_by_id:
            continue
        rgs = r["rg_ids"]
        fnd = g.node(f"finding:{r['id']}", "finding", f"{r['rule_id']} {r['title']}", rgs, rule_id=r["rule_id"],
                     area=r["area"], severity=r["severity"], file=r["file"], line=r["line"])
        g.edge(module_key_by_id[r["module_id"]], fnd, "has", rgs, source="scan", confidence=r["confidence"],
               evidence={"scan_id": str(r["scan_run_id"]), "file": r["file"], "line": r["line"]})
        if r["st011_id"]:
            st = g.node(f"st011:{r['st011_id']}", "st011", r["st011_id"], rgs)
            g.edge(fnd, st, "violates", rgs, source="rules", evidence={"rule_id": r["rule_id"]})
        if r["owasp_id"]:
            ow = g.node(f"owasp:{r['owasp_id']}", "owasp", f"{r['owasp_id']} {r['owasp_name'] or ''}".strip(), rgs)
            g.edge(fnd, ow, "maps_to", rgs, source="rules", evidence={"rule_id": r["rule_id"]})

    advisory_rgs: dict[UUID, tuple[str, set[UUID]]] = {}
    for r in conn.execute(text(
            "SELECT mt.id, mt.confidence, mt.verdict, mt.reason, mt.rg_ids, a.id AS advisory_id, a.title, a.url,"
            " a.source, a.severity, a.cvss, a.is_zero_day, a.actively_exploited, a.owasp_id, a.classified_by,"
            " a.classification_confidence, o.name AS owasp_name, mt.is_zero_day AS match_zero_day, cu.version,"
            " c.purl FROM match mt JOIN advisory a ON a.id = mt.advisory_id"
            " JOIN component_use cu ON cu.id = mt.component_use_id JOIN component c ON c.id = cu.component_id"
            " LEFT JOIN owasp_category o ON o.id = a.owasp_id"
            " WHERE mt.status = 'open' AND mt.verdict <> 'not_affected' AND cu.status = 'present'")).mappings():
        rgs = r["rg_ids"]
        adv = g.node(f"advisory:{r['advisory_id']}", "advisory", r["title"], rgs, source=r["source"], url=r["url"],
                     severity=r["severity"], cvss=float(r["cvss"]) if r["cvss"] is not None else None,
                     zero_day=bool(r["is_zero_day"] or r["match_zero_day"]),
                     actively_exploited=r["actively_exploited"])
        advisory_rgs.setdefault(r["advisory_id"], (adv, set()))[1].update(rgs)
        g.edge(adv, f"component:{r['purl']}@{r['version'] or '*'}", "affects", rgs, source="matcher",
               confidence=r["confidence"],
               evidence={"match_id": str(r["id"]), "verdict": r["verdict"], "reason": r["reason"],
                         "version": r["version"]})
        if r["owasp_id"]:
            ow = g.node(f"owasp:{r['owasp_id']}", "owasp", f"{r['owasp_id']} {r['owasp_name'] or ''}".strip(), rgs)
            g.edge(adv, ow, "classified_as", rgs, source=r["classified_by"],
                   confidence=r["classification_confidence"] if r["classification_confidence"] in (
                       "high", "medium", "low") else None, evidence={"by": r["classified_by"]})

    if advisory_rgs:
        for r in conn.execute(text(
                "SELECT ac.advisory_id, c.id, c.cvss, c.kev, c.epss FROM advisory_cve ac JOIN cve c ON c.id = ac.cve_id"
                " WHERE ac.advisory_id = ANY(:ids)"), {"ids": list(advisory_rgs)}).mappings():
            adv, rgs_set = advisory_rgs[r["advisory_id"]]
            cve = g.node(f"cve:{r['id']}", "cve", r["id"], rgs_set, cvss=float(r["cvss"]) if r["cvss"] is not None
                         else None, kev=r["kev"], epss=float(r["epss"]) if r["epss"] is not None else None)
            g.edge(adv, cve, "identifies", rgs_set, source="ingest")

    target_keys = {"repo": repo_key_by_id, "rg": rg_key_by_id, "module": module_key_by_id,
                   "resource": resource_key_by_id}
    for r in conn.execute(text(
            "SELECT t.name, t.contact, o.target_type, o.target_id, o.source FROM ownership o"
            " JOIN team t ON t.id = o.team_id")).mappings():
        try:
            target = target_keys[r["target_type"]].get(UUID(r["target_id"]))
        except ValueError:
            target = None
        if target is None or target not in g.nodes:
            continue
        owner_rgs = g.nodes[target].rg_ids
        g.edge(_team(g, r["name"], owner_rgs, r["contact"]), target, "owns", owner_rgs, source=r["source"],
               evidence={"source": r["source"]})

    g.prune()
    return g


def _j(value: Any) -> str:
    return json.dumps(value, default=str, sort_keys=True)


def apply(conn: Connection, tenant_id: UUID, g: DesiredGraph, now: datetime | None = None) -> dict[str, int]:
    """Diff the desired graph against the current one and write the changes (temporal, nothing is deleted)."""
    now = now or datetime.now(UTC)
    lock(conn, tenant_id)

    current_nodes = {r["natural_key"]: r for r in conn.execute(text(
        "SELECT id, natural_key, type, label, props, rg_ids FROM graph_node WHERE valid_to IS NULL")).mappings()}
    closed_node_ids = [r["id"] for k, r in current_nodes.items() if k not in g.nodes]
    edges_closed = 0
    if closed_node_ids:
        edges_closed = conn.execute(text(
            "UPDATE graph_edge SET valid_to = :now, updated_at = :now WHERE valid_to IS NULL"
            " AND (src_id = ANY(:ids) OR dst_id = ANY(:ids))"), {"now": now, "ids": closed_node_ids}).rowcount
        conn.execute(text("UPDATE graph_node SET valid_to = :now, updated_at = :now WHERE id = ANY(:ids)"),
                     {"now": now, "ids": closed_node_ids})

    id_by_key: dict[str, UUID] = {}
    inserts: list[dict[str, Any]] = []
    updates: list[dict[str, Any]] = []
    for key, spec in g.nodes.items():
        row = {"key": key, "type": spec.type, "label": spec.label, "props": _j(spec.props),
               "rgs": sorted(spec.rg_ids), "now": now, "t": tenant_id}
        cur = current_nodes.get(key)
        if cur is None:
            row["id"] = id_by_key[key] = uuid.uuid4()
            inserts.append(row)
            continue
        id_by_key[key] = row["id"] = cur["id"]
        if (cur["type"], cur["label"], _j(cur["props"]), sorted(cur["rg_ids"])) != (
                spec.type, spec.label, row["props"], row["rgs"]):
            updates.append(row)
    if inserts:
        conn.execute(text(
            "INSERT INTO graph_node (tenant_id, id, type, natural_key, label, props, rg_ids, valid_from)"
            " VALUES (:t, :id, :type, :key, :label, CAST(:props AS jsonb), :rgs, :now)"), inserts)
    if updates:
        conn.execute(text(
            "UPDATE graph_node SET type = :type, label = :label, props = CAST(:props AS jsonb), rg_ids = :rgs,"
            " updated_at = :now WHERE id = :id"), updates)

    current_edges = {(r["src"], r["dst"], r["rel"]): r["id"] for r in conn.execute(text(
        "SELECT id, src_id AS src, dst_id AS dst, rel FROM graph_edge WHERE valid_to IS NULL")).mappings()}
    wanted: set[tuple[UUID, UUID, str]] = set()
    edge_inserts: list[dict[str, Any]] = []
    edge_updates: list[dict[str, Any]] = []
    for (src, dst, rel), edge_spec in g.edges.items():
        ids = (id_by_key[src], id_by_key[dst], rel)
        wanted.add(ids)
        row = {"src": ids[0], "dst": ids[1], "rel": rel, "conf": edge_spec.confidence, "ev": _j(edge_spec.evidence),
               "source": edge_spec.source, "rgs": sorted(edge_spec.rg_ids), "now": now, "t": tenant_id}
        if ids in current_edges:
            row["id"] = current_edges[ids]
            edge_updates.append(row)
        else:
            row["id"] = uuid.uuid4()
            edge_inserts.append(row)
    if edge_inserts:
        conn.execute(text(
            "INSERT INTO graph_edge (tenant_id, id, src_id, dst_id, rel, confidence, evidence, source, first_seen,"
            " last_seen, valid_from, rg_ids) VALUES (:t, :id, :src, :dst, :rel, :conf, CAST(:ev AS jsonb), :source,"
            " :now, :now, :now, :rgs)"), edge_inserts)
    if edge_updates:
        conn.execute(text(
            "UPDATE graph_edge SET confidence = :conf, evidence = CAST(:ev AS jsonb), source = :source,"
            " rg_ids = :rgs, last_seen = :now, updated_at = :now WHERE id = :id"), edge_updates)
    closed_edges = [eid for ids, eid in current_edges.items() if ids not in wanted]
    if closed_edges:
        conn.execute(text("UPDATE graph_edge SET valid_to = :now, updated_at = :now WHERE id = ANY(:ids)"),
                     {"now": now, "ids": closed_edges})
    return {"nodes": len(g.nodes), "nodes_new": len(inserts), "nodes_changed": len(updates),
            "nodes_closed": len(closed_node_ids), "edges": len(g.edges), "edges_new": len(edge_inserts),
            "edges_closed": edges_closed + len(closed_edges)}


def lock(conn: Connection, tenant_id: UUID) -> None:
    """Serialise refreshes per tenant (transaction-scoped). Taken before reading, so an older snapshot never wins."""
    conn.execute(text("SELECT pg_advisory_xact_lock(hashtext('rgsec-graph:' || :t))"), {"t": str(tenant_id)})


def refresh_tenant(tenant_id: UUID) -> dict[str, int]:
    """Rebuild the tenant graph. Trusted worker context: runs as rgsec_app with the whole tenant in scope."""
    with scoped("app", tenant_id, all_rgs=True) as conn:
        lock(conn, tenant_id)
        stats = apply(conn, tenant_id, build_desired(conn))
    log.info("graph_refreshed", tenant=str(tenant_id), **stats)
    return stats
