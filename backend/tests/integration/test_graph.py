"""Graph updater + GraphService against the docker-compose Postgres (skipped when unreachable): attack path,
blast radius with owners, RG isolation through RLS, temporal validity and idempotent refresh."""

from __future__ import annotations

import time
import uuid
from datetime import UTC, datetime
from typing import Any

import pytest
from sqlalchemy import text

from app.db import repo
from app.db.session import get_engine, scoped
from app.services import graph_service
from app.services.graph_updater import refresh_tenant

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module")
def world() -> dict[str, Any]:
    """rg-a: internet-facing web app running a vulnerable library + a database; rg-b: unrelated."""
    try:
        with get_engine().connect() as conn:
            conn.execute(text("SELECT 1 FROM graph_valid_at(now(), NULL, NULL)"))
    except Exception:
        pytest.skip("Postgres not reachable / not migrated (run docker compose up and rgsec db upgrade)")
    suffix = uuid.uuid4().hex[:8]
    with scoped("owner") as conn:
        tenant_id, (rg_a, rg_b) = repo.bootstrap_tenant(conn, f"it-graph-{suffix}", f"/subscriptions/it-graph-{suffix}",
                                                        ["rg-a", "rg-b"])

        def resource(name: str, rg: uuid.UUID, **flags: bool) -> uuid.UUID:
            return conn.execute(text(
                "INSERT INTO azure_resource (tenant_id, rg_id, arm_id, type, name, internet_facing, is_data_store, rg_ids)"
                " VALUES (:t, :rg, :arm, :type, :n, :inet, :ds, :rgs) RETURNING id"),
                {"t": tenant_id, "rg": rg, "arm": f"/subscriptions/it-graph-{suffix}/{name}", "type": "Microsoft.Web/sites",
                 "n": name, "inet": flags.get("inet", False), "ds": flags.get("ds", False), "rgs": [rg]}).scalar_one()

        web = resource("web", rg_a, inet=True)
        resource("db", rg_a, ds=True)
        resource("other-db", rg_b, ds=True)
        purl = f"pkg:npm/it-graph-lib-{suffix}"
        comp = conn.execute(text("INSERT INTO component (purl, ecosystem, name) VALUES (:p, 'npm', :n) RETURNING id"),
                            {"p": purl, "n": f"it-graph-lib-{suffix}"}).scalar_one()
        use = conn.execute(text(
            "INSERT INTO component_use (tenant_id, component_id, use_key, version, version_source, resource_id, rg_ids)"
            " VALUES (:t, :c, :k, '1.0.0', 'arm', :r, :rgs) RETURNING id"),
            {"t": tenant_id, "c": comp, "k": uuid.uuid4().hex * 2, "r": web, "rgs": [rg_a]}).scalar_one()
        adv = conn.execute(text(
            "INSERT INTO advisory (source, url, url_hash, title, severity) VALUES ('thn', :u, :h, 'Lib RCE', 'critical')"
            " RETURNING id"), {"u": f"https://example.com/{suffix}", "h": uuid.uuid4().hex * 2}).scalar_one()
        match = conn.execute(text(
            "INSERT INTO match (tenant_id, advisory_id, component_use_id, confidence, verdict, step, reason, rg_ids)"
            " VALUES (:t, :a, :u, 'high', 'affected', 1, '1.0.0 < fixed 1.0.1', :rgs) RETURNING id"),
            {"t": tenant_id, "a": adv, "u": use, "rgs": [rg_a]}).scalar_one()
        team = conn.execute(text("INSERT INTO team (tenant_id, name, contact) VALUES (:t, 'web-team', 'web@example.com')"
                                 " RETURNING id"), {"t": tenant_id}).scalar_one()
        conn.execute(text("INSERT INTO ownership (tenant_id, team_id, target_type, target_id, source)"
                          " VALUES (:t, :team, 'rg', :rg, 'manual')"), {"t": tenant_id, "team": team, "rg": str(rg_a)})
    first = refresh_tenant(tenant_id)
    return {"tenant": tenant_id, "rg_a": rg_a, "rg_b": rg_b, "advisory": adv, "match": match, "purl": purl,
            "first": first}


def test_attack_path_internet_facing_to_data_store(world: dict[str, Any]) -> None:
    with scoped("app", world["tenant"], [world["rg_a"], world["rg_b"]]) as conn:
        paths = graph_service.attack_paths(conn)
        assert graph_service.attack_paths(conn, world["rg_b"]) == []
    [path] = paths
    adv, comp, entry, rg, store = path["path"]
    assert adv == f"advisory:{world['advisory']}" and comp == f"component:{world['purl']}@1.0.0"
    assert entry.endswith("/web") and store.endswith("/db") and rg.endswith("/rg-a")
    assert path["score"] == 1.0  # critical advisory x high-confidence edges
    assert {e["rel"] for e in path["evidence"]} == {"affects", "runs_or_uses", "contains"}


def test_blast_radius_lists_owners_and_is_rg_scoped(world: dict[str, Any]) -> None:
    focus = f"advisory:{world['advisory']}"
    with scoped("app", world["tenant"], [world["rg_a"]]) as conn:
        br = graph_service.blast_radius(conn, focus)
    assert br is not None
    assert [r["label"] for r in br["resources"]] == ["web"] and [r["label"] for r in br["rgs"]] == ["rg-a"]
    [team] = br["teams"]
    assert team["label"] == "web-team" and team["contact"] == "web@example.com" and team["sources"] == ["manual"]
    assert br["paths"] and all(p["nodes"][0] == focus for p in br["paths"])
    with scoped("app", world["tenant"], [world["rg_b"]]) as conn:  # RLS: the vulnerable app is not in rg-b
        assert graph_service.blast_radius(conn, focus) is None
    with scoped("app", uuid.uuid4(), [world["rg_a"]]) as conn:  # other tenant
        assert graph_service.focus_view(conn, focus) is None


def test_refresh_is_idempotent_and_history_is_kept(world: dict[str, Any]) -> None:
    assert world["first"]["nodes_new"] > 0
    again = refresh_tenant(world["tenant"])
    assert (again["nodes_new"], again["nodes_closed"], again["edges_new"], again["edges_closed"]) == (0, 0, 0, 0)

    before = datetime.now(UTC)
    time.sleep(0.05)
    with scoped("app", world["tenant"], all_rgs=True) as conn:
        conn.execute(text("UPDATE match SET status = 'resolved' WHERE id = :id"), {"id": world["match"]})
    closed = refresh_tenant(world["tenant"])
    assert closed["nodes_closed"] >= 1 and closed["edges_closed"] >= 1
    focus = f"advisory:{world['advisory']}"
    with scoped("app", world["tenant"], [world["rg_a"]]) as conn:
        assert graph_service.focus_view(conn, focus) is None
        assert graph_service.attack_paths(conn) == []
        past = graph_service.focus_view(conn, focus, at=before)
        assert past is not None and any(e["rel"] == "affects" for e in past["edges"])
        assert graph_service.attack_paths(conn, at=before)
