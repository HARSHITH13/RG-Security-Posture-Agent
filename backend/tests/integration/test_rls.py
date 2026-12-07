"""Tenant isolation and grant tests against the docker-compose Postgres (skipped when unreachable)."""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.db import repo
from app.db.session import get_engine, scoped

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module")
def two_tenants() -> dict[str, tuple[uuid.UUID, list[uuid.UUID]]]:
    try:
        with get_engine().connect() as conn:
            conn.execute(text("SELECT 1 FROM rule LIMIT 1"))
    except Exception:
        pytest.skip("Postgres not reachable / not migrated (run docker compose up and rgsec db upgrade)")
    suffix = uuid.uuid4().hex[:8]
    out = {}
    for name in ("a", "b"):
        with scoped("owner") as conn:
            out[name] = repo.bootstrap_tenant(conn, f"it-{name}-{suffix}", f"/subscriptions/it-{name}-{suffix}",
                                              [f"rg-{name}1", f"rg-{name}2"])
    # one finding per RG in tenant A, one in tenant B
    for tenant_id, rg_ids in out.values():
        for rg in rg_ids:
            with scoped("app", tenant_id, [rg]) as conn:
                src = repo.upsert_code_source(conn, tenant_id, "local", f"/src/{rg}", [rg], "it")
                repo_id = repo.upsert_repository(conn, tenant_id, src, "r", [rg])
                scan_id = repo.start_scan_run(conn, tenant_id, src, "it")
                mod = conn.execute(text(
                    "INSERT INTO module (tenant_id, repository_id, name, path, rg_ids) VALUES (:t, :r, 'm', '.', :g)"
                    " RETURNING id"), {"t": tenant_id, "r": repo_id, "g": [rg]}).scalar_one()
                conn.execute(text(
                    "INSERT INTO finding (tenant_id, scan_run_id, module_id, rule_id, severity, confidence, file, line,"
                    " fingerprint, status, rg_ids) VALUES (:t, :s, :m, 'APP-SQLI-001', 'high', 'high', 'a.py', 1,"
                    " :fp, 'open', :g)"), {"t": tenant_id, "s": scan_id, "m": mod, "fp": uuid.uuid4().hex * 2,
                                           "g": [rg]})
    return out


def _count(role: str, tenant: uuid.UUID | None, rgs: list[uuid.UUID], all_rgs: bool = False) -> int:
    with scoped(role, tenant, rgs, all_rgs) as conn:  # type: ignore[arg-type]
        return conn.execute(text("SELECT count(*) FROM finding")).scalar_one()


def test_rg_scope_filters_rows(two_tenants) -> None:  # type: ignore[no-untyped-def]
    tenant_a, (rg1, rg2) = two_tenants["a"]
    assert _count("app", tenant_a, [rg1]) == 1
    assert _count("app", tenant_a, [rg1, rg2]) == 2
    assert _count("app", tenant_a, []) == 0


def test_cross_tenant_read_returns_nothing(two_tenants) -> None:  # type: ignore[no-untyped-def]
    tenant_a, _ = two_tenants["a"]
    _, rgs_b = two_tenants["b"]
    assert _count("app", tenant_a, rgs_b) == 0  # tenant A context with tenant B's RG ids
    assert _count("app", tenant_a, rgs_b, all_rgs=True) == 2  # only A's own rows even with all_rgs
    assert _count("app", None, rgs_b) == 0  # missing tenant context denies everything


def test_cannot_write_into_other_tenant(two_tenants) -> None:  # type: ignore[no-untyped-def]
    tenant_a, rgs_a = two_tenants["a"]
    tenant_b, _ = two_tenants["b"]
    with pytest.raises(DBAPIError), scoped("app", tenant_a, rgs_a) as conn:
        conn.execute(text("INSERT INTO code_source (tenant_id, kind, ref, rg_ids) VALUES (:t, 'local', 'x', :g)"),
                     {"t": tenant_b, "g": rgs_a})


def test_app_role_cannot_modify_shared_intel_or_audit(two_tenants) -> None:  # type: ignore[no-untyped-def]
    tenant_a, rgs_a = two_tenants["a"]
    with pytest.raises(DBAPIError), scoped("app", tenant_a, rgs_a) as conn:
        conn.execute(text("INSERT INTO advisory (source, url, url_hash, title) VALUES ('x', 'https://x', :h, 't')"),
                     {"h": "0" * 64})
    with scoped("app", tenant_a, rgs_a) as conn:
        repo.write_audit(conn, tenant_a, "it", "user", "test", None, "ok", rgs_a)
    with pytest.raises(DBAPIError), scoped("app", tenant_a, rgs_a) as conn:
        conn.execute(text("UPDATE audit_event SET result = 'tampered'"))
    with pytest.raises(DBAPIError), scoped("app", tenant_a, rgs_a) as conn:
        conn.execute(text("DELETE FROM audit_event"))


def test_ingest_role_cannot_read_findings(two_tenants) -> None:  # type: ignore[no-untyped-def]
    tenant_a, _ = two_tenants["a"]
    with pytest.raises(DBAPIError), scoped("ingest", tenant_a, all_rgs=True) as conn:
        conn.execute(text("SELECT count(*) FROM finding"))
