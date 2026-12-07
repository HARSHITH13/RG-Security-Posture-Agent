"""API behaviour that needs no database: deny-by-default auth, role gates, path guard, errors, headers, contract."""

from __future__ import annotations

from pathlib import Path
from uuid import uuid4

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.api.actions import resolve_local_source
from app.api.context import RequestContext, get_context, scope_rgs
from app.api.openapi_export import render_openapi
from app.core.config import Settings
from app.main import create_app
from app.services.dispatch import InlineDispatcher

OPENAPI_FILE = Path(__file__).resolve().parents[2] / "openapi.json"


def _ctx(*roles: str) -> RequestContext:
    return RequestContext(tenant_id=uuid4(), rg_ids=(uuid4(), uuid4()), roles=frozenset(roles), oid="t", name="T",
                          upn="t@example.invalid")


@pytest.fixture
def client() -> TestClient:
    return TestClient(create_app(Settings(environment="prod", auth_mode="none"), dispatcher=InlineDispatcher()))


def test_api_denies_by_default_with_problem_json(client: TestClient) -> None:
    res = client.get("/api/me")
    assert res.status_code == 401
    assert res.headers["content-type"].startswith("application/problem+json")
    body = res.json()
    assert body["title"] == "Authentication required" and body["status"] == 401
    assert body["correlation_id"] == res.headers["x-correlation-id"]
    assert res.headers["cache-control"] == "no-store"
    assert "default-src 'self'" in res.headers["content-security-policy"]
    assert res.headers["strict-transport-security"].startswith("max-age=")


def test_health_is_public(client: TestClient) -> None:
    assert client.get("/healthz").json() == {"status": "ok"}


def test_dev_auth_refused_outside_dev_environment() -> None:
    with pytest.raises(RuntimeError):
        create_app(Settings(environment="prod", auth_mode="dev"), dispatcher=InlineDispatcher())


def test_viewer_cannot_trigger_scan_or_ingest(client: TestClient) -> None:
    client.app.dependency_overrides[get_context] = lambda: _ctx("Viewer")  # type: ignore[attr-defined]
    assert client.post("/api/scan", json={"kind": "local", "ref": "x"}).status_code == 403
    assert client.post("/api/ingest").status_code == 403


def test_scan_request_is_strictly_validated_without_echo(client: TestClient) -> None:
    client.app.dependency_overrides[get_context] = lambda: _ctx("Scanner")  # type: ignore[attr-defined]
    res = client.post("/api/scan", json={"kind": "ftp", "ref": "<script>x</script>", "extra": 1})
    assert res.status_code == 422
    assert "<script>" not in res.text
    assert {e["loc"] for e in res.json()["errors"]} >= {"body.kind", "body.extra"}


def test_remote_source_refs_are_allowlisted(client: TestClient) -> None:
    client.app.dependency_overrides[get_context] = lambda: _ctx("Scanner")  # type: ignore[attr-defined]
    for kind, ref in (("github", "https://evil.example.com/org/repo"), ("github", "org/../repo"),
                      ("azure", "https://attacker.example/org/p/_git/r"), ("github", "a/b/c")):
        assert client.post("/api/scan", json={"kind": kind, "ref": ref}).status_code == 422


def test_local_source_path_guard(tmp_path: Path) -> None:
    (tmp_path / "repo").mkdir()
    outside = tmp_path.parent
    assert resolve_local_source(tmp_path, "repo") == (tmp_path / "repo").resolve()
    for ref in ("../", "repo/../../", str(outside)):
        with pytest.raises(HTTPException) as err:
            resolve_local_source(tmp_path, ref)
        assert err.value.status_code == 422
    with pytest.raises(HTTPException) as err:
        resolve_local_source(None, "repo")
    assert err.value.status_code == 403


def test_rg_filter_cannot_widen_scope() -> None:
    ctx = _ctx("Viewer")
    mine = ctx.rg_ids[0]
    assert scope_rgs(ctx, None) == list(ctx.rg_ids)
    assert scope_rgs(ctx, f"{mine},{uuid4()}") == [mine]
    with pytest.raises(HTTPException):
        scope_rgs(ctx, "not-a-uuid")


def test_committed_openapi_matches_code() -> None:
    assert OPENAPI_FILE.read_text(encoding="utf-8") == render_openapi(), "run: uv run rgsec openapi"
