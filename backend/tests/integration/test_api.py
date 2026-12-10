"""End-to-end API flow against the docker-compose Postgres (skipped when unreachable): scan -> findings/overview,
fixture ingest -> matches, rate limit, and tenant / RG isolation through the API."""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import text

from app.adapters.ado import StubBoards
from app.adapters.llm.gateway import LlmGateway
from app.core.config import Settings
from app.db.session import get_engine, scoped
from app.main import create_app
from app.services.dispatch import InlineDispatcher

pytestmark = pytest.mark.integration

SAMPLES = Path(__file__).resolve().parents[3] / "samples"


def _client(tenant: str, llm: LlmGateway | None = None, **overrides: object) -> TestClient:
    values: dict[str, object] = {"environment": "dev", "auth_mode": "dev", "dev_tenant": tenant,
                                 "dev_subscription": f"/subscriptions/{tenant}",
                                 "dev_rgs": ["rg-api1", "rg-api2"], "scan_local_root": SAMPLES,
                                 "ingest_fixture_mode": True, "ingest_manual_min_interval_s": 0,
                                 "llm_api_key": None, **overrides}
    settings = Settings(**values)  # type: ignore[arg-type]
    return TestClient(create_app(settings, dispatcher=InlineDispatcher(settings), llm=llm, boards=StubBoards()))


@pytest.fixture(scope="module")
def tenant() -> Iterator[str]:
    try:
        with get_engine().connect() as conn:
            conn.execute(text("SELECT 1 FROM rule LIMIT 1"))
    except Exception:
        pytest.skip("Postgres not reachable / not migrated (run docker compose up and rgsec db upgrade)")
    name = f"it-api-{uuid.uuid4().hex[:8]}"
    yield name
    with scoped("owner") as conn:  # manual ingest runs would otherwise rate-limit local use of the API
        conn.execute(text("DELETE FROM ingest_run WHERE run_key LIKE 'manual-%' AND started_at > now() - interval '1 hour'"))


@pytest.fixture(scope="module")
def scanned(tenant: str) -> dict[str, object]:
    client = _client(tenant)
    res = client.post("/api/scan", json={"kind": "local", "ref": "sample-repo"})
    assert res.status_code == 202
    scan_id = res.json()["scan_id"]
    status = client.get(f"/api/scans/{scan_id}").json()
    return {"client": client, "scan_id": scan_id, "status": status}


def test_scan_runs_and_reports_status(scanned: dict[str, object]) -> None:
    status = scanned["status"]
    assert isinstance(status, dict)
    assert status["status"] == "succeeded"
    assert status["duration_s"] is not None and status["stats"]


def test_findings_and_overview_reflect_scan(scanned: dict[str, object]) -> None:
    client = scanned["client"]
    assert isinstance(client, TestClient)
    findings = client.get("/api/findings").json()
    secret = [f for f in findings if f["rule_id"] == "CFG-SECRET-001" and f["file"] == "payments-api/config/db.py"]
    assert secret and secret[0]["severity"] == "critical" and secret[0]["owasp"].startswith("A07:2021")
    assert all(f["status"] != "fixed" for f in findings)
    assert {f["area"] for f in client.get("/api/findings", params={"area": "CFG"}).json()} == {"CFG"}
    assert {f["repository"] for f in findings} == {"sample-repo"}
    repo_id = findings[0]["repository_id"]
    assert len(client.get("/api/findings", params={"repository": repo_id}).json()) == len(findings)
    assert client.get("/api/findings", params={"repository": str(uuid.uuid4())}).json() == []

    overview = client.get("/api/overview").json()
    assert overview["scan"]["target"] == "sample-repo"
    assert [a["key"] for a in overview["areas"]] == ["APP", "DEP", "CFG", "THREAT"]
    assert "payments-api" in overview["modules"]
    assert overview["readiness"] in ("At risk", "Watch", "Healthy")
    assert overview["summary"]["open_findings"] > 0


def test_fixture_ingest_produces_matches_and_is_rate_limited(scanned: dict[str, object], tenant: str) -> None:
    client = scanned["client"]
    assert isinstance(client, TestClient)
    res = client.post("/api/ingest")
    assert res.status_code == 202
    runs = client.get("/api/ingest/runs").json()
    assert any(r["id"] == res.json()["run_id"] and r["status"] in ("succeeded", "not_modified") for r in runs)
    assert client.get("/api/advisories").json()
    matches = client.get("/api/matches").json()
    assert matches and all(m["kind"] == "advisory_match" and m["advisory"]["url"] for m in matches)

    limited = _client(tenant, ingest_manual_min_interval_s=900).post("/api/ingest")
    assert limited.status_code == 429 and int(limited.headers["retry-after"]) > 0


def test_graph_links_advisories_to_modules_repos_and_findings(scanned: dict[str, object]) -> None:
    client = scanned["client"]
    assert isinstance(client, TestClient)
    client.post("/api/ingest")
    res = client.get("/api/graph")
    assert res.status_code == 200
    graph = res.json()
    ids = {n["id"] for n in graph["nodes"]}
    types = {n["type"] for n in graph["nodes"]}
    assert {"advisory", "component", "module", "repo", "finding"} <= types
    assert all(e["from"] in ids and e["to"] in ids for e in graph["edges"])
    assert {"affects", "depends_on", "contains", "has"} <= {e["rel"] for e in graph["edges"]}
    assert graph["paths"] and all(p[0].startswith("advisory:") for p in graph["paths"])
    assert client.get("/api/graph", params={"rgs": str(uuid.uuid4())}).json() == {
        "nodes": [], "edges": [], "paths": [], "truncated": 0}

    focus = client.get("/api/graph", params={"focus": "cve:CVE-2021-44228", "depth": 1}).json()
    assert any(n["type"] == "component" and "log4j-core" in n["label"] for n in focus["nodes"])
    assert client.get("/api/graph", params={"focus": "cve:CVE-1999-0001"}).status_code == 404
    assert client.get("/api/graph", params={"focus": "evil:'; DROP TABLE x"}).status_code == 422


def test_blast_radius_reaches_modules_repos_resources_and_owners(scanned: dict[str, object]) -> None:
    client = scanned["client"]
    assert isinstance(client, TestClient)
    log4j = client.get("/api/graph/blast-radius", params={"cve": "CVE-2021-44228"})
    assert log4j.status_code == 200
    body = log4j.json()
    assert [m["label"] for m in body["modules"]] == ["inventory-service"]
    assert [r["label"] for r in body["repos"]] == ["sample-repo"]
    assert {r["label"] for r in body["rgs"]} == {"rg-api1", "rg-api2"}
    assert body["paths"] and all(e["from"] and e["rel"] for p in body["paths"] for e in p["edges"])
    # manual inventory system (rgplus-inventory.yaml): resource + owner from the inventory entry
    pg = client.get("/api/graph/blast-radius", params={"cve": "CVE-2024-10979"}).json()
    assert [r["label"] for r in pg["resources"]] == ["psql-rgplus-payments"]
    assert [t["label"] for t in pg["teams"]] == ["data-platform"]
    assert client.get("/api/graph/blast-radius").status_code == 422
    assert client.get("/api/graph/blast-radius", params={"cve": "CVE-2021-44228", "advisory": str(uuid.uuid4())}
                      ).status_code == 422
    assert client.get("/api/graph/blast-radius", params={"advisory": str(uuid.uuid4())}).status_code == 404
    assert client.get("/api/graph/attack-paths").json() == []  # nothing internet-facing in the sample


def test_other_tenant_and_foreign_rg_filter_see_nothing(scanned: dict[str, object]) -> None:
    other = _client(f"it-api-other-{uuid.uuid4().hex[:8]}")
    assert other.get("/api/findings").json() == []
    assert other.get(f"/api/scans/{scanned['scan_id']}").status_code == 404
    client = scanned["client"]
    assert isinstance(client, TestClient)
    assert client.get("/api/findings", params={"rgs": str(uuid.uuid4())}).json() == []


def test_local_scan_cannot_escape_root(scanned: dict[str, object]) -> None:
    client = scanned["client"]
    assert isinstance(client, TestClient)
    assert client.post("/api/scan", json={"kind": "local", "ref": "../backend"}).status_code == 422


def test_chat_command_is_grounded_and_offers_a_draft(scanned: dict[str, object]) -> None:
    client = scanned["client"]
    assert isinstance(client, TestClient)
    res = client.post("/api/chat", json={"message": "/top-risks"}).json()
    assert res["mode"] == "command" and res["sections"]["plan"]
    known = {f["id"] for f in client.get("/api/findings").json()} | {m["id"] for m in client.get("/api/matches").json()}
    assert {c["id"] for c in res["citations"]} <= known
    assert res["actions"][0]["kind"] == "draft_ticket"
    fallback = client.post("/api/chat", json={"message": "what should I fix first?"}).json()
    assert fallback["mode"] == "fallback" and "not configured" in fallback["answer_markdown"]


def test_chat_findings_accepts_project_name(scanned: dict[str, object]) -> None:
    client = scanned["client"]
    assert isinstance(client, TestClient)
    res = client.post("/api/chat", json={"message": "/findings sample-repo"}).json()
    confirmed = res["sections"]["confirmed"]
    assert confirmed and {f["repository"] for f in confirmed} == {"sample-repo"}
    assert {f["module"] for f in confirmed} - {"sample-repo"}


def test_chat_llm_path_drops_invented_citations_and_logs_cost(scanned: dict[str, object], tenant: str) -> None:
    replies = iter([
        {"content": None, "tool_calls": [{"id": "c1", "type": "function",
                                          "function": {"name": "list_matches", "arguments": "{\"limit\": 3}"}}]},
        {"content": "done", "tool_calls": None},
    ])
    state: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        if "response_format" in body:  # final structured answer: cite one real match id and one invented id
            tool_msg = next(m for m in body["messages"] if m["role"] == "tool")
            state["real"] = json.loads(tool_msg["content"])[0]["id"]
            message = {"content": json.dumps({"answer_markdown": "Patch it.", "confirmed_ids": ["invented"],
                                              "match_ids": [state["real"], "invented"],
                                              "plan": [{"step": "Upgrade", "refs": [state["real"], "x"]}]})}
        else:
            message = next(replies)
        return httpx.Response(200, json={"choices": [{"message": message}],
                                         "usage": {"prompt_tokens": 10, "completion_tokens": 5}})

    gateway = LlmGateway(Settings(llm_api_key=SecretStr("k")), client=httpx.Client(transport=httpx.MockTransport(handler)))
    client = _client(tenant, llm=gateway)
    res = client.post("/api/chat", json={"message": "what is exposed?"}).json()
    assert res["mode"] == "llm"
    assert res["sections"]["confirmed"] == []
    assert [m["id"] for m in res["sections"]["advisory_matches"]] == [state["real"]]
    assert res["sections"]["plan"][0]["refs"] == [state["real"]]
    with scoped("owner") as conn:
        calls = conn.execute(text("SELECT count(*) FROM llm_call c JOIN tenant t ON t.id = c.tenant_id "
                                  "WHERE t.name = :n AND c.outcome = 'ok'"), {"n": tenant}).scalar_one()
    assert calls == 3


def test_drafts_need_scanner_and_csrf_and_confirm_once(scanned: dict[str, object], tenant: str) -> None:
    client = scanned["client"]
    assert isinstance(client, TestClient)
    finding_id = client.get("/api/findings").json()[0]["id"]
    payload = {"title": "Fix it", "description": "steps", "severity": "high", "refs": [finding_id, str(uuid.uuid4())]}
    draft = client.post("/api/drafts", json={"kind": "ticket", "payload": payload})
    assert draft.status_code == 201
    body = draft.json()
    assert body["status"] == "draft" and body["payload"]["refs"] == [finding_id]  # invisible ref dropped
    url = f"/api/drafts/{body['id']}/confirm"
    csrf = {"X-Requested-With": "rgsec"}
    assert client.post(url).status_code == 403
    viewer = _client(tenant, dev_roles=["Viewer"])
    assert viewer.post(url, headers=csrf).status_code == 403
    other = _client(f"it-api-other-{uuid.uuid4().hex[:8]}")
    assert other.post(url, headers=csrf).status_code == 404
    ok = client.post(url, headers=csrf)
    assert ok.status_code == 200 and ok.json()["external_ref"].startswith("stub-ado:")
    assert client.post(url, headers=csrf).status_code == 409
