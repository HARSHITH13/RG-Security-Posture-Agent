"""End-to-end API flow against the docker-compose Postgres (skipped when unreachable): scan -> findings/overview,
fixture ingest -> matches, rate limit, and tenant / RG isolation through the API."""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from app.core.config import Settings
from app.db.session import get_engine, scoped
from app.main import create_app
from app.services.dispatch import InlineDispatcher

pytestmark = pytest.mark.integration

SAMPLES = Path(__file__).resolve().parents[3] / "samples"


def _client(tenant: str, **overrides: object) -> TestClient:
    values: dict[str, object] = {"environment": "dev", "auth_mode": "dev", "dev_tenant": tenant,
                                 "dev_rgs": ["rg-api1", "rg-api2"], "scan_local_root": SAMPLES,
                                 "ingest_fixture_mode": True, "ingest_manual_min_interval_s": 0, **overrides}
    return TestClient(create_app(Settings(**values), dispatcher=InlineDispatcher()))  # type: ignore[arg-type]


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
