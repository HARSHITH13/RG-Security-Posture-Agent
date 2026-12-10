"""rgsec CLI: local scans, intelligence ingest, matching and posture (Demo 1 entry point)."""

from __future__ import annotations

import getpass
import json
import os
from pathlib import Path
from uuid import UUID

import typer

from app.core.config import get_settings
from app.observability.logging import configure_logging

app = typer.Typer(add_completion=False, no_args_is_help=True, help="RG+ Security Posture Agent CLI")
db_app = typer.Typer(no_args_is_help=True, help="Database administration")
app.add_typer(db_app, name="db")

DEFAULT_TENANT = "rgplus-dev"
DEFAULT_SUB = "/subscriptions/00000000-0000-0000-0000-000000000001"


def _actor() -> str:
    return f"cli:{getpass.getuser()}"


def _tenant(name: str, rgs: list[str]) -> tuple[UUID, list[UUID]]:
    from app.db import repo
    from app.db.session import scoped

    with scoped("owner") as conn:
        return repo.bootstrap_tenant(conn, name, DEFAULT_SUB, rgs)


@app.callback()
def main(verbose: bool = typer.Option(False, "--verbose", "-v", help="Debug logging")) -> None:
    configure_logging("DEBUG" if verbose else "WARNING", json_output=False)


@db_app.command("upgrade")
def db_upgrade() -> None:
    """Apply migrations and sync reference data (rules, OWASP, ST011 ids)."""
    from alembic import command
    from alembic.config import Config

    from app.db import repo
    from app.db.session import scoped

    cfg = Config(str(Path(__file__).resolve().parents[2] / "alembic.ini"))
    cfg.set_main_option("script_location", str(Path(__file__).resolve().parents[1] / "db" / "migrations"))
    command.upgrade(cfg, "head")
    with scoped("owner") as conn:
        repo.sync_reference_data(conn)
    typer.echo("database is up to date")


@app.command("scan")
def scan_cmd(
    path: Path = typer.Argument(..., help="Directory or .zip/.tar.gz archive to scan"),
    tenant: str = typer.Option(DEFAULT_TENANT, help="Tenant name (dev bootstrap)"),
    rg: list[str] = typer.Option(["rg-local"], help="Resource group(s) the source is linked to"),
    full: bool = typer.Option(False, help="Ignore the incremental cache"),
    no_db: bool = typer.Option(False, "--no-db", help="Run the engines only and print results"),
    as_json: bool = typer.Option(False, "--json", help="JSON output"),
) -> None:
    """Scan code for ST011/OWASP issues and build the component inventory."""
    if no_db:
        from app.engines.scanner.orchestrator import scan

        result = scan(path)
        findings = [{"rule": f.rule_id, "severity": f.severity.value, "confidence": f.confidence.value,
                     "file": f.file, "line": f.line, "module": f.module, "status": f.status, "snippet": f.snippet}
                    for f in result.findings]
        if as_json:
            typer.echo(json.dumps({"stats": result.stats, "findings": findings}, indent=2))
        else:
            typer.echo(json.dumps(result.stats))
            for f in findings:
                status = "" if f["status"] == "open" else f"  ({f['status']})"
                typer.echo(f"{f['severity']:8} {f['rule']:15} {f['file']}:{f['line']}  [{f['module']}]{status}")
        return
    from app.services.jobs import scan_local

    tenant_id, rg_ids = _tenant(tenant, rg)
    outcome = scan_local(path, tenant_id, rg_ids, _actor(), full=full)
    payload = {"scan_id": str(outcome.scan_id), "stats": outcome.result.stats, "persisted": outcome.persisted,
               "matching": outcome.matching}
    typer.echo(json.dumps(payload, indent=2, default=str))


@app.command("ingest")
def ingest_cmd(
    fixture: bool = typer.Option(False, "--fixture", help="Use recorded fixtures instead of live sources"),
    run_key: str = typer.Option(None, help="Idempotency key (default: today's UTC date)"),
) -> None:
    """Fetch advisory sources (THN RSS, CISA KEV, GHSA), enrich CVEs (NVD/OSV/KEV), classify and match inventories."""
    if fixture:
        os.environ["RGSEC_INGEST_FIXTURE_MODE"] = "true"
        get_settings.cache_clear()
    from app.services.jobs import ingest_job

    result = ingest_job(run_key)
    typer.echo(json.dumps({"run_key": result.run_key, "status": result.status, "stats": result.stats}, indent=2))


@app.command("match")
def match_cmd(tenant: str = typer.Option(DEFAULT_TENANT), rg: list[str] = typer.Option(["rg-local"])) -> None:
    """Re-match the tenant inventory against all advisories in the matching window."""
    from app.services.jobs import match_tenant

    tenant_id, _ = _tenant(tenant, rg)
    typer.echo(json.dumps(match_tenant(tenant_id), indent=2))


@app.command("graph")
def graph_cmd(tenant: str = typer.Option(DEFAULT_TENANT), rg: list[str] = typer.Option(["rg-local"])) -> None:
    """Rebuild the relationship graph (graph_node / graph_edge) of the tenant from the relational tables."""
    from app.services.graph_updater import refresh_tenant

    tenant_id, _ = _tenant(tenant, rg)
    typer.echo(json.dumps(refresh_tenant(tenant_id), indent=2))


@app.command("posture")
def posture_cmd(
    tenant: str = typer.Option(DEFAULT_TENANT),
    rg: list[str] = typer.Option(["rg-local"], help="RGs in scope (as the caller)"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Show posture score, readiness and the heatmap for the given RGs."""
    from app.db import repo
    from app.db.session import scoped

    tenant_id, rg_ids = _tenant(tenant, rg)
    with scoped("app", tenant_id, rg_ids) as conn:
        result, extra = repo.posture(conn)
    if as_json:
        typer.echo(json.dumps({"score": result.score, "readiness": result.readiness, "capped": result.capped,
                               "summary": {**result.summary, **extra},
                               "cells": [c.__dict__ for c in result.cells]}, indent=2))
        return
    typer.echo(f"Posture {result.score}/100  readiness={result.readiness}"
               f"{'  (capped: zero-day match open)' if result.capped else ''}")
    typer.echo(f"Summary: {json.dumps({**result.summary, **extra})}")
    typer.echo(f"{'module':22} {'APP':>8} {'DEP':>8} {'CFG':>8} {'THREAT':>8}")
    for module in result.modules:
        cells = {c.area: c for c in result.cells if c.module == module}
        row = [f"{cells[a].status}:{cells[a].score if cells[a].score is not None else '-'}"
               for a in ("APP", "DEP", "CFG", "THREAT")]
        typer.echo(f"{module:22} " + " ".join(f"{v:>8}" for v in row))


@app.command("openapi")
def openapi_cmd(
    out: Path = typer.Option(Path(__file__).resolve().parents[2] / "openapi.json", help="Output file"),
) -> None:
    """Export the REST API contract (openapi.json) used to generate the SPA types."""
    from app.api.openapi_export import render_openapi

    out.write_text(render_openapi(), encoding="utf-8")
    typer.echo(f"wrote {out}")


if __name__ == "__main__":
    app()
