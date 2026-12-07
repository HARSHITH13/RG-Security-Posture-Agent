"""Remediation drafts: created by deterministic code (never by the model), confirmed only by a human Scanner."""

from __future__ import annotations

import json
from typing import Any
from uuid import UUID

from sqlalchemy import text

from app.adapters.ado import Boards
from app.db import repo
from app.db.session import scoped


class DraftNotFoundError(Exception):
    pass


class DraftStateError(Exception):
    pass


def _row(r: Any) -> dict[str, Any]:
    return {"id": str(r["id"]), "kind": r["kind"], "status": r["status"], "payload": dict(r["payload"]),
            "external_ref": r["external_ref"], "created_at": r["created_at"]}


def create_draft(tenant_id: UUID, rg_ids: list[UUID], actor_oid: str, kind: str, payload: dict[str, Any]
                 ) -> dict[str, Any]:
    with scoped("app", tenant_id, rg_ids) as conn:
        # Keep only references the caller can actually see (RLS-filtered findings / matches).
        ids = [r for r in payload.get("refs", []) if _is_uuid(r)]
        visible = {str(x[0]) for x in conn.execute(text(
            "SELECT id FROM finding WHERE id = ANY(CAST(:ids AS uuid[])) UNION "
            "SELECT id FROM match WHERE id = ANY(CAST(:ids AS uuid[]))"), {"ids": ids}).all()}
        payload = {**payload, "refs": [r for r in ids if r in visible]}
        row = conn.execute(text(
            "INSERT INTO draft (tenant_id, kind, payload, status, created_by_oid) VALUES (:t, :k, CAST(:p AS jsonb),"
            " 'draft', :o) RETURNING id, kind, status, payload, external_ref, created_at"),
            {"t": tenant_id, "k": kind, "p": json.dumps(payload), "o": actor_oid}).mappings().one()
        repo.write_audit(conn, tenant_id, actor_oid, "user", "draft_create", str(row["id"]), "succeeded", rg_ids)
    return _row(row)


def list_drafts(tenant_id: UUID, limit: int = 50) -> list[dict[str, Any]]:
    with scoped("app", tenant_id) as conn:
        rows = conn.execute(text("SELECT id, kind, status, payload, external_ref, created_at FROM draft "
                                 "ORDER BY created_at DESC LIMIT :l"), {"l": limit}).mappings().all()
    return [_row(r) for r in rows]


def confirm_draft(tenant_id: UUID, rg_ids: list[UUID], actor_oid: str, draft_id: UUID, boards: Boards) -> str:
    with scoped("app", tenant_id) as conn:
        row = conn.execute(text("SELECT status, payload FROM draft WHERE id = :id FOR UPDATE"),
                           {"id": draft_id}).mappings().first()
        if row is None:
            raise DraftNotFoundError
        if row["status"] != "draft":
            raise DraftStateError
        payload = dict(row["payload"])
        try:
            external_ref = boards.create_work_item(payload["title"], payload.get("description", ""),
                                                   payload.get("severity"))
        except Exception:
            repo.write_audit(conn, tenant_id, actor_oid, "user", "draft_confirm", str(draft_id), "failed", rg_ids)
            raise
        conn.execute(text("UPDATE draft SET status = 'confirmed', confirmed_by_oid = :o, external_ref = :x,"
                          " updated_at = now() WHERE id = :id"), {"o": actor_oid, "x": external_ref[:500], "id": draft_id})
        repo.write_audit(conn, tenant_id, actor_oid, "user", "draft_confirm", str(draft_id), "succeeded", rg_ids,
                         {"external_ref": external_ref})
    return external_ref


def _is_uuid(value: object) -> bool:
    try:
        UUID(str(value))
    except ValueError:
        return False
    return True
