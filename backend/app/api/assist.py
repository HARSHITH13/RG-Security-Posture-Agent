"""Copilot endpoints: chat (read-only) and remediation drafts (human-confirmed write)."""

from __future__ import annotations

from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, Header, HTTPException, Request

from app.adapters.ado import Boards
from app.adapters.llm.gateway import LlmGateway
from app.api.context import RequestContext, require
from app.api.schemas import ChatRequest, ChatResponse, Draft, DraftConfirmed, DraftCreate
from app.db import repo
from app.db.session import scoped
from app.observability.logging import get_logger
from app.services import chat, drafts

log = get_logger(__name__)
router = APIRouter(prefix="/api", tags=["copilot"])

Viewer = Annotated[RequestContext, Depends(require("Viewer"))]
Scanner = Annotated[RequestContext, Depends(require("Scanner"))]
CSRF_HEADER = "rgsec"


def _llm(request: Request) -> LlmGateway:
    gateway: LlmGateway = request.app.state.llm
    return gateway


def _boards(request: Request) -> Boards:
    boards: Boards = request.app.state.boards
    return boards


def require_csrf(x_requested_with: Annotated[str | None, Header()] = None) -> None:
    """Interim CSRF guard: a custom header cannot be sent cross-site without a CORS preflight (no CORS is enabled).
    Phase 3 adds the session-bound double-submit token."""
    if x_requested_with != CSRF_HEADER:
        raise HTTPException(status_code=403, detail="Missing CSRF header")


@router.post("/chat", response_model=ChatResponse)
def post_chat(body: ChatRequest, ctx: Viewer, gateway: Annotated[LlmGateway, Depends(_llm)]) -> dict[str, Any]:
    scope = chat.Scope(tenant_id=ctx.tenant_id, rg_ids=list(ctx.rg_ids), actor_oid=ctx.oid, area=body.context.area,
                       module=body.context.module)
    history = [{"role": t.role, "content": t.content} for t in body.history]
    result = chat.answer(scope, body.message, history, gateway)
    with scoped("app", ctx.tenant_id, list(ctx.rg_ids)) as conn:
        repo.write_audit(conn, ctx.tenant_id, ctx.oid, ctx.actor_type, "chat", None, result["mode"], list(ctx.rg_ids),
                         {"message": body.message[:500]})
    return result


@router.post("/drafts", response_model=Draft, status_code=201)
def create_draft(body: DraftCreate, ctx: Viewer) -> dict[str, Any]:
    return drafts.create_draft(ctx.tenant_id, list(ctx.rg_ids), ctx.oid, body.kind, body.payload.model_dump())


@router.get("/drafts", response_model=list[Draft])
def list_drafts(ctx: Viewer) -> list[dict[str, Any]]:
    return drafts.list_drafts(ctx.tenant_id)


@router.post("/drafts/{draft_id}/confirm", response_model=DraftConfirmed, dependencies=[Depends(require_csrf)])
def confirm_draft(draft_id: UUID, ctx: Scanner, boards: Annotated[Boards, Depends(_boards)]) -> DraftConfirmed:
    try:
        ref = drafts.confirm_draft(ctx.tenant_id, list(ctx.rg_ids), ctx.oid, draft_id, boards)
    except drafts.DraftNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Draft not found") from exc
    except drafts.DraftStateError as exc:
        raise HTTPException(status_code=409, detail="Draft was already handled") from exc
    except Exception as exc:
        log.error("draft_confirm_failed", error=type(exc).__name__)
        raise HTTPException(status_code=502, detail="Ticketing system error") from exc
    return DraftConfirmed(id=str(draft_id), status="confirmed", external_ref=ref)
