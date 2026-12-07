"""Request context: who is calling and which tenant / resource groups they may see.

Phase 2 ships only the documented dev stub (``RGSEC_AUTH_MODE=dev``, refused outside ``RGSEC_ENVIRONMENT=dev``).
Phase 3 replaces it with the Entra BFF session / bearer validation. Without an auth backend every call is denied.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass
from typing import Annotated
from uuid import UUID

from fastapi import Depends, HTTPException, Request

from app.core.config import Settings
from app.observability.logging import get_logger

log = get_logger(__name__)

ROLE_RANK = {"Viewer": 1, "Scanner": 2, "Admin": 3}
MAX_RG_FILTER = 200


@dataclass(frozen=True)
class RequestContext:
    tenant_id: UUID
    rg_ids: tuple[UUID, ...]
    roles: frozenset[str]
    oid: str
    name: str
    upn: str
    actor_type: str = "user"

    def has_role(self, role: str) -> bool:
        needed = ROLE_RANK[role]
        return any(ROLE_RANK.get(r, 0) >= needed for r in self.roles)


def validate_auth_settings(settings: Settings) -> None:
    if settings.auth_mode == "dev" and settings.environment != "dev":
        raise RuntimeError("RGSEC_AUTH_MODE=dev is only allowed with RGSEC_ENVIRONMENT=dev")
    if settings.auth_mode == "dev" and set(settings.dev_roles) - set(ROLE_RANK):
        raise RuntimeError("RGSEC_DEV_ROLES contains unknown roles")


def build_dev_context(settings: Settings) -> RequestContext:
    from app.db import repo
    from app.db.session import scoped

    validate_auth_settings(settings)
    with scoped("owner") as conn:
        tenant_id, rg_ids = repo.bootstrap_tenant(conn, settings.dev_tenant, settings.dev_subscription, settings.dev_rgs)
    log.warning("dev_auth_stub_active", tenant=settings.dev_tenant, roles=settings.dev_roles)
    return RequestContext(tenant_id=tenant_id, rg_ids=tuple(rg_ids), roles=frozenset(settings.dev_roles),
                          oid="dev:local", name=settings.dev_user_name, upn=settings.dev_user_upn)


_dev_lock = threading.Lock()


def get_context(request: Request) -> RequestContext:
    state = request.app.state
    settings: Settings = state.settings
    if settings.auth_mode != "dev":
        raise HTTPException(status_code=401, detail="Authentication required")
    ctx: RequestContext | None = getattr(state, "dev_context", None)
    if ctx is None:
        with _dev_lock:
            ctx = getattr(state, "dev_context", None)
            if ctx is None:
                try:
                    ctx = build_dev_context(settings)
                except Exception as exc:
                    log.error("dev_context_unavailable", error=type(exc).__name__)
                    raise HTTPException(status_code=503, detail="Service temporarily unavailable") from exc
                state.dev_context = ctx
    return ctx


def require(role: str) -> Callable[[RequestContext], RequestContext]:
    if role not in ROLE_RANK:
        raise ValueError(f"unknown role {role}")

    def dependency(ctx: Annotated[RequestContext, Depends(get_context)]) -> RequestContext:
        if not ctx.has_role(role):
            raise HTTPException(status_code=403, detail="Insufficient role")
        return ctx

    return dependency


def scope_rgs(ctx: RequestContext, rgs: str | None) -> list[UUID]:
    """Narrow the caller's RG set to the optional ``?rgs=`` filter. Ids outside the caller's scope are dropped."""
    if not rgs:
        return list(ctx.rg_ids)
    parts = [p.strip() for p in rgs.split(",") if p.strip()]
    if len(parts) > MAX_RG_FILTER:
        raise HTTPException(status_code=422, detail="Too many resource groups")
    try:
        requested = {UUID(p) for p in parts}
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="Invalid resource group id") from exc
    return [r for r in ctx.rg_ids if r in requested]
