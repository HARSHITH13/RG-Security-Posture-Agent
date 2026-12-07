"""Database engine and RLS-scoped transactions.

Every transaction drops privileges with ``SET LOCAL ROLE`` (allowlisted role names) and sets the tenant / RG
context consumed by the row-level-security policies. Missing context => no rows (deny by default).
"""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from functools import lru_cache
from typing import Literal
from uuid import UUID

from sqlalchemy import Connection, Engine, create_engine, text

from app.core.config import get_settings

Role = Literal["app", "ingest", "owner"]
_ROLE_SQL = {"app": "SET LOCAL ROLE rgsec_app", "ingest": "SET LOCAL ROLE rgsec_ingest"}


@lru_cache(maxsize=1)
def get_engine() -> Engine:
    return create_engine(get_settings().database_url(), pool_pre_ping=True, pool_size=5, max_overflow=5)


@contextmanager
def scoped(
    role: Role,
    tenant_id: UUID | None = None,
    rg_ids: Sequence[UUID] = (),
    all_rgs: bool = False,
    engine: Engine | None = None,
) -> Iterator[Connection]:
    """Open a transaction as ``role`` scoped to ``tenant_id`` and ``rg_ids``.

    ``all_rgs`` is only for trusted workers (scan/match) acting on behalf of a whole tenant; request handlers must
    always pass the caller's RG list.
    """
    eng = engine or get_engine()
    with eng.begin() as conn:
        if role != "owner":
            conn.execute(text(_ROLE_SQL[role]))
        conn.execute(text("SELECT set_config('app.tenant_id', :t, true)"), {"t": str(tenant_id) if tenant_id else ""})
        conn.execute(text("SELECT set_config('app.allowed_rgs', :r, true)"),
                     {"r": "{" + ",".join(str(UUID(str(r))) for r in rg_ids) + "}"})
        conn.execute(text("SELECT set_config('app.all_rgs', :a, true)"), {"a": "on" if all_rgs else "off"})
        yield conn
