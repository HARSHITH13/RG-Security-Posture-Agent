"""FastAPI application: REST API (and later /auth, /mcp). Run: ``uvicorn app.main:app``."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.responses import JSONResponse
from sqlalchemy import text

from app.adapters.ado import Boards, make_boards
from app.adapters.llm.gateway import LlmGateway
from app.api import actions, assist, errors, read
from app.api.context import validate_auth_settings
from app.api.schemas import Health
from app.core.config import Settings, get_settings
from app.observability.logging import configure_logging, get_logger
from app.services.dispatch import Dispatcher, make_dispatcher

log = get_logger(__name__)


def create_app(settings: Settings | None = None, dispatcher: Dispatcher | None = None,
               llm: LlmGateway | None = None, boards: Boards | None = None) -> FastAPI:
    settings = settings or get_settings()
    validate_auth_settings(settings)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        yield
        app.state.dispatcher.shutdown()

    app = FastAPI(
        title="RG+ Security Posture Agent API",
        version="0.2.0",
        openapi_url="/api/openapi.json",
        docs_url=None,
        redoc_url=None,
        separate_input_output_schemas=False,
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.dispatcher = dispatcher or make_dispatcher(settings)
    app.state.llm = llm or LlmGateway(settings)
    app.state.boards = boards or make_boards(settings)
    errors.install(app, hsts=settings.environment != "dev")
    app.include_router(read.router)
    app.include_router(actions.router)
    app.include_router(assist.router)

    @app.get("/healthz", response_model=Health, tags=["health"])
    def healthz() -> Health:
        return Health(status="ok")

    @app.get("/readyz", response_model=Health, tags=["health"], responses={503: {"description": "Not ready"}})
    def readyz() -> Health | JSONResponse:
        from app.db.session import get_engine

        try:
            with get_engine().connect() as conn:
                conn.execute(text("SELECT 1"))
        except Exception as exc:
            log.warning("readiness_failed", error=type(exc).__name__)
            return JSONResponse({"status": "unavailable"}, status_code=503)
        return Health(status="ok")

    return app


def _default_app() -> FastAPI:
    settings = get_settings()
    configure_logging("INFO", json_output=settings.environment != "dev")
    return create_app(settings)


app = _default_app()
