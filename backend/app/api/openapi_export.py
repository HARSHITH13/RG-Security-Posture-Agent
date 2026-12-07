"""Deterministic openapi.json rendering (committed contract; a test fails when it drifts from the code)."""

from __future__ import annotations

import json

from app.core.config import Settings
from app.services.dispatch import InlineDispatcher


def render_openapi() -> str:
    from app.main import create_app

    spec = create_app(Settings(environment="prod", auth_mode="none"), dispatcher=InlineDispatcher()).openapi()
    return json.dumps(spec, indent=2, sort_keys=True) + "\n"
