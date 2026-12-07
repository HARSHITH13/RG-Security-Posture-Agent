"""Azure Boards adapter for confirmed remediation drafts. Only called after an explicit human confirmation."""

from __future__ import annotations

import html
import uuid
from typing import Protocol
from urllib.parse import quote

import httpx

from app.core.config import Settings


class Boards(Protocol):
    def create_work_item(self, title: str, description: str, severity: str | None) -> str: ...


class StubBoards:
    """Used when Azure Boards is not configured: records the confirmation without any external call."""

    def create_work_item(self, title: str, description: str, severity: str | None) -> str:
        return f"stub-ado:{uuid.uuid4().hex[:8]}"


class AdoBoards:
    def __init__(self, settings: Settings, client: httpx.Client | None = None) -> None:
        if not (settings.ado_org and settings.ado_project and settings.ado_pat):
            raise ValueError("Azure Boards is not configured")
        self.settings = settings
        self._client = client

    def create_work_item(self, title: str, description: str, severity: str | None) -> str:
        s = self.settings
        assert s.ado_org and s.ado_project and s.ado_pat
        url = (f"https://dev.azure.com/{s.ado_org}/{quote(s.ado_project, safe='')}/_apis/wit/workitems/"
               f"${quote(s.ado_work_item_type, safe='')}?api-version=7.1")
        body_html = html.escape(description).replace("\n", "<br>")
        ops = [{"op": "add", "path": "/fields/System.Title", "value": title[:250]},
               {"op": "add", "path": "/fields/System.Description", "value": body_html},
               {"op": "add", "path": "/fields/System.Tags", "value": f"rgsec; severity-{severity or 'unknown'}"}]
        client = self._client or httpx.Client(timeout=30, verify=True)
        try:
            resp = client.post(url, json=ops, auth=("", s.ado_pat.get_secret_value()),
                               headers={"Content-Type": "application/json-patch+json"})
        finally:
            if self._client is None:
                client.close()
        resp.raise_for_status()
        data = resp.json()
        href = (data.get("_links") or {}).get("html", {}).get("href")
        return str(href or f"ado:{data.get('id')}")


def make_boards(settings: Settings) -> Boards:
    if settings.ado_org and settings.ado_project and settings.ado_pat:
        return AdoBoards(settings)
    return StubBoards()
