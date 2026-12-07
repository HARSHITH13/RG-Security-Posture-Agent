"""Transports for external intelligence sources: live HTTPS (TLS verified) or recorded fixtures."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

import httpx

from app.core.config import Settings
from app.observability.logging import get_logger

log = get_logger(__name__)


@dataclass
class TextResponse:
    text: str | None
    etag: str | None = None
    last_modified: str | None = None
    not_modified: bool = False


class Transport(Protocol):
    def get_json(self, url: str, fixture: str) -> Any | None: ...

    def get_text(self, url: str, fixture: str, etag: str | None = None,
                 last_modified: str | None = None) -> TextResponse: ...


class FixtureTransport:
    """Reads recorded responses from ``fixtures_dir``; a missing fixture behaves like HTTP 404."""

    def __init__(self, fixtures_dir: Path) -> None:
        self.base = fixtures_dir.resolve()

    def _path(self, fixture: str) -> Path | None:
        path = (self.base / fixture).resolve()
        if not path.is_relative_to(self.base):
            raise ValueError("fixture path escapes fixtures directory")
        return path if path.is_file() else None

    def get_json(self, url: str, fixture: str) -> Any | None:
        path = self._path(fixture)
        return json.loads(path.read_text(encoding="utf-8")) if path else None

    def get_text(self, url: str, fixture: str, etag: str | None = None,
                 last_modified: str | None = None) -> TextResponse:
        path = self._path(fixture)
        return TextResponse(text=path.read_text(encoding="utf-8") if path else None)


class HttpTransport:
    RETRY_STATUS = {429, 500, 502, 503, 504}

    def __init__(self, settings: Settings, retries: int = 3) -> None:
        self.retries = retries
        self.client = httpx.Client(
            timeout=settings.http_timeout_s,
            headers={"User-Agent": settings.user_agent, "Accept-Encoding": "gzip"},
            follow_redirects=True,
            verify=True,
        )

    def _get(self, url: str, headers: dict[str, str] | None = None) -> httpx.Response | None:
        delay = 1.0
        for attempt in range(1, self.retries + 1):
            try:
                resp = self.client.get(url, headers=headers)
            except httpx.TransportError as exc:
                log.warning("http_transport_error", url=url, attempt=attempt, error=type(exc).__name__)
            else:
                if resp.status_code == 404:
                    return None
                if resp.status_code not in self.RETRY_STATUS:
                    if resp.status_code >= 400:
                        resp.raise_for_status()
                    return resp
                log.warning("http_retryable_status", url=url, status=resp.status_code, attempt=attempt)
            if attempt < self.retries:
                time.sleep(delay)
                delay *= 2
        raise RuntimeError(f"GET {url} failed after {self.retries} attempts")

    def get_json(self, url: str, fixture: str) -> Any | None:
        resp = self._get(url)
        return resp.json() if resp is not None else None

    def get_text(self, url: str, fixture: str, etag: str | None = None,
                 last_modified: str | None = None) -> TextResponse:
        headers = {}
        if etag:
            headers["If-None-Match"] = etag
        if last_modified:
            headers["If-Modified-Since"] = last_modified
        resp = self._get(url, headers)
        if resp is None:
            return TextResponse(text=None)
        if resp.status_code == 304:
            return TextResponse(text=None, etag=etag, last_modified=last_modified, not_modified=True)
        return TextResponse(text=resp.text, etag=resp.headers.get("ETag"),
                            last_modified=resp.headers.get("Last-Modified"))

    def close(self) -> None:
        self.client.close()


def make_transport(settings: Settings) -> Transport:
    return FixtureTransport(settings.fixtures_dir) if settings.ingest_fixture_mode else HttpTransport(settings)
