"""Transports for external intelligence sources: live HTTPS (TLS verified) or recorded fixtures."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit

import httpx

from app.core.config import Settings
from app.observability.logging import get_logger

log = get_logger(__name__)
NVD_HOST = "services.nvd.nist.gov"


@dataclass
class TextResponse:
    text: str | None
    etag: str | None = None
    last_modified: str | None = None
    not_modified: bool = False


class Transport(Protocol):
    def get_json(self, url: str, fixture: str, headers: dict[str, str] | None = None) -> Any | None: ...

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

    def get_json(self, url: str, fixture: str, headers: dict[str, str] | None = None) -> Any | None:
        path = self._path(fixture)
        return json.loads(path.read_text(encoding="utf-8")) if path else None

    def get_text(self, url: str, fixture: str, etag: str | None = None,
                 last_modified: str | None = None) -> TextResponse:
        path = self._path(fixture)
        return TextResponse(text=path.read_text(encoding="utf-8") if path else None)


class HttpTransport:
    RETRY_STATUS = {429, 500, 502, 503, 504}
    MAX_RETRY_AFTER_S = 60.0

    def __init__(self, settings: Settings, retries: int = 3,
                 min_interval_s: dict[str, float] | None = None) -> None:
        self.retries = retries
        # Per-host minimum spacing between requests (client-side rate limiting, e.g. NVD's 5 req / 30 s).
        self.min_interval_s = min_interval_s or {}
        self._last_request: dict[str, float] = {}
        self.client = httpx.Client(
            timeout=settings.http_timeout_s,
            headers={"User-Agent": settings.user_agent, "Accept-Encoding": "gzip"},
            follow_redirects=True,
            verify=True,
        )

    def _throttle(self, url: str) -> None:
        host = urlsplit(url).hostname or ""
        gap = self.min_interval_s.get(host)
        if not gap:
            return
        wait = self._last_request.get(host, 0.0) + gap - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        self._last_request[host] = time.monotonic()

    def _retry_after(self, resp: httpx.Response) -> float | None:
        raw = resp.headers.get("Retry-After", "")
        return min(float(raw), self.MAX_RETRY_AFTER_S) if raw.isdigit() else None

    def _get(self, url: str, headers: dict[str, str] | None = None) -> httpx.Response | None:
        delay = 1.0
        for attempt in range(1, self.retries + 1):
            self._throttle(url)
            wait = delay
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
                wait = max(delay, self._retry_after(resp) or 0.0)
            if attempt < self.retries:
                time.sleep(wait)
                delay *= 2
        raise RuntimeError(f"GET {url} failed after {self.retries} attempts")

    def get_json(self, url: str, fixture: str, headers: dict[str, str] | None = None) -> Any | None:
        resp = self._get(url, headers)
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
    if settings.ingest_fixture_mode:
        return FixtureTransport(settings.fixtures_dir)
    # NVD public limits: 5 requests / 30 s without an API key, 50 / 30 s with one (spacing includes a margin).
    nvd_gap = 0.7 if settings.nvd_api_key else 6.5
    return HttpTransport(settings, min_interval_s={NVD_HOST: nvd_gap})
