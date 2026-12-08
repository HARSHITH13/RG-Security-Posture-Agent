"""RSS feed parsing, canonical URL dedupe keys and CVE extraction."""

from __future__ import annotations

import hashlib
import html
import re
from dataclasses import dataclass, field
from datetime import datetime
from email.utils import parsedate_to_datetime
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from defusedxml import ElementTree

from app.core.models import AffectedProduct

SUMMARY_MAX = 600
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
_TAG_RE = re.compile(r"<[^>]+>")
_TRACKING = re.compile(r"^(utm_[a-z]+|fbclid|gclid|mc_cid|mc_eid|ref)$", re.I)


@dataclass
class FeedItem:
    """One advisory candidate from any source. Structured sources pre-fill CVEs, products, CVSS and CWEs."""

    title: str
    link: str
    summary: str
    published_at: datetime | None
    guid: str | None
    source: str = "thn"
    cves: list[str] = field(default_factory=list)
    products: list[AffectedProduct] = field(default_factory=list)
    cvss: float | None = None
    cwes: list[str] = field(default_factory=list)


def strip_html(value: str) -> str:
    text = _TAG_RE.sub(" ", value or "")
    text = html.unescape(text)
    return " ".join(text.split())


def truncate(text: str, limit: int = SUMMARY_MAX) -> str:
    if len(text) <= limit:
        return text
    cut = text[: limit - 1].rsplit(" ", 1)[0]
    return cut + "…"


def canonical_url(url: str) -> str:
    parts = urlsplit(url.strip())
    query = urlencode([(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if not _TRACKING.match(k)])
    path = parts.path or "/"
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), path, query, ""))


def url_hash(url: str) -> str:
    return hashlib.sha256(canonical_url(url).encode("utf-8")).hexdigest()


def extract_cves(*texts: str) -> list[str]:
    seen: dict[str, None] = {}
    for text in texts:
        for m in CVE_RE.finditer(text or ""):
            seen.setdefault(m.group(0).upper(), None)
    return list(seen)


def _text(el, tag: str) -> str:  # type: ignore[no-untyped-def]
    child = el.find(tag)
    return (child.text or "").strip() if child is not None and child.text else ""


def parse_feed(xml_text: str) -> list[FeedItem]:
    """Parse RSS 2.0 (and minimal Atom) safely; external entities/DTDs are rejected by defusedxml."""
    root = ElementTree.fromstring(xml_text)
    items: list[FeedItem] = []
    for item in root.iter("item"):
        link = _text(item, "link")
        if not link.lower().startswith(("https://", "http://")):
            continue
        published = None
        raw_date = _text(item, "pubDate")
        if raw_date:
            try:
                published = parsedate_to_datetime(raw_date)
            except (TypeError, ValueError):
                published = None
        items.append(FeedItem(
            title=strip_html(_text(item, "title"))[:300],
            link=link,
            summary=truncate(strip_html(_text(item, "description"))),
            published_at=published,
            guid=_text(item, "guid")[:300] or None,
        ))
    atom = "{http://www.w3.org/2005/Atom}"
    for entry in root.iter(f"{atom}entry"):
        link_el = entry.find(f"{atom}link")
        link = link_el.get("href", "") if link_el is not None else ""
        if not link.lower().startswith(("https://", "http://")):
            continue
        updated = _text(entry, f"{atom}updated")
        items.append(FeedItem(
            title=strip_html(_text(entry, f"{atom}title"))[:300],
            link=link,
            summary=truncate(strip_html(_text(entry, f"{atom}summary"))),
            published_at=datetime.fromisoformat(updated.replace("Z", "+00:00")) if updated else None,
            guid=_text(entry, f"{atom}id")[:300] or None,
        ))
    return items
