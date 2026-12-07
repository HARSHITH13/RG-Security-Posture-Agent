"""Ingest pipeline: fetch feed -> parse -> dedupe -> extract CVEs -> enrich -> products -> classify."""

from __future__ import annotations

from dataclasses import dataclass, field

from app.core.config import Settings, get_settings
from app.core.models import Advisory
from app.engines.ingest.classify_rules import classify, dictionary_products
from app.engines.ingest.enrich import Enricher
from app.engines.ingest.feed import FeedItem, extract_cves, parse_feed, url_hash
from app.engines.ingest.transport import Transport, make_transport
from app.observability.logging import get_logger

log = get_logger(__name__)
SOURCE = "thn"
ATTRIBUTION = "Source: The Hacker News"


@dataclass
class IngestOutcome:
    advisories: list[Advisory]
    items_total: int
    duplicates_in_feed: int
    not_modified: bool = False
    etag: str | None = None
    last_modified: str | None = None
    errors: list[str] = field(default_factory=list)


def build_advisory(item: FeedItem, enricher: Enricher) -> Advisory:
    adv = Advisory(source=SOURCE, url=item.link, url_hash=url_hash(item.link), title=item.title,
                   summary=item.summary, published_at=item.published_at, guid=item.guid)
    adv.cves = extract_cves(item.title, item.summary)
    for cve in adv.cves:
        facts = enricher.enrich(cve)
        adv.cve_facts[cve] = facts
        adv.products.extend(facts.products)
    known = {(p.purl or "", p.cpe_vendor or "", p.cpe_product or "") for p in adv.products}
    for prod in dictionary_products(f"{item.title} {item.summary}"):
        key = (prod.purl or "", prod.cpe_vendor or "", prod.cpe_product or "")
        if key not in known:
            adv.products.append(prod)
            known.add(key)
    return classify(adv)


def run_ingest(settings: Settings | None = None, transport: Transport | None = None,
               etag: str | None = None, last_modified: str | None = None) -> IngestOutcome:
    settings = settings or get_settings()
    transport = transport or make_transport(settings)
    resp = transport.get_text(settings.feed_url, "thn/feed.xml", etag, last_modified)
    if resp.not_modified:
        return IngestOutcome([], 0, 0, not_modified=True, etag=resp.etag, last_modified=resp.last_modified)
    if resp.text is None:
        raise RuntimeError("feed unavailable")
    items = parse_feed(resp.text)
    enricher = Enricher(transport)
    seen: set[str] = set()
    advisories: list[Advisory] = []
    errors: list[str] = []
    for item in items:
        key = url_hash(item.link)
        if key in seen:
            continue
        seen.add(key)
        try:
            advisories.append(build_advisory(item, enricher))
        except Exception as exc:  # one bad item must not fail the run
            errors.append(type(exc).__name__)
            log.warning("advisory_build_failed", url_hash=key, error=type(exc).__name__)
    log.info("ingest_parsed", items=len(items), unique=len(advisories), errors=len(errors))
    return IngestOutcome(advisories, len(items), len(items) - len(seen), etag=resp.etag,
                         last_modified=resp.last_modified, errors=errors)
