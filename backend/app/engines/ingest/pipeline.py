"""Ingest pipeline: fetch sources -> parse -> dedupe -> extract CVEs -> enrich -> products -> classify.

Sources (``Settings.ingest_sources``): The Hacker News RSS (``thn``), the CISA KEV catalogue (``kev``) and reviewed
GitHub Security Advisories (``ghsa``). Each source is fetched independently; one failing source does not fail the run.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from app.core.config import INGEST_SOURCES, Settings, get_settings
from app.core.models import Advisory, CveFacts
from app.engines.ingest.classify_rules import classify, dictionary_products
from app.engines.ingest.enrich import Enricher
from app.engines.ingest.feed import FeedItem, extract_cves, parse_feed, url_hash
from app.engines.ingest.sources import GHSA_PAGE_SIZE, ghsa_headers, ghsa_request, kev_since, parse_ghsa, parse_kev
from app.engines.ingest.transport import Transport, make_transport
from app.observability.logging import get_logger

log = get_logger(__name__)
# Structured catalogue entries are dropped when every CVE they cover already has an advisory from another source.
# News reports (thn) are always kept: they carry their own editorial context.
DEDUPE_BY_CVE = frozenset({"kev", "ghsa"})


@dataclass
class IngestOutcome:
    advisories: list[Advisory]
    items_total: int
    duplicates_in_feed: int
    not_modified: bool = False
    etag: str | None = None
    last_modified: str | None = None
    errors: list[str] = field(default_factory=list)
    source_stats: dict[str, dict[str, Any]] = field(default_factory=dict)
    duplicates_cross_source: int = 0
    enrichment: dict[str, Any] = field(default_factory=dict)


def build_advisory(item: FeedItem, enricher: Enricher) -> Advisory:
    adv = Advisory(source=item.source, url=item.link, url_hash=url_hash(item.link), title=item.title,
                   summary=item.summary, published_at=item.published_at, guid=item.guid,
                   source_cvss=item.cvss, source_cwes=list(item.cwes))
    adv.cves = list(dict.fromkeys([*item.cves, *extract_cves(item.title, item.summary)]))
    adv.products.extend(item.products)
    native = {p.purl for p in item.products if p.purl}
    # GHSA already states CVSS, CWEs and package ranges; NVD adds nothing the matcher needs, so save the rate limit.
    need_nvd = not (item.source == "ghsa" and item.cvss is not None and item.products)
    for cve in adv.cves:
        facts = enricher.enrich(cve, nvd=need_nvd)
        adv.cve_facts[cve] = facts
        adv.products.extend(p for p in facts.products if not (p.purl and p.purl in native))
    known = {(p.purl or "", p.cpe_vendor or "", p.cpe_product or "") for p in adv.products}
    for prod in dictionary_products(f"{item.title} {item.summary}"):
        key = (prod.purl or "", prod.cpe_vendor or "", prod.cpe_product or "")
        if key not in known:
            adv.products.append(prod)
            known.add(key)
    return classify(adv)


def drop_cross_source_duplicates(advisories: Iterable[Advisory],
                                 owners: Mapping[str, Iterable[str]] | None = None) -> tuple[list[Advisory], int]:
    """Drop KEV/GHSA advisories whose CVEs are all already covered by a different advisory.

    ``advisories`` must be in source priority order. ``owners`` maps CVE id -> url_hashes of advisories that already
    exist (e.g. persisted by earlier runs). An advisory never counts as a duplicate of itself, so re-ingesting the
    same catalogue entry still refreshes it.
    """
    seen: dict[str, set[str]] = {cve: set(hashes) for cve, hashes in (owners or {}).items()}
    kept: list[Advisory] = []
    dropped = 0
    for adv in advisories:
        if adv.source in DEDUPE_BY_CVE and adv.cves and all(seen.get(c, set()) - {adv.url_hash} for c in adv.cves):
            dropped += 1
            continue
        kept.append(adv)
        for cve in adv.cves:
            seen.setdefault(cve, set()).add(adv.url_hash)
    return kept, dropped


def _fetch_source(name: str, settings: Settings, transport: Transport, enricher: Enricher,
                  etag: str | None, last_modified: str | None) -> tuple[list[FeedItem], dict[str, Any]]:
    if name == "thn":
        resp = transport.get_text(settings.feed_url, "thn/feed.xml", etag, last_modified)
        if resp.not_modified:
            return [], {"status": "not_modified", "items": 0, "etag": resp.etag, "last_modified": resp.last_modified}
        if resp.text is None:
            raise RuntimeError("feed unavailable")
        items = parse_feed(resp.text)
        return items, {"status": "ok", "items": len(items), "etag": resp.etag, "last_modified": resp.last_modified}
    if name == "kev":
        catalogue = enricher.kev_catalogue()
        if not catalogue.get("vulnerabilities"):
            raise RuntimeError("kev catalogue unavailable")
        since = kev_since(catalogue, settings.kev_lookback_days)
        items = parse_kev(catalogue, since)
        return items, {"status": "ok", "items": len(items), "since": since.isoformat()}
    if name == "ghsa":
        since = (datetime.now(UTC) - timedelta(days=settings.ghsa_lookback_days)).date()
        token = settings.github_token.get_secret_value() if settings.github_token else None
        records = transport.get_json(ghsa_request(since), "ghsa/advisories.json", ghsa_headers(token))
        if not isinstance(records, list):
            raise RuntimeError("ghsa unavailable")
        items = parse_ghsa(records)
        return items, {"status": "ok", "items": len(items), "fetched": len(records), "since": since.isoformat(),
                       "truncated": len(records) >= GHSA_PAGE_SIZE}
    raise ValueError(f"unknown source {name}")


def run_ingest(settings: Settings | None = None, transport: Transport | None = None,
               etag: str | None = None, last_modified: str | None = None,
               cve_cache: Mapping[str, CveFacts] | None = None) -> IngestOutcome:
    """Run all enabled sources. ``etag``/``last_modified`` are the THN feed validators from the last run;
    ``cve_cache`` holds recently enriched CVE facts that are reused instead of calling NVD again."""
    settings = settings or get_settings()
    transport = transport or make_transport(settings)
    nvd_key = settings.nvd_api_key.get_secret_value() if settings.nvd_api_key else None
    enricher = Enricher(transport, nvd_api_key=nvd_key, cache=cve_cache)
    enabled = [s for s in INGEST_SOURCES if s in settings.ingest_sources]
    items: list[FeedItem] = []
    stats: dict[str, dict[str, Any]] = {}
    out_etag: str | None = None
    out_lm: str | None = None
    for name in enabled:
        try:
            fetched, stat = _fetch_source(name, settings, transport, enricher, etag, last_modified)
        except Exception as exc:  # one unavailable source must not fail the others
            stats[name] = {"status": "failed", "error": type(exc).__name__}
            log.warning("ingest_source_failed", source=name, error=type(exc).__name__)
            continue
        if name == "thn":
            out_etag, out_lm = stat.pop("etag"), stat.pop("last_modified")
        stats[name] = stat
        items.extend(fetched)
    if all(s["status"] == "failed" for s in stats.values()):
        raise RuntimeError("all advisory sources failed")
    if not items and any(s["status"] == "not_modified" for s in stats.values()) \
            and not any(s["status"] == "failed" for s in stats.values()):
        return IngestOutcome([], 0, 0, not_modified=True, etag=out_etag, last_modified=out_lm, source_stats=stats)

    seen: set[str] = set()
    built: list[Advisory] = []
    errors: list[str] = []
    for item in items:
        key = url_hash(item.link)
        if key in seen:
            continue
        seen.add(key)
        try:
            built.append(build_advisory(item, enricher))
        except Exception as exc:  # one bad item must not fail the run
            errors.append(type(exc).__name__)
            log.warning("advisory_build_failed", source=item.source, url_hash=key, error=type(exc).__name__)
    advisories, cross_dupes = drop_cross_source_duplicates(built)
    for name, stat in stats.items():
        if stat["status"] == "ok":
            stat["advisories"] = sum(1 for a in advisories if a.source == name)
    log.info("ingest_parsed", items=len(items), unique=len(advisories), cross_source_duplicates=cross_dupes,
             errors=len(errors), sources={k: v["status"] for k, v in stats.items()}, enrichment=enricher.stats)
    return IngestOutcome(advisories, len(items), len(items) - len(seen), etag=out_etag, last_modified=out_lm,
                         errors=errors, source_stats=stats, duplicates_cross_source=cross_dupes,
                         enrichment=dict(enricher.stats))
