"""Structured advisory sources: CISA KEV catalogue and GitHub Advisory Database (GHSA, reviewed advisories).

Both are parsed into ``FeedItem`` with CVEs / products / CVSS / CWEs pre-filled. All text is treated as untrusted:
HTML is stripped, lengths are capped, identifiers are allowlisted and links are built from validated ids rather than
taken from the payload.
"""

from __future__ import annotations

import re
from datetime import UTC, date, datetime, time, timedelta
from typing import Any

from app.core.models import AffectedProduct
from app.engines.ingest.feed import CVE_RE, FeedItem, strip_html, truncate
from app.engines.inventory.purl import versionless_purl

KEV_LINK = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext={cve}"
GHSA_API = "https://api.github.com/advisories"
GHSA_LINK = "https://github.com/advisories/{id}"
GHSA_PAGE_SIZE = 100

_CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,7}$")
_CWE_ID = re.compile(r"^CWE-\d{1,5}$")
_GHSA_ID = re.compile(r"^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$")
_RANGE_TOKEN = re.compile(r"^(>=|<=|>|<|=)\s*([^\s,<>=]+)$")
_RANGE_KEY = {">=": "introduced", ">": "after", "<": "fixed", "<=": "last_affected", "=": "exact"}
_GHSA_ECOSYSTEMS = {"npm": "npm", "pip": "pypi", "maven": "maven", "nuget": "nuget", "go": "golang"}


def _text(value: Any, limit: int) -> str:
    return strip_html(value)[:limit] if isinstance(value, str) else ""


def _cwes(values: Any) -> list[str]:
    out: list[str] = []
    for v in values if isinstance(values, list) else []:
        raw = v.get("cwe_id") if isinstance(v, dict) else v
        if isinstance(raw, str) and _CWE_ID.match(raw.strip().upper()) and raw.strip().upper() not in out:
            out.append(raw.strip().upper())
    return out


def _iso_datetime(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


# --------------------------------------------------------------------------------------------------------- CISA KEV
def kev_since(catalogue: dict[str, Any], lookback_days: int, today: date | None = None) -> date:
    """Window start, anchored on the catalogue release date so recorded fixtures stay deterministic."""
    released = _iso_datetime(catalogue.get("dateReleased"))
    anchor = released.date() if released else (today or datetime.now(UTC).date())
    return anchor - timedelta(days=lookback_days)


def parse_kev(catalogue: dict[str, Any], since: date) -> list[FeedItem]:
    """KEV entries added on/after ``since``. Every entry is, by definition, exploited in the wild."""
    items: list[FeedItem] = []
    for v in catalogue.get("vulnerabilities", []) if isinstance(catalogue, dict) else []:
        if not isinstance(v, dict):
            continue
        cve = str(v.get("cveID", "")).strip().upper()
        if not _CVE_ID.match(cve):
            continue
        try:
            added = date.fromisoformat(str(v.get("dateAdded", "")))
        except ValueError:
            continue
        if added < since:
            continue
        name = _text(v.get("vulnerabilityName"), 200)
        vendor, product = _text(v.get("vendorProject"), 80), _text(v.get("product"), 80)
        title = f"{name or f'{vendor} {product} vulnerability'.strip()} ({cve})"
        parts = ["Listed in the CISA Known Exploited Vulnerabilities catalog (actively exploited)."]
        if desc := _text(v.get("shortDescription"), 600):
            parts.append(desc)
        if action := _text(v.get("requiredAction"), 300):
            parts.append(f"Required action: {action}")
        if due := _text(v.get("dueDate"), 10):
            parts.append(f"CISA due date: {due}.")
        if str(v.get("knownRansomwareCampaignUse", "")).lower() == "known":
            parts.append("Known to be used in ransomware campaigns.")
        items.append(FeedItem(
            title=title[:300], link=KEV_LINK.format(cve=cve), summary=truncate(" ".join(parts)),
            published_at=datetime.combine(added, time.min, tzinfo=UTC), guid=f"kev:{cve}", source="kev",
            cves=[cve], cwes=_cwes(v.get("cwes")),
        ))
    return items


# ------------------------------------------------------------------------------------------------------------- GHSA
def ghsa_request(since: date) -> str:
    """Reviewed (non-malware) advisories published on/after ``since``, newest first, one page."""
    return (f"{GHSA_API}?type=reviewed&sort=published&direction=desc&per_page={GHSA_PAGE_SIZE}"
            f"&published=%3E%3D{since.isoformat()}")


def ghsa_headers(token: str | None) -> dict[str, str]:
    headers = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def parse_ghsa_range(expr: Any) -> dict[str, str] | None:
    """``">= 2.13.0, < 2.15.0"`` -> ``{"introduced": "2.13.0", "fixed": "2.15.0"}``; ``None`` if unparsable."""
    if not isinstance(expr, str) or not expr.strip():
        return None
    rng: dict[str, str] = {}
    for token in expr.split(","):
        m = _RANGE_TOKEN.match(token.strip())
        if not m:
            return None
        rng[_RANGE_KEY[m.group(1)]] = m.group(2)
    return rng


def _ghsa_products(record: dict[str, Any], ghsa_id: str) -> list[AffectedProduct]:
    grouped: dict[str, AffectedProduct] = {}
    for vuln in record.get("vulnerabilities") or []:
        if not isinstance(vuln, dict):
            continue
        pkg = vuln.get("package") or {}
        eco = _GHSA_ECOSYSTEMS.get(str(pkg.get("ecosystem", "")).lower())
        name = pkg.get("name")
        if not eco or not isinstance(name, str) or not name.strip():
            continue
        name = name.strip()[:200]
        prod = grouped.setdefault(f"{eco}/{name}", AffectedProduct(
            vendor=None, product=name, ecosystem=eco, purl=versionless_purl(eco, name), source="ghsa",
            advisory_ref=ghsa_id))
        rng = parse_ghsa_range(vuln.get("vulnerable_version_range"))
        if rng:
            prod.ranges.append(rng)  # type: ignore[arg-type]
    for prod in grouped.values():
        fixed = {r["fixed"] for r in prod.ranges if r.get("fixed")}
        prod.fixed_version = fixed.pop() if len(fixed) == 1 else None
    return list(grouped.values())


def _ghsa_cvss(record: dict[str, Any]) -> float | None:
    severities = record.get("cvss_severities") or {}
    for candidate in (severities.get("cvss_v4"), severities.get("cvss_v3"), record.get("cvss")):
        score = candidate.get("score") if isinstance(candidate, dict) else None
        if isinstance(score, int | float) and 0 < score <= 10:
            return float(score)
    return None


def parse_ghsa(records: Any) -> list[FeedItem]:
    """Reviewed GHSA advisories that affect at least one ecosystem the inventory understands."""
    items: list[FeedItem] = []
    for rec in records if isinstance(records, list) else []:
        if not isinstance(rec, dict) or rec.get("withdrawn_at"):
            continue
        ghsa_id = str(rec.get("ghsa_id", "")).strip().lower().replace("ghsa-", "GHSA-", 1)
        if not _GHSA_ID.match(ghsa_id):
            continue
        products = _ghsa_products(rec, ghsa_id)
        if not products:
            continue
        cves: list[str] = []
        ids = [rec.get("cve_id"), *[i.get("value") for i in rec.get("identifiers") or [] if isinstance(i, dict)]]
        for raw in ids:
            if isinstance(raw, str) and CVE_RE.fullmatch(raw.strip()) and raw.strip().upper() not in cves:
                cves.append(raw.strip().upper())
        title = _text(rec.get("summary"), 300) or f"GitHub advisory {ghsa_id}"
        items.append(FeedItem(
            title=title, link=GHSA_LINK.format(id=ghsa_id), summary=truncate(_text(rec.get("description"), 4000)),
            published_at=_iso_datetime(rec.get("published_at")), guid=ghsa_id, source="ghsa", cves=cves,
            products=products, cvss=_ghsa_cvss(rec), cwes=_cwes(rec.get("cwes")),
        ))
    return items
