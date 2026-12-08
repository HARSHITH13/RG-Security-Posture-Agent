"""CVE enrichment from NVD 2.0, OSV (+GHSA via aliases) and CISA KEV."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import replace
from typing import Any

from app.core.models import AffectedProduct, CveFacts
from app.engines.ingest.transport import Transport
from app.engines.inventory.purl import versionless_purl
from app.observability.logging import get_logger

log = get_logger(__name__)

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve}"
OSV_URL = "https://api.osv.dev/v1/vulns/{id}"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_SAFE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,64}$")
_OSV_FOLLOW = ("GHSA-", "PYSEC-", "GO-", "RUSTSEC-")
_ECOSYSTEM_MAP = {"npm": "npm", "pypi": "pypi", "maven": "maven", "nuget": "nuget", "go": "golang"}


class Enricher:
    # Consecutive NVD failures (retries exhausted, e.g. rate limited) after which NVD is skipped for the rest of the run.
    NVD_BREAKER = 3

    def __init__(self, transport: Transport, nvd_api_key: str | None = None,
                 cache: Mapping[str, CveFacts] | None = None) -> None:
        self.transport = transport
        self._kev_catalogue: dict[str, Any] | None = None
        self._kev: dict[str, str] | None = None
        self._cache: dict[str, CveFacts] = {}
        self._stored = dict(cache or {})
        self._nvd_headers = {"apiKey": nvd_api_key} if nvd_api_key else None
        self._nvd_failures = 0
        self.stats = {"cves": 0, "cache_hits": 0, "nvd_calls": 0, "nvd_failed": 0, "nvd_skipped": 0,
                      "nvd_disabled": False}

    def kev_catalogue(self) -> dict[str, Any]:
        """Raw CISA KEV catalogue, fetched once per run (shared by enrichment and the KEV advisory source)."""
        if self._kev_catalogue is None:
            data = self.transport.get_json(KEV_URL, "kev/known_exploited_vulnerabilities.json")
            self._kev_catalogue = data if isinstance(data, dict) else {}
        return self._kev_catalogue

    def kev(self) -> dict[str, str]:
        if self._kev is None:
            data = self.kev_catalogue()
            self._kev = {v["cveID"].upper(): v.get("dateAdded", "") for v in data.get("vulnerabilities", [])
                         if isinstance(v, dict) and isinstance(v.get("cveID"), str)}
        return self._kev

    def enrich(self, cve: str, nvd: bool = True) -> CveFacts:
        """Facts for ``cve``. ``nvd=False`` skips NVD when the source already supplied CVSS/CWEs/products."""
        cve = cve.upper()
        if cve in self._cache:
            return self._cache[cve]
        if not _SAFE_ID.match(cve):
            raise ValueError("invalid CVE id")
        self.stats["cves"] += 1
        stored = self._stored.get(cve)
        if stored is not None:  # fresh NVD/OSV facts from an earlier run; KEV is re-applied from today's catalogue
            self.stats["cache_hits"] += 1
            facts = replace(stored, sources=[s for s in stored.sources if s != "kev"], kev=False, kev_added=None)
        else:
            facts = CveFacts(id=cve)
            if nvd and not self.stats["nvd_disabled"]:
                self._nvd_guarded(facts)
            else:
                self.stats["nvd_skipped"] += 1
            try:
                self._osv(facts)
            except Exception as exc:
                log.warning("osv_enrich_failed", cve=cve, error=type(exc).__name__)
        kev = self.kev()
        if cve in kev:
            facts.kev, facts.kev_added = True, kev[cve] or None
            facts.sources.append("kev")
        self._cache[cve] = facts
        return facts

    def _nvd_guarded(self, facts: CveFacts) -> None:
        self.stats["nvd_calls"] += 1
        try:
            self._nvd(facts)
        except Exception as exc:  # enrichment is best-effort per source
            self.stats["nvd_failed"] += 1
            self._nvd_failures += 1
            log.warning("nvd_enrich_failed", cve=facts.id, error=type(exc).__name__)
            if self._nvd_failures >= self.NVD_BREAKER:
                self.stats["nvd_disabled"] = True
                log.warning("nvd_disabled_for_run", consecutive_failures=self._nvd_failures,
                            hint="set RGSEC_NVD_API_KEY to raise the NVD rate limit")
        else:
            self._nvd_failures = 0

    def _nvd(self, facts: CveFacts) -> None:
        data = self.transport.get_json(NVD_URL.format(cve=facts.id), f"nvd/{facts.id}.json", self._nvd_headers)
        vulns = (data or {}).get("vulnerabilities") or []
        if not vulns:
            return
        cve = vulns[0].get("cve", {})
        facts.sources.append("nvd")
        metrics = cve.get("metrics", {})
        for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if metrics.get(key):
                facts.cvss = float(metrics[key][0]["cvssData"]["baseScore"])
                break
        for weakness in cve.get("weaknesses", []):
            for desc in weakness.get("description", []):
                value = desc.get("value", "")
                if value.startswith("CWE-") and value not in facts.cwes:
                    facts.cwes.append(value)
        facts.products.extend(parse_nvd_cpes(cve.get("configurations", [])))

    def _osv(self, facts: CveFacts) -> None:
        record = self.transport.get_json(OSV_URL.format(id=facts.id), f"osv/{facts.id}.json")
        if not record:
            return
        records = [record]
        for alias in [*record.get("aliases", []), *record.get("related", [])]:
            if alias.startswith(_OSV_FOLLOW) and _SAFE_ID.match(alias):
                extra = self.transport.get_json(OSV_URL.format(id=alias), f"osv/{alias}.json")
                if extra:
                    records.append(extra)
        facts.sources.append("osv")
        for rec in records:
            facts.products.extend(parse_osv_affected(rec))


def parse_nvd_cpes(configurations: list[dict[str, Any]]) -> list[AffectedProduct]:
    grouped: dict[tuple[str, str], AffectedProduct] = {}
    for config in configurations:
        for node in config.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if not m.get("vulnerable"):
                    continue
                parts = m.get("criteria", "").split(":")
                if len(parts) < 6 or parts[2] != "a":
                    continue
                vendor, product, version = parts[3], parts[4], parts[5]
                prod = grouped.setdefault((vendor, product), AffectedProduct(
                    vendor=vendor, product=product, cpe_vendor=vendor, cpe_product=product, source="nvd"))
                rng: dict[str, str | None] = {
                    "introduced": m.get("versionStartIncluding"),
                    "after": m.get("versionStartExcluding"),
                    "fixed": m.get("versionEndExcluding"),
                    "last_affected": m.get("versionEndIncluding"),
                }
                if version not in ("*", "-", "") and not any(rng.values()):
                    rng = {"exact": version}
                prod.ranges.append({k: v for k, v in rng.items() if v})
    return list(grouped.values())


def parse_osv_affected(record: dict[str, Any]) -> list[AffectedProduct]:
    out: list[AffectedProduct] = []
    for aff in record.get("affected", []):
        pkg = aff.get("package") or {}
        eco = _ECOSYSTEM_MAP.get(str(pkg.get("ecosystem", "")).split(":")[0].lower())
        name = pkg.get("name")
        if not eco or not name:
            continue
        prod = AffectedProduct(vendor=None, product=name, ecosystem=eco, purl=versionless_purl(eco, name),
                               source="osv", advisory_ref=record.get("id"))
        for rng in aff.get("ranges", []):
            if rng.get("type") not in ("ECOSYSTEM", "SEMVER"):
                continue
            current: dict[str, str | None] = {}
            for event in rng.get("events", []):
                if "introduced" in event:
                    if current:
                        prod.ranges.append(current)
                    current = {"introduced": event["introduced"]}
                elif "fixed" in event:
                    current["fixed"] = event["fixed"]
                    prod.ranges.append(current)
                    current = {}
                elif "last_affected" in event:
                    current["last_affected"] = event["last_affected"]
                    prod.ranges.append(current)
                    current = {}
            if current:
                prod.ranges.append(current)
        for version in aff.get("versions", []) if not prod.ranges else []:
            prod.ranges.append({"exact": version})
        fixed = [r["fixed"] for r in prod.ranges if r.get("fixed")]
        prod.fixed_version = fixed[0] if len(fixed) == 1 else None
        out.append(prod)
    return out
