"""Rule-based classification (OWASP, zero-day, severity) and dictionary product extraction."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

from app.core.models import Advisory, AffectedProduct, Confidence, Severity
from app.engines.scanner.rules import load_yaml_rules_file

ZERO_DAY_KEYWORDS = ("zero-day", "zero day", "0-day", "0day", "actively exploited", "exploited in the wild",
                     "under active attack", "active exploitation", "actively exploiting", "being exploited")
_FIXED_HINT = re.compile(
    r"(?:before|prior to|fixed in|patched in|upgrade to|versions? below)\s+(?:version\s+)?v?(\d+(?:\.\d+)+)"
    r"|(?:version\s+)?v?(\d+(?:\.\d+)+)\s+(?:fixes|addresses|patches|resolves)", re.I)


@dataclass(frozen=True)
class AliasEntry:
    names: tuple[str, ...]
    vendor: str
    product: str
    purl: str | None
    cpe: tuple[str, str] | None
    fuzzy: bool
    patterns: tuple[re.Pattern[str], ...]


@lru_cache(maxsize=1)
def load_aliases() -> tuple[AliasEntry, ...]:
    data: Any = load_yaml_rules_file("aliases.yaml")
    out = []
    for raw in data.get("aliases", []):
        names = tuple(str(n).lower() for n in raw["names"])
        cpe = tuple(raw["cpe"]) if raw.get("cpe") else None
        out.append(AliasEntry(
            names=names, vendor=raw["vendor"], product=raw["product"], purl=raw.get("purl"),
            cpe=(cpe[0], cpe[1]) if cpe else None, fuzzy=bool(raw.get("fuzzy", False)),
            patterns=tuple(re.compile(rf"(?<![\w-]){re.escape(n)}(?![\w-])", re.I) for n in names),
        ))
    return tuple(out)


@lru_cache(maxsize=1)
def _owasp_tables() -> tuple[dict[str, str], list[tuple[str, str]]]:
    data: Any = load_yaml_rules_file("owasp-cwe-map.yaml")
    return dict(data["cwe_to_owasp"]), [(k["kw"], k["owasp"]) for k in data["keywords"]]


def dictionary_products(text: str) -> list[AffectedProduct]:
    found: list[AffectedProduct] = []
    for entry in load_aliases():
        if any(p.search(text) for p in entry.patterns):
            found.append(AffectedProduct(
                vendor=entry.vendor, product=entry.product, purl=entry.purl,
                ecosystem=entry.purl.split(":")[1].split("/")[0] if entry.purl else None,
                cpe_vendor=entry.cpe[0] if entry.cpe else None, cpe_product=entry.cpe[1] if entry.cpe else None,
                source="alias", alias_fuzzy=entry.fuzzy))
    if len(found) == 1:
        m = _FIXED_HINT.search(text)
        if m:
            found[0].fixed_version = m.group(1) or m.group(2)
    return found


def classify(adv: Advisory) -> Advisory:
    text = f"{adv.title} {adv.summary}"
    lower = text.lower()
    evidence: dict[str, Any] = {}

    # OWASP: majority vote over mapped CWEs, else keyword table.
    cwe_map, keywords = _owasp_tables()
    votes: Counter[str] = Counter()
    first_seen: dict[str, int] = {}
    for facts in adv.cve_facts.values():
        for cwe in facts.cwes:
            owasp = cwe_map.get(cwe)
            if owasp:
                votes[owasp] += 1
                first_seen.setdefault(owasp, len(first_seen))
    if not votes:  # e.g. GHSA without a CVE, or NVD unavailable: use the CWEs stated by the source itself
        for cwe in adv.source_cwes:
            owasp = cwe_map.get(cwe)
            if owasp:
                votes[owasp] += 1
                first_seen.setdefault(owasp, len(first_seen))
    if votes:
        adv.owasp_id = max(votes, key=lambda k: (votes[k], -first_seen[k]))
        evidence["owasp"] = {"by": "cwe", "votes": dict(votes)}
    else:
        for kw, owasp in keywords:
            if kw in lower:
                adv.owasp_id = owasp
                evidence["owasp"] = {"by": "keyword", "keyword": kw}
                break

    # Zero-day / actively exploited.
    kev_hits = [c for c, f in adv.cve_facts.items() if f.kev]
    kw_hits = [k for k in ZERO_DAY_KEYWORDS if k in lower]
    adv.actively_exploited = bool(kev_hits) or any(k != "zero-day" and k != "zero day" for k in kw_hits)
    adv.is_zero_day = bool(kev_hits or kw_hits)
    evidence["zero_day"] = {"kev": kev_hits, "keywords": kw_hits}

    # Severity: max CVSS; KEV forces at least high; estimated when no CVSS.
    scores = [f.cvss for f in adv.cve_facts.values() if f.cvss is not None]
    if not scores and adv.source_cvss is not None:
        scores = [adv.source_cvss]
    if scores:
        adv.cvss = max(scores)
        adv.severity = Severity.from_cvss(adv.cvss)
        adv.severity_estimated = False
    elif adv.products:
        adv.severity = Severity.HIGH if adv.is_zero_day else Severity.MEDIUM
        adv.severity_estimated = True
    if kev_hits and adv.severity is not None and adv.severity.rank < Severity.HIGH.rank:
        adv.severity = Severity.HIGH
    elif kev_hits and adv.severity is None:  # exploited in the wild but no CVSS yet (e.g. new KEV entry)
        adv.severity = Severity.HIGH
        adv.severity_estimated = True

    adv.classified_by = "rules"
    adv.classification_confidence = Confidence.HIGH if votes or kev_hits else Confidence.MEDIUM
    adv.classification_evidence = evidence
    return adv
