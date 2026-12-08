"""Advisory <-> component matching with the confidence ladder from 03-detailed-design section 8."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

from app.core.models import Advisory, AffectedProduct, ComponentUse, Confidence, Match
from app.engines.ingest.classify_rules import load_aliases
from app.engines.inventory.purl import purl_key
from app.engines.matching.versions import compare, evaluate, range_text

NO_CVE_REASON = "Named in report, no CVE / version data — verify"
AUTHORITATIVE_STEPS = {1, 2, 3}


@dataclass
class _Candidate:
    step: int
    confidence: Confidence | None
    verdict: str
    reason: str
    evidence: dict


def _cpe_of(comp: ComponentUse) -> tuple[str, str] | None:
    if not comp.cpe:
        return None
    parts = comp.cpe.split(":")
    return (parts[3].lower(), parts[4].lower()) if len(parts) >= 5 else None


class ComponentIndex:
    def __init__(self, components: list[ComponentUse]) -> None:
        self.components = components
        self.by_purl: dict[str, list[ComponentUse]] = defaultdict(list)
        self.by_cpe: dict[tuple[str, str], list[ComponentUse]] = defaultdict(list)
        for comp in components:
            self.by_purl[purl_key(comp.purl)].append(comp)
            cpe = _cpe_of(comp)
            if cpe:
                self.by_cpe[cpe].append(comp)
        self._alias_purl_by_cpe = {a.cpe: a.purl for a in load_aliases() if a.cpe and a.purl}

    def for_product(self, prod: AffectedProduct) -> list[ComponentUse]:
        found: dict[int, ComponentUse] = {}
        if prod.purl:
            for c in self.by_purl.get(purl_key(prod.purl), []):
                found[id(c)] = c
        if prod.cpe_vendor and prod.cpe_product:
            key = (prod.cpe_vendor.lower(), prod.cpe_product.lower())
            for c in self.by_cpe.get(key, []):
                found[id(c)] = c
            alias_purl = self._alias_purl_by_cpe.get(key)
            if alias_purl:
                for c in self.by_purl.get(purl_key(alias_purl), []):
                    found[id(c)] = c
        return list(found.values())


def _where(comp: ComponentUse) -> str:
    ev = comp.evidence or {}
    if ev.get("file"):
        return f" ({ev['file']}:{ev.get('line', '?')})"
    return f" ({comp.resource})" if comp.resource else ""


def _evaluate_product(adv: Advisory, prod: AffectedProduct, comp: ComponentUse) -> _Candidate | None:
    label = f"{comp.name} {comp.version}" if comp.version else comp.name
    where = _where(comp)
    source_label = {"osv": "OSV", "ghsa": "GHSA", "nvd": "NVD"}.get(prod.source, prod.source)
    ref = f" {prod.advisory_ref}" if prod.advisory_ref else ""
    ecosystem_ranges = prod.source in ("osv", "ghsa")

    if prod.source in ("osv", "ghsa", "nvd") and prod.ranges:
        step_hit = 1 if ecosystem_ranges else 3
        if comp.version is None:
            return _Candidate(6, Confidence.MEDIUM, "unknown",
                              f"{comp.name}{where} is named in {source_label}{ref} but the deployed version is unknown "
                              f"(unpinned) — verify", {"source": prod.source})
        affected, rng = evaluate(comp.ecosystem if ecosystem_ranges else None, comp.version, prod.ranges)
        if affected:
            assert rng is not None
            return _Candidate(step_hit, Confidence.HIGH, "affected",
                              f"{label}{where} is in affected range {range_text(rng)} per {source_label}{ref}",
                              {"source": prod.source, "range": rng, "advisory_ref": prod.advisory_ref})
        if affected is False:
            fixed = prod.fixed_version or next((r["fixed"] for r in prod.ranges if r.get("fixed")), None)
            suffix = f": fixed in {fixed}" if fixed else ": outside all affected ranges"
            return _Candidate(2, None, "not_affected", f"{label}{where} is not affected{suffix} per {source_label}{ref}",
                              {"source": prod.source, "ranges": prod.ranges})
        return _Candidate(5, Confidence.MEDIUM, "unknown",
                          f"{label}{where} could not be evaluated against {source_label}{ref} ranges — verify",
                          {"source": prod.source})

    # Dictionary / alias / LLM-extracted products (steps 4-7).
    fuzzy = prod.alias_fuzzy
    if comp.version and prod.fixed_version:
        try:
            below = compare(comp.ecosystem, comp.version, prod.fixed_version) < 0
        except Exception:
            below = None
        if below is True:
            return _Candidate(4, Confidence.MEDIUM if fuzzy else Confidence.HIGH, "affected",
                              f"{label}{where} < fixed {prod.fixed_version} stated in the report",
                              {"source": prod.source, "fixed_version": prod.fixed_version})
        if below is False:
            return _Candidate(2, None, "not_affected",
                              f"{label}{where} >= fixed {prod.fixed_version} stated in the report",
                              {"source": prod.source, "fixed_version": prod.fixed_version})
    if comp.version:
        return _Candidate(5, Confidence.MEDIUM, "unknown",
                          f"{label}{where} is named in the report; no affected-range data — verify",
                          {"source": prod.source})
    return _Candidate(6, Confidence.LOW if fuzzy else Confidence.MEDIUM, "unknown",
                      f"{comp.name}{where} is named in the report; deployed version unknown — verify",
                      {"source": prod.source})


def _pick(cands: list[_Candidate]) -> _Candidate:
    authoritative = [c for c in cands if c.step in AUTHORITATIVE_STEPS]
    if authoritative:
        affected = [c for c in authoritative if c.verdict == "affected"]
        return min(affected or authoritative, key=lambda c: c.step)
    not_affected = [c for c in cands if c.verdict == "not_affected"]
    if not_affected:
        return not_affected[0]
    return min(cands, key=lambda c: c.step)


def match_advisories(advisories: list[Advisory], components: list[ComponentUse]) -> list[Match]:
    index = ComponentIndex(components)
    out: list[Match] = []
    for adv in advisories:
        if not adv.products:
            continue
        per_comp: dict[int, tuple[ComponentUse, list[_Candidate]]] = {}
        for prod in adv.products:
            for comp in index.for_product(prod):
                cand = _evaluate_product(adv, prod, comp)
                if cand is not None:
                    per_comp.setdefault(id(comp), (comp, []))[1].append(cand)
        for comp, cands in per_comp.values():
            best = _pick(cands)
            confidence = best.confidence or Confidence.HIGH
            verdict, reason = best.verdict, best.reason
            # No CVE and no authoritative range evidence (news-only report) -> capped and labelled "verify".
            if not adv.cves and verdict != "not_affected" and best.step not in AUTHORITATIVE_STEPS:
                if confidence == Confidence.HIGH:
                    confidence = Confidence.MEDIUM
                verdict = "unknown"
                reason = f"{reason}. {NO_CVE_REASON}"
            kev = [c for c, f in adv.cve_facts.items() if f.kev]
            if kev and verdict == "affected":
                reason += "; " + ", ".join(kev) + (" is" if len(kev) == 1 else " are") + " in CISA KEV"
            is_zero_day = ((adv.is_zero_day or adv.actively_exploited) and verdict != "not_affected"
                           and confidence.rank >= Confidence.MEDIUM.rank)
            out.append(Match(
                advisory_url_hash=adv.url_hash, advisory_title=adv.title, component_purl=comp.purl,
                component_name=comp.name, version=comp.version, module=comp.module, resource=comp.resource,
                confidence=confidence, verdict=verdict, reason=reason, cves=list(adv.cves), is_zero_day=is_zero_day,
                step=best.step, evidence={**best.evidence, "version_evidence": comp.evidence,
                                          "version_source": comp.version_source},
                component_use_id=comp.db_id,
            ))
    return out
