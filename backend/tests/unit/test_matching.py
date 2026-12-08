from __future__ import annotations

import pytest

from app.core.models import Advisory, AffectedProduct, ComponentUse, Confidence, CveFacts
from app.engines.matching.matcher import NO_CVE_REASON, match_advisories
from app.engines.matching.versions import evaluate, in_range


@pytest.mark.parametrize(("eco", "version", "rng", "expected"), [
    ("npm", "4.17.20", {"introduced": "0", "fixed": "4.17.21"}, True),
    ("npm", "4.17.21", {"introduced": "0", "fixed": "4.17.21"}, False),
    ("pypi", "5.3.1", {"introduced": "0", "fixed": "5.4"}, True),
    ("pypi", "5.4b1", {"introduced": "0", "fixed": "5.4"}, True),  # PEP 440 pre-release < final
    ("maven", "2.14.1", {"introduced": "2.13.0", "fixed": "2.15.0"}, True),
    ("maven", "2.12.1", {"introduced": "2.13.0", "fixed": "2.15.0"}, False),
    ("maven", "2.0-beta9", {"introduced": "2.0-beta9", "fixed": "2.3.1"}, True),
    ("nuget", "13.0.1", {"introduced": "0", "last_affected": "13.0.1"}, True),
    ("golang", "1.9.0", {"after": "1.9.0", "fixed": "1.10.0"}, False),
    (None, "15.4", {"introduced": "15.0", "fixed": "15.9"}, True),
    (None, "15.10", {"introduced": "15.0", "fixed": "15.9"}, False),  # numeric, not lexical
    (None, "9.1", {"exact": "9.1"}, True),
])
def test_in_range(eco: str | None, version: str, rng: dict, expected: bool) -> None:
    assert in_range(eco, version, rng) is expected


def test_evaluate_without_ranges_is_unknown() -> None:
    assert evaluate("npm", "1.0.0", []) == (None, None)


def _comp(name: str, version: str | None, purl: str, eco: str = "npm", cpe: str | None = None) -> ComponentUse:
    return ComponentUse(ecosystem=eco, name=name, version=version, purl=purl, version_source="lockfile",
                        module="web", cpe=cpe, evidence={"file": "package-lock.json", "line": 7})


def _adv(products: list[AffectedProduct], cves: list[str] | None = None, kev: bool = False,
         zero_day: bool = False) -> Advisory:
    cves = cves if cves is not None else ["CVE-2021-23337"]
    return Advisory(source="thn", url="https://x/a", url_hash="h" * 64, title="t", summary="s", published_at=None,
                    cves=cves, cve_facts={c: CveFacts(id=c, kev=kev) for c in cves}, products=products,
                    is_zero_day=zero_day)


OSV_LODASH = AffectedProduct(vendor=None, product="lodash", ecosystem="npm", purl="pkg:npm/lodash", source="osv",
                             ranges=[{"introduced": "0", "fixed": "4.17.21"}], fixed_version="4.17.21",
                             advisory_ref="GHSA-35jh-r3h4-6jhm")


def test_step1_affected_with_deterministic_reason() -> None:
    [m] = match_advisories([_adv([OSV_LODASH], kev=True, zero_day=True)],
                           [_comp("lodash", "4.17.20", "pkg:npm/lodash")])
    assert (m.step, m.confidence, m.verdict, m.is_zero_day) == (1, Confidence.HIGH, "affected", True)
    assert m.reason == ("lodash 4.17.20 (package-lock.json:7) is in affected range <4.17.21 per OSV "
                        "GHSA-35jh-r3h4-6jhm; CVE-2021-23337 is in CISA KEV")


def test_step2_not_affected_overrides_alias() -> None:
    alias = AffectedProduct(vendor="lodash", product="lodash", purl="pkg:npm/lodash", source="alias")
    [m] = match_advisories([_adv([OSV_LODASH, alias], zero_day=True)], [_comp("lodash", "4.17.21", "pkg:npm/lodash")])
    assert (m.step, m.verdict, m.is_zero_day) == (2, "not_affected", False)


def test_ghsa_source_ranges_are_ecosystem_aware_step1() -> None:
    ghsa = AffectedProduct(vendor=None, product="example-md-render", ecosystem="npm", purl="pkg:npm/example-md-render",
                           source="ghsa", ranges=[{"fixed": "3.2.1"}], advisory_ref="GHSA-2m4x-9q7v-f3hc")
    comp = _comp("example-md-render", "3.2.1-rc.1", "pkg:npm/example-md-render")  # semver pre-release < 3.2.1
    [m] = match_advisories([_adv([ghsa], cves=[])], [comp])
    assert (m.step, m.confidence, m.verdict) == (1, Confidence.HIGH, "affected")
    assert "per GHSA GHSA-2m4x-9q7v-f3hc" in m.reason


def test_step3_cpe_match_for_runtime_component() -> None:
    nvd = AffectedProduct(vendor="postgresql", product="postgresql", cpe_vendor="postgresql", cpe_product="postgresql",
                          source="nvd", ranges=[{"introduced": "15.0", "fixed": "15.9"}])
    comp = _comp("postgresql", "15.4", "pkg:generic/postgresql/postgresql", "generic", "cpe:2.3:a:postgresql:postgresql")
    [m] = match_advisories([_adv([nvd])], [comp])
    assert (m.step, m.confidence, m.verdict) == (3, Confidence.HIGH, "affected")


def test_step4_fixed_hint_and_fuzzy_alias() -> None:
    hint = AffectedProduct(vendor="x", product="redis", cpe_vendor="redis", cpe_product="redis", source="alias",
                           fixed_version="7.2.5", alias_fuzzy=True)
    comp = _comp("redis", "7.2.4", "pkg:generic/redis/redis", "generic", "cpe:2.3:a:redis:redis")
    [m] = match_advisories([_adv([hint])], [comp])
    assert (m.step, m.confidence, m.verdict) == (4, Confidence.MEDIUM, "affected")


def test_unknown_version_and_no_cve_cap() -> None:
    alias = AffectedProduct(vendor="pallets", product="flask", purl="pkg:pypi/flask", source="alias")
    adv = _adv([alias], cves=[], zero_day=True)
    pinned, unpinned = match_advisories([adv], [_comp("flask", "2.0.1", "pkg:pypi/flask", "pypi"),
                                                _comp("flask", None, "pkg:pypi/flask", "pypi")])
    assert (pinned.step, pinned.confidence, pinned.verdict, pinned.is_zero_day) == (5, Confidence.MEDIUM, "unknown", True)
    assert pinned.reason.endswith(NO_CVE_REASON)
    assert (unpinned.step, unpinned.confidence) == (6, Confidence.MEDIUM)


def test_unrelated_components_are_not_candidates() -> None:
    assert match_advisories([_adv([OSV_LODASH])], [_comp("lodash-es", "4.17.20", "pkg:npm/lodash-es")]) == []
