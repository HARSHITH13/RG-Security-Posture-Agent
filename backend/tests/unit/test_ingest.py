from __future__ import annotations

from datetime import date
from typing import Any

import pytest

from app.core.config import Settings, get_settings
from app.core.models import Advisory, CveFacts
from app.engines.ingest.classify_rules import classify, dictionary_products
from app.engines.ingest.feed import canonical_url, extract_cves, parse_feed, truncate, url_hash
from app.engines.ingest.pipeline import drop_cross_source_duplicates, run_ingest
from app.engines.ingest.sources import ghsa_request, kev_since, parse_ghsa, parse_ghsa_range, parse_kev
from app.engines.ingest.transport import FixtureTransport, TextResponse

FEED = """<?xml version="1.0"?>
<rss version="2.0"><channel>
<item><title>A &amp; B</title><link>https://thehackernews.com/a.html?utm_source=x</link>
<description><![CDATA[<p>Bad <script>alert(1)</script> CVE-2024-1234 and cve-2024-12345</p>]]></description>
<pubDate>Fri, 04 Dec 2026 06:10:00 +0000</pubDate></item>
<item><title>no link</title><link>javascript:alert(1)</link><description>x</description></item>
</channel></rss>"""


def test_parse_feed_strips_html_and_rejects_bad_links() -> None:
    [item] = parse_feed(FEED)
    assert item.title == "A & B"
    assert "<" not in item.summary and "CVE-2024-1234" in item.summary
    assert item.published_at is not None


def test_xxe_is_rejected() -> None:
    import pytest
    from defusedxml import EntitiesForbidden

    evil = '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><rss><channel><item>' \
           "<title>&x;</title><link>https://a</link></item></channel></rss>"
    with pytest.raises(EntitiesForbidden):
        parse_feed(evil)


def test_canonical_url_dedupe() -> None:
    a = "https://TheHackerNews.com/2026/12/x.html?utm_source=feedburner&utm_medium=feed#comments"
    b = "https://thehackernews.com/2026/12/x.html"
    assert canonical_url(a) == b and url_hash(a) == url_hash(b)
    assert url_hash("https://thehackernews.com/2026/12/x.html?id=2") != url_hash(b)


def test_extract_cves_normalises_and_dedupes() -> None:
    assert extract_cves("CVE-2021-44228 and cve-2021-44228", "CVE-2024-1234567") == ["CVE-2021-44228", "CVE-2024-1234567"]


def test_truncate_to_600() -> None:
    text = "word " * 300
    out = truncate(text)
    assert len(out) <= 600 and out.endswith("…")


def _adv(title: str, summary: str = "", facts: dict[str, CveFacts] | None = None) -> Advisory:
    return Advisory(source="thn", url="https://x", url_hash="h", title=title, summary=summary, published_at=None,
                    cve_facts=facts or {}, cves=list((facts or {}).keys()))


def test_classify_cwe_majority_and_kev() -> None:
    facts = {"CVE-1": CveFacts(id="CVE-1", cvss=6.5, cwes=["CWE-502", "CWE-917", "CWE-20"], kev=True)}
    adv = classify(_adv("x", facts=facts))
    assert adv.owasp_id == "A03"  # two A03 CWEs vs one A08
    assert adv.is_zero_day and adv.actively_exploited
    assert adv.severity is not None and adv.severity.value == "high"  # KEV lifts medium CVSS to high


def test_classify_keywords_without_cve() -> None:
    adv = classify(_adv("New SSRF bug exploited in the wild", "no CVE yet"))
    assert adv.owasp_id == "A10" and adv.actively_exploited and adv.is_zero_day
    assert adv.severity is None  # no CVSS and no product -> not estimated


def test_dictionary_products_and_fixed_hint() -> None:
    [prod] = dictionary_products("Lodash flaw affects versions before 4.17.21")
    assert prod.purl == "pkg:npm/lodash" and prod.fixed_version == "4.17.21"
    assert dictionary_products("Ransomware groups change tactics") == []
    assert dictionary_products("New lodash-es release") == []  # word boundary


# ------------------------------------------------------------------------------------------- KEV / GHSA sources
KEV = {
    "dateReleased": "2026-12-07T15:00:00.000Z",
    "vulnerabilities": [
        {"cveID": "cve-2026-20001", "vulnerabilityName": "Gateway <b>Command</b> Injection", "dateAdded": "2026-12-04",
         "shortDescription": "Desc.", "requiredAction": "Patch.", "dueDate": "2026-12-25",
         "knownRansomwareCampaignUse": "Known", "cwes": ["CWE-78", "bogus"]},
        {"cveID": "CVE-2020-0001", "vulnerabilityName": "Old", "dateAdded": "2020-01-01"},
        {"cveID": "CVE-2026-1; DROP", "dateAdded": "2026-12-05"},
        {"cveID": "CVE-2026-20002", "dateAdded": "not-a-date"},
    ],
}


def test_parse_kev_window_validation_and_fields() -> None:
    since = kev_since(KEV, 30)
    assert since == date(2026, 11, 7)  # anchored on dateReleased, not on the wall clock
    [item] = parse_kev(KEV, since)
    assert item.source == "kev" and item.cves == ["CVE-2026-20001"] and item.cwes == ["CWE-78"]
    assert item.title == "Gateway Command Injection (CVE-2026-20001)"
    assert item.link.startswith("https://www.cisa.gov/") and item.link.endswith("CVE-2026-20001")
    assert "Required action: Patch." in item.summary and "ransomware" in item.summary
    assert kev_since({}, 7, today=date(2026, 1, 10)) == date(2026, 1, 3)


def _ghsa(**overrides: Any) -> dict[str, Any]:
    rec: dict[str, Any] = {
        "ghsa_id": "GHSA-2m4x-9q7v-f3hc", "cve_id": None, "summary": "XSS in pkg", "description": "<p>d</p>",
        "html_url": "https://evil.example/x", "published_at": "2026-12-06T08:30:00Z", "withdrawn_at": None,
        "identifiers": [{"type": "CVE", "value": "CVE-2026-20009"}],
        "vulnerabilities": [
            {"package": {"ecosystem": "pip", "name": "Example_Pkg"}, "vulnerable_version_range": ">= 1.0, < 1.4.2"},
            {"package": {"ecosystem": "pip", "name": "Example_Pkg"}, "vulnerable_version_range": "= 0.9"},
            {"package": {"ecosystem": "rubygems", "name": "gem"}, "vulnerable_version_range": "< 1"},
        ],
        "cvss_severities": {"cvss_v3": {"score": 6.1}, "cvss_v4": {"score": None}},
        "cwes": [{"cwe_id": "CWE-79"}],
    }
    rec.update(overrides)
    return rec


def test_parse_ghsa_products_ranges_and_safe_link() -> None:
    [item] = parse_ghsa([_ghsa()])
    assert item.source == "ghsa" and item.link == "https://github.com/advisories/GHSA-2m4x-9q7v-f3hc"
    assert item.cves == ["CVE-2026-20009"] and item.cvss == 6.1 and item.cwes == ["CWE-79"]
    [prod] = item.products  # unsupported ecosystem dropped, same package merged
    assert prod.purl == "pkg:pypi/example-pkg" and prod.source == "ghsa"
    assert prod.ranges == [{"introduced": "1.0", "fixed": "1.4.2"}, {"exact": "0.9"}] and prod.fixed_version == "1.4.2"


@pytest.mark.parametrize("rec", [
    _ghsa(withdrawn_at="2026-12-07T00:00:00Z"),
    _ghsa(ghsa_id="GHSA-../../etc"),
    _ghsa(vulnerabilities=[{"package": {"ecosystem": "rubygems", "name": "gem"}}]),
])
def test_parse_ghsa_skips_withdrawn_invalid_and_unsupported(rec: dict[str, Any]) -> None:
    assert parse_ghsa([rec]) == []


@pytest.mark.parametrize(("expr", "expected"), [
    ("< 4.17.21", {"fixed": "4.17.21"}),
    (">= 2.13.0, < 2.15.0", {"introduced": "2.13.0", "fixed": "2.15.0"}),
    ("> 1.0, <= 1.2", {"after": "1.0", "last_affected": "1.2"}),
    ("~> 1.0", None),
    (None, None),
])
def test_parse_ghsa_range(expr: str | None, expected: dict[str, str] | None) -> None:
    assert parse_ghsa_range(expr) == expected


def test_ghsa_request_is_bounded() -> None:
    url = ghsa_request(date(2026, 12, 1))
    assert url.startswith("https://api.github.com/advisories?type=reviewed&")
    assert "per_page=100" in url and "published=%3E%3D2026-12-01" in url


def test_classify_falls_back_to_source_facts() -> None:
    adv = _adv("Stored XSS in pkg")
    adv.source_cvss, adv.source_cwes = 9.1, ["CWE-79"]
    adv = classify(adv)
    assert adv.owasp_id == "A03" and adv.severity is not None and adv.severity.value == "critical"
    assert not adv.severity_estimated


def test_classify_kev_without_cvss_is_estimated_high() -> None:
    adv = classify(_adv("x", facts={"CVE-1": CveFacts(id="CVE-1", kev=True)}))
    assert adv.severity is not None and adv.severity.value == "high" and adv.severity_estimated


def _src_adv(source: str, h: str, cves: list[str]) -> Advisory:
    return Advisory(source=source, url=f"https://x/{h}", url_hash=h, title="t", summary="", published_at=None,
                    cves=cves)


def test_cross_source_dedupe() -> None:
    thn = _src_adv("thn", "a", ["CVE-1"])
    kev_dup = _src_adv("kev", "b", ["CVE-1"])
    ghsa_partial = _src_adv("ghsa", "c", ["CVE-1", "CVE-2"])  # CVE-2 is new -> kept
    ghsa_no_cve = _src_adv("ghsa", "d", [])
    thn_again = _src_adv("thn", "e", ["CVE-1"])  # news reports are never dropped
    kept, dropped = drop_cross_source_duplicates([thn, kev_dup, ghsa_partial, ghsa_no_cve, thn_again])
    assert [a.url_hash for a in kept] == ["a", "c", "d", "e"] and dropped == 1
    # Persisted owners: another advisory owns CVE-3 -> drop; re-ingesting the owner itself -> keep (refresh).
    kept, dropped = drop_cross_source_duplicates([_src_adv("kev", "f", ["CVE-3"]), _src_adv("kev", "g", ["CVE-4"])],
                                                 {"CVE-3": {"z"}, "CVE-4": {"g"}})
    assert [a.url_hash for a in kept] == ["g"] and dropped == 1


def _settings(**update: Any) -> Settings:
    return get_settings().model_copy(update=update)


def test_run_ingest_all_sources_from_fixtures() -> None:
    settings = _settings(ingest_sources=["thn", "kev", "ghsa"])
    out = run_ingest(settings, transport=FixtureTransport(settings.fixtures_dir))
    assert {k: v["status"] for k, v in out.source_stats.items()} == {"thn": "ok", "kev": "ok", "ghsa": "ok"}
    assert out.source_stats["kev"]["items"] == 2 and out.source_stats["ghsa"]["items"] == 3
    assert out.duplicates_cross_source == 2  # GHSA Log4j (THN report) and GHSA CVE-2026-20003 (KEV entry)
    by_source = {s: [a for a in out.advisories if a.source == s] for s in ("kev", "ghsa")}
    assert sorted(a.cves[0] for a in by_source["kev"]) == ["CVE-2026-20001", "CVE-2026-20003"]
    assert all(a.actively_exploited and a.severity is not None for a in by_source["kev"])
    [ghsa] = by_source["ghsa"]
    assert ghsa.cves == [] and ghsa.owasp_id == "A03" and ghsa.products[0].purl == "pkg:npm/example-md-render"


class _FailingSource(FixtureTransport):
    def __init__(self, base: Any, fail: str) -> None:
        super().__init__(base)
        self.fail = fail

    def get_json(self, url: str, fixture: str, headers: dict[str, str] | None = None) -> Any | None:
        if fixture.startswith(self.fail):
            raise RuntimeError("down")
        return super().get_json(url, fixture, headers)

    def get_text(self, url: str, fixture: str, etag: str | None = None,
                 last_modified: str | None = None) -> TextResponse:
        if fixture.startswith(self.fail):
            raise RuntimeError("down")
        return super().get_text(url, fixture, etag, last_modified)


def test_run_ingest_isolates_failing_source_and_fails_when_all_fail() -> None:
    settings = _settings(ingest_sources=["thn", "ghsa"])
    out = run_ingest(settings, transport=_FailingSource(settings.fixtures_dir, "ghsa/"))
    assert out.source_stats["ghsa"] == {"status": "failed", "error": "RuntimeError"}
    assert out.source_stats["thn"]["status"] == "ok" and out.advisories
    with pytest.raises(RuntimeError, match="all advisory sources failed"):
        run_ingest(_settings(ingest_sources=["ghsa"]), transport=_FailingSource(settings.fixtures_dir, "ghsa/"))


def test_ingest_sources_setting_is_allowlisted() -> None:
    assert Settings(ingest_sources=["KEV", "kev", "thn"]).ingest_sources == ["kev", "thn"]
    with pytest.raises(ValueError):
        Settings(ingest_sources=["https://evil.example/feed"])
    with pytest.raises(ValueError):
        Settings(ingest_sources=[])


# ------------------------------------------------------------------------------- NVD rate limiting and caching
class _RecordingTransport:
    """Fails NVD lookups (as when rate limited) and records requests; KEV/OSV return nothing."""

    def __init__(self) -> None:
        self.nvd_calls: list[dict[str, str] | None] = []

    def get_json(self, url: str, fixture: str, headers: dict[str, str] | None = None) -> Any | None:
        if fixture.startswith("nvd/"):
            self.nvd_calls.append(headers)
            raise RuntimeError("429")
        if fixture.startswith("kev/"):
            return {"vulnerabilities": [{"cveID": "CVE-2026-0003", "dateAdded": "2026-12-01"}]}
        return None

    def get_text(self, url: str, fixture: str, etag: str | None = None,
                 last_modified: str | None = None) -> TextResponse:
        return TextResponse(text=None)


def test_nvd_breaker_api_key_header_and_skip() -> None:
    from app.engines.ingest.enrich import Enricher

    transport = _RecordingTransport()
    enricher = Enricher(transport, nvd_api_key="k")
    for i in range(5):
        enricher.enrich(f"CVE-2026-{1000 + i}")
    assert len(transport.nvd_calls) == Enricher.NVD_BREAKER and transport.nvd_calls[0] == {"apiKey": "k"}
    assert enricher.stats["nvd_disabled"] and enricher.stats["nvd_skipped"] == 2
    enricher.enrich("CVE-2026-2000", nvd=False)
    assert len(transport.nvd_calls) == Enricher.NVD_BREAKER


def test_cached_cve_facts_skip_nvd_and_reapply_kev() -> None:
    from app.engines.ingest.enrich import Enricher

    stored = CveFacts(id="CVE-2026-0003", cvss=7.5, cwes=["CWE-79"], kev=False, sources=["nvd"])
    transport = _RecordingTransport()
    facts = Enricher(transport, cache={"CVE-2026-0003": stored}).enrich("cve-2026-0003")
    assert transport.nvd_calls == [] and facts.cvss == 7.5
    assert facts.kev and facts.kev_added == "2026-12-01" and facts.sources == ["nvd", "kev"]
    assert stored.sources == ["nvd"]  # the cached object is not mutated


def test_ghsa_item_with_cvss_does_not_call_nvd() -> None:
    from app.engines.ingest.enrich import Enricher
    from app.engines.ingest.pipeline import build_advisory

    [item] = parse_ghsa([_ghsa()])
    transport = _RecordingTransport()
    build_advisory(item, Enricher(transport))
    assert transport.nvd_calls == []


def test_http_transport_paces_hosts_and_honours_retry_after(monkeypatch: pytest.MonkeyPatch) -> None:
    import httpx

    from app.engines.ingest import transport as tmod

    sleeps: list[float] = []
    clock = [100.0]
    monkeypatch.setattr(tmod.time, "sleep", lambda s: (sleeps.append(round(s, 2)), clock.__setitem__(0, clock[0] + s)))
    monkeypatch.setattr(tmod.time, "monotonic", lambda: clock[0])
    responses = iter([httpx.Response(429, headers={"Retry-After": "7"}), httpx.Response(200, json={"ok": 1}),
                      httpx.Response(200, json={"ok": 2})])
    http = tmod.HttpTransport(get_settings(), min_interval_s={"services.nvd.nist.gov": 6.5})
    http.client = httpx.Client(transport=httpx.MockTransport(lambda request: next(responses)))
    url = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-0001"
    assert http.get_json(url, "x") == {"ok": 1}
    assert sleeps == [7.0]  # Retry-After (7 s) wins over backoff (1 s) and already covers the 6.5 s spacing
    assert http.get_json(url, "x") == {"ok": 2}
    assert sleeps == [7.0, 6.5]  # next request to the same host waits for the spacing