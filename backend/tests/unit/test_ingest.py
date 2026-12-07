from __future__ import annotations

from app.core.models import Advisory, CveFacts
from app.engines.ingest.classify_rules import classify, dictionary_products
from app.engines.ingest.feed import canonical_url, extract_cves, parse_feed, truncate, url_hash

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
