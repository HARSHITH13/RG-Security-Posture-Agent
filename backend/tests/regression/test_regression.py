"""Regression gate: seeded sample repo + fixture feed vs ground truth (precision/recall)."""

from __future__ import annotations

import os
import shutil
from pathlib import Path
from typing import Any

import pytest
import yaml

from app.core.config import get_settings
from app.core.models import Advisory, Match, ScanResult
from app.engines.ingest.pipeline import IngestOutcome, run_ingest
from app.engines.ingest.transport import FixtureTransport
from app.engines.matching.matcher import match_advisories
from app.engines.scanner.orchestrator import scan

pytestmark = [
    pytest.mark.regression,
    pytest.mark.skipif(not (shutil.which("semgrep") or shutil.which("docker")), reason="semgrep/docker not installed"),
]

SAMPLE = Path(__file__).resolve().parents[3] / "samples" / "sample-repo"
EXPECTED: dict[str, Any] = yaml.safe_load((Path(__file__).parent / "expected.yaml").read_text(encoding="utf-8"))
MIN_PRECISION = float(os.environ.get("RGSEC_MIN_PRECISION", "0.85"))
MIN_RECALL = float(os.environ.get("RGSEC_MIN_RECALL", "0.80"))
LINE_TOLERANCE = 2


@pytest.fixture(scope="module")
def scan_result() -> ScanResult:
    return scan(SAMPLE)


@pytest.fixture(scope="module")
def ingest() -> IngestOutcome:
    # Ground truth covers the THN fixture feed; KEV/GHSA source items are covered by unit tests.
    settings = get_settings().model_copy(update={"ingest_sources": ["thn"]})
    return run_ingest(settings, transport=FixtureTransport(settings.fixtures_dir))


def _advisory_label(adv: Advisory) -> str:
    return adv.cves[0] if adv.cves else adv.url


def _matches_expected(advisory_key: str, adv: Advisory) -> bool:
    if advisory_key.startswith(("no-cve:", "trend:")):
        return not adv.cves and advisory_key.split(":", 1)[1] in adv.url
    return advisory_key in adv.cves


def test_findings_precision_recall(scan_result: ScanResult) -> None:
    reported = [f for f in scan_result.findings if f.status == "open"]
    expected = EXPECTED["findings"]
    matched_expected: set[int] = set()
    true_positive = 0
    for f in reported:
        hit = next((i for i, e in enumerate(expected) if i not in matched_expected and e["rule"] == f.rule_id
                    and e["file"] == f.file and abs(e["line"] - f.line) <= LINE_TOLERANCE), None)
        if hit is not None:
            matched_expected.add(hit)
            true_positive += 1
    precision = true_positive / len(reported) if reported else 0.0
    recall = len(matched_expected) / len(expected)
    missed = [e for i, e in enumerate(expected) if i not in matched_expected]
    print(f"\nfindings precision={precision:.3f} recall={recall:.3f} reported={len(reported)} expected={len(expected)}")
    assert precision >= MIN_PRECISION, f"precision {precision:.3f} < {MIN_PRECISION}"
    assert recall >= MIN_RECALL, f"recall {recall:.3f} < {MIN_RECALL}; missed: {missed}"


def test_expected_severities(scan_result: ScanResult) -> None:
    by_key = {(f.rule_id, f.file, f.line): f for f in scan_result.findings}
    for e in EXPECTED["findings"]:
        if "severity" in e:
            f = by_key.get((e["rule"], e["file"], e["line"]))
            assert f is not None and f.severity.value == e["severity"], e


def test_must_not_report(scan_result: ScanResult) -> None:
    for e in EXPECTED["must_not_report"]:
        hits = [f for f in scan_result.findings if f.rule_id == e["rule"] and f.file == e["file"]
                and ("line" not in e or f.line == e["line"])]
        assert not hits, f"unexpected finding {e}"


def test_snippets_are_masked_and_bounded(scan_result: ScanResult) -> None:
    for f in scan_result.findings:
        assert len(f.snippet) <= 160
    secrets = [f for f in scan_result.findings if f.rule_id == "CFG-SECRET-001"]
    for value in ("Pmt-9fQ2!vXr7Lz#4kWd", "a7f3c91e5b2d48f6e0c4b9a1d7e2f85c", "Inv-8tR!q2Lm#Zp5"):
        assert all(value not in f.snippet for f in secrets)


def test_feed_dedupe_and_classification(ingest: IngestOutcome) -> None:
    feed = EXPECTED["feed"]
    assert ingest.items_total == feed["items_total"]
    assert len(ingest.advisories) == feed["items_unique"]
    zero_days = {k for k in feed["zero_day"]}
    for adv in ingest.advisories:
        expected_zd = any(_matches_expected(k, adv) for k in zero_days)
        assert adv.is_zero_day == expected_zd, _advisory_label(adv)
    for cve, owasp in feed["owasp"].items():
        adv = next(a for a in ingest.advisories if cve in a.cves)
        assert adv.owasp_id == owasp, cve


def test_matches(scan_result: ScanResult, ingest: IngestOutcome) -> None:
    matches = match_advisories(ingest.advisories, scan_result.components)
    adv_by_hash = {a.url_hash: a for a in ingest.advisories}

    def find(key: str, purl: str, version: str | None) -> list[Match]:
        return [m for m in matches if _matches_expected(key, adv_by_hash[m.advisory_url_hash])
                and m.component_purl == purl and (version is None or m.version == version)]

    for e in EXPECTED["matches"]:
        [m] = find(e["advisory"], e["purl"], e["version"])
        assert (m.confidence.value, m.verdict, m.is_zero_day) == (e["confidence"], e["verdict"], e["zero_day"]), e
        assert m.reason
    for e in EXPECTED["not_affected"]:
        [m] = find(e["advisory"], e["purl"], e["version"])
        assert m.verdict == "not_affected"
    for e in EXPECTED["must_not_match"]:
        assert not [m for m in matches if _matches_expected(e["advisory"], adv_by_hash[m.advisory_url_hash])], e
    reported = [m for m in matches if m.verdict != "not_affected"]
    assert len(reported) == len(EXPECTED["matches"]), [(m.component_purl, m.advisory_title) for m in reported]
