from __future__ import annotations

from app.core.models import Confidence, Finding, Match, Severity
from app.engines.scoring.posture import STATUS_GAP, STATUS_NA, STATUS_OK, STATUS_RISK, compute_posture


def _f(rule: str, sev: Severity, conf: Confidence = Confidence.HIGH, module: str = "m") -> Finding:
    return Finding(rule_id=rule, file="a.py", line=1, snippet="", module=module, severity=sev, confidence=conf)


def _m(conf: Confidence, zero_day: bool, module: str | None = "m") -> Match:
    return Match(advisory_url_hash="a", advisory_title="t", component_purl="pkg:npm/x", component_name="x",
                 version="1", module=module, resource=None, confidence=conf, verdict="affected", reason="r",
                 cves=[], is_zero_day=zero_day, step=1)


ALL = {"m": {"APP", "DEP", "CFG", "THREAT"}}


def _cell(p, area: str, module: str = "m"):  # type: ignore[no-untyped-def]
    return next(c for c in p.cells if c.area == area and c.module == module)


def test_cell_status_boundaries() -> None:
    p = compute_posture(["m"], [_f("APP-LOG-001", Severity.MEDIUM)], [], ALL)
    assert _cell(p, "APP").score == 92 and _cell(p, "APP").status == STATUS_OK
    p = compute_posture(["m"], [_f("APP-LOG-001", Severity.MEDIUM), _f("APP-ERR-001", Severity.MEDIUM)], [], ALL)
    assert _cell(p, "APP").score == 84 and _cell(p, "APP").status == STATUS_RISK
    p = compute_posture(["m"], [_f("APP-SQLI-001", Severity.HIGH, Confidence.MEDIUM)], [], ALL)
    assert _cell(p, "APP").score == 88 and _cell(p, "APP").status == STATUS_OK  # unconfirmed high is not a Gap
    p = compute_posture(["m"], [_f("APP-SQLI-001", Severity.HIGH)], [], ALL)
    assert _cell(p, "APP").status == STATUS_GAP


def test_low_confidence_does_not_count() -> None:
    p = compute_posture(["m"], [_f("CFG-SECRET-001", Severity.CRITICAL, Confidence.LOW)], [], ALL)
    assert _cell(p, "CFG").score == 100 and _cell(p, "CFG").count == 0


def test_not_assessed_is_na() -> None:
    p = compute_posture(["m"], [], [], {"m": {"CFG"}})
    assert _cell(p, "APP").status == STATUS_NA and _cell(p, "APP").score is None


def test_zero_day_caps_posture_and_sets_readiness() -> None:
    p = compute_posture(["m"], [], [_m(Confidence.HIGH, True)], ALL)
    assert p.score == 59 and p.capped and p.readiness == "at_risk"
    assert _cell(p, "THREAT").status == STATUS_GAP
    p = compute_posture(["m"], [], [_m(Confidence.MEDIUM, True)], ALL)
    assert not p.capped and _cell(p, "THREAT").status == STATUS_RISK and p.readiness == "watch"


def test_inventory_only_matches_get_systems_row() -> None:
    p = compute_posture(["m"], [], [_m(Confidence.HIGH, False, module=None)], ALL)
    assert "runtime-systems" in p.modules
    assert _cell(p, "THREAT", "runtime-systems").count == 1


def test_healthy() -> None:
    p = compute_posture(["m"], [], [], ALL)
    assert (p.score, p.readiness) == (100, "healthy")
