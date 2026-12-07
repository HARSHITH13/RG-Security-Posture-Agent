"""Heatmap cells, posture score and readiness (03-detailed-design section 9)."""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from app.core.config import get_settings
from app.core.models import Area, Confidence, Finding, Match, ScanResult, Severity
from app.engines.scanner.rules import load_catalog

STATUS_OK, STATUS_RISK, STATUS_GAP, STATUS_NA = "ok", "risk", "gap", "na"


@dataclass(frozen=True)
class ScoringConfig:
    severity_weights: dict[str, float]
    confidence_factors: dict[str, float]
    area_weights: dict[str, float]
    at_risk_below: float
    zero_day_posture_cap: float
    systems_module: str


@lru_cache(maxsize=2)
def load_scoring_config(path: Path | None = None) -> ScoringConfig:
    data: Any = yaml.safe_load((path or get_settings().scoring_config).read_text(encoding="utf-8"))
    return ScoringConfig(**data)


@dataclass
class Cell:
    area: str
    module: str
    status: str
    score: int | None
    count: int
    reasons: list[str] = field(default_factory=list)


@dataclass
class Posture:
    score: int
    readiness: str  # healthy | watch | at_risk
    cells: list[Cell]
    modules: list[str]
    capped: bool
    summary: dict[str, int]


def _penalty(severity: Severity, confidence: Confidence, cfg: ScoringConfig) -> float:
    return cfg.severity_weights[severity.value] * cfg.confidence_factors[confidence.value]


def _match_severity(m: Match, advisory_severity: dict[str, Severity | None]) -> Severity:
    return advisory_severity.get(m.advisory_url_hash) or (Severity.HIGH if m.is_zero_day else Severity.MEDIUM)


def compute_posture(
    modules: list[str],
    findings: list[Finding],
    matches: list[Match],
    assessed: dict[str, set[str]],
    advisory_severity: dict[str, Severity | None] | None = None,
    kev_advisories: set[str] | None = None,
    cfg: ScoringConfig | None = None,
) -> Posture:
    """``assessed`` maps module -> areas that were assessed (others are N/A)."""
    cfg = cfg or load_scoring_config()
    catalog = load_catalog()
    advisory_severity = advisory_severity or {}
    kev_advisories = kev_advisories or set()
    open_findings = [f for f in findings if f.status == "open"]
    reported = [m for m in matches if m.verdict != "not_affected" and m.confidence != Confidence.LOW]

    rows = list(dict.fromkeys(modules))
    if any((m.module or cfg.systems_module) not in rows for m in reported):
        rows.append(cfg.systems_module)

    cells: list[Cell] = []
    for module in rows:
        for area in (Area.APP, Area.DEP, Area.CFG, Area.THREAT):
            is_systems = module == cfg.systems_module and module not in modules
            if area == Area.THREAT:
                items = [m for m in reported if (m.module or cfg.systems_module) == module]
                if not items and area.value not in assessed.get(module, set()) and not is_systems:
                    cells.append(Cell(area.value, module, STATUS_NA, None, 0))
                    continue
                penalty = sum(_penalty(_match_severity(m, advisory_severity), m.confidence, cfg) for m in items)
                gap = [m for m in items if m.confidence == Confidence.HIGH and
                       (m.is_zero_day or m.advisory_url_hash in kev_advisories)]
                risk = [m for m in items if m.is_zero_day and m.confidence == Confidence.MEDIUM]
                score = max(0, round(100 - penalty))
                reasons = [f"zero-day/KEV match: {m.component_name} {m.version or ''}".strip() for m in gap]
                status = STATUS_GAP if gap else (STATUS_RISK if risk or score < cfg.at_risk_below else STATUS_OK)
                cells.append(Cell(area.value, module, status, score, len(items), reasons))
                continue
            if is_systems or area.value not in assessed.get(module, set()):
                cells.append(Cell(area.value, module, STATUS_NA, None, 0))
                continue
            items_f = [f for f in open_findings if f.module == module and catalog[f.rule_id].area == area]
            penalty = sum(_penalty(f.severity, f.confidence, cfg) for f in items_f)
            confirmed = [f for f in items_f if f.confidence == Confidence.HIGH and
                         f.severity in (Severity.HIGH, Severity.CRITICAL)]
            score = max(0, round(100 - penalty))
            status = STATUS_GAP if confirmed else (STATUS_RISK if score < cfg.at_risk_below else STATUS_OK)
            reasons = [f"{f.rule_id} {f.file}:{f.line}" for f in confirmed[:5]]
            counted = [f for f in items_f if f.confidence != Confidence.LOW]
            cells.append(Cell(area.value, module, status, score, len(counted), reasons))

    by_area: dict[str, list[int]] = {}
    for c in cells:
        if c.score is not None:
            by_area.setdefault(c.area, []).append(c.score)
    total_w = sum(cfg.area_weights[a] for a in by_area)
    score = round(sum(cfg.area_weights[a] * (sum(v) / len(v)) for a, v in by_area.items()) / total_w) if total_w else 100
    hc_zero_day = any(m.is_zero_day and m.confidence == Confidence.HIGH for m in reported)
    capped = hc_zero_day and score > cfg.zero_day_posture_cap
    if capped:
        score = int(cfg.zero_day_posture_cap)

    critical_gap = any(
        c.status == STATUS_GAP and (c.area == Area.THREAT.value or any(
            f.severity == Severity.CRITICAL for f in open_findings if f.module == c.module and
            catalog[f.rule_id].area.value == c.area))
        for c in cells)
    if critical_gap:
        readiness = "at_risk"
    elif any(c.status in (STATUS_GAP, STATUS_RISK) for c in cells):
        readiness = "watch"
    else:
        readiness = "healthy"

    summary = {
        "open_findings": len([f for f in open_findings if f.confidence != Confidence.LOW]),
        "zero_day_matches": len([m for m in reported if m.is_zero_day]),
        "matches": len(reported),
    }
    return Posture(score=score, readiness=readiness, cells=cells, modules=rows, capped=capped, summary=summary)


def assessed_from_scan(scan: ScanResult) -> dict[str, set[str]]:
    """Which areas were assessed per module (others render as N/A)."""
    code_langs = {"python", "javascript", "typescript", "java", "csharp", "go", "html"}
    out: dict[str, set[str]] = {m.name: set() for m in scan.modules}
    for f in scan.files:
        areas = out.setdefault(f.module, set())
        areas.add(Area.CFG.value)
        if f.language in code_langs and not f.is_vendored:
            areas.update({Area.APP.value, Area.DEP.value})
    for m in scan.modules:
        if m.manifests:
            out[m.name].add(Area.DEP.value)
    for c in scan.components:
        if c.module:
            out.setdefault(c.module, set()).add(Area.THREAT.value)
    return out
