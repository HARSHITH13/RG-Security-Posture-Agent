"""Scan orchestrator: discovery -> analyzers (parallel) -> normalise -> severity -> fingerprint -> suppression."""

from __future__ import annotations

import hashlib
import re
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from pathlib import Path

from app.core.config import Settings, get_settings
from app.core.models import Area, Confidence, Finding, ScanResult, SourceFile
from app.engines.scanner.analyzers import config as config_analyzer
from app.engines.scanner.analyzers import manifests, secrets
from app.engines.scanner.analyzers import semgrep as semgrep_analyzer
from app.engines.scanner.modules import ScanConfig, classify_files, discover_modules, walk_files
from app.engines.scanner.rules import load_catalog
from app.observability.logging import get_logger

log = get_logger(__name__)
SNIPPET_MAX = 160
_INLINE_IGNORE = re.compile(r"rgsec:ignore\s+([A-Z]+-[A-Z]+-\d{3})(?:\s+(.*))?")
_PLACEHOLDER_HINT = re.compile(r"(?i)(changeme|example|xxx|dummy|placeholder)")


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def scan(
    root: Path,
    *,
    settings: Settings | None = None,
    previous_hashes: dict[str, str] | None = None,
    suppressed_fingerprints: set[str] | None = None,
    internet_facing_modules: set[str] | None = None,
    today: date | None = None,
) -> ScanResult:
    settings = settings or get_settings()
    root = root.resolve()
    started = time.monotonic()
    cfg = ScanConfig.load(root)
    rel_files = walk_files(root, cfg)
    modules = discover_modules(root, rel_files, cfg)
    files = classify_files(root, rel_files, modules, settings.max_file_scan_bytes)

    hashes = {f.path: file_sha256(root / f.path) for f in files}
    changed: set[str] | None = None
    if previous_hashes is not None:
        changed = {p for p, h in hashes.items() if previous_hashes.get(p) != h}
    scoped = [f for f in files if changed is None or f.path in changed]

    with ThreadPoolExecutor(max_workers=4) as pool:
        fut_a = pool.submit(semgrep_analyzer.run, root, files, settings, None, changed)
        fut_b = pool.submit(secrets.run, root, scoped, settings.max_file_scan_bytes)
        fut_c = pool.submit(config_analyzer.run, root, scoped, settings.max_file_scan_bytes)
        fut_d = pool.submit(manifests.run, root, files, modules, today)
        semgrep_run = fut_a.result()
        raw: list[Finding] = [*semgrep_run.findings, *fut_b.result(), *fut_c.result()]
        dep = fut_d.result()
    raw.extend(dep.findings)

    findings = normalise(root, raw, files, suppressed_fingerprints or set(), internet_facing_modules or set())
    duration = round(time.monotonic() - started, 2)
    stats = {
        "files": len(files),
        "files_scanned": len(scoped),
        "modules": len(modules),
        "findings": len([f for f in findings if f.status == "open"]),
        "suppressed": len([f for f in findings if f.status == "suppressed"]),
        "components": len(dep.components),
        "semgrep_mode": semgrep_run.mode,
        "semgrep_errors": semgrep_run.errors,
        "duration_s": duration,
        "incremental": changed is not None,
    }
    log.info("scan_complete", **{k: v for k, v in stats.items() if k != "semgrep_mode"})
    return ScanResult(root=str(root), modules=modules, files=files, findings=findings, components=dep.components,
                      stats=stats, file_hashes=hashes, changed_files=changed)


def normalise(root: Path, raw: list[Finding], files: list[SourceFile], suppressed: set[str],
              internet_facing_modules: set[str]) -> list[Finding]:
    catalog = load_catalog()
    by_path = {f.path: f for f in files}
    cache: dict[str, list[str]] = {}
    out: list[Finding] = []
    seen: set[str] = set()

    def lines_of(rel: str) -> list[str]:
        if rel not in cache:
            try:
                cache[rel] = (root / rel).read_text(encoding="utf-8", errors="ignore").splitlines()
            except OSError:
                cache[rel] = []
        return cache[rel]

    for f in raw:
        rule = catalog.get(f.rule_id)
        if rule is None:
            log.warning("unknown_rule", rule_id=f.rule_id)
            continue
        sf = by_path.get(f.file)
        lines = lines_of(f.file) if f.file else []
        line_content = lines[f.line - 1] if 0 < f.line <= len(lines) else f.snippet
        if sf is not None:
            f.module = sf.module

        adjustments: list[str] = []
        severity = rule.severity
        confidence = min(rule.confidence, f.confidence, key=lambda c: c.rank)
        if sf is not None and sf.is_test:
            if f.rule_id == "CFG-SECRET-001" and _PLACEHOLDER_HINT.search(line_content):
                continue
            severity = severity.shift(-1)
            adjustments.append("test file: -1 severity")
        if rule.area == Area.APP and f.module in internet_facing_modules:
            severity = severity.shift(+1)
            adjustments.append("internet-facing module: +1 severity")
        if f.rule_id == "CFG-SECRET-001" and confidence == Confidence.LOW:
            adjustments.append("low entropy / placeholder-like: not counted")

        f.severity = severity
        f.confidence = confidence
        f.snippet = secrets.mask_secrets((line_content or f.snippet).strip())[:SNIPPET_MAX]
        f.compute_fingerprint(line_content or f.snippet)
        if adjustments:
            f.evidence["adjustments"] = adjustments
        if not f.message:
            f.message = rule.title

        ignore = _inline_ignore(lines, f.line, f.rule_id)
        if ignore is not None:
            f.status = "suppressed"
            f.evidence["suppression"] = {"source": "inline", "reason": ignore}
        elif f.fingerprint in suppressed:
            f.status = "suppressed"
            f.evidence["suppression"] = {"source": "api"}

        if f.fingerprint in seen:
            continue
        seen.add(f.fingerprint)
        out.append(f)
    out.sort(key=lambda x: (x.file, x.line, x.rule_id))
    return out


def _inline_ignore(lines: list[str], line: int, rule_id: str) -> str | None:
    for candidate in (line, line - 1):
        if 0 < candidate <= len(lines):
            m = _INLINE_IGNORE.search(lines[candidate - 1])
            if m and m.group(1) == rule_id:
                return (m.group(2) or "").strip()[:200] or "no reason given"
    return None
