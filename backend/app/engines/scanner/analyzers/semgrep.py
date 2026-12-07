"""Analyzer A: Semgrep OSS (external process, LGPL) with the in-house rule pack only."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from app.core.config import Settings
from app.core.models import Finding, SourceFile
from app.observability.logging import get_logger

log = get_logger(__name__)
SEMGREP_LANGS = {"python", "javascript", "typescript", "java", "csharp", "go", "html"}


class SemgrepUnavailableError(RuntimeError):
    pass


@dataclass
class SemgrepRun:
    findings: list[Finding]
    errors: int
    mode: str


def _resolve_mode(settings: Settings) -> str:
    if settings.semgrep_mode != "auto":
        return settings.semgrep_mode
    if shutil.which("semgrep"):
        return "native"
    if shutil.which("docker"):
        return "docker"
    raise SemgrepUnavailableError("semgrep not found (install semgrep or docker, or set RGSEC_SEMGREP_MODE=off)")


def _semgrep_env(tmp: Path) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith(("SEMGREP_APP_TOKEN",))}
    settings_file = tmp / "settings.yml"
    settings_file.write_text("has_shown_metrics_notification: true\n", encoding="utf-8")
    env.update({"SEMGREP_SETTINGS_FILE": str(settings_file), "SEMGREP_ENABLE_VERSION_CHECK": "0",
                "SEMGREP_SEND_METRICS": "off", "PYTHONUTF8": "1"})
    return env


def run(root: Path, files: list[SourceFile], settings: Settings, rules_dir: Path | None = None,
        only_paths: set[str] | None = None) -> SemgrepRun:
    if settings.semgrep_mode == "off":
        return SemgrepRun([], 0, "off")
    mode = _resolve_mode(settings)
    rules = (rules_dir or settings.rules_dir / "semgrep").resolve()
    targets = [f.path for f in files if f.language in SEMGREP_LANGS and not f.is_vendored and not f.is_generated
               and f.size <= settings.max_file_scan_bytes and (only_paths is None or f.path in only_paths)]
    if not targets:
        return SemgrepRun([], 0, mode)
    common = ["--json", "--metrics=off", "--disable-version-check", "--no-git-ignore", "--quiet",
              "--timeout", "30", "--max-target-bytes", str(settings.max_file_scan_bytes)]
    # Targets are always passed explicitly: Semgrep's default ignore list (tests/, vendor/, ...) does not apply to
    # explicit targets, and we have already filtered vendored/generated files ourselves. Batches keep the command
    # line below the Windows limit.
    batches: list[list[str]] = [[]]
    size = 0
    for t in targets:
        if size + len(t) > 20_000 and batches[-1]:
            batches.append([])
            size = 0
        batches[-1].append(t)
        size += len(t) + 1

    findings: list[Finding] = []
    errors = 0
    with tempfile.TemporaryDirectory(prefix="rgsec-semgrep-") as tmpdir:
        tmp = Path(tmpdir)
        env = _semgrep_env(tmp)
        for batch in batches:
            if mode == "native":
                cmd = ["semgrep", "scan", "--config", str(rules), *common, *batch]
                cwd = root
            else:
                cmd = ["docker", "run", "--rm", "--network", "none",
                       "-v", f"{root.resolve()}:/src:ro", "-v", f"{rules}:/rules:ro", "-w", "/src",
                       settings.semgrep_docker_image, "semgrep", "scan", "--config", "/rules", *common, *batch]
                cwd = tmp
            proc = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, encoding="utf-8",
                                  errors="replace", timeout=settings.semgrep_timeout_s, check=False)
            if proc.returncode not in (0, 1) or not proc.stdout.strip():
                log.error("semgrep_failed", returncode=proc.returncode, stderr=proc.stderr[-2000:])
                raise RuntimeError(f"semgrep failed with exit code {proc.returncode}")
            part = parse_output(proc.stdout, root, files, mode)
            findings.extend(part.findings)
            errors += part.errors
    return SemgrepRun(findings, errors, mode)


def parse_output(stdout: str, root: Path, files: list[SourceFile], mode: str) -> SemgrepRun:
    data = json.loads(stdout)
    by_path = {f.path: f for f in files}
    root_resolved = root.resolve()
    seen: set[tuple[str, str, int]] = set()
    findings: list[Finding] = []
    for res in data.get("results", []):
        rule_id = (res.get("extra", {}).get("metadata") or {}).get("rgsec_rule")
        if not rule_id:
            continue
        raw_path = res["path"].replace("\\", "/")
        if raw_path.startswith("/src/"):
            rel = raw_path[len("/src/"):]
        elif Path(raw_path).is_absolute():
            try:
                rel = Path(raw_path).resolve().relative_to(root_resolved).as_posix()
            except ValueError:
                continue
        else:
            rel = PurePosixPath(raw_path).as_posix().removeprefix("./")
        line = int(res["start"]["line"])
        key = (rule_id, rel, line)
        if key in seen:
            continue
        seen.add(key)
        sf = by_path.get(rel)
        findings.append(Finding(
            rule_id=rule_id, file=rel, line=line, snippet="", module=sf.module if sf else ".",
            message=res.get("extra", {}).get("message", ""),
            evidence={"engine": "semgrep", "check_id": res.get("check_id", "").rsplit(".", 2)[-2:]},
        ))
    return SemgrepRun(findings, len(data.get("errors", [])), mode)
