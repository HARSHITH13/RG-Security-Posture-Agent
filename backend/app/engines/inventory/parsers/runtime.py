"""Runtime/container/CI inventory: Dockerfile FROM, version files, GitHub Actions."""

from __future__ import annotations

import re
from datetime import date
from pathlib import Path, PurePosixPath

from app.core.models import ComponentUse
from app.engines.inventory.parsers.common import ParseResult, dep_finding, read_text
from app.engines.inventory.purl import versionless_purl
from app.engines.scanner.rules import load_yaml_rules_file

_FROM = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?([^\s]+)(?:\s+AS\s+(\S+))?", re.I)
_RUNTIME_IMAGES = {
    "python": "python",
    "node": "node",
    "mcr.microsoft.com/dotnet/aspnet": "dotnet",
    "mcr.microsoft.com/dotnet/runtime": "dotnet",
    "mcr.microsoft.com/dotnet/sdk": "dotnet",
    "postgres": "postgresql",
}


def _eol_check(runtime: str, version: str, rel: str, text: str, line: int, today: date) -> list:  # type: ignore[type-arg]
    eol_table = (load_yaml_rules_file("eol.yaml").get("runtimes") or {}).get(runtime) or {}
    for cycle, eol in eol_table.items():
        cycle = str(cycle)
        if (version == cycle or version.startswith(cycle + ".")) and eol and date.fromisoformat(str(eol)) <= today:
            return [dep_finding("DEP-OUT-001", rel, text, line,
                                f"{runtime} {cycle} is end-of-life since {eol}", runtime=runtime, cycle=cycle, eol=str(eol))]
    return []


def parse_dockerfile(root: Path, rel: str, module: str, today: date | None = None) -> ParseResult:
    today = today or date.today()
    result = ParseResult()
    text = read_text(root, rel)
    stages: set[str] = set()
    for idx, raw in enumerate(text.splitlines(), start=1):
        m = _FROM.match(raw)
        if not m:
            continue
        image_ref, alias = m.group(1), m.group(2)
        if alias:
            stages.add(alias.lower())
        if image_ref.lower() in stages or image_ref.lower() == "scratch":
            continue
        ref, _, digest = image_ref.partition("@")
        if ":" in ref.rsplit("/", 1)[-1]:
            image, tag = ref.rsplit(":", 1)
        else:
            image, tag = ref, ""
        if not digest and (not tag or tag == "latest"):
            result.findings.append(dep_finding("DEP-PIN-001", rel, text, idx,
                                               f"Base image {image_ref} is not pinned to a version tag"))
        result.components.append(ComponentUse(
            ecosystem="docker", name=image, version=tag or None, purl=versionless_purl("docker", image),
            version_source="manifest", module=module, evidence={"file": rel, "line": idx, "image": image_ref}))
        runtime = _RUNTIME_IMAGES.get(image.removeprefix("docker.io/").removeprefix("library/"))
        if runtime and tag:
            version = re.match(r"[\d.]+", tag)
            if version:
                v = version.group(0).rstrip(".")
                result.components.append(ComponentUse(
                    ecosystem="generic", name=runtime, version=v, purl=f"pkg:generic/{runtime}",
                    version_source="manifest", module=module, evidence={"file": rel, "line": idx, "image": image_ref}))
                result.findings.extend(_eol_check(runtime, v, rel, text, idx, today))
    return result


_VERSION_FILES = {".python-version": "python", "runtime.txt": "python", ".nvmrc": "node", ".node-version": "node"}


def parse_version_file(root: Path, rel: str, module: str, today: date | None = None) -> ParseResult:
    today = today or date.today()
    result = ParseResult()
    runtime = _VERSION_FILES.get(PurePosixPath(rel).name)
    if not runtime:
        return result
    text = read_text(root, rel)
    m = re.search(r"(\d+(?:\.\d+){0,2})", text)
    if not m:
        return result
    v = m.group(1)
    result.components.append(ComponentUse(
        ecosystem="generic", name=runtime, version=v, purl=f"pkg:generic/{runtime}",
        version_source="manifest", module=module, evidence={"file": rel, "line": 1}))
    result.findings.extend(_eol_check(runtime, v, rel, text, 1, today))
    return result


_USES = re.compile(r"^\s*-?\s*uses:\s*([\w.\-]+/[\w.\-/]+)@([\w.\-]+)")


def parse_github_workflow(root: Path, rel: str, module: str) -> ParseResult:
    result = ParseResult()
    text = read_text(root, rel)
    for idx, raw in enumerate(text.splitlines(), start=1):
        m = _USES.match(raw)
        if m:
            name, ref = m.group(1), m.group(2)
            result.components.append(ComponentUse(
                ecosystem="github", name=name, version=ref, purl=versionless_purl("github", name),
                version_source="manifest", module=module, evidence={"file": rel, "line": idx}))
    return result
