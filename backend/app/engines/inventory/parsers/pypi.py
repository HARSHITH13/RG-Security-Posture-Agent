from __future__ import annotations

import re
import tomllib
from pathlib import Path, PurePosixPath

from app.core.models import ComponentUse
from app.engines.inventory.parsers.common import ParseResult, dep_finding, find_line, read_text
from app.engines.inventory.purl import normalise_name, versionless_purl

_REQ = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$")
_PINNED = re.compile(r"^===?\s*([A-Za-z0-9._+!-]+)\s*$")
PY_LOCKFILES = ("poetry.lock", "uv.lock", "pdm.lock", "Pipfile.lock")


def parse_requirements(root: Path, rel: str, module: str) -> ParseResult:
    result = ParseResult()
    text = read_text(root, rel)
    for idx, raw in enumerate(text.splitlines(), start=1):
        line = raw.split(" #", 1)[0].strip()
        if not line or line.startswith("#"):
            continue
        lower = line.lower()
        if lower.startswith(("--index-url", "-i ", "--extra-index-url", "--trusted-host", "-f ", "--find-links")):
            if "http://" in lower or lower.startswith(("--extra-index-url", "--trusted-host")):
                result.findings.append(dep_finding("DEP-SRC-001", rel, text, idx,
                                                   "Package index is insecure or allows dependency confusion"))
            continue
        if lower.startswith(("-r ", "-c ", "--requirement", "--constraint")):
            continue
        if lower.startswith("-e ") or "git+" in lower or re.search(r"@\s*https?://", lower) or lower.startswith("http"):
            result.findings.append(dep_finding("DEP-SRC-001", rel, text, idx,
                                               "Dependency installed from a VCS/URL source"))
            continue
        m = _REQ.match(line.split(";", 1)[0])
        if not m:
            continue
        name, spec = m.group(1), m.group(3).strip()
        pinned = _PINNED.match(spec)
        if not pinned:
            result.findings.append(dep_finding("DEP-PIN-001", rel, text, idx,
                                               f"{name} is not pinned to an exact version", spec=spec or "(none)"))
        result.components.append(ComponentUse(
            ecosystem="pypi", name=normalise_name("pypi", name), version=pinned.group(1) if pinned else None,
            purl=versionless_purl("pypi", name), version_source="lockfile" if pinned else "manifest",
            module=module, evidence={"file": rel, "line": idx, "spec": spec}))
    return result


def parse_pyproject(root: Path, rel: str, module: str) -> ParseResult:
    result = ParseResult()
    text = read_text(root, rel)
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return result
    mod_dir = root / PurePosixPath(rel).parent
    deps: list[str] = list((data.get("project") or {}).get("dependencies") or [])
    poetry = ((data.get("tool") or {}).get("poetry") or {}).get("dependencies") or {}
    deps += [f"{k}{v if isinstance(v, str) and v[:1] in '<>=!~^' else ''}" for k, v in poetry.items() if k != "python"]
    if not deps:
        return result
    lock = next((name for name in PY_LOCKFILES if (mod_dir / name).is_file()), None)
    if lock is None:
        result.findings.append(dep_finding("DEP-LOCK-001", rel, text, 1, "pyproject.toml has no lockfile"))
        for dep in deps:
            m = _REQ.match(dep.split(";", 1)[0])
            if not m:
                continue
            pinned = _PINNED.match(m.group(3).strip())
            result.components.append(ComponentUse(
                ecosystem="pypi", name=normalise_name("pypi", m.group(1)),
                version=pinned.group(1) if pinned else None, purl=versionless_purl("pypi", m.group(1)),
                version_source="manifest", module=module,
                evidence={"file": rel, "line": find_line(text, m.group(1)), "spec": m.group(3)}))
    elif lock == "poetry.lock" or lock == "uv.lock":
        lock_rel = str(PurePosixPath(rel).parent / lock) if str(PurePosixPath(rel).parent) != "." else lock
        result.components.extend(_parse_toml_lock(root, lock_rel, module))
    return result


def _parse_toml_lock(root: Path, lock_rel: str, module: str) -> list[ComponentUse]:
    text = read_text(root, lock_rel)
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return []
    out = []
    for pkg in data.get("package", []):
        name, version = pkg.get("name"), pkg.get("version")
        if not name or not version:
            continue
        out.append(ComponentUse(
            ecosystem="pypi", name=normalise_name("pypi", name), version=str(version),
            purl=versionless_purl("pypi", name), version_source="lockfile", module=module,
            evidence={"file": lock_rel, "line": find_line(text, f'name = "{name}"'), "version": version}))
    return out
