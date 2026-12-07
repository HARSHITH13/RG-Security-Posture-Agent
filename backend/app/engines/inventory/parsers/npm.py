from __future__ import annotations

import json
import re
from pathlib import Path, PurePosixPath

from app.core.models import ComponentUse
from app.engines.inventory.parsers.common import ParseResult, dep_finding, find_line, read_text
from app.engines.inventory.purl import versionless_purl

LOCKFILES = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml")
_UNTRUSTED_SPEC = re.compile(r"^(git\+|git://|github:|gitlab:|bitbucket:|https?://|file:)", re.I)
_ALWAYS_UNPINNED = re.compile(r"^(\*|latest|x|>=?|\|\||.*\s-\s.*|.*\.x$)", re.I)
_RANGE = re.compile(r"^[\^~]")


def parse_npm(root: Path, manifest: str, module: str) -> ParseResult:
    result = ParseResult()
    text = read_text(root, manifest)
    try:
        pkg = json.loads(text)
    except json.JSONDecodeError:
        return result
    mod_dir = PurePosixPath(manifest).parent
    lock_rel = next((str(mod_dir / name) if str(mod_dir) != "." else name
                     for name in LOCKFILES if (root / mod_dir / name).is_file()), None)

    declared: dict[str, tuple[str, bool]] = {}
    for section, direct in (("dependencies", True), ("devDependencies", True), ("optionalDependencies", True)):
        for name, spec in (pkg.get(section) or {}).items():
            if isinstance(spec, str):
                declared[name] = (spec.strip(), direct)

    for name, (spec, _direct) in declared.items():
        line = find_line(text, f'"{name}"')
        if _UNTRUSTED_SPEC.match(spec):
            result.findings.append(dep_finding("DEP-SRC-001", manifest, text, line,
                                               f"{name} is installed from {spec.split(':', 1)[0]} URL", spec=spec))
        elif _ALWAYS_UNPINNED.match(spec) or (lock_rel is None and _RANGE.match(spec)):
            result.findings.append(dep_finding("DEP-PIN-001", manifest, text, line,
                                               f"{name} uses non-pinned version '{spec}'", spec=spec))

    if lock_rel is None:
        if declared:
            result.findings.append(dep_finding("DEP-LOCK-001", manifest, text, 1,
                                               "package.json has no lockfile", manifest=manifest))
        for name, (spec, direct) in declared.items():
            version = spec if re.fullmatch(r"\d+\.\d+\.\d+([-.+][\w.]+)?", spec) else None
            result.components.append(ComponentUse(
                ecosystem="npm", name=name, version=version, purl=versionless_purl("npm", name),
                version_source="manifest", module=module, direct=direct,
                evidence={"file": manifest, "line": find_line(text, f'"{name}"'), "spec": spec}))
        return result

    if lock_rel.endswith(".json"):
        result.components.extend(_parse_package_lock(root, lock_rel, module, set(declared)))
    return result


def _parse_package_lock(root: Path, lock_rel: str, module: str, direct_names: set[str]) -> list[ComponentUse]:
    text = read_text(root, lock_rel)
    try:
        lock = json.loads(text)
    except json.JSONDecodeError:
        return []
    out: list[ComponentUse] = []
    packages = lock.get("packages")
    if isinstance(packages, dict):
        for key, meta in packages.items():
            if not key or not isinstance(meta, dict) or "version" not in meta:
                continue
            name = meta.get("name") or key.split("node_modules/")[-1]
            out.append(ComponentUse(
                ecosystem="npm", name=name, version=str(meta["version"]), purl=versionless_purl("npm", name),
                version_source="lockfile", module=module, direct=name in direct_names and key.count("node_modules/") == 1,
                evidence={"file": lock_rel, "line": find_line(text, f'"{key}"'), "version": meta["version"]}))
        return out
    for name, meta in (lock.get("dependencies") or {}).items():  # lockfile v1
        if isinstance(meta, dict) and "version" in meta:
            out.append(ComponentUse(
                ecosystem="npm", name=name, version=str(meta["version"]), purl=versionless_purl("npm", name),
                version_source="lockfile", module=module, direct=name in direct_names,
                evidence={"file": lock_rel, "line": find_line(text, f'"{name}"'), "version": meta["version"]}))
    return out


def parse_npmrc(root: Path, rel: str) -> ParseResult:
    result = ParseResult()
    text = read_text(root, rel)
    for idx, line in enumerate(text.splitlines(), start=1):
        if re.match(r"\s*(@[\w-]+:)?registry\s*=\s*http://", line, re.I):
            result.findings.append(dep_finding("DEP-SRC-001", rel, text, idx, "npm registry configured over plain HTTP"))
    return result
