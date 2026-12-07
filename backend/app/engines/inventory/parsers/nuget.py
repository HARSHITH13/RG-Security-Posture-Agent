from __future__ import annotations

import json
from pathlib import Path, PurePosixPath

from defusedxml import ElementTree

from app.core.models import ComponentUse
from app.engines.inventory.parsers.common import ParseResult, dep_finding, find_line, read_text
from app.engines.inventory.purl import versionless_purl
from app.observability.logging import get_logger

log = get_logger(__name__)


def parse_csproj(root: Path, rel: str, module: str) -> ParseResult:
    result = ParseResult()
    text = read_text(root, rel)
    try:
        project = ElementTree.fromstring(text)
    except ElementTree.ParseError:
        return result
    mod_dir = PurePosixPath(rel).parent
    lock_rel = str(mod_dir / "packages.lock.json") if str(mod_dir) != "." else "packages.lock.json"
    locked: dict[str, str] = {}
    if (root / lock_rel).is_file():
        try:
            lock = json.loads(read_text(root, lock_rel))
            for framework in (lock.get("dependencies") or {}).values():
                for name, meta in framework.items():
                    if isinstance(meta, dict) and meta.get("resolved"):
                        locked[name.lower()] = meta["resolved"]
        except json.JSONDecodeError:
            log.warning("invalid_nuget_lockfile", file=lock_rel)
    refs = [el for el in project.iter() if el.tag.split("}")[-1] == "PackageReference"]
    for ref in refs:
        name = ref.get("Include")
        if not name:
            continue
        spec = ref.get("Version") or ""
        if not spec:
            for child in ref:
                if child.tag.split("}")[-1] == "Version" and child.text:
                    spec = child.text.strip()
        line = find_line(text, f'"{name}"')
        if "*" in spec or spec[:1] in "[(":
            result.findings.append(dep_finding("DEP-PIN-001", rel, text, line,
                                               f"{name} uses floating/range version '{spec}'"))
        version = locked.get(name.lower()) or (spec if spec and spec[:1].isdigit() and "*" not in spec else None)
        result.components.append(ComponentUse(
            ecosystem="nuget", name=name, version=version, purl=versionless_purl("nuget", name),
            version_source="lockfile" if name.lower() in locked else "manifest", module=module,
            evidence={"file": rel, "line": line, "spec": spec}))
    if refs and not locked:
        result.findings.append(dep_finding("DEP-LOCK-001", rel, text, 1,
                                           "Project has no packages.lock.json (RestorePackagesWithLockFile)"))
    return result
