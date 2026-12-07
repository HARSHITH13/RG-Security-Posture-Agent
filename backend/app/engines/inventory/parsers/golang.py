from __future__ import annotations

import re
from pathlib import Path, PurePosixPath

from app.core.models import ComponentUse
from app.engines.inventory.parsers.common import ParseResult, dep_finding, read_text
from app.engines.inventory.purl import versionless_purl

_REQ_LINE = re.compile(r"^\s*([\w.\-/~]+)\s+(v[\w.\-+]+)")


def parse_gomod(root: Path, rel: str, module: str) -> ParseResult:
    result = ParseResult()
    text = read_text(root, rel)
    in_block = False
    for idx, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("//", 1)[0].rstrip()
        stripped = line.strip()
        if stripped.startswith("require ("):
            in_block = True
            continue
        if in_block and stripped == ")":
            in_block = False
            continue
        target = stripped[len("require "):] if stripped.startswith("require ") else (stripped if in_block else "")
        m = _REQ_LINE.match(target)
        if not m:
            continue
        name, version = m.group(1), m.group(2)
        result.components.append(ComponentUse(
            ecosystem="golang", name=name, version=version.lstrip("v"), purl=versionless_purl("golang", name),
            version_source="lockfile", module=module, direct="// indirect" not in raw,
            evidence={"file": rel, "line": idx, "version": version}))
    sum_path = root / PurePosixPath(rel).parent / "go.sum"
    if result.components and not sum_path.is_file():
        result.findings.append(dep_finding("DEP-LOCK-001", rel, text, 1, "go.mod has no go.sum"))
    return result
