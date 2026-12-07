"""Analyzer D: manifests & lockfiles -> component inventory + DEP-* supply-chain findings."""

from __future__ import annotations

from datetime import date
from pathlib import Path, PurePosixPath

from app.core.models import Finding, Module, SourceFile
from app.engines.inventory.manual_inventory import MANUAL_INVENTORY_NAMES, parse_manual_inventory
from app.engines.inventory.parsers.common import ParseResult
from app.engines.inventory.parsers.golang import parse_gomod
from app.engines.inventory.parsers.maven import parse_pom
from app.engines.inventory.parsers.npm import parse_npm, parse_npmrc
from app.engines.inventory.parsers.nuget import parse_csproj
from app.engines.inventory.parsers.pypi import parse_pyproject, parse_requirements
from app.engines.inventory.parsers.runtime import parse_dockerfile, parse_github_workflow, parse_version_file

CODE_LANGS = {"python", "javascript", "typescript", "java", "csharp", "go"}


def run(root: Path, files: list[SourceFile], modules: list[Module], today: date | None = None) -> ParseResult:
    result = ParseResult()
    for sf in files:
        if sf.is_vendored:
            continue
        p = PurePosixPath(sf.path)
        name = p.name
        mod = sf.module
        if name in MANUAL_INVENTORY_NAMES:
            result.components.extend(parse_manual_inventory(root, sf.path))
            continue
        if sf.is_test:
            continue
        if name == "package.json":
            part = parse_npm(root, sf.path, mod)
        elif name == ".npmrc":
            part = parse_npmrc(root, sf.path)
        elif name.startswith("requirements") and name.endswith(".txt"):
            part = parse_requirements(root, sf.path, mod)
        elif name == "pyproject.toml":
            part = parse_pyproject(root, sf.path, mod)
        elif name == "pom.xml":
            part = parse_pom(root, sf.path, mod)
        elif name.endswith(".csproj"):
            part = parse_csproj(root, sf.path, mod)
        elif name == "go.mod":
            part = parse_gomod(root, sf.path, mod)
        elif name.startswith("Dockerfile"):
            part = parse_dockerfile(root, sf.path, mod, today)
        elif name in (".python-version", "runtime.txt", ".nvmrc", ".node-version"):
            part = parse_version_file(root, sf.path, mod, today)
        elif len(p.parts) >= 3 and p.parts[-3] == ".github" and p.parts[-2] == "workflows":
            part = parse_github_workflow(root, sf.path, mod)
        else:
            continue
        for f in part.findings:
            f.module = mod
        result.extend(part)

    result.findings.extend(_missing_inventory(files, modules))
    return result


def _missing_inventory(files: list[SourceFile], modules: list[Module]) -> list[Finding]:
    """DEP-INV-001: a module containing source code but no dependency manifest at all."""
    out: list[Finding] = []
    for mod in modules:
        if mod.manifests:
            continue
        code = [f for f in files if f.module == mod.name and f.language in CODE_LANGS
                and not f.is_test and not f.is_vendored]
        if mod.path == ".":
            code = [f for f in code if "/" not in f.path]
        if code:
            first = sorted(code, key=lambda f: f.path)[0]
            out.append(Finding(rule_id="DEP-INV-001", file=first.path, line=1, snippet="", module=mod.name,
                               message=f"Module {mod.name} has source code but no dependency manifest/SBOM"))
    return out
