from __future__ import annotations

import re
from pathlib import Path

from defusedxml import ElementTree

from app.core.models import ComponentUse
from app.engines.inventory.parsers.common import ParseResult, dep_finding, find_line, read_text
from app.engines.inventory.purl import versionless_purl

_PROP = re.compile(r"\$\{([^}]+)\}")


def _strip_ns(tag: str) -> str:
    return tag.split("}", 1)[-1]


def _child(el, name: str):  # type: ignore[no-untyped-def]
    for c in el:
        if _strip_ns(c.tag) == name:
            return c
    return None


def _text(el, name: str) -> str | None:  # type: ignore[no-untyped-def]
    c = _child(el, name)
    return c.text.strip() if c is not None and c.text else None


def parse_pom(root: Path, rel: str, module: str) -> ParseResult:
    result = ParseResult()
    text = read_text(root, rel)
    try:
        project = ElementTree.fromstring(text)
    except ElementTree.ParseError:
        return result
    props: dict[str, str] = {}
    props_el = _child(project, "properties")
    if props_el is not None:
        for p in props_el:
            if p.text:
                props[_strip_ns(p.tag)] = p.text.strip()
    for key in ("version", "groupId"):
        val = _text(project, key)
        if val:
            props[f"project.{key}"] = val

    def resolve(value: str | None) -> str | None:
        if value is None:
            return None
        return _PROP.sub(lambda m: props.get(m.group(1), m.group(0)), value)

    deps_el = _child(project, "dependencies")
    for dep in list(deps_el) if deps_el is not None else []:
        if _strip_ns(dep.tag) != "dependency":
            continue
        group, artifact = _text(dep, "groupId"), _text(dep, "artifactId")
        if not group or not artifact:
            continue
        version = resolve(_text(dep, "version"))
        line = find_line(text, f"<artifactId>{artifact}</artifactId>")
        if version and (version[:1] in "[(" or "LATEST" in version or "RELEASE" in version or "${" in version):
            result.findings.append(dep_finding("DEP-PIN-001", rel, text, line,
                                               f"{group}:{artifact} uses a version range '{version}'"))
            version = None
        name = f"{resolve(group)}:{artifact}"
        result.components.append(ComponentUse(
            ecosystem="maven", name=name, version=version, purl=versionless_purl("maven", name),
            version_source="manifest", module=module, evidence={"file": rel, "line": line, "version": version}))

    for repos_tag in ("repositories", "pluginRepositories"):
        repos = _child(project, repos_tag)
        for repo in list(repos) if repos is not None else []:
            url = _text(repo, "url") or ""
            if url.lower().startswith("http://"):
                result.findings.append(dep_finding("DEP-SRC-001", rel, text, find_line(text, url),
                                                   f"Maven repository over plain HTTP: {url}"))
    return result
