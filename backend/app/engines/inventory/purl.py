from __future__ import annotations

import re

from packageurl import PackageURL

_PEP503 = re.compile(r"[-_.]+")


def normalise_name(ecosystem: str, name: str) -> str:
    if ecosystem == "pypi":
        return _PEP503.sub("-", name).lower()
    if ecosystem in ("nuget", "npm"):
        return name.lower()
    return name


def versionless_purl(ecosystem: str, name: str) -> str:
    """Build a versionless purl from an ecosystem-native name.

    maven names are ``group:artifact``; golang names are module paths; npm names may be ``@scope/name``.
    """
    eco = ecosystem.lower()
    name = normalise_name(eco, name)
    namespace: str | None = None
    pname = name
    if eco == "maven" and ":" in name:
        namespace, pname = name.split(":", 1)
    elif eco == "npm" and name.startswith("@") and "/" in name:
        namespace, pname = name.split("/", 1)
    elif eco in ("golang", "github", "docker") and "/" in name:
        namespace, pname = name.rsplit("/", 1)
    return PackageURL(type=eco, namespace=namespace, name=pname).to_string()


def purl_key(purl: str) -> str:
    """Canonical lower-case versionless key used for candidate lookups."""
    p = PackageURL.from_string(purl)
    ns = f"{p.namespace}/" if p.namespace else ""
    return f"pkg:{p.type}/{ns}{p.name}".lower()


OSV_ECOSYSTEMS = {
    "npm": "npm",
    "pypi": "pypi",
    "maven": "maven",
    "nuget": "nuget",
    "go": "golang",
    "golang": "golang",
}
