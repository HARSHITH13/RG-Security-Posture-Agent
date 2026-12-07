"""Ecosystem-aware version comparison (univers) with a loose fallback for CPE/generic versions."""

from __future__ import annotations

import contextlib
import re
from functools import total_ordering
from typing import Any

from univers.versions import GolangVersion, MavenVersion, NugetVersion, PypiVersion, SemverVersion

VERSION_CLASSES: dict[str, Any] = {
    "npm": SemverVersion,
    "pypi": PypiVersion,
    "maven": MavenVersion,
    "nuget": NugetVersion,
    "golang": GolangVersion,
}
_SPLIT = re.compile(r"[.\-_+]")


@total_ordering
class LooseVersion:
    """Numeric-aware dotted version for ecosystems without a formal scheme (CPE, runtimes)."""

    def __init__(self, value: str) -> None:
        self.value = value.strip().lstrip("vV")
        parts: list[tuple[int, int | str]] = []
        for token in _SPLIT.split(self.value):
            if not token:
                continue
            if token.isdigit():
                parts.append((1, int(token)))
            else:
                m = re.match(r"(\d+)(.*)", token)
                if m:
                    parts.append((1, int(m.group(1))))
                    if m.group(2):
                        parts.append((0, m.group(2).lower()))
                else:
                    parts.append((0, token.lower()))
        while parts and parts[-1] == (1, 0):
            parts.pop()
        self.key = tuple(parts)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, LooseVersion) and self.key == other.key

    def __lt__(self, other: LooseVersion) -> bool:
        return self.key < other.key

    def __hash__(self) -> int:
        return hash(self.key)


def parse_pair(ecosystem: str | None, a: str, b: str) -> tuple[Any, Any]:
    cls = VERSION_CLASSES.get((ecosystem or "").lower())
    if cls is not None:
        with contextlib.suppress(Exception):  # unparsable for the scheme -> loose comparison below
            return cls(a), cls(b)
    return LooseVersion(a), LooseVersion(b)


def compare(ecosystem: str | None, a: str, b: str) -> int:
    x, y = parse_pair(ecosystem, a, b)
    return (x > y) - (x < y)


def in_range(ecosystem: str | None, version: str, rng: dict[str, str | None]) -> bool:
    if rng.get("exact"):
        return compare(ecosystem, version, str(rng["exact"])) == 0
    introduced, after = rng.get("introduced"), rng.get("after")
    fixed, last = rng.get("fixed"), rng.get("last_affected")
    if introduced and introduced != "0" and compare(ecosystem, version, introduced) < 0:
        return False
    if after and compare(ecosystem, version, after) <= 0:
        return False
    if fixed and compare(ecosystem, version, fixed) >= 0:
        return False
    return not (last and compare(ecosystem, version, last) > 0)


def evaluate(ecosystem: str | None, version: str, ranges: list[dict[str, str | None]]
             ) -> tuple[bool | None, dict[str, str | None] | None]:
    """Return (affected?, matching range). ``None`` when no range data or the version cannot be evaluated."""
    if not ranges:
        return None, None
    try:
        for rng in ranges:
            if in_range(ecosystem, version, rng):
                return True, rng
    except Exception:
        return None, None
    return False, None


def range_text(rng: dict[str, str | None]) -> str:
    if rng.get("exact"):
        return f"={rng['exact']}"
    parts = []
    if rng.get("introduced") and rng["introduced"] != "0":
        parts.append(f">={rng['introduced']}")
    if rng.get("after"):
        parts.append(f">{rng['after']}")
    if rng.get("fixed"):
        parts.append(f"<{rng['fixed']}")
    if rng.get("last_affected"):
        parts.append(f"<={rng['last_affected']}")
    return ", ".join(parts) or "all versions"
