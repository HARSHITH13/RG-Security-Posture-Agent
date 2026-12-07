from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from app.core.config import get_settings
from app.core.models import Area, Confidence, Rule, Severity


def _load_yaml(path: Path) -> Any:
    with path.open(encoding="utf-8") as fh:
        return yaml.safe_load(fh)


@lru_cache(maxsize=4)
def load_catalog(rules_dir: Path | None = None) -> dict[str, Rule]:
    base = rules_dir or get_settings().rules_dir
    data = _load_yaml(base / "catalog.yaml")
    catalog: dict[str, Rule] = {}
    for raw in data["rules"]:
        rule = Rule(
            id=raw["id"],
            area=Area(raw["area"]),
            title=raw["title"],
            severity=Severity(raw["severity"]),
            owasp_id=raw["owasp"],
            st011_id=raw.get("st011"),
            cwe=raw.get("cwe"),
            confidence=Confidence(raw["confidence"]),
            remediation=raw["remediation"],
            version=int(raw.get("version", 1)),
        )
        catalog[rule.id] = rule
    return catalog


@lru_cache(maxsize=4)
def load_yaml_rules_file(name: str, rules_dir: Path | None = None) -> Any:
    base = rules_dir or get_settings().rules_dir
    return _load_yaml(base / name)
