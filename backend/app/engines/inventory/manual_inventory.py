"""Manual inventory file (``rgplus-inventory.yaml``): systems not discoverable from code/ARM."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from app.core.models import ComponentUse
from app.engines.inventory.parsers.common import find_line, read_text
from app.engines.inventory.purl import versionless_purl

MANUAL_INVENTORY_NAMES = ("rgplus-inventory.yaml", "rgplus-inventory.yml")
# Products treated as data stores unless the entry sets ``data_store`` explicitly (attack-path targets).
DATA_STORE_PRODUCTS = {"postgresql", "postgres", "mysql", "mariadb", "mssql", "sqlserver", "sql_server", "oracle",
                       "mongodb", "redis", "cosmosdb", "cassandra", "elasticsearch", "couchdb"}


def parse_manual_inventory(root: Path, rel: str) -> list[ComponentUse]:
    text = read_text(root, rel)
    data: Any = yaml.safe_load(text) or {}
    out: list[ComponentUse] = []
    for item in data.get("systems", []) if isinstance(data, dict) else []:
        if not isinstance(item, dict) or not item.get("product"):
            continue
        product = str(item["product"]).lower()
        vendor = str(item.get("vendor") or product).lower()
        ecosystem = str(item.get("ecosystem") or "generic").lower()
        purl = item.get("purl") or (
            versionless_purl(ecosystem, item["package"]) if item.get("package") else f"pkg:generic/{vendor}/{product}"
        )
        cpe = item.get("cpe") or f"cpe:2.3:a:{vendor}:{product}"
        out.append(ComponentUse(
            ecosystem=ecosystem, name=str(item.get("package") or product),
            version=str(item["version"]) if item.get("version") is not None else None,
            purl=purl, cpe=cpe, version_source="manual", module=None,
            resource=item.get("resource") or item.get("name"), owner_team=item.get("owner"),
            evidence={"file": rel, "line": find_line(text, str(item.get("name") or product)),
                      "internet_facing": item.get("internet_facing") is True,
                      "data_store": item["data_store"] is True if "data_store" in item
                      else product in DATA_STORE_PRODUCTS},
        ))
    return out
