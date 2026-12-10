from __future__ import annotations

from datetime import date
from pathlib import Path

from app.core.models import Module
from app.engines.scanner.analyzers import manifests
from app.engines.scanner.modules import ScanConfig, classify_files, discover_modules, walk_files


def _scan(root: Path, today: date = date(2026, 12, 4)):  # type: ignore[no-untyped-def]
    cfg = ScanConfig.load(root)
    rel = walk_files(root, cfg)
    mods = discover_modules(root, rel, cfg)
    files = classify_files(root, rel, mods, 1_000_000)
    return manifests.run(root, files, mods, today), mods


def _w(root: Path, rel: str, text: str) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def test_npm_pinning_lockfile_and_sources(tmp_path: Path) -> None:
    _w(tmp_path, "web/package.json",
       '{"dependencies": {"a": "^1.2.0", "b": "*", "c": "git+https://example.com/c.git", "d": "1.0.0"}}')
    result, _ = _scan(tmp_path)
    rules = sorted((f.rule_id, f.line) for f in result.findings)
    # without a lockfile ^ ranges are unpinned too, and DEP-LOCK-001 is raised
    assert ("DEP-LOCK-001", 1) in rules
    assert {r for r, _ in rules} == {"DEP-LOCK-001", "DEP-PIN-001", "DEP-SRC-001"}
    assert len([r for r in rules if r[0] == "DEP-PIN-001"]) == 2

    _w(tmp_path, "web/package-lock.json",
       '{"lockfileVersion": 3, "packages": {"": {}, "node_modules/a": {"version": "1.2.5"},'
       ' "node_modules/x/node_modules/a": {"version": "0.9.0"}}}')
    result, _ = _scan(tmp_path)
    assert "DEP-LOCK-001" not in {f.rule_id for f in result.findings}
    versions = sorted((c.name, c.version, c.direct) for c in result.components if c.ecosystem == "npm")
    assert versions == [("a", "0.9.0", False), ("a", "1.2.5", True)]


def test_requirements_and_index_urls(tmp_path: Path) -> None:
    _w(tmp_path, "svc/requirements.txt",
       "Flask==2.0.1\nrequests>=2.0\n--extra-index-url https://pypi.internal\ngit+https://x/y.git#egg=y\n")
    result, _ = _scan(tmp_path)
    assert sorted((f.rule_id, f.line) for f in result.findings) == [
        ("DEP-PIN-001", 2), ("DEP-SRC-001", 3), ("DEP-SRC-001", 4)]
    flask = next(c for c in result.components if c.name == "flask")
    assert flask.purl == "pkg:pypi/flask" and flask.version == "2.0.1"


def test_eol_runtime_and_unpinned_base_image(tmp_path: Path) -> None:
    _w(tmp_path, "svc/Dockerfile", "FROM python:3.8-slim AS build\nFROM build\nFROM redis\n")
    result, _ = _scan(tmp_path)
    assert sorted((f.rule_id, f.line) for f in result.findings) == [("DEP-OUT-001", 1), ("DEP-PIN-001", 3)]
    result_before_eol, _ = _scan(tmp_path, today=date(2024, 1, 1))
    assert "DEP-OUT-001" not in {f.rule_id for f in result_before_eol.findings}


def test_missing_inventory_and_declared_modules(tmp_path: Path) -> None:
    _w(tmp_path, ".rgsec.yaml", "modules:\n  - {path: scripts, name: scripts}\n")
    _w(tmp_path, "scripts/job.py", "print(1)\n")
    result, mods = _scan(tmp_path)
    assert any(isinstance(m, Module) and m.name == "scripts" for m in mods)
    assert [(f.rule_id, f.file) for f in result.findings] == [("DEP-INV-001", "scripts/job.py")]


def test_maven_property_resolution_and_ranges(tmp_path: Path) -> None:
    _w(tmp_path, "svc/pom.xml", """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <properties><lib.version>2.14.1</lib.version></properties>
  <dependencies>
    <dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId>
      <version>${lib.version}</version></dependency>
    <dependency><groupId>g</groupId><artifactId>ranged</artifactId><version>[1.0,2.0)</version></dependency>
  </dependencies>
</project>""")
    result, _ = _scan(tmp_path)
    log4j = next(c for c in result.components if c.name.endswith("log4j-core"))
    assert log4j.version == "2.14.1" and log4j.purl == "pkg:maven/org.apache.logging.log4j/log4j-core"
    assert [f.rule_id for f in result.findings] == ["DEP-PIN-001"]


def test_manual_inventory_exposure_flags(tmp_path: Path) -> None:
    from app.engines.inventory.manual_inventory import parse_manual_inventory

    _w(tmp_path, "rgplus-inventory.yaml", """systems:
  - {name: db, product: postgresql, version: "15.4"}
  - {name: cache, product: redis, version: "7.2", data_store: false}
  - {name: gw, product: nginx, version: "1.25", internet_facing: true}
  - {name: odd, product: nginx, internet_facing: "yes"}
""")
    flags = {c.resource: (c.evidence["internet_facing"], c.evidence["data_store"])
             for c in parse_manual_inventory(tmp_path, "rgplus-inventory.yaml")}
    # data stores default by product, explicit keys win; only a real boolean true marks exposure
    assert flags == {"db": (False, True), "cache": (False, False), "gw": (True, False), "odd": (False, False)}
