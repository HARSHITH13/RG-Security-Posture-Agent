"""Rule-pack fixture tests: each `ruleid:` annotation must match on the next code line; `ok:` must not.

Runs Semgrep once over tests/rules/fixtures (native or docker, per RGSEC_SEMGREP_MODE).
"""

from __future__ import annotations

import re
import shutil
from collections import defaultdict
from pathlib import Path

import pytest

from app.core.config import get_settings
from app.core.models import SourceFile
from app.engines.scanner.analyzers import semgrep as semgrep_analyzer
from app.engines.scanner.modules import LANG_BY_EXT

FIXTURES = Path(__file__).parent / "fixtures"
_ANNOT = re.compile(r"(?:#|//)\s*(ruleid|ok):\s*([\w.-]+)")

pytestmark = pytest.mark.skipif(
    not (shutil.which("semgrep") or shutil.which("docker")), reason="semgrep/docker not installed"
)


def _expectations() -> tuple[dict[tuple[str, int], set[str]], dict[tuple[str, int], set[str]]]:
    expect: dict[tuple[str, int], set[str]] = defaultdict(set)
    forbid: dict[tuple[str, int], set[str]] = defaultdict(set)
    for path in sorted(FIXTURES.iterdir()):
        lines = path.read_text(encoding="utf-8").splitlines()
        for idx, line in enumerate(lines, start=1):
            m = _ANNOT.search(line)
            if not m:
                continue
            target = idx + 1
            while target <= len(lines) and _ANNOT.search(lines[target - 1]):
                target += 1
            rule = m.group(2).split(".")[0]
            (expect if m.group(1) == "ruleid" else forbid)[(path.name, target)].add(rule)
    return expect, forbid


@pytest.fixture(scope="module")
def semgrep_hits() -> set[tuple[str, int, str]]:
    files = [
        SourceFile(path=p.name, module=".", language=LANG_BY_EXT.get(p.suffix), is_test=False, is_vendored=False,
                   is_generated=False, size=p.stat().st_size)
        for p in FIXTURES.iterdir()
    ]
    settings = get_settings()
    run = semgrep_analyzer.run(FIXTURES, files, settings)
    assert run.errors == 0
    return {(f.file, f.line, f.rule_id) for f in run.findings}


def test_every_rule_has_fixtures() -> None:
    rules = {p.stem.upper() for p in (get_settings().rules_dir / "semgrep").glob("*.yaml")}
    expect, forbid = _expectations()
    for rule in rules:
        positives = sum(1 for rs in expect.values() if rule in rs)
        negatives = sum(1 for rs in forbid.values() if rule in rs)
        assert positives >= 2, f"{rule}: needs >= 2 positive fixtures, has {positives}"
        assert negatives >= 2, f"{rule}: needs >= 2 negative fixtures, has {negatives}"


def test_rule_fixtures(semgrep_hits: set[tuple[str, int, str]]) -> None:
    expect, forbid = _expectations()
    missed = [f"{file}:{line} expected {rule}" for (file, line), rules in expect.items() for rule in rules
              if (file, line, rule) not in semgrep_hits]
    false_pos = [f"{file}:{line} unexpected {rule}" for (file, line), rules in forbid.items() for rule in rules
                 if (file, line, rule) in semgrep_hits]
    assert not missed and not false_pos, "\n".join(missed + false_pos)
