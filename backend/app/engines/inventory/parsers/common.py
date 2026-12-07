"""Shared helpers for manifest parsers."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from app.core.models import ComponentUse, Finding


@dataclass
class ParseResult:
    components: list[ComponentUse] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    def extend(self, other: ParseResult) -> None:
        self.components.extend(other.components)
        self.findings.extend(other.findings)


def read_text(root: Path, rel: str) -> str:
    return (root / rel).read_text(encoding="utf-8", errors="replace")


def find_line(text: str, needle: str, default: int = 1) -> int:
    idx = text.find(needle)
    if idx < 0:
        return default
    return text.count("\n", 0, idx) + 1


def line_at(text: str, line: int) -> str:
    lines = text.splitlines()
    return lines[line - 1] if 0 < line <= len(lines) else ""


def dep_finding(rule_id: str, rel: str, text: str, line: int, message: str, **evidence: object) -> Finding:
    snippet = line_at(text, line).strip()
    return Finding(rule_id=rule_id, file=rel, line=line, snippet=snippet, message=message, evidence=dict(evidence))
