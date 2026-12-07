"""Analyzer B: hard-coded credential detection (pattern + entropy + placeholder filter) and snippet masking."""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from app.core.models import Confidence, Finding, SourceFile

TEXT_LANGS = {"python", "javascript", "typescript", "java", "csharp", "go", "terraform", "yaml", "json", "xml",
              "properties", "dotenv", "ini", "toml", "shell", "powershell", "dockerfile", "html"}
SKIP_NAMES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "uv.lock", "go.sum",
              "packages.lock.json", "Pipfile.lock"}
CODE_LANGS = {"python", "javascript", "typescript", "java", "csharp", "go"}

PLACEHOLDER = re.compile(
    r"(?i)(changeme|change_me|example|sample|dummy|placeholder|your[_-]|xxx+|\*{3,}|<[^>]+>|\$\{|\{\{|%\(|"
    r"os\.environ|process\.env|getenv|@Microsoft\.KeyVault|redacted|test(pass|password|secret)?$|^password$|^secret$)"
)


@dataclass(frozen=True)
class SecretPattern:
    name: str
    regex: re.Pattern[str]
    group: int  # capture group holding the secret value
    min_entropy: float  # below -> low confidence


PATTERNS = [
    SecretPattern("private-key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----()"), 0, 0.0),
    SecretPattern("aws-access-key", re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"), 1, 3.0),
    SecretPattern("github-token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,})\b"), 1, 3.0),
    SecretPattern("azure-storage-key", re.compile(r"AccountKey=([A-Za-z0-9+/=]{40,})"), 1, 3.5),
    SecretPattern("connection-string-url",
                  re.compile(r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql)://"
                             r"[^:@/\s'\"]+:([^@\s'\"]{4,})@"), 1, 2.5),
    SecretPattern("connection-string-kv", re.compile(r"(?i)(?:^|[;\"'])\s*(?:password|pwd)\s*=\s*([^;'\"\s]{4,})"), 1, 2.5),
    SecretPattern("generic-assignment",
                  re.compile(r"(?i)\b[\w.-]*(?:password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?key|"
                             r"client[_-]?secret|auth[_-]?token|private[_-]?key|token)[\w.-]*\b[\"']?\s*(?:[:=]|:=|=>)\s*"
                             r"[\"']([^\"'\s]{6,})[\"']"), 1, 3.0),
    SecretPattern("dotenv-assignment",
                  re.compile(r"(?i)^\s*(?:export\s+)?[\w.-]*(?:password|passwd|pwd|secret|api_?key|token|access_?key)"
                             r"[\w.-]*\s*[=:]\s*([^\s'\"]{6,})\s*(?:\s#.*)?$"), 1, 3.0),
]


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    n = len(value)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def mask_value(value: str) -> str:
    if len(value) <= 4:
        return "****"
    return value[:2] + "*" * min(8, len(value) - 2)


def mask_secrets(text: str) -> str:
    """Mask every secret-like value in a snippet (applied to all snippets before persistence)."""
    for pat in PATTERNS:
        if pat.group == 0:
            continue

        def _sub(m: re.Match[str], g: int = pat.group) -> str:
            start, end = m.span(g)
            s0 = m.start()
            whole = m.group(0)
            return whole[: start - s0] + mask_value(m.group(g)) + whole[end - s0:]

        text = pat.regex.sub(_sub, text)
    return text


def run(root: Path, files: list[SourceFile], max_bytes: int) -> list[Finding]:
    findings: list[Finding] = []
    for sf in files:
        name = PurePosixPath(sf.path).name
        if sf.is_vendored or name in SKIP_NAMES or sf.size > max_bytes:
            continue
        if sf.language not in TEXT_LANGS and not name.startswith(".env"):
            continue
        if name.endswith((".min.js", ".map")):
            continue
        try:
            text = (root / sf.path).read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        is_kv_file = sf.language in ("dotenv", "properties", "ini")
        seen_lines: set[int] = set()
        for idx, line in enumerate(text.splitlines(), start=1):
            if idx in seen_lines or "rgsec:ignore-secret" in line:
                continue
            for pat in PATTERNS:
                if pat.name == "dotenv-assignment" and not is_kv_file:
                    continue
                m = pat.regex.search(line)
                if not m:
                    continue
                if (pat.name == "connection-string-kv" and sf.language in CODE_LANGS
                        and m.group(0)[:1] not in (";", '"', "'")):
                    continue  # `password = variable` in code is not a literal connection string
                value = m.group(pat.group) if pat.group else ""
                if value and PLACEHOLDER.search(value):
                    break
                if sf.is_test and value and shannon_entropy(value) < 3.5:
                    break  # placeholder-looking secret in test code is dropped
                entropy = shannon_entropy(value) if value else 8.0
                confidence = Confidence.HIGH if entropy >= pat.min_entropy else Confidence.LOW
                findings.append(Finding(
                    rule_id="CFG-SECRET-001", file=sf.path, line=idx, snippet=line.strip(), module=sf.module,
                    confidence=confidence, message=f"Hard-coded credential ({pat.name})",
                    evidence={"detector": pat.name, "entropy": round(entropy, 2)},
                ))
                seen_lines.add(idx)
                break
    return findings
