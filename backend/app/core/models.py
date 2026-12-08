"""Engine-level domain types. Engines are pure: they produce these objects; persistence lives in app.db."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Any


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEV_ORDER.index(self)

    def shift(self, delta: int) -> Severity:
        idx = min(max(self.rank + delta, 0), len(_SEV_ORDER) - 1)
        return _SEV_ORDER[idx]

    @classmethod
    def from_cvss(cls, score: float | None) -> Severity | None:
        if score is None:
            return None
        if score >= 9.0:
            return cls.CRITICAL
        if score >= 7.0:
            return cls.HIGH
        if score >= 4.0:
            return cls.MEDIUM
        return cls.LOW


_SEV_ORDER = [Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]


class Confidence(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"

    @property
    def rank(self) -> int:
        return ["low", "medium", "high"].index(self.value)


class Area(StrEnum):
    APP = "APP"
    DEP = "DEP"
    CFG = "CFG"
    THREAT = "THREAT"


@dataclass(frozen=True)
class Rule:
    id: str
    area: Area
    title: str
    severity: Severity
    owasp_id: str
    st011_id: str | None
    cwe: str | None
    confidence: Confidence
    remediation: str
    version: int = 1


@dataclass
class Module:
    name: str
    path: str  # posix path relative to the source root; "." for the root module
    language: str | None = None
    manifests: list[str] = field(default_factory=list)


@dataclass
class SourceFile:
    path: str  # posix, relative to the source root
    module: str
    language: str | None
    is_test: bool
    is_vendored: bool
    is_generated: bool
    size: int


@dataclass
class Finding:
    rule_id: str
    file: str
    line: int
    snippet: str
    module: str = "."
    severity: Severity = Severity.MEDIUM
    confidence: Confidence = Confidence.HIGH
    message: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)
    status: str = "open"
    fingerprint: str = ""

    def compute_fingerprint(self, line_content: str) -> str:
        normalised = " ".join(line_content.split())
        digest = hashlib.sha256(f"{self.rule_id}|{self.file}|{normalised}".encode()).hexdigest()
        self.fingerprint = digest
        return digest


@dataclass
class ComponentUse:
    ecosystem: str  # npm | pypi | maven | nuget | golang | docker | github | generic
    name: str  # ecosystem-native name (maven: group:artifact)
    version: str | None
    purl: str  # versionless purl, e.g. pkg:npm/lodash
    version_source: str  # lockfile | manifest | arm | manual
    module: str | None = None
    resource: str | None = None
    cpe: str | None = None
    direct: bool = True
    evidence: dict[str, Any] = field(default_factory=dict)
    owner_team: str | None = None
    db_id: Any = None  # component_use.id when loaded from the database


@dataclass
class ScanResult:
    root: str
    modules: list[Module]
    files: list[SourceFile]
    findings: list[Finding]
    components: list[ComponentUse]
    stats: dict[str, Any] = field(default_factory=dict)
    file_hashes: dict[str, str] = field(default_factory=dict)
    changed_files: set[str] | None = None  # None = full scan


@dataclass
class AffectedProduct:
    vendor: str | None
    product: str
    ecosystem: str | None = None
    purl: str | None = None  # versionless
    cpe_vendor: str | None = None
    cpe_product: str | None = None
    # list of {"introduced": str|None, "fixed": str|None, "last_affected": str|None}
    ranges: list[dict[str, str | None]] = field(default_factory=list)
    fixed_version: str | None = None
    source: str = "alias"  # osv | ghsa | nvd | alias | llm
    alias_fuzzy: bool = False
    advisory_ref: str | None = None  # e.g. GHSA id


@dataclass
class CveFacts:
    id: str
    cvss: float | None = None
    cwes: list[str] = field(default_factory=list)
    kev: bool = False
    kev_added: str | None = None
    epss: float | None = None
    products: list[AffectedProduct] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    # Set when the facts were reused from the ``cve`` table, so persisting them keeps the original refresh time.
    refreshed_at: datetime | None = None


@dataclass
class Advisory:
    source: str
    url: str
    url_hash: str
    title: str
    summary: str
    published_at: datetime | None
    guid: str | None = None
    cves: list[str] = field(default_factory=list)
    cve_facts: dict[str, CveFacts] = field(default_factory=dict)
    products: list[AffectedProduct] = field(default_factory=list)
    owasp_id: str | None = None
    is_zero_day: bool = False
    actively_exploited: bool = False
    severity: Severity | None = None
    severity_estimated: bool = False
    cvss: float | None = None
    classified_by: str = "rules"
    classification_confidence: Confidence = Confidence.MEDIUM
    classification_evidence: dict[str, Any] = field(default_factory=dict)
    # Facts stated by a structured source itself (e.g. GHSA without a CVE); classification falls back to them.
    source_cvss: float | None = None
    source_cwes: list[str] = field(default_factory=list)

    @property
    def key(self) -> str:
        return self.cves[0] if self.cves else self.url_hash[:12]


@dataclass
class Match:
    advisory_url_hash: str
    advisory_title: str
    component_purl: str
    component_name: str
    version: str | None
    module: str | None
    resource: str | None
    confidence: Confidence
    verdict: str  # affected | not_affected | unknown
    reason: str
    cves: list[str]
    is_zero_day: bool
    step: int
    evidence: dict[str, Any] = field(default_factory=dict)
    component_use_id: Any = None
