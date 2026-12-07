"""Analyzer C: configuration / IaC checks (Dockerfile, Kubernetes, env/app settings, Terraform)."""

from __future__ import annotations

import re
from pathlib import Path, PurePosixPath

from app.core.models import Finding, SourceFile

_K8S_BAD = [
    (re.compile(r"^\s*privileged:\s*true\b"), "Container runs privileged"),
    (re.compile(r"^\s*runAsNonRoot:\s*false\b"), "runAsNonRoot is false"),
    (re.compile(r"^\s*runAsUser:\s*0\b"), "Container runs as UID 0"),
    (re.compile(r"^\s*allowPrivilegeEscalation:\s*true\b"), "Privilege escalation allowed"),
]
_ENV_DEBUG = [
    (re.compile(r"(?i)^\s*(?:export\s+)?(?:DEBUG|FLASK_DEBUG|APP_DEBUG|DJANGO_DEBUG)\s*[=:]\s*[\"']?(true|1|yes|on)[\"']?\s*$"),
     "Debug flag enabled in configuration"),
    (re.compile(r"(?i)^\s*(?:export\s+)?ASPNETCORE_ENVIRONMENT\s*[=:]\s*[\"']?Development"),
     "ASPNETCORE_ENVIRONMENT=Development in deployed configuration"),
    (re.compile(r"(?i)^\s*-?\s*(?:name:\s*)?FLASK_ENV\s*[=:]\s*[\"']?development"), "FLASK_ENV=development"),
]
_APPSETTINGS_DEBUG = re.compile(r'(?i)"(DetailedErrors|EnableDeveloperExceptionPage)"\s*:\s*true')

_DATA_STORE_TYPES = ("azurerm_storage_account", "azurerm_postgresql", "azurerm_mssql", "azurerm_sql", "azurerm_mysql",
                     "azurerm_redis_cache", "azurerm_cosmosdb", "azurerm_key_vault")
_TF_RESOURCE = re.compile(r'^\s*resource\s+"([\w-]+)"\s+"([\w-]+)"\s*\{')
_TF_CHECKS = [
    (re.compile(r'^\s*(min_tls_version|minimum_tls_version|ssl_minimal_tls_version_enforced)\s*=\s*"(TLS1_0|TLS1_1|1\.0|1\.1|TLS1_0|TLSEnforcementDisabled)"'),
     None, "TLS version below 1.2"),
    (re.compile(r"^\s*(https_only|enable_https_traffic_only|https_traffic_only_enabled)\s*=\s*false"), None,
     "HTTPS-only is disabled"),
    (re.compile(r"^\s*(ssl_enforcement_enabled|enable_non_ssl_port)\s*=\s*(false|true)"), "ssl",
     "SSL enforcement disabled / non-SSL port enabled"),
    (re.compile(r'^\s*ftps_state\s*=\s*"AllAllowed"'), None, "FTP (unencrypted) deployment enabled"),
    (re.compile(r"^\s*public_network_access_enabled\s*=\s*true"), "datastore", "Public network access enabled on a data store"),
    (re.compile(r"^\s*allow_nested_items_to_be_public\s*=\s*true"), None, "Blob containers may be public"),
]


_K8S_WORKLOAD = re.compile(r"(?m)^kind:\s*(Deployment|Pod|StatefulSet|DaemonSet|Job|CronJob)")


def _is_k8s(text: str) -> bool:
    return "apiVersion:" in text and _K8S_WORKLOAD.search(text) is not None


def run(root: Path, files: list[SourceFile], max_bytes: int) -> list[Finding]:
    findings: list[Finding] = []
    for sf in files:
        if sf.is_vendored or sf.size > max_bytes:
            continue
        p = PurePosixPath(sf.path)
        name = p.name
        if sf.language not in ("dockerfile", "yaml", "dotenv", "json", "terraform"):
            continue
        try:
            text = (root / sf.path).read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        lines = text.splitlines()

        def add(rule: str, line: int, msg: str, sf: SourceFile = sf, lines: list[str] = lines) -> None:
            snippet = lines[line - 1].strip() if 0 < line <= len(lines) else ""
            findings.append(Finding(rule_id=rule, file=sf.path, line=line, snippet=snippet, module=sf.module,
                                    message=msg))

        if sf.language == "dockerfile":
            findings.extend(_dockerfile(sf, lines))
        elif sf.language == "yaml":
            if _is_k8s(text):
                for idx, line in enumerate(lines, start=1):
                    for regex, msg in _K8S_BAD:
                        if regex.search(line):
                            add("CFG-ROOT-001", idx, msg)
            for idx, line in enumerate(lines, start=1):
                for regex, msg in _ENV_DEBUG:
                    if regex.search(line):
                        add("CFG-DEBUG-001", idx, msg)
        elif sf.language == "dotenv":
            if name.endswith((".example", ".sample", ".template")):
                continue
            for idx, line in enumerate(lines, start=1):
                for regex, msg in _ENV_DEBUG:
                    if regex.search(line):
                        add("CFG-DEBUG-001", idx, msg)
        elif sf.language == "json" and name.lower().startswith("appsettings") and "development" not in name.lower():
            for idx, line in enumerate(lines, start=1):
                if _APPSETTINGS_DEBUG.search(line):
                    add("CFG-DEBUG-001", idx, "Developer error details enabled in app settings")
        elif sf.language == "terraform":
            findings.extend(_terraform(sf, lines))
    return findings


def _dockerfile(sf: SourceFile, lines: list[str]) -> list[Finding]:
    last_user: tuple[int, str] | None = None
    last_from = 1
    for idx, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if re.match(r"(?i)^FROM\s", stripped):
            last_from, last_user = idx, None  # USER resets per stage
        m = re.match(r"(?i)^USER\s+(\S+)", stripped)
        if m:
            last_user = (idx, m.group(1))
    if last_user is None:
        return [Finding(rule_id="CFG-ROOT-001", file=sf.path, line=last_from, snippet=lines[last_from - 1].strip(),
                        module=sf.module, message="Final image stage has no USER instruction (runs as root)")]
    if last_user[1].split(":")[0] in ("root", "0"):
        return [Finding(rule_id="CFG-ROOT-001", file=sf.path, line=last_user[0], snippet=lines[last_user[0] - 1].strip(),
                        module=sf.module, message="Container explicitly runs as root")]
    return []


def _terraform(sf: SourceFile, lines: list[str]) -> list[Finding]:
    out: list[Finding] = []
    current_type: str | None = None
    depth = 0
    for idx, raw in enumerate(lines, start=1):
        m = _TF_RESOURCE.match(raw)
        if m and depth == 0:
            current_type = m.group(1)
        for regex, scope, msg in _TF_CHECKS:
            mm = regex.match(raw)
            if not mm:
                continue
            if scope == "datastore" and not (current_type or "").startswith(_DATA_STORE_TYPES):
                continue
            if scope == "ssl":
                key, val = mm.group(1), mm.group(2)
                if (key == "ssl_enforcement_enabled" and val != "false") or (key == "enable_non_ssl_port" and val != "true"):
                    continue
            out.append(Finding(rule_id="CFG-AZ-001", file=sf.path, line=idx, snippet=raw.strip(), module=sf.module,
                               message=f"{msg} ({current_type or 'terraform'})",
                               evidence={"resource_type": current_type}))
        depth += raw.count("{") - raw.count("}")
        if depth <= 0:
            depth, current_type = 0, None
    return out
