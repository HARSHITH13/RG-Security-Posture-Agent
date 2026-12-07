from __future__ import annotations

from pathlib import Path

from app.core.models import Confidence, SourceFile
from app.engines.scanner.analyzers import config as config_analyzer
from app.engines.scanner.analyzers import secrets


def _sf(path: str, language: str, size: int = 100, is_test: bool = False) -> SourceFile:
    return SourceFile(path=path, module="m", language=language, is_test=is_test, is_vendored=False,
                      is_generated=False, size=size)


def _write(root: Path, rel: str, text: str) -> SourceFile:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    lang = {".py": "python", ".properties": "properties", ".tf": "terraform", ".yaml": "yaml"}.get(p.suffix)
    if p.name.startswith("Dockerfile"):
        lang = "dockerfile"
    elif p.name.startswith(".env"):
        lang = "dotenv"
    return _sf(rel, lang or "text", p.stat().st_size)


def test_secret_detection_and_filters(tmp_path: Path) -> None:
    files = [
        _write(tmp_path, "a.py", 'DB_PASSWORD = "Xk9!qPz2#Lm7vR"\nconnect(password=DB_PASSWORD)\nAPI_KEY = "changeme123"\n'),
        _write(tmp_path, "b.properties", "spring.datasource.password=Inv-8tR!q2Lm#Zp5\n"),
        _write(tmp_path, ".env", "SECRET_TOKEN=${FROM_KEYVAULT}\nAPP_SECRET=aaaaaaaaaaaa\n"),
        _write(tmp_path, "c.py", 'url = "postgresql://app:S3cr3t-Pa55@db:5432/x"\n'),
        # rgsec:ignore CFG-SECRET-001 fake credentials used as detector input
        _write(tmp_path, "d.py", "    password = settings.pg_password.get_secret_value()\n"
                                 # rgsec:ignore CFG-SECRET-001 fake credentials used as detector input
                                 'cs = "Server=x;Password=Qw8!zLp3#Rt6;"\n'),
    ]
    found = {(f.file, f.line): f for f in secrets.run(tmp_path, files, 10_000)}
    assert ("d.py", 1) not in found  # variable assignment in code is not a connection string
    assert ("d.py", 2) in found
    assert ("a.py", 1) in found and found[("a.py", 1)].confidence == Confidence.HIGH
    assert ("a.py", 2) not in found  # variable reference, not a literal
    assert ("a.py", 3) not in found  # placeholder
    assert ("b.properties", 1) in found
    assert (".env", 1) not in found  # interpolation placeholder
    assert found[(".env", 2)].confidence == Confidence.LOW  # zero entropy
    assert ("c.py", 1) in found


def test_mask_secrets_never_leaks_value() -> None:
    # rgsec:ignore CFG-SECRET-001 fake credential used to verify masking
    masked = secrets.mask_secrets('DB_PASSWORD = "Xk9!qPz2#Lm7vR"')
    assert "Xk9!qPz2#Lm7vR" not in masked and masked.startswith('DB_PASSWORD = "Xk')
    conn = secrets.mask_secrets("Server=x;User Id=a;Password=SuperSecret99;")
    assert "SuperSecret99" not in conn


def test_dockerfile_root_rules(tmp_path: Path) -> None:
    no_user = _write(tmp_path, "a/Dockerfile", "FROM python:3.12-slim\nRUN pip install x\n")
    root_user = _write(tmp_path, "b/Dockerfile", "FROM node:20\nUSER root\n")
    ok = _write(tmp_path, "c/Dockerfile", "FROM node:20 AS build\nFROM node:20-slim\nUSER node\n")
    multi_stage_reset = _write(tmp_path, "d/Dockerfile", "FROM node:20 AS build\nUSER node\nFROM node:20-slim\n")
    found = {(f.file, f.line) for f in config_analyzer.run(tmp_path, [no_user, root_user, ok, multi_stage_reset], 10_000)}
    assert found == {("a/Dockerfile", 1), ("b/Dockerfile", 2), ("d/Dockerfile", 3)}


def test_terraform_scoped_to_data_stores(tmp_path: Path) -> None:
    tf = _write(tmp_path, "main.tf", (
        'resource "azurerm_linux_web_app" "w" {\n  public_network_access_enabled = true\n  https_only = false\n}\n'
        'resource "azurerm_storage_account" "s" {\n  public_network_access_enabled = true\n'
        '  min_tls_version = "TLS1_2"\n}\n'))
    found = {f.line for f in config_analyzer.run(tmp_path, [tf], 10_000)}
    assert found == {3, 6}  # web app public access is not a data-store finding; TLS1_2 is compliant


def test_k8s_checks_only_on_workloads(tmp_path: Path) -> None:
    pod = _write(tmp_path, "pod.yaml", "apiVersion: v1\nkind: Pod\nspec:\n  securityContext:\n    privileged: true\n")
    other = _write(tmp_path, "values.yaml", "privileged: true\n")
    found = {(f.file, f.line) for f in config_analyzer.run(tmp_path, [pod, other], 10_000)}
    assert found == {("pod.yaml", 5)}
