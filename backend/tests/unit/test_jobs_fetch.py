"""Queue job messages and the remote repository fetch adapter (no network: httpx MockTransport)."""

from __future__ import annotations

import io
import uuid
import zipfile
from pathlib import Path

import httpx
import pytest
from pydantic import SecretStr, ValidationError

from app.adapters.repo_fetch import fetch_archive, normalize_ref
from app.core.config import Settings
from app.services.job_messages import IngestJob, MatchJob, ScanJob, from_message, to_message
from app.services.sources import SourceError


def test_job_messages_round_trip_and_reject_unexpected_content() -> None:
    job = ScanJob(scan_id=uuid.uuid4(), tenant_id=uuid.uuid4(), rg_ids=[uuid.uuid4()], actor_oid="u", kind="github",
                  ref="org/repo", branch="main")
    assert from_message(to_message(job)) == job
    assert from_message(to_message(MatchJob(advisory_hashes=["a" * 64]))) == MatchJob(advisory_hashes=["a" * 64])
    assert isinstance(from_message(b'{"type": "ingest", "run_key": "2026-12-07"}'), IngestJob)
    for bad in ('{"type": "scan", "scan_id": "x"}', '{"type": "shell", "cmd": "rm"}',
                '{"type": "ingest", "run_key": "k", "extra": 1}', '{"type": "match", "advisory_hashes": ["../x"]}'):
        with pytest.raises(ValidationError):
            from_message(bad)


@pytest.mark.parametrize(("kind", "ref", "expected"), [
    ("github", "octo/demo", "octo/demo"),
    ("github", "https://github.com/octo/demo.git", "octo/demo"),
    ("azure", "https://dev.azure.com/org/My%20Project/_git/repo", "org/My Project/repo"),
    ("azure", "https://org.visualstudio.com/proj/_git/repo", "org/proj/repo"),
])
def test_normalize_ref_accepts_supported_forms(kind: str, ref: str, expected: str) -> None:
    assert normalize_ref(kind, ref) == expected


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("demo-abc/app.py", "print('hi')\n")
    return buf.getvalue()


def _settings(**kw: object) -> Settings:
    return Settings(github_token=SecretStr("gh-secret"), **kw)  # type: ignore[arg-type]


def test_github_fetch_follows_allowlisted_redirect_without_leaking_token(tmp_path: Path) -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.host == "api.github.com":
            return httpx.Response(302, headers={"location": "https://codeload.github.com/octo/demo/zip/main"})
        return httpx.Response(200, content=_zip())

    out = fetch_archive("github", "octo/demo", "main", tmp_path, _settings(),
                        client=httpx.Client(transport=httpx.MockTransport(handler)))
    assert zipfile.is_zipfile(out)
    assert seen[0].headers["authorization"] == "Bearer gh-secret"
    assert "authorization" not in seen[1].headers  # token never sent to the redirect host


def test_fetch_rejects_redirect_to_other_hosts_and_oversized_archives(tmp_path: Path) -> None:
    evil = httpx.MockTransport(lambda r: httpx.Response(302, headers={"location": "https://evil.example.com/x.zip"}))
    with pytest.raises(SourceError, match="not allowed"):
        fetch_archive("github", "octo/demo", None, tmp_path, _settings(), client=httpx.Client(transport=evil))
    big = httpx.MockTransport(lambda r: httpx.Response(200, content=b"x" * 2048))
    with pytest.raises(SourceError, match="too large"):
        fetch_archive("github", "octo/demo", None, tmp_path, _settings(max_archive_bytes=1024),
                      client=httpx.Client(transport=big))
    assert not (tmp_path / "source.zip").exists()
    denied = httpx.MockTransport(lambda r: httpx.Response(404))
    with pytest.raises(SourceError) as err:
        fetch_archive("azure", "org/proj/repo", "main", tmp_path, _settings(), client=httpx.Client(transport=denied))
    assert err.value.status == 404
