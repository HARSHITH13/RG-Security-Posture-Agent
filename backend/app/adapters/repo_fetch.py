"""Remote code fetch for scans: GitHub and Azure DevOps repository archives (03-detailed-design, threat T17).

Controls: fixed host allowlist (no arbitrary URL fetch), HTTPS only, redirects re-checked against the allowlist,
credentials only sent to the API host they belong to, streamed size cap, archive written to a temp dir only and
deleted by the caller after the scan. Customer code is never stored.
"""

from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import quote, unquote, urlsplit

import httpx

from app.core.config import Settings
from app.services.sources import SourceError

_GH_OWNER = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
_GH_REPO = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
_ADO_ORG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,49}$")
_ADO_NAME = re.compile(r"^[A-Za-z0-9._ -]{1,64}$")
_BRANCH = re.compile(r"^[A-Za-z0-9._/-]{1,255}$")
FETCH_HOSTS = ("api.github.com", "codeload.github.com", "dev.azure.com")
FETCH_HOST_SUFFIXES = (".visualstudio.com",)
MAX_REDIRECTS = 3


def _name(value: str, pattern: re.Pattern[str]) -> str:
    value = unquote(value)
    if not pattern.match(value) or value in (".", ".."):
        raise SourceError("Invalid repository reference")
    return value


def normalize_ref(kind: str, ref: str) -> str:
    """Canonical ``owner/repo`` (GitHub) or ``org/project/repo`` (Azure DevOps). Rejects anything else."""
    ref = ref.strip()
    if kind == "github":
        if ref.startswith("https://"):
            parts = urlsplit(ref)
            if parts.hostname != "github.com":
                raise SourceError("Only github.com repositories are supported")
            segs = [s for s in parts.path.split("/") if s]
        else:
            segs = [s for s in ref.split("/") if s]
        if len(segs) != 2:
            raise SourceError("Use owner/repo or https://github.com/owner/repo")
        repo = segs[1].removesuffix(".git")
        return f"{_name(segs[0], _GH_OWNER)}/{_name(repo, _GH_REPO)}"
    if kind == "azure":
        if ref.startswith("https://"):
            parts = urlsplit(ref)
            host = parts.hostname or ""
            segs = [s for s in parts.path.split("/") if s]
            if host == "dev.azure.com" and len(segs) == 4 and segs[2] == "_git":
                org, project, repo = segs[0], segs[1], segs[3]
            elif host.endswith(".visualstudio.com") and len(segs) == 3 and segs[1] == "_git":
                org, project, repo = host.split(".")[0], segs[0], segs[2]
            else:
                raise SourceError("Use https://dev.azure.com/org/project/_git/repo")
        else:
            segs = [s for s in ref.split("/") if s]
            if len(segs) != 3:
                raise SourceError("Use org/project/repo or https://dev.azure.com/org/project/_git/repo")
            org, project, repo = segs
        return f"{_name(org, _ADO_ORG)}/{_name(project, _ADO_NAME)}/{_name(repo, _ADO_NAME)}"
    raise SourceError("Unsupported source kind")


def _allowed(url: str) -> bool:
    parts = urlsplit(url)
    host = parts.hostname or ""
    return parts.scheme == "https" and (host in FETCH_HOSTS or host.endswith(FETCH_HOST_SUFFIXES))


def archive_request(kind: str, ref: str, branch: str | None, settings: Settings) -> tuple[str, dict[str, str],
                                                                                         tuple[str, str] | None]:
    """URL, headers and basic-auth for the archive download of a normalised ``ref``."""
    if branch is not None and not _BRANCH.match(branch):
        raise SourceError("Invalid branch name")
    if kind == "github":
        url = f"https://api.github.com/repos/{ref}/zipball" + (f"/{quote(branch, safe='')}" if branch else "")
        headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
        if settings.github_token:
            headers["Authorization"] = f"Bearer {settings.github_token.get_secret_value()}"
        return url, headers, None
    org, project, repo = ref.split("/")
    url = (f"https://dev.azure.com/{quote(org)}/{quote(project)}/_apis/git/repositories/{quote(repo)}/items"
           "?path=/&$format=zip&download=true&api-version=7.1")
    if branch:
        url += f"&versionDescriptor.version={quote(branch, safe='')}&versionDescriptor.versionType=branch"
    auth = ("", settings.ado_pat.get_secret_value()) if settings.ado_pat else None
    return url, {"Accept": "application/zip"}, auth


def fetch_archive(kind: str, ref: str, branch: str | None, dest_dir: Path, settings: Settings,
                  client: httpx.Client | None = None) -> Path:
    url, headers, auth = archive_request(kind, normalize_ref(kind, ref), branch, settings)
    origin = urlsplit(url).hostname
    target = dest_dir / "source.zip"
    own = client is None
    http = client or httpx.Client(timeout=httpx.Timeout(30.0, read=120.0), verify=True, follow_redirects=False)
    try:
        for _ in range(MAX_REDIRECTS + 1):
            if not _allowed(url):
                raise SourceError("Repository host is not allowed")
            same_host = urlsplit(url).hostname == origin
            req_headers = headers if same_host else {k: v for k, v in headers.items() if k != "Authorization"}
            with http.stream("GET", url, headers={**req_headers, "User-Agent": settings.user_agent},
                             auth=auth if same_host else None) as resp:
                if resp.status_code in (301, 302, 303, 307, 308):
                    url = str(httpx.URL(url).join(resp.headers.get("location", "")))
                    continue
                if resp.status_code in (401, 403):
                    raise SourceError("Access to the repository was denied", 403)
                if resp.status_code == 404:
                    raise SourceError("Repository or branch not found", 404)
                resp.raise_for_status()
                declared = int(resp.headers.get("content-length") or 0)
                if declared > settings.max_archive_bytes:
                    raise SourceError("Repository archive is too large", 413)
                written = 0
                with target.open("wb") as fh:
                    for chunk in resp.iter_bytes(64 * 1024):
                        written += len(chunk)
                        if written > settings.max_archive_bytes:
                            raise SourceError("Repository archive is too large", 413)
                        fh.write(chunk)
                return target
        raise SourceError("Too many redirects")
    except BaseException:
        target.unlink(missing_ok=True)
        raise
    finally:
        if own:
            http.close()
