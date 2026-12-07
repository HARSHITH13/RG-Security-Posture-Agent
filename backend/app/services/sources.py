"""Code sources: resolution of local paths (allowlisted root). Remote fetch (GitHub / Azure DevOps) is in
``app.adapters.repo_fetch``."""

from __future__ import annotations

from pathlib import Path


class SourceError(Exception):
    """User-facing source problem. ``status`` maps to the HTTP status the API returns."""

    def __init__(self, message: str, status: int = 422) -> None:
        super().__init__(message)
        self.status = status


def resolve_local_path(root: Path | None, ref: str) -> Path:
    """Resolve ``ref`` inside the allowlisted local root (path traversal and symlink escapes are rejected)."""
    if root is None:
        raise SourceError("Local sources are disabled", 403)
    base = root.resolve()
    candidate = Path(ref)
    target = (candidate if candidate.is_absolute() else base / candidate).resolve()
    if not target.is_relative_to(base):
        raise SourceError("Source path is outside the allowed root")
    if not target.exists():
        raise SourceError("Source not found")
    return target
