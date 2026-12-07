"""Safe archive extraction (zip-slip, symlink, bomb and member-count guards)."""

from __future__ import annotations

import stat
import tarfile
import zipfile
from pathlib import Path, PurePosixPath

from app.core.config import get_settings


class UnsafeArchiveError(ValueError):
    """Raised when an archive violates an extraction safety limit."""


def _safe_member_path(dest: Path, name: str) -> Path:
    normalised = name.replace("\\", "/")
    pure = PurePosixPath(normalised)
    if not pure.parts:
        raise UnsafeArchiveError(f"empty member name: {name!r}")
    if pure.is_absolute() or ":" in pure.parts[0]:
        raise UnsafeArchiveError(f"absolute path in archive: {name!r}")
    if any(part == ".." for part in pure.parts):
        raise UnsafeArchiveError(f"path traversal in archive: {name!r}")
    target = (dest / Path(*pure.parts)).resolve()
    if not target.is_relative_to(dest):
        raise UnsafeArchiveError(f"member escapes destination: {name!r}")
    return target


def extract_archive(archive: Path, dest: Path) -> Path:
    """Extract a .zip / .tar(.gz) archive into ``dest`` and return the extraction root."""
    settings = get_settings()
    if archive.stat().st_size > settings.max_archive_bytes:
        raise UnsafeArchiveError("archive exceeds maximum size")
    dest.mkdir(parents=True, exist_ok=True)
    dest = dest.resolve()
    if zipfile.is_zipfile(archive):
        _extract_zip(archive, dest, settings.max_extracted_bytes, settings.max_archive_members)
    elif tarfile.is_tarfile(archive):
        _extract_tar(archive, dest, settings.max_extracted_bytes, settings.max_archive_members)
    else:
        raise UnsafeArchiveError("unsupported archive format")
    return dest


def _extract_zip(archive: Path, dest: Path, max_bytes: int, max_members: int) -> None:
    total = 0
    with zipfile.ZipFile(archive) as zf:
        infos = zf.infolist()
        if len(infos) > max_members:
            raise UnsafeArchiveError("too many archive members")
        for info in infos:
            mode = info.external_attr >> 16
            if stat.S_ISLNK(mode):
                continue  # never materialise symlinks
            target = _safe_member_path(dest, info.filename)
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            total += info.file_size
            if total > max_bytes:
                raise UnsafeArchiveError("extracted size exceeds limit")
            target.parent.mkdir(parents=True, exist_ok=True)
            written = 0
            with zf.open(info) as src, target.open("wb") as out:
                while chunk := src.read(1024 * 1024):
                    written += len(chunk)
                    if written > info.file_size or total - info.file_size + written > max_bytes:
                        raise UnsafeArchiveError("member larger than declared size")
                    out.write(chunk)


def _extract_tar(archive: Path, dest: Path, max_bytes: int, max_members: int) -> None:
    total = 0
    count = 0
    with tarfile.open(archive) as tf:
        for member in tf:
            count += 1
            if count > max_members:
                raise UnsafeArchiveError("too many archive members")
            if not (member.isfile() or member.isdir()):
                continue  # skip symlinks, hardlinks, devices, fifos
            target = _safe_member_path(dest, member.name)
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            total += member.size
            if total > max_bytes:
                raise UnsafeArchiveError("extracted size exceeds limit")
            target.parent.mkdir(parents=True, exist_ok=True)
            src = tf.extractfile(member)
            if src is None:
                continue
            with src, target.open("wb") as out:
                while chunk := src.read(1024 * 1024):
                    out.write(chunk)
