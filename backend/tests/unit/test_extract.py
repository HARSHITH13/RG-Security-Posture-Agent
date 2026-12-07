from __future__ import annotations

import io
import tarfile
import zipfile
from pathlib import Path

import pytest

from app.engines.scanner.extract import UnsafeArchiveError, extract_archive


def _zip(path: Path, members: dict[str, bytes]) -> Path:
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return path


@pytest.mark.parametrize("evil", ["../evil.txt", "a/../../evil.txt", "/abs/evil.txt", "C:/evil.txt", "..\\evil.txt"])
def test_zip_slip_is_rejected(tmp_path: Path, evil: str) -> None:
    archive = _zip(tmp_path / "x.zip", {"ok.txt": b"ok", evil: b"pwned"})
    with pytest.raises(UnsafeArchiveError):
        extract_archive(archive, tmp_path / "out")
    assert not (tmp_path / "evil.txt").exists()


def test_safe_zip_extracts(tmp_path: Path) -> None:
    archive = _zip(tmp_path / "x.zip", {"src/app.py": b"print(1)\n"})
    root = extract_archive(archive, tmp_path / "out")
    assert (root / "src" / "app.py").read_text() == "print(1)\n"


def test_tar_symlinks_are_skipped(tmp_path: Path) -> None:
    archive = tmp_path / "x.tar.gz"
    with tarfile.open(archive, "w:gz") as tf:
        link = tarfile.TarInfo("link")
        link.type = tarfile.SYMTYPE
        link.linkname = "/etc/passwd"
        tf.addfile(link)
        data = b"hello"
        info = tarfile.TarInfo("file.txt")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    root = extract_archive(archive, tmp_path / "out")
    assert (root / "file.txt").exists()
    assert not (root / "link").exists()


def test_member_count_limit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from app.core import config

    monkeypatch.setattr(config.get_settings(), "max_archive_members", 2)
    archive = _zip(tmp_path / "x.zip", {f"f{i}.txt": b"x" for i in range(3)})
    with pytest.raises(UnsafeArchiveError):
        extract_archive(archive, tmp_path / "out")
