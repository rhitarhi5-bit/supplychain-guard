import io
import tarfile

import pytest

from scanner.extract import ExtractionError, extract_archive


def make_tar(path, member_name):
    with tarfile.open(path, "w:gz") as tar:
        data = b"x"
        info = tarfile.TarInfo(member_name)
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))


def test_path_traversal_blocked(tmp_path):
    archive = tmp_path / "evil-1.0.tar.gz"
    make_tar(archive, "../evil.txt")
    with pytest.raises(ExtractionError):
        extract_archive(archive, tmp_path / "out")


def test_normal_archive_ok(tmp_path):
    archive = tmp_path / "pkg-1.0.tar.gz"
    make_tar(archive, "pkg-1.0/setup.py")
    out = extract_archive(archive, tmp_path / "out")
    assert (out / "pkg-1.0" / "setup.py").exists()
    