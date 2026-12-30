from __future__ import annotations

import hashlib
from collections.abc import Iterator
from pathlib import Path

import pytest

from sha256_manifest import Entry, ManifestError, hash_file, parse_manifest, read_manifest, verify_file, write_manifest

A = hashlib.sha256(b"abc").hexdigest()


class FilePath:
    def __init__(self, path: Path) -> None:
        self.path = path

    def __fspath__(self) -> str:
        return str(self.path)


def test_parse_is_lazy_and_reports_bad_later_record() -> None:
    rows = parse_manifest(f"{A}  file\nbad")
    assert isinstance(rows, Iterator)
    assert next(rows) == Entry("file", A)
    with pytest.raises(ManifestError, match="line 2"):
        next(rows)


def test_read_generator_pathlike_and_lazy_error(tmp_path: Path) -> None:
    path = tmp_path / "manifest"
    path.write_bytes(f"{A}  file\nbad".encode())
    rows = read_manifest(FilePath(path))
    assert isinstance(rows, Iterator)
    assert next(rows) == Entry("file", A)
    with pytest.raises(ManifestError, match="line 2"):
        next(rows)


@pytest.mark.parametrize("zero", [False, True])
def test_chunk_boundaries_and_pathlike_io(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, zero: bool) -> None:
    monkeypatch.setattr("sha256_manifest._io._READ_CHUNK_SIZE", 7)
    path = FilePath(tmp_path / "checksums")
    rows = [Entry("line\nwith\rslash\\\u00e9\udcff", A), Entry("x" * 150, A)]
    write_manifest(path, iter(rows), zero=zero)
    assert list(read_manifest(path)) == rows

    file = FilePath(tmp_path / "data")
    file.path.write_bytes(b"abc")
    assert hash_file(file) == A
    assert verify_file(file, A).verified


def test_file_is_opened_on_iteration_and_can_be_closed(tmp_path: Path) -> None:
    path = tmp_path / "not-yet-existing"
    rows = read_manifest(path)
    write_manifest(path, [Entry("file", A), Entry("file", A)])
    assert next(rows) == Entry("file", A)
    rows.close()
    path.unlink()
