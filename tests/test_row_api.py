from __future__ import annotations

import hashlib
import io
from pathlib import Path

import pytest

from sha256_manifest import (
    Entry,
    Mode,
    VerificationStatus,
    duplicate_filenames,
    format_manifest,
    hash_file,
    parse_manifest,
    read_manifest,
    verify_file,
    write_manifest,
)
from sha256_manifest.errors import ManifestError

A = hashlib.sha256(b"abc").hexdigest()
B = hashlib.sha256(b"other").hexdigest()


def test_read_retains_all_rows_and_conflicts(tmp_path: Path) -> None:
    source = tmp_path / "SHA256SUMS"
    source.write_bytes(f"# comment\r\n{A.upper()}  same\r\n{B} *same\nSHA256 (unique) = {A}\n".encode())
    rows = read_manifest(str(source))
    assert rows == [Entry("same", A), Entry("same", B, Mode.BINARY), Entry("unique", A, None)]
    assert duplicate_filenames(rows) == {"same": rows[:2]}
    assert duplicate_filenames([rows[-1]]) == {}
    output = tmp_path / "output"
    write_manifest(output, rows)
    assert read_manifest(output) == rows
    assert output.read_bytes().endswith(f"SHA256 (unique) = {A}\n".encode())


def test_non_utf8_filename_and_cr_roundtrip(tmp_path: Path) -> None:
    source = tmp_path / "SHA256SUMS"
    source.write_bytes(f"\\{A}  ".encode() + b"odd\xff\\rname\n")
    rows = read_manifest(source)
    assert rows == [Entry("odd\udcff\rname", A)]
    output = tmp_path / "copy"
    write_manifest(output, rows)
    assert output.read_bytes() == source.read_bytes()


def test_tagged_filename_with_escapes_roundtrips() -> None:
    rows = [Entry("a) = b\n\\", A, None)]
    assert parse_manifest(format_manifest(rows)) == rows


def test_empty_and_invalid_manifest(tmp_path: Path) -> None:
    assert parse_manifest("# comment\n\n") == []
    output = tmp_path / "empty"
    write_manifest(output, [])
    assert output.read_bytes() == b""
    with pytest.raises(ManifestError, match="line 2"):
        parse_manifest(f"{A}  ok\nbad")
    with pytest.raises(ManifestError):
        write_manifest(output, [Entry("bad", "bad")])
    assert output.read_bytes() == b""


@pytest.mark.parametrize("chunk_size", [1, 3, 1024, 1024 * 1024])
def test_chunk_sizes(tmp_path: Path, chunk_size: int) -> None:
    path = tmp_path / "data"
    data = bytes(range(256)) * 9
    path.write_bytes(data)
    assert hash_file(path, chunk_size=chunk_size) == hashlib.sha256(data).hexdigest()


def test_chunk_size_is_honored(monkeypatch: pytest.MonkeyPatch) -> None:
    sizes: list[int] = []

    class TrackedStream(io.BytesIO):
        def read(self, size: int | None = -1, /) -> bytes:
            sizes.append(-1 if size is None else size)
            return super().read(size)

    stream = TrackedStream(b"abcde")

    def open_stream(*_args: object, **_kwargs: object) -> TrackedStream:
        return stream

    with monkeypatch.context() as patch:
        patch.setattr("builtins.open", open_stream)
        assert hash_file("unused", chunk_size=2) == hashlib.sha256(b"abcde").hexdigest()
    assert sizes == [2, 2, 2, 2]


@pytest.mark.parametrize("chunk_size", [0, -1])
def test_invalid_chunk_size(tmp_path: Path, chunk_size: int) -> None:
    with pytest.raises(ValueError, match="positive"):
        hash_file(tmp_path / "missing", chunk_size=chunk_size)


def test_verification_results(tmp_path: Path) -> None:
    path = tmp_path / "data"
    path.write_bytes(b"abc")
    ok = verify_file(path, A.upper(), chunk_size=1)
    assert ok.verified and ok
    assert ok.status is VerificationStatus.VERIFIED
    assert ok.expected == ok.actual == A
    assert tuple(ok) == (ok.status, path, A, A, ok.message)
    assert str(ok).startswith("Verified:")

    mismatch = verify_file(path, B)
    assert not mismatch.verified and not mismatch
    assert mismatch.status is VerificationStatus.MISMATCH
    assert mismatch.expected == B and mismatch.actual == A
    assert "does not match" in mismatch.message

    missing = verify_file(tmp_path / "missing", A)
    assert missing.status is VerificationStatus.MISSING_FILE
    assert not missing and missing.actual is None

    unreadable = verify_file(tmp_path, A)
    assert unreadable.status is VerificationStatus.READ_ERROR
    assert not unreadable and unreadable.actual is None

    with pytest.raises(ManifestError):
        verify_file(path, "not a digest")
