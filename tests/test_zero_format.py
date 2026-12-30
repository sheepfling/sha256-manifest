from __future__ import annotations

import errno
import hashlib
import os
import subprocess
from pathlib import Path

import pytest

from sha256_manifest import (
    Entry,
    Mode,
    duplicate_filenames,
    format_manifest,
    parse_manifest,
    read_manifest,
    write_manifest,
)
from sha256_manifest.errors import ManifestError

A = hashlib.sha256(b"abc").hexdigest()
B = hashlib.sha256(b"other").hexdigest()


def test_zero_format_read_and_write_literal_filenames(tmp_path: Path) -> None:
    raw = (
        A.encode()
        + b"  a\\n\r\n\xff\x00"
        + B.encode()
        + b" *a\\n\r\n\xff\x00"
        + b"SHA256 (a) = x\r) = "
        + A.encode()
        + b"\x00"
    )
    source = tmp_path / "SHA256SUMS"
    source.write_bytes(raw)
    rows = list(read_manifest(source))
    expected = [
        Entry("a\\n\r\n\udcff", A, Mode.TEXT),
        Entry("a\\n\r\n\udcff", B, Mode.BINARY),
        Entry("a) = x\r", A, None),
    ]
    assert rows == expected
    assert duplicate_filenames(rows) == {rows[0].filename: rows[:2]}
    output = tmp_path / "copy"
    write_manifest(output, rows, zero=True)
    assert output.read_bytes() == raw
    assert list(read_manifest(output)) == rows
    assert list(parse_manifest(format_manifest(rows))) == rows


@pytest.mark.parametrize("mode", [Mode.TEXT, Mode.BINARY, None])
@pytest.mark.parametrize(
    "name", ["leading space ", "line\nfeed", "ends\r", "\\literal\\n", "x) = 123", "#name", "\udcff"]
)
def test_zero_roundtrip(name: str, mode: Mode | None) -> None:
    row = Entry(name, A, mode)
    assert list(parse_manifest(format_manifest([row], zero=True))) == [row]


@pytest.mark.parametrize(
    ("text", "number", "message"),
    [
        (f"{A}  a\x00{B} *b", 2, "final NUL"),
        (f"{A}  a\x00b", 2, "final NUL"),
        (f"{A}  a\x00\x00", 2, "malformed"),
        ("\x00", 1, "malformed"),
        (f"{A}  a\x00# comment\x00", 2, "malformed"),
        (f"{A}  a\x00\\{B}  literal\\n\x00", 2, "escape marker"),
        (f"{A}  a\x00bad\x00", 2, "malformed"),
        (f"{A}  a\x00{B}  \x00", 2, "empty filename"),
        (f"{A}  a\x00SHA512 (name) = {B}\x00", 2, "unsupported algorithm"),
        (f"{A}  a\x00SHA256 (name) = bad\x00", 2, "digest"),
    ],
)
def test_zero_bad_record(text: str, number: int, message: str) -> None:
    with pytest.raises(ManifestError, match=message) as info:
        list(parse_manifest(text))
    assert info.value.line == number


def test_zero_empty_and_invalid_filename(tmp_path: Path) -> None:
    output = tmp_path / "SHA256SUMS"
    write_manifest(output, [], zero=True)
    assert output.read_bytes() == b""
    assert list(read_manifest(output)) == []
    with pytest.raises(ManifestError, match="NUL"):
        write_manifest(output, [Entry("bad\x00name", A)], zero=True)
    assert output.read_bytes() == b""


def assert_gnu_zero_format(gnu: str, directory: Path, args: list[str], mode: Mode | None, names: list[str]) -> None:
    output = subprocess.run([gnu, "-z", *args, "--", *names], cwd=directory, capture_output=True, check=True).stdout
    expected = [Entry(name, A, mode) for name in names]
    path = directory / "SHA256SUMS"
    path.write_bytes(output)
    assert list(read_manifest(path)) == expected
    write_manifest(path, expected, zero=True)
    assert path.read_bytes() == output


@pytest.mark.parametrize(("args", "mode"), [(["-t"], Mode.TEXT), (["-b"], Mode.BINARY), (["--tag"], None)])
def test_real_gnu_zero_format(gnu: str, tmp_path: Path, args: list[str], mode: Mode | None) -> None:
    names = ["plain.txt", "two spaces.txt", "a) = b.txt", "-dash.txt"]
    if os.name != "nt":
        names += ["line\nfeed.txt", "trailing-cr\r", "back\\slash.txt"]
    for name in names:
        (tmp_path / name).write_bytes(b"abc")
    assert_gnu_zero_format(gnu, tmp_path, args, mode, names)


@pytest.mark.parametrize(("args", "mode"), [(["-t"], Mode.TEXT), (["-b"], Mode.BINARY), (["--tag"], None)])
def test_real_gnu_zero_non_utf8(gnu: str, tmp_path: Path, args: list[str], mode: Mode | None) -> None:
    if os.name == "nt":
        pytest.skip("non-UTF-8 filename bytes require a supporting POSIX filesystem")
    name = "\udcff.txt"
    try:
        (tmp_path / name).write_bytes(b"abc")
    except UnicodeError as error:
        pytest.skip(f"filesystem encoding cannot represent the filename: {error!r}")
    except OSError as error:
        if error.errno not in (errno.EILSEQ, errno.EINVAL):
            raise
        pytest.skip(f"filesystem rejects non-UTF-8 filename bytes: {error!r}")
    assert_gnu_zero_format(gnu, tmp_path, args, mode, [name])
