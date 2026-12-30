from __future__ import annotations

import hashlib
import json
import os
import pickle
import subprocess
from collections.abc import Iterable
from pathlib import Path

import pytest
from test_gnu import FIXTURES, FORMATS, NAMES, NON_UTF8, create, run

from sha256_manifest import (
    Entry,
    ManifestError,
    Mode,
    duplicate_filenames,
    format_manifest,
    hash_file,
    parse_manifest,
    verify_file,
)

A = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
B = hashlib.sha256(b"other").hexdigest()
EMPTY = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def encoded(rows: Iterable[Entry]) -> bytes:
    return format_manifest(rows).encode("utf-8", "surrogateescape")


def roundtrip(rows: list[Entry]) -> None:
    expected = [Entry(e.filename, e.digest.lower(), e.mode) for e in rows]
    assert list(parse_manifest(encoded(rows).decode("utf-8", "surrogateescape"))) == expected


@pytest.mark.parametrize(
    ("data", "digest"),
    [
        (b"", EMPTY),
        (b"abc", A),
        (
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        ),
        (b"a\r\nb\x1a", hashlib.sha256(b"a\r\nb\x1a").hexdigest()),
    ],
)
def test_hash_file_vectors(tmp_path: Path, data: bytes, digest: str) -> None:
    path = tmp_path / "file"
    path.write_bytes(data)
    assert hash_file(path) == digest


def test_hash_file_large(tmp_path: Path) -> None:
    path = tmp_path / "large"
    block = b"a" * 1_000_000
    path.write_bytes(block)
    # One million repetitions of "a" is a NIST SHA-256 example.
    assert hash_file(path) == "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    path.write_bytes(block * 4 + b"\xff")
    assert hash_file(path) == hashlib.sha256(block * 4 + b"\xff").hexdigest()


def test_hash_file_missing(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        hash_file(tmp_path / "missing")


def test_verify_uses_hash_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "file"
    path.write_bytes(b"abc")
    calls: list[Path] = []

    def tracking(value: Path, *, chunk_size: int) -> str:
        calls.append(value)
        return hash_file(value, chunk_size=chunk_size)

    monkeypatch.setattr("sha256_manifest._verification.hash_file", tracking)
    assert verify_file(path, A)
    assert calls == [path]


def test_entry_default_mode() -> None:
    assert Entry("file", A).mode is Mode.TEXT
    assert list(parse_manifest(f"SHA256 (file) = {A}")) == [Entry("file", A, None)]


def test_format_empty() -> None:
    assert format_manifest([]) == ""


def test_generator_duplicates_and_normalization() -> None:
    source = [
        Entry("z", A.upper()),
        Entry("a", B, Mode.BINARY),
        Entry("z", A, None),
        Entry("z", A.upper(), Mode.BINARY),
    ]
    rows = list(parse_manifest(format_manifest(entry for entry in source)))
    assert rows == [
        Entry("z", A),
        Entry("a", B, Mode.BINARY),
        Entry("z", A, None),
        Entry("z", A, Mode.BINARY),
    ]
    assert duplicate_filenames(rows) == {"z": [rows[0], *rows[2:]]}
    assert source[0].digest == A.upper()
    roundtrip(source)


def digest_error(digest: str) -> tuple[Entry, str]:
    return Entry("file", digest), "digest must be 64 ASCII hex characters, got " + repr(digest)


@pytest.mark.parametrize(
    ("entry", "message"),
    [
        (Entry("", A), "empty filename"),
        (Entry("a\x00b", A), "NUL character in filename " + repr("a\x00b")),
        *[digest_error(d) for d in ["", A[:63], A + "0", "g" * 64, "\uff10" * 64, A + "\n"]],
    ],
)
def test_format_validation(entry: Entry, message: str) -> None:
    with pytest.raises(ManifestError) as info:
        format_manifest(e for e in [Entry("existing", A), entry])
    assert info.value.line is None
    assert str(info.value) == message
    assert str(pickle.loads(pickle.dumps(info.value))) == message


def test_uppercase_and_conflicting_duplicates_preserved() -> None:
    rows = list(parse_manifest(f"# h\n{A.upper()}  f\n\n{B}  f\n"))
    assert duplicate_filenames(rows) == {"f": [Entry("f", A), Entry("f", B)]}
    roundtrip(rows)


def test_static_format() -> None:
    manifest = [
        Entry("plain", A),
        Entry("binary", B.upper(), Mode.BINARY),
        Entry("tagged", A, None),
        Entry("back\\slash", A),
        Entry("new\nline", A, Mode.BINARY),
        Entry("cr\r", A, None),
        Entry("all\\\n\r", A),
        Entry("literal\\n", A),
        Entry("\udcff\n\udcfe", A),
        Entry(" * \u2028\x85\x0c ", A),
        Entry("#file", A),
        Entry("plain", A),
    ]
    h = A.encode()
    expected = (
        h
        + b"  plain\n"
        + B.encode()
        + b" *binary\n"
        + b"SHA256 (tagged) = "
        + h
        + b"\n"
        + b"\\"
        + h
        + b"  back\\\\slash\n"
        + b"\\"
        + h
        + b" *new\\nline\n"
        + b"\\SHA256 (cr\\r) = "
        + h
        + b"\n"
        + b"\\"
        + h
        + b"  all\\\\\\n\\r\n"
        + b"\\"
        + h
        + b"  literal\\\\n\n"
        + b"\\"
        + h
        + b"  \xff\\n\xfe\n"
        + h
        + "   * \u2028\x85\x0c \n".encode()
        + h
        + b"  #file\n"
        + h
        + b"  plain\n"
    )
    assert encoded(manifest) == expected
    roundtrip(manifest)


@pytest.mark.parametrize("index", range(3), ids=["default", "binary", "tag"])
def test_format_static_fixtures(index: int) -> None:
    fixtures = json.loads(FIXTURES.read_text(encoding="ascii"))
    manifest = list(parse_manifest(bytes.fromhex(fixtures[index]["manifest_hex"]).decode("utf-8", "surrogateescape")))
    reference = fixtures[index]
    assert encoded(manifest) == bytes.fromhex(reference["manifest_hex"])
    roundtrip(manifest)


def check_real(gnu: str, directory: Path, args: list[str], mode: Mode | None, names: list[str]) -> None:
    entries = [Entry(name, hash_file(directory / name), mode) for name in names]
    manifest = entries
    output = encoded(manifest)
    assert output == run(gnu, directory, args, names)
    (directory / "SHA256SUMS").write_bytes(output)
    result = subprocess.run(
        [gnu, "--check", "--strict", "SHA256SUMS"],
        cwd=directory,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, (result.stdout, result.stderr)
    roundtrip(manifest)


@pytest.mark.parametrize(("args", "mode"), FORMATS, ids=["default", "binary", "tag"])
@pytest.mark.parametrize("name", NAMES + NON_UTF8, ids=[ascii(n) for n in NAMES + NON_UTF8])
def test_format_matches_gnu_individual(gnu: str, tmp_path: Path, args: list[str], mode: Mode | None, name: str) -> None:
    if os.name == "nt":
        pytest.skip("these filename cases are POSIX-specific")
    create(tmp_path, name, required=True)
    check_real(gnu, tmp_path, args, mode, [name])


@pytest.mark.parametrize(("args", "mode"), FORMATS, ids=["default", "binary", "tag"])
def test_format_matches_gnu_combined(gnu: str, tmp_path: Path, args: list[str], mode: Mode | None) -> None:
    if os.name == "nt":
        pytest.skip("these filename cases are POSIX-specific")
    names = [name for name in NAMES + NON_UTF8 if create(tmp_path, name, required=name not in NON_UTF8)]
    check_real(gnu, tmp_path, args, mode, names)
