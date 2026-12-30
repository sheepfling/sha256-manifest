from __future__ import annotations

import copy
import hashlib
import inspect
import json
import os
import pickle
import subprocess
from pathlib import Path
from typing import Any

import pytest
from test_gnu import FIXTURES, FORMATS, NAMES, NON_UTF8, create, run

from sha256_manifest import Entry, Manifest, ManifestError, Mode, hash_file

A = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
B = hashlib.sha256(b"other").hexdigest()
EMPTY = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def encoded(manifest: Manifest) -> bytes:
    return manifest.format().encode("utf-8", "surrogateescape")


def roundtrip(manifest: Manifest) -> None:
    text = encoded(manifest).decode("utf-8", "surrogateescape")
    expected = tuple(Entry(e.filename, e.digest, Mode.TEXT if e.mode is None else e.mode) for e in manifest.entries)
    assert Manifest.parse(text).entries == expected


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
    import sha256_manifest

    path = tmp_path / "file"
    path.write_bytes(b"abc")
    calls: list[Path] = []

    def tracking(value: Path) -> str:
        calls.append(value)
        return hash_file(value)

    monkeypatch.setattr(sha256_manifest, "hash_file", tracking)
    Manifest([Entry("file", A)]).verify("file", path)
    assert calls == [path]


def test_entry_default_mode() -> None:
    assert Entry("file", A).mode is Mode.TEXT
    assert Manifest.parse(f"SHA256 (file) = {A}").entries == (Entry("file", A, None),)


def test_constructor_requires_entries() -> None:
    with pytest.raises(TypeError):
        inspect.signature(Manifest).bind()
    manifest = Manifest(())
    assert manifest.entries == ()
    assert manifest.format() == ""


def test_constructor_generator_duplicates_and_normalization() -> None:
    source = [
        Entry("z", A.upper()),
        Entry("a", B, Mode.BINARY),
        Entry("z", A, None),
        Entry("z", A.upper(), Mode.BINARY),
    ]
    manifest = Manifest(entry for entry in source)
    assert manifest.entries == (
        Entry("z", A),
        Entry("a", B, Mode.BINARY),
        Entry("z", A, None),
        Entry("z", A, Mode.BINARY),
    )
    assert dict(manifest) == {"z": A, "a": B}
    assert source[0].digest == A.upper()

    restored: list[Manifest] = [
        pickle.loads(pickle.dumps(manifest, protocol)) for protocol in range(pickle.HIGHEST_PROTOCOL + 1)
    ]
    restored.extend([copy.copy(manifest), copy.deepcopy(manifest)])
    for item in restored:
        assert item.entries == manifest.entries
        assert item.format() == manifest.format()

    obj: Any = restored[0]
    with pytest.raises(AttributeError):
        obj._entries = ()
    with pytest.raises(AttributeError):
        manifest.__init__([])
    with pytest.raises(TypeError):
        obj["z"] = B


def digest_error(digest: str) -> tuple[Entry, str]:
    return Entry("file", digest), "digest must be 64 ASCII hex characters, got " + repr(digest)


@pytest.mark.parametrize(
    ("entry", "message"),
    [
        (Entry("", A), "empty filename"),
        (Entry("a\x00b", A), "NUL character in filename " + repr("a\x00b")),
        *[digest_error(d) for d in ["", A[:63], A + "0", "g" * 64, "\uff10" * 64, A + "\n"]],
        (Entry("existing", B), "conflicting digest for 'existing'"),
    ],
)
def test_constructor_validation(entry: Entry, message: str) -> None:
    with pytest.raises(ManifestError) as info:
        Manifest(e for e in [Entry("existing", A), entry])
    assert info.value.line is None
    assert str(info.value) == message
    assert str(pickle.loads(pickle.dumps(info.value))) == message


def test_uppercase_duplicates_conflict_only_when_digests_differ() -> None:
    assert len(Manifest([Entry("f", A.upper()), Entry("f", A.lower())]).entries) == 2
    with pytest.raises(ManifestError) as info:
        Manifest.parse(f"# h\n{A.upper()}  f\n\n{B}  f\n")
    assert info.value.line == 4
    assert str(info.value) == "line 4: conflicting digest for 'f'; first seen on line 2"


def test_static_format() -> None:
    manifest = Manifest(
        [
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
    )
    h = A.encode()
    expected = (
        h
        + b"  plain\n"
        + B.encode()
        + b" *binary\n"
        + h
        + b"  tagged\n"
        + b"\\"
        + h
        + b"  back\\\\slash\n"
        + b"\\"
        + h
        + b" *new\\nline\n"
        + b"\\"
        + h
        + b"  cr\\r\n"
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
    manifest = Manifest.parse(bytes.fromhex(fixtures[index]["manifest_hex"]).decode("utf-8", "surrogateescape"))
    reference = fixtures[1] if index == 1 else fixtures[0]
    assert encoded(manifest) == bytes.fromhex(reference["manifest_hex"])
    assert Manifest(manifest.entries).entries == manifest.entries
    roundtrip(manifest)


def check_real(gnu: str, directory: Path, args: list[str], mode: Mode | None, names: list[str]) -> None:
    entries = [Entry(name, hash_file(directory / name), mode) for name in names]
    manifest = Manifest(entries)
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
    check_real(gnu, tmp_path, [] if args == ["--tag"] else args, mode, [name])


@pytest.mark.parametrize(("args", "mode"), FORMATS, ids=["default", "binary", "tag"])
def test_format_matches_gnu_combined(gnu: str, tmp_path: Path, args: list[str], mode: Mode | None) -> None:
    if os.name == "nt":
        pytest.skip("these filename cases are POSIX-specific")
    names = [name for name in NAMES + NON_UTF8 if create(tmp_path, name, required=name not in NON_UTF8)]
    check_real(gnu, tmp_path, [] if args == ["--tag"] else args, mode, names)
