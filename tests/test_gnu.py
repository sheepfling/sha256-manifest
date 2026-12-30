from __future__ import annotations

import hashlib
import json
import os
import subprocess
from pathlib import Path

import pytest

from sha256_manifest import Entry, Manifest, Mode

FIXTURES = Path(__file__).parent / "fixtures" / "gnu.json"

NAMES = [
    "plain.txt",
    "new\nline.txt",
    "cr\rname.txt",
    "trailing-cr\r",
    "back\\slash.txt",
    "literal\\n",
    "trailing\\",
    "two  spaces.txt",
    " leading.txt",
    "trailing.txt ",
    " ",
    "*star.txt",
    "a) = b.txt",
    "uni\u2028sep.txt",
    "nel\x85x.txt",
    "ff\x0cfeed.txt",
    "vt\x0b.txt",
    "é 日本 \U0001f600.txt",
    "#hash.txt",
    "-dash.txt",
    "bom\ufeff.txt",
]

NON_UTF8 = ["\udcff.txt", "\udcfe\udcff\n\\"]

FORMATS: list[tuple[list[str], Mode | None]] = [
    ([], Mode.TEXT),
    (["-b"], Mode.BINARY),
    (["--tag"], None),
]


def content(name: str) -> bytes:
    return ("data for " + name).encode("utf-8", "surrogateescape") + b"\r\n"


def create(directory: Path, name: str, *, required: bool) -> bool:
    path = os.fsencode(directory / name)
    try:
        with open(path, "wb") as stream:
            stream.write(content(name))
    except (OSError, UnicodeError) as exc:
        if required:
            pytest.skip(f"filesystem does not support {name!r}: {exc!r}")
        return False
    # On some filesystems a name can be normalized when it is created.
    if os.name != "nt":
        actual = set(os.listdir(os.fsencode(directory)))
        if os.fsencode(name) not in actual:
            if required:
                pytest.skip(f"filesystem changed the name {name!r}")
            return False
    return True


def run(gnu: str, directory: Path, args: list[str], names: list[str]) -> bytes:
    command = [os.fsencode(gnu), *[a.encode() for a in args], b"--"]
    command.extend(os.fsencode(name) for name in names)
    return subprocess.run(command, cwd=directory, capture_output=True, check=True).stdout


def expected(names: list[str], mode: Mode | None) -> tuple[Entry, ...]:
    return tuple(Entry(name, hashlib.sha256(content(name)).hexdigest(), mode) for name in names)


@pytest.mark.parametrize(("args", "mode"), FORMATS, ids=["default", "binary", "tag"])
@pytest.mark.parametrize("name", NAMES + NON_UTF8, ids=[ascii(n) for n in NAMES + NON_UTF8])
def test_gnu_individual(gnu: str, tmp_path: Path, args: list[str], mode: Mode | None, name: str) -> None:
    if os.name == "nt":
        pytest.skip("these filename cases are POSIX-specific")
    create(tmp_path, name, required=True)
    output = run(gnu, tmp_path, args, [name])
    manifest = Manifest.parse(output.decode("utf-8", "surrogateescape"))
    assert manifest.entries == expected([name], mode)
    manifest.verify(name, tmp_path / name)


@pytest.mark.parametrize(("args", "mode"), FORMATS, ids=["default", "binary", "tag"])
def test_gnu_combined(gnu: str, tmp_path: Path, args: list[str], mode: Mode | None) -> None:
    if os.name == "nt":
        pytest.skip("these filename cases are POSIX-specific")
    names = [name for name in NAMES + NON_UTF8 if create(tmp_path, name, required=name not in NON_UTF8)]
    output = run(gnu, tmp_path, args, names)
    manifest = Manifest.parse(output.decode("utf-8", "surrogateescape"))
    assert manifest.entries == expected(names, mode)
    assert list(manifest) == names
    for name in names:
        manifest.verify(name, tmp_path / name)


def test_gnu_mixed_formats(gnu: str, tmp_path: Path) -> None:
    if os.name == "nt":
        pytest.skip("these filename cases are POSIX-specific")
    names = NAMES[:8]
    for name in names:
        create(tmp_path, name, required=True)
    output = b"".join(run(gnu, tmp_path, args, names) for args, _ in FORMATS)
    manifest = Manifest.parse(output.decode("utf-8", "surrogateescape"))
    assert manifest.entries == tuple(e for _, mode in FORMATS for e in expected(names, mode))
    assert len(manifest) == len(names)


@pytest.mark.parametrize("index", range(3), ids=["default", "binary", "tag"])
def test_static_fixtures(index: int, tmp_path: Path) -> None:
    fixtures = json.loads(FIXTURES.read_text(encoding="ascii"))
    assert [f["format"] for f in fixtures] == ["default", "-b", "--tag"]
    fixture = fixtures[index]
    mode = {"default": Mode.TEXT, "-b": Mode.BINARY, "--tag": None}[fixture["format"]]
    text = bytes.fromhex(fixture["manifest_hex"]).decode("utf-8", "surrogateescape")
    names: list[str] = fixture["filenames"]
    manifest = Manifest.parse(text)
    assert names == NAMES + NON_UTF8
    assert manifest.entries == expected(names, mode)
    assert dict(manifest) == {name: hashlib.sha256(content(name)).hexdigest() for name in names}

    crlf = b"\r\n".join(bytes.fromhex(fixture["manifest_hex"]).split(b"\n"))
    assert Manifest.parse(crlf.decode("utf-8", "surrogateescape")) == manifest

    sample = tmp_path / "sample"
    sample.write_bytes(content(names[-1]))
    manifest.verify(names[-1], sample)
