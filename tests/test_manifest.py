from __future__ import annotations

import builtins
import copy
import hashlib
import io
import pickle
from collections.abc import Mapping
from dataclasses import FrozenInstanceError
from pathlib import Path
from typing import Any

import pytest

from sha256_manifest import DigestMismatch, Entry, Manifest, ManifestError, Mode

A = hashlib.sha256(b"abc").hexdigest()
B = hashlib.sha256(b"other").hexdigest()
BS = "\\"


def standard(name: str, digest: str = A, marker: str = " ") -> str:
    return f"{digest} {marker}{name}"


def tag(name: str, digest: str = A) -> str:
    return f"SHA256 ({name}) = {digest}"


VALID_LINES = [
    (standard("file"), Entry("file", A, Mode.TEXT)),
    (standard("file", marker="*"), Entry("file", A, Mode.BINARY)),
    (tag("file"), Entry("file", A, None)),
    (standard("file", A.upper()), Entry("file", A, Mode.TEXT)),
    (tag("file", A.upper()), Entry("file", A, None)),
    (standard("a", A[:32] + A[32:].upper()), Entry("a", A, Mode.TEXT)),
    (tag("a) = b.txt"), Entry("a) = b.txt", A, None)),
    (tag(f"a) = {B}"), Entry(f"a) = {B}", A, None)),
    (standard("*file", marker="*"), Entry("*file", A, Mode.BINARY)),
    (standard("  file  "), Entry("  file  ", A, Mode.TEXT)),
    (BS + standard(BS + BS + "n"), Entry(BS + "n", A, Mode.TEXT)),
    (BS + standard("a" + BS + "n" + BS + "r"), Entry("a\n\r", A, Mode.TEXT)),
    (BS + standard("a" + BS + "n", marker="*"), Entry("a\n", A, Mode.BINARY)),
    (BS + tag("a" + BS + "r"), Entry("a\r", A, None)),
    (BS + standard("plain"), Entry("plain", A, Mode.TEXT)),
    (standard(BS + "n" + BS + "q" + BS), Entry(BS + "n" + BS + "q" + BS, A, Mode.TEXT)),
    (tag(BS + "n" + BS + "q" + BS), Entry(BS + "n" + BS + "q" + BS, A, None)),
    (standard(f"(x) = {B}"), Entry(f"(x) = {B}", A, Mode.TEXT)),
    (standard(f"(x) = {B}", marker="*"), Entry(f"(x) = {B}", A, Mode.BINARY)),
    (standard("\udcff"), Entry("\udcff", A, Mode.TEXT)),
]


@pytest.mark.parametrize(("line", "entry"), VALID_LINES, ids=[ascii(line) for line, _ in VALID_LINES])
def test_valid_lines(line: str, entry: Entry) -> None:
    manifest = Manifest.parse(line)
    assert manifest.entries == (entry,)
    assert dict(manifest) == {entry.filename: entry.digest}


@pytest.mark.parametrize("char", ["\r", "\u2028", "\u2029", "\x85", "\x0c", "\x0b", "\x1c", "\t", "\ufeff"])
def test_other_separators_are_part_of_filename(char: str) -> None:
    name = char + "a" + char + "b"
    text = "\n".join([standard(name), standard(name + "2", marker="*"), tag(name + "3")])
    assert list(Manifest.parse(text)) == [name, name + "2", name + "3"]


@pytest.mark.parametrize("text", ["", "\n", "\r\n", "# comment", "\n# one\r\n\n#two\n"])
def test_empty_manifest(text: str) -> None:
    manifest = Manifest.parse(text)
    assert isinstance(manifest, Mapping)
    assert len(manifest) == 0
    assert dict(manifest) == {}
    assert manifest.entries == ()
    assert not manifest
    assert Manifest([]) == manifest


def test_comments_blanks_and_mixed_endings() -> None:
    text = "# header\r\n\r\n" + standard("#file") + "\n" + tag("#other") + "\r\n"
    assert list(Manifest.parse(text + standard("last"))) == ["#file", "#other", "last"]


def test_only_one_trailing_cr_is_removed() -> None:
    # Very old coreutils could emit a trailing CR without escaping it.
    assert list(Manifest.parse(standard("file") + "\r\n")) == ["file"]
    assert list(Manifest.parse(standard("file") + "\r\r\n")) == ["file\r"]
    assert list(Manifest.parse(standard("file") + "\r")) == ["file"]
    assert list(Manifest.parse(BS + standard("file" + BS + "r") + "\r\n")) == ["file\r"]


def test_file_read_without_newline_translation(tmp_path: Path) -> None:
    raw = (standard("a\rb") + "\n").encode() + A.encode() + b"  \xff.txt\n"
    path = tmp_path / "SHA256SUMS"
    path.write_bytes(raw)
    manifest = Manifest.parse(path.read_bytes().decode("utf-8", "surrogateescape"))
    assert list(manifest) == ["a\rb", "\udcff.txt"]


BAD_DIGESTS = [
    "",
    "abc",
    A[:63],
    A + "0",
    "g" * 64,
    "\uff10" * 64,  # fullwidth digit zero
    "\u0660" * 64,  # Arabic-Indic digit zero
    A[:63] + "\u212a",  # Kelvin sign
]

BAD_LINES: list[tuple[str, str]] = [
    ("garbage", "malformed"),
    ("   ", "digest must be 64 ASCII hex characters"),
    (" # comment", "malformed"),
    (" " + standard("file"), "malformed"),
    (f"{A} file", "malformed"),
    (f"{A}\t\tfile", "malformed"),
    (f"{A}\u00a0\u00a0file", "malformed"),
    (f"{A} ?file", "malformed"),
    (A, "malformed"),
    (f"SHA256 (file)= {A}", "malformed"),
    (f"SHA256 (file) ={A}", "malformed"),
    (f"SHA256(file) = {A}", "malformed"),
    (tag("file") + " ", "malformed"),
    (standard("file") + "\x00", "NUL"),
    (tag("file") + "\x00", "digest"),
    (BS + BS + standard("file"), "digest"),
    (BS, "malformed"),
    (f"SHA256 (one) = {A}" + "\r" + standard("two"), "malformed"),
    (standard(""), "empty filename"),
    (standard("", marker="*"), "empty filename"),
    (tag(""), "empty filename"),
    (BS + standard(""), "empty filename"),
    (BS + tag(""), "empty filename"),
    (standard("a\x00b"), "NUL"),
    (tag("a\x00b"), "NUL"),
]

for _bad in BAD_DIGESTS:
    BAD_LINES.append((standard("file", _bad), "digest"))
    BAD_LINES.append((standard("file", _bad, "*"), "digest"))
    BAD_LINES.append((tag("file", _bad), "digest"))

for _escape in ["t", "0", "x", "N", "R", " ", "\r", "\u2028", "é"]:
    BAD_LINES.append((BS + standard("a" + BS + _escape + "b"), "invalid filename escape"))
    BAD_LINES.append((BS + tag("a" + BS + _escape + "b"), "invalid filename escape"))

for _line in [
    BS + standard("abc" + BS),
    BS + standard("abc" + BS, marker="*"),
    BS + tag("abc" + BS),
    BS + standard(BS * 3),
]:
    BAD_LINES.append((_line, "dangling backslash"))


@pytest.mark.parametrize(("line", "message"), BAD_LINES, ids=[ascii(line) for line, _ in BAD_LINES])
@pytest.mark.parametrize("ending", ["\n", "\r\n"])
def test_errors_report_exact_line(line: str, message: str, ending: str) -> None:
    prefix = ["# header", standard("good"), "", tag("other")]
    text = ending.join([*prefix, line, standard("after")])
    with pytest.raises(ManifestError) as info:
        Manifest.parse(text)
    assert info.value.line == 5
    assert str(info.value).startswith("line 5: ")
    assert message in str(info.value)


@pytest.mark.parametrize(
    ("text", "line"),
    [
        ("\ufeff", 1),
        ("\ufeff# comment\n", 1),
        ("\ufeff" + tag("file"), 1),
        ("\ufeff" + standard("file") + "\r\n", 1),
        ("# first\n\ufeff" + standard("file"), 2),
        ("# first\n\ufeff# second", 2),
    ],
)
def test_bom_is_rejected(text: str, line: int) -> None:
    with pytest.raises(ManifestError) as info:
        Manifest.parse(text)
    assert info.value.line == line


@pytest.mark.parametrize(
    "repeat",
    [standard("file"), standard("file", A.upper(), "*"), tag("file"), BS + tag("file")],
)
def test_identical_duplicates_are_kept(repeat: str) -> None:
    manifest = Manifest.parse("\n".join([standard("z"), standard("file"), repeat, tag("file")]))
    assert list(manifest) == ["z", "file"]
    assert [entry.filename for entry in manifest.entries] == ["z", "file", "file", "file"]
    assert manifest["file"] == A


@pytest.mark.parametrize(
    "conflict",
    [
        BS + standard("fi" + BS + "n", B),
        BS + standard("fi" + BS + "n", B, "*"),
        BS + tag("fi" + BS + "n", B),
    ],
)
def test_conflicting_duplicates(conflict: str) -> None:
    first = BS + standard("fi" + BS + "n")
    text = "\n".join([standard("other"), first, first, "# comment", conflict])
    with pytest.raises(ManifestError) as info:
        Manifest.parse(text)
    assert info.value.line == 5
    assert str(info.value) == "line 5: conflicting digest for 'fi\\n'; first seen on line 2"


def test_conflict_after_escape_decoding() -> None:
    text = standard("a" + BS + "b") + "\n" + BS + tag("a" + BS + BS + "b", B)
    with pytest.raises(ManifestError) as info:
        Manifest.parse(text)
    assert info.value.line == 2


def test_names_are_not_normalized() -> None:
    names = ["File", "file", "./file", "é", "e\u0301"]
    text = "\n".join(standard(name, B if i % 2 else A) for i, name in enumerate(names))
    assert list(Manifest.parse(text)) == names


def test_error_messages_use_repr() -> None:
    nasty = "bad\rname\u2028"
    cases = [
        (nasty, nasty),
        (standard("file", "\rxx"), "\rxx"),
        (tag("file", "\u2028"), "\u2028"),
        (f"{nasty} (x) = {A}", nasty),
        (standard(nasty) + "\n" + tag(nasty, B), nasty),
    ]
    for case, untrusted in cases:
        with pytest.raises(ManifestError) as info:
            Manifest.parse(case)
        message = str(info.value)
        assert repr(untrusted) in message
        assert "\r" not in message
        assert "\u2028" not in message


@pytest.mark.parametrize("line", [standard("file"), standard("file", marker="*"), tag("file")])
def test_verify_success_and_mismatch(tmp_path: Path, line: str) -> None:
    manifest = Manifest.parse(line)
    path = tmp_path / "different-name"
    path.write_bytes(b"abc")
    assert manifest.verify("file", path) is None

    path.write_bytes(b"other")
    with pytest.raises(DigestMismatch) as info:
        manifest.verify("file", path)
    error = info.value
    assert error.filename == "file"
    assert error.path == path
    assert error.expected == A
    assert error.actual == B
    assert "'file'" in str(error)
    assert A in str(error) and B in str(error)


def test_mismatch_message_uses_repr() -> None:
    error = DigestMismatch("a\nb", Path("dir\r") / "file", A, B)
    assert repr("a\nb") in str(error)
    assert repr(str(Path("dir\r") / "file")) in str(error)
    assert "\n" not in str(error) and "\r" not in str(error)


def test_verify_large_file(tmp_path: Path) -> None:
    data = bytes(range(256)) * 8192
    path = tmp_path / "large"
    path.write_bytes(data)
    manifest = Manifest.parse(standard("large", hashlib.sha256(data).hexdigest()))
    manifest.verify("large", path)

    with path.open("r+b") as stream:
        stream.seek(-1, io.SEEK_END)
        stream.write(b"changed")
    with pytest.raises(DigestMismatch):
        manifest.verify("large", path)


def test_unknown_name_does_not_open_anything(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    manifest = Manifest.parse(standard("known"))

    def fail(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("unexpected file open")

    monkeypatch.setattr(builtins, "open", fail)
    monkeypatch.setattr(Path, "open", fail)
    with pytest.raises(KeyError) as info:
        manifest.verify("unknown\n", tmp_path / "missing")
    assert info.value.args == ("unknown\n",)


def test_verify_opens_only_given_path_in_binary(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    name = "../from-manifest"
    manifest = Manifest.parse(standard(name))
    path = tmp_path / "downloaded"
    path.write_bytes(b"abc")
    real_open = builtins.open
    opened: list[tuple[object, str]] = []
    digested: list[object] = []
    real_digest = hashlib.file_digest

    def tracking_open(file: Any, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        opened.append((file, mode))
        return real_open(file, mode, *args, **kwargs)

    def tracking_digest(stream: Any, digest: Any) -> Any:
        digested.append(digest)
        return real_digest(stream, digest)

    monkeypatch.setattr(builtins, "open", tracking_open)
    monkeypatch.setattr(hashlib, "file_digest", tracking_digest)
    manifest.verify(name, path)
    assert opened == [(path, "rb")]
    assert digested == ["sha256"]


def test_verify_missing_path(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        Manifest.parse(standard("file")).verify("file", tmp_path / "missing")


def test_immutability() -> None:
    manifest = Manifest.parse(standard("file"))
    entry = manifest.entries[0]
    obj: Any = manifest
    with pytest.raises(TypeError):
        obj["file"] = B
    with pytest.raises(TypeError):
        del obj["file"]
    for attr in ["_entries", "_digests", "entries", "new"]:
        with pytest.raises(AttributeError):
            setattr(obj, attr, None)
        with pytest.raises(AttributeError):
            delattr(obj, attr)
    with pytest.raises(TypeError):
        obj._digests["file"] = B
    with pytest.raises(AttributeError):
        obj.__init__([])
    with pytest.raises(FrozenInstanceError):
        entry.digest = B  # pyright: ignore[reportAttributeAccessIssue]
    assert isinstance(manifest.entries, tuple)
    assert dict(manifest) == {"file": A}
    assert hash(entry) == hash(Entry("file", A, Mode.TEXT))


def test_manifest_pickle_and_copy() -> None:
    manifest = Manifest.parse(standard("file") + "\n" + tag("file"))
    loaded: Manifest = pickle.loads(pickle.dumps(manifest))
    assert loaded == manifest
    assert loaded.entries == manifest.entries
    assert copy.copy(manifest) == manifest
    assert copy.deepcopy(manifest) == manifest
    assert repr(manifest).startswith("Manifest(")


@pytest.mark.parametrize("protocol", range(pickle.HIGHEST_PROTOCOL + 1))
@pytest.mark.parametrize(
    "error",
    [
        ManifestError(3, "bad line 'x\\n'"),
        DigestMismatch("na\nme", Path("dir") / "file", A, B),
    ],
)
def test_exception_pickle_and_copy(error: Exception, protocol: int) -> None:
    clones: list[Exception] = [
        pickle.loads(pickle.dumps(error, protocol)),
        copy.copy(error),
        copy.deepcopy(error),
    ]
    for clone in clones:
        assert type(clone) is type(error)
        assert clone.args == error.args
        assert clone.__dict__ == error.__dict__
        assert str(clone) == str(error)
