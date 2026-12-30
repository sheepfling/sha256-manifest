"""Manifest records, validation, and GNU line parsing."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, replace
from enum import Enum
from types import MappingProxyType
from typing import Final

from sha256_manifest.errors import ManifestError

BACKSLASH: Final = "\\"
_HEX: Final = re.compile(r"[0-9A-Fa-f]{64}")
_STANDARD: Final = re.compile(r"(?P<escaped>\\?)(?P<digest>[^ ]*) (?P<mode>[ *])(?P<filename>.*)", re.DOTALL)
_TAG: Final = re.compile(
    r"(?P<escaped>\\?)(?P<algorithm>[^ ()\\]+) \((?P<filename>.*)\) = (?P<digest>[^ ]*)",
    re.DOTALL,
)
_ESCAPES: Final[Mapping[str, str]] = MappingProxyType({BACKSLASH: BACKSLASH, "n": "\n", "r": "\r"})


class Mode(Enum):
    """The mode marker in default or -b output."""

    TEXT = " "
    BINARY = "*"


@dataclass(frozen=True, slots=True)
class Entry:
    """One manifest record; mode is None for --tag records."""

    filename: str
    digest: str
    mode: Mode | None = Mode.TEXT


def _unescape(filename: str, line: int) -> str:
    result: list[str] = []
    i = 0
    while i < len(filename):
        char = filename[i]
        if char != BACKSLASH:
            result.append(char)
            i += 1
            continue
        if i + 1 == len(filename):
            raise ManifestError(line, "dangling backslash in escaped filename")
        code = filename[i + 1]
        decoded = _ESCAPES.get(code)
        if decoded is None:
            raise ManifestError(line, f"invalid filename escape {(BACKSLASH + code)!r}")
        result.append(decoded)
        i += 2
    return "".join(result)


def parse_line(text: str, line: int) -> Entry:
    mode: Mode | None
    match = _TAG.fullmatch(text)
    if match is not None:
        algorithm = match["algorithm"]
        if algorithm != "SHA256":
            raise ManifestError(line, f"unsupported algorithm {algorithm!r}; expected SHA256")
        mode = None
    else:
        match = _STANDARD.fullmatch(text)
        if match is None:
            raise ManifestError(line, f"malformed SHA-256 manifest line: {text!r}")
        mode = Mode(match["mode"])

    filename = match["filename"]
    if match["escaped"]:
        validate_digest(match["digest"], line)
        filename = _unescape(filename, line)
    return normalize_entry(Entry(filename=filename, digest=match["digest"], mode=mode), line)


def validate_digest(digest: str, line: int | None = None) -> str:
    """Validate and normalize a hexadecimal SHA-256 digest."""
    if not _HEX.fullmatch(digest):
        raise ManifestError(line, f"digest must be 64 ASCII hex characters, got {digest!r}")
    return digest.lower()


def normalize_entry(entry: Entry, line: int | None = None) -> Entry:
    """Validate one record without imposing any uniqueness constraint."""
    digest = validate_digest(entry.digest, line)
    filename = entry.filename
    if not filename:
        raise ManifestError(line, "empty filename")
    if "\x00" in filename:
        raise ManifestError(line, f"NUL character in filename {filename!r}")
    return entry if digest == entry.digest else replace(entry, digest=digest)


class ManifestBuilder:
    """Shared validation and normalization for parsed and hand-built entries."""

    def __init__(self) -> None:
        self.entries: list[Entry] = []
        self.digests: dict[str, str] = {}
        self.lines: dict[str, int | None] = {}

    def add(self, entry: Entry, line: int | None) -> None:
        entry = normalize_entry(entry, line)
        digest = entry.digest
        filename = entry.filename
        if filename in self.digests:
            if self.digests[filename] != digest:
                message = f"conflicting digest for {filename!r}"
                first = self.lines[filename]
                if first is not None:
                    message += f"; first seen on line {first}"
                raise ManifestError(line, message)
        else:
            self.digests[filename] = digest
            self.lines[filename] = line
        self.entries.append(entry)
