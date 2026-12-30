"""Parse, create and write GNU SHA256SUMS manifests and verify files against them."""

from __future__ import annotations

import hmac
from collections.abc import Iterable, Iterator, Mapping
from pathlib import Path
from types import MappingProxyType
from typing import Self

from sha256_manifest._hashing import hash_file
from sha256_manifest._records import BACKSLASH, DigestMismatch, Entry, ManifestBuilder, ManifestError, Mode, parse_line

__all__ = ["DigestMismatch", "Entry", "Manifest", "ManifestError", "Mode", "hash_file"]


class Manifest(Mapping[str, str]):
    """An immutable mapping from filenames to lowercase SHA-256 digests.

    Use Manifest(entries) or Manifest.parse to create an instance. Iteration
    follows the order in which filenames first appear.
    """

    __slots__ = ("_digests", "_entries")
    _digests: MappingProxyType[str, str]
    _entries: tuple[Entry, ...]

    def __init__(self, entries: Iterable[Entry]) -> None:
        """Create an immutable manifest from validated entries."""
        if hasattr(self, "_entries"):
            raise AttributeError("Manifest is immutable")
        builder = ManifestBuilder()
        for entry in entries:
            builder.add(entry, None)
        self._store(builder)

    def _store(self, builder: ManifestBuilder) -> None:
        object.__setattr__(self, "_entries", tuple(builder.entries))
        object.__setattr__(self, "_digests", MappingProxyType(builder.digests))

    @classmethod
    def _from_builder(cls, builder: ManifestBuilder) -> Self:
        manifest = cls.__new__(cls)
        manifest._store(builder)
        return manifest

    @classmethod
    def parse(cls, text: str) -> Self:
        """Parse GNU default, binary (-b) and tagged (--tag) records.

        Lines are separated only by newline characters; one trailing carriage
        return is removed from each line. Empty lines and lines beginning with
        # are ignored. An empty manifest produces an empty mapping.

        Decode bytes without newline translation, for example with
        path.read_bytes().decode("utf-8", "surrogateescape").

        Raises:
            ManifestError: A line is malformed, the manifest starts with a BOM,
                or a record conflicts with an earlier record for the same filename.

        """
        builder = ManifestBuilder()
        for number, raw in enumerate(text.split("\n"), start=1):
            line = raw.removesuffix("\r")
            if number == 1 and line.startswith("\ufeff"):
                raise ManifestError(number, "unexpected byte order mark at start of manifest")
            if not line or line.startswith("#"):
                continue
            builder.add(parse_line(line, number), number)
        return cls._from_builder(builder)

    @property
    def entries(self) -> tuple[Entry, ...]:
        """All records in their original order, including duplicates."""
        return self._entries

    def verify(self, filename: str, path: Path) -> None:
        """Check the raw bytes at path against the digest recorded for filename.

        The entry's mode is ignored, and only path is opened.

        Raises:
            KeyError: filename is not in the manifest.
            DigestMismatch: The file's digest differs.
            OSError: The file cannot be read.

        """
        expected = self._digests[filename]
        actual = hash_file(path)
        if not hmac.compare_digest(expected, actual):
            raise DigestMismatch(filename, path, expected, actual)

    def format(self) -> str:
        """Return the manifest in GNU's default layout, with escaped filenames.

        Tag records are written in text mode. An empty manifest produces an
        empty string. Encode the result as UTF-8 with surrogateescape to write it.
        """
        lines: list[str] = []
        for entry in self._entries:
            name = entry.filename
            prefix = ""
            if BACKSLASH in name or "\n" in name or "\r" in name:
                prefix = BACKSLASH
                name = (
                    name.replace(BACKSLASH, BACKSLASH + BACKSLASH)
                    .replace("\n", BACKSLASH + "n")
                    .replace("\r", BACKSLASH + "r")
                )
            marker = "*" if entry.mode is Mode.BINARY else " "
            lines.append(f"{prefix}{entry.digest} {marker}{name}\n")
        return "".join(lines)

    def __getitem__(self, filename: str) -> str:
        """Return the digest for a filename."""
        return self._digests[filename]

    def __iter__(self) -> Iterator[str]:
        """Iterate over distinct filenames in input order."""
        return iter(self._digests)

    def __len__(self) -> int:
        """Return the number of distinct filenames."""
        return len(self._digests)

    def __repr__(self) -> str:
        """Return a representation of the manifest records."""
        return f"{type(self).__name__}({self._entries!r})"

    def __setattr__(self, name: str, value: object) -> None:
        """Reject attribute assignment."""
        raise AttributeError("Manifest is immutable")

    def __delattr__(self, name: str) -> None:
        """Reject attribute deletion."""
        raise AttributeError("Manifest is immutable")

    def __reduce__(self) -> tuple[object, ...]:
        """Serialize the immutable manifest from its records."""
        return (type(self), (self._entries,))

    def __copy__(self) -> Self:
        """Return the existing immutable instance."""
        return self

    def __deepcopy__(self, memo: dict[int, object]) -> Self:
        """Return the existing immutable instance."""
        return self
