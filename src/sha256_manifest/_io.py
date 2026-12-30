"""Read and write ordered GNU SHA-256 manifest records."""

from __future__ import annotations

from collections.abc import Generator, Iterable, Iterator
from io import TextIOWrapper
from os import PathLike
from pathlib import Path
from typing import Final

from sha256_manifest._records import Entry, format_entry, parse_line
from sha256_manifest.errors import ManifestError

_READ_CHUNK_SIZE: Final = 64 * 1024


def _split_records(chunks: Iterable[str], delimiter: str) -> Iterator[tuple[str, bool]]:
    """Yield each record and whether it ended with a delimiter, buffering only one record."""
    pending: list[str] = []
    for chunk in chunks:
        start = 0
        while (end := chunk.find(delimiter, start)) != -1:
            pending.append(chunk[start:end])
            yield "".join(pending), True
            pending.clear()
            start = end + 1
        if start < len(chunk):
            pending.append(chunk[start:])
    if pending:
        yield "".join(pending), False


def _parse_records(chunks: Iterable[str], *, zero: bool) -> Iterator[Entry]:
    delimiter = "\x00" if zero else "\n"
    for number, (record, terminated) in enumerate(_split_records(chunks, delimiter), start=1):
        if number == 1 and record.startswith("\ufeff"):
            raise ManifestError(1, "unexpected byte order mark at start of manifest")
        if zero:
            if not terminated:
                raise ManifestError(number, "NUL-delimited manifest is missing the final NUL terminator")
            yield parse_line(record, number, zero=True)
        else:
            line = record.removesuffix("\r")
            if line and not line.startswith("#"):
                yield parse_line(line, number)


def parse_manifest(text: str) -> Iterator[Entry]:
    """Yield validated GNU records in order, detecting NUL delimiters automatically."""
    yield from _parse_records((text,), zero="\x00" in text)


def read_manifest(path: str | PathLike[str]) -> Generator[Entry, None, None]:
    """Yield records from a file after a bounded-memory pre-scan for NUL separators.

    The file is opened on first iteration and closed on exhaustion, error or close.
    The pre-scan keeps newline and NUL-delimited format detection unambiguous.
    """
    with open(path, "rb") as stream:
        zero = any(b"\x00" in chunk for chunk in iter(lambda: stream.read(_READ_CHUNK_SIZE), b""))
        stream.seek(0)
        with TextIOWrapper(stream, encoding="utf-8", errors="surrogateescape", newline="") as reader:
            yield from _parse_records(iter(lambda: reader.read(_READ_CHUNK_SIZE), ""), zero=zero)


def format_manifest(entries: Iterable[Entry], *, zero: bool = False) -> str:
    """Format GNU rows, using literal filenames and NUL separators when zero is true."""
    return "".join(format_entry(entry, zero=zero) for entry in entries)


def write_manifest(path: str | PathLike[str], entries: Iterable[Entry], *, zero: bool = False) -> None:
    """Write newline-delimited GNU records, or NUL-delimited records with zero=True."""
    Path(path).write_bytes(format_manifest(entries, zero=zero).encode("utf-8", "surrogateescape"))


def duplicate_filenames(entries: Iterable[Entry]) -> dict[str, list[Entry]]:
    """Return only filenames appearing more than once, with every matching row."""
    groups: dict[str, list[Entry]] = {}
    for entry in entries:
        groups.setdefault(entry.filename, []).append(entry)
    return {name: rows for name, rows in groups.items() if len(rows) > 1}
