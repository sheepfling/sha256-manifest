"""Read and write ordered GNU SHA-256 manifest records."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from sha256_manifest._records import BACKSLASH, Entry, Mode, normalize_entry, parse_line
from sha256_manifest.errors import ManifestError


def parse_manifest(text: str) -> list[Entry]:
    """Parse newline or NUL-delimited GNU records in order, preserving duplicates."""
    if text.startswith("\ufeff"):
        raise ManifestError(1, "unexpected byte order mark at start of manifest")
    if "\x00" in text:
        records = text.split("\x00")
        if records.pop():
            raise ManifestError(len(records) + 1, "NUL-delimited manifest is missing the final NUL terminator")
        return [parse_line(record, number, zero=True) for number, record in enumerate(records, start=1)]

    rows: list[Entry] = []
    for number, raw in enumerate(text.split("\n"), start=1):
        line = raw.removesuffix("\r")
        if line and not line.startswith("#"):
            rows.append(parse_line(line, number))
    return rows


def read_manifest(path: str | Path) -> list[Entry]:
    """Read a GNU manifest and detect newline or NUL separators automatically."""
    return parse_manifest(Path(path).read_bytes().decode("utf-8", "surrogateescape"))


def format_manifest(entries: Iterable[Entry], *, zero: bool = False) -> str:
    """Format GNU rows, using literal filenames and NUL separators when zero is true."""
    lines: list[str] = []
    terminator = "\x00" if zero else "\n"
    for row in entries:
        entry = normalize_entry(row)
        name = entry.filename
        prefix = ""
        if not zero and (BACKSLASH in name or "\n" in name or "\r" in name):
            prefix = BACKSLASH
            name = (
                name.replace(BACKSLASH, BACKSLASH + BACKSLASH)
                .replace("\n", BACKSLASH + "n")
                .replace("\r", BACKSLASH + "r")
            )
        if entry.mode is None:
            lines.append(f"{prefix}SHA256 ({name}) = {entry.digest}{terminator}")
        else:
            marker = "*" if entry.mode is Mode.BINARY else " "
            lines.append(f"{prefix}{entry.digest} {marker}{name}{terminator}")
    return "".join(lines)


def write_manifest(path: str | Path, entries: Iterable[Entry], *, zero: bool = False) -> None:
    """Write newline-delimited GNU records, or NUL-delimited records with zero=True."""
    Path(path).write_bytes(format_manifest(entries, zero=zero).encode("utf-8", "surrogateescape"))


def duplicate_filenames(entries: Iterable[Entry]) -> dict[str, list[Entry]]:
    """Return only filenames appearing more than once, with every matching row."""
    groups: dict[str, list[Entry]] = {}
    for entry in entries:
        groups.setdefault(entry.filename, []).append(entry)
    return {name: rows for name, rows in groups.items() if len(rows) > 1}
