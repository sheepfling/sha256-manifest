"""Read and write ordered GNU SHA-256 manifest records."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from sha256_manifest._records import BACKSLASH, Entry, Mode, normalize_entry, parse_line
from sha256_manifest.errors import ManifestError


def parse_manifest(text: str) -> list[Entry]:
    """Parse GNU SHA256SUMS text into rows, retaining all repeated filenames."""
    rows: list[Entry] = []
    for number, raw in enumerate(text.split("\n"), start=1):
        line = raw.removesuffix("\r")
        if number == 1 and line.startswith("\ufeff"):
            raise ManifestError(number, "unexpected byte order mark at start of manifest")
        if line and not line.startswith("#"):
            rows.append(parse_line(line, number))
    return rows


def read_manifest(path: str | Path) -> list[Entry]:
    """Read rows from a GNU manifest file without changing filename bytes."""
    return parse_manifest(Path(path).read_bytes().decode("utf-8", "surrogateescape"))


def format_manifest(entries: Iterable[Entry]) -> str:
    """Format rows as GNU text, preserving their order, mode, and duplicates."""
    lines: list[str] = []
    for row in entries:
        entry = normalize_entry(row)
        name = entry.filename
        prefix = ""
        if BACKSLASH in name or "\n" in name or "\r" in name:
            prefix = BACKSLASH
            name = (
                name.replace(BACKSLASH, BACKSLASH + BACKSLASH)
                .replace("\n", BACKSLASH + "n")
                .replace("\r", BACKSLASH + "r")
            )
        if entry.mode is None:
            lines.append(f"{prefix}SHA256 ({name}) = {entry.digest}\n")
        else:
            marker = "*" if entry.mode is Mode.BINARY else " "
            lines.append(f"{prefix}{entry.digest} {marker}{name}\n")
    return "".join(lines)


def write_manifest(path: str | Path, entries: Iterable[Entry]) -> None:
    """Write valid GNU records as LF-delimited bytes, retaining filename bytes."""
    Path(path).write_bytes(format_manifest(entries).encode("utf-8", "surrogateescape"))


def duplicate_filenames(entries: Iterable[Entry]) -> dict[str, list[Entry]]:
    """Return only filenames appearing more than once, with every matching row."""
    groups: dict[str, list[Entry]] = {}
    for entry in entries:
        groups.setdefault(entry.filename, []).append(entry)
    return {name: rows for name, rows in groups.items() if len(rows) > 1}
