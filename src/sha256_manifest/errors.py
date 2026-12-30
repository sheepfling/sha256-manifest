"""Exceptions raised by GNU manifest parsing and strict verification."""

from __future__ import annotations

from pathlib import Path


class ManifestError(ValueError):
    """A manifest contains an invalid or conflicting record."""

    def __init__(self, line: int | None, message: str) -> None:
        """Record the input line, when available, and its error."""
        super().__init__(line, message)
        self.line: int | None = line
        self.message: str = message

    def __str__(self) -> str:
        """Include the input line number when known."""
        return self.message if self.line is None else f"line {self.line}: {self.message}"


class DigestMismatch(Exception):
    """A file's SHA-256 digest does not match the manifest."""

    def __init__(self, filename: str, path: Path, expected: str, actual: str) -> None:
        """Record which file and digests failed strict verification."""
        super().__init__(filename, path, expected, actual)
        self.filename: str = filename
        self.path: Path = path
        self.expected: str = expected
        self.actual: str = actual

    def __str__(self) -> str:
        """Describe the mismatch with both digests and the path."""
        return (
            f"SHA-256 mismatch for {self.filename!r} at {str(self.path)!r}: expected {self.expected}, got {self.actual}"
        )
