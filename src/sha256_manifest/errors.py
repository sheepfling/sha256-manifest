"""Errors in GNU SHA-256 manifest records."""

from __future__ import annotations


class ManifestError(ValueError):
    """A manifest contains an invalid record."""

    def __init__(self, line: int | None, message: str) -> None:
        """Record the input line or NUL-delimited record number and its error."""
        super().__init__(line, message)
        self.line: int | None = line
        self.message: str = message

    def __str__(self) -> str:
        """Include the input line number when known."""
        return self.message if self.line is None else f"line {self.line}: {self.message}"
