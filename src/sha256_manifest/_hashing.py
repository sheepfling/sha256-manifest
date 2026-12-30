"""Hash file contents without loading the entire file into memory."""

from __future__ import annotations

import hashlib
from pathlib import Path


def hash_file(path: Path) -> str:
    """Return the lowercase hexadecimal SHA-256 digest of a file's raw bytes."""
    with open(path, "rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()
