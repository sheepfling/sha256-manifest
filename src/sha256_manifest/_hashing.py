"""Hash file contents in bounded-size chunks."""

from __future__ import annotations

import hashlib
from os import PathLike
from typing import Final

DEFAULT_CHUNK_SIZE: Final = 1024 * 1024


def hash_file(path: str | PathLike[str], *, chunk_size: int = DEFAULT_CHUNK_SIZE) -> str:
    """Return the SHA-256 hex digest of raw bytes, reading chunk_size bytes at a time."""
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        while chunk := stream.read(chunk_size):
            digest.update(chunk)
    return digest.hexdigest()
