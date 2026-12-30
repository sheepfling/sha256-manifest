"""Explicit outcomes for verification against a SHA-256 digest."""

from __future__ import annotations

import hmac
from dataclasses import dataclass
from enum import StrEnum
from os import PathLike
from pathlib import Path

from sha256_manifest._hashing import DEFAULT_CHUNK_SIZE, hash_file
from sha256_manifest._records import validate_digest


class VerificationStatus(StrEnum):
    """Outcome of one file verification attempt."""

    VERIFIED = "verified"
    MISMATCH = "mismatch"
    MISSING_FILE = "missing_file"
    READ_ERROR = "read_error"


@dataclass(frozen=True, slots=True)
class VerificationResult:
    """Verification outcome, expected and observed digest, and readable message."""

    status: VerificationStatus
    path: Path
    expected: str
    actual: str | None
    message: str

    @property
    def verified(self) -> bool:
        """Return true only when the digest matches."""
        return self.status is VerificationStatus.VERIFIED

    def __bool__(self) -> bool:
        """Use the verification outcome as a boolean."""
        return self.verified

    def __str__(self) -> str:
        """Return the readable message."""
        return self.message


def verify_file(
    path: str | PathLike[str], expected_digest: str, *, chunk_size: int = DEFAULT_CHUNK_SIZE
) -> VerificationResult:
    """Compare a file to a valid digest without raising for ordinary verification failures."""
    expected = validate_digest(expected_digest)
    candidate = Path(path)
    label = repr(str(candidate))
    try:
        actual = hash_file(candidate, chunk_size=chunk_size)
    except FileNotFoundError:
        return VerificationResult(
            VerificationStatus.MISSING_FILE, candidate, expected, None, f"File not found: {label}"
        )
    except OSError as error:
        return VerificationResult(
            VerificationStatus.READ_ERROR, candidate, expected, None, f"Cannot read file {label}: {error!r}"
        )
    if hmac.compare_digest(expected, actual):
        return VerificationResult(VerificationStatus.VERIFIED, candidate, expected, actual, f"Verified: {label}")
    return VerificationResult(
        VerificationStatus.MISMATCH,
        candidate,
        expected,
        actual,
        f"File {label} does not match: expected {expected}, got {actual}",
    )
