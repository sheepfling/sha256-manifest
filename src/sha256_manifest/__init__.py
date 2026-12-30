"""Public API for GNU SHA-256 manifests."""

from sha256_manifest._hashing import hash_file
from sha256_manifest._io import duplicate_filenames, format_manifest, parse_manifest, read_manifest, write_manifest
from sha256_manifest._manifest import Manifest
from sha256_manifest._records import Entry, Mode
from sha256_manifest._verification import VerificationResult, VerificationStatus, verify_file
from sha256_manifest.errors import DigestMismatch, ManifestError

__all__ = [
    "DigestMismatch",
    "Entry",
    "Manifest",
    "ManifestError",
    "Mode",
    "VerificationResult",
    "VerificationStatus",
    "duplicate_filenames",
    "format_manifest",
    "hash_file",
    "parse_manifest",
    "read_manifest",
    "verify_file",
    "write_manifest",
]
