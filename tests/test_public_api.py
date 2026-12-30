from __future__ import annotations

import sha256_manifest
from sha256_manifest import (
    DigestMismatch,
    Entry,
    Manifest,
    ManifestError,
    Mode,
    VerificationResult,
    VerificationStatus,
    duplicate_filenames,
    format_manifest,
    hash_file,
    parse_manifest,
    read_manifest,
    verify_file,
    write_manifest,
)
from sha256_manifest.errors import DigestMismatch as StrictMismatch
from sha256_manifest.errors import ManifestError as RowError


def test_public_exports() -> None:
    exports = {
        "DigestMismatch": DigestMismatch,
        "Entry": Entry,
        "Manifest": Manifest,
        "ManifestError": ManifestError,
        "Mode": Mode,
        "VerificationResult": VerificationResult,
        "VerificationStatus": VerificationStatus,
        "duplicate_filenames": duplicate_filenames,
        "format_manifest": format_manifest,
        "hash_file": hash_file,
        "parse_manifest": parse_manifest,
        "read_manifest": read_manifest,
        "verify_file": verify_file,
        "write_manifest": write_manifest,
    }
    assert set(sha256_manifest.__all__) == set(exports)
    for name, value in exports.items():
        assert getattr(sha256_manifest, name) is value
    assert StrictMismatch is DigestMismatch
    assert RowError is ManifestError
