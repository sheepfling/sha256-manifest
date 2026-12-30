from __future__ import annotations

import sha256_manifest
from sha256_manifest import DigestMismatch, Entry, Manifest, ManifestError, Mode, hash_file


def test_public_exports() -> None:
    assert set(sha256_manifest.__all__) == {"DigestMismatch", "Entry", "Manifest", "ManifestError", "Mode", "hash_file"}
    assert sha256_manifest.DigestMismatch is DigestMismatch
    assert sha256_manifest.Entry is Entry
    assert sha256_manifest.Manifest is Manifest
    assert sha256_manifest.ManifestError is ManifestError
    assert sha256_manifest.Mode is Mode
    assert sha256_manifest.hash_file is hash_file
