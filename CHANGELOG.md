# Changelog

See the [README](README.md) for usage and development commands.

## Unreleased

- Import the supplied GNU manifest parser 0.1.0 source and GNU conformance fixtures.
- Align packaging, typing, formatting, coverage and CI with yaml-compose.
- Provide ordered row-list file I/O, explicit duplicate reporting, bounded hashing, and result-based verification.
- Remove the unreleased Manifest wrapper and builder; the public API uses lists of Entry records.
- Use frozen dataclasses for entry and verification types; stream parsed rows and accept os.PathLike paths.
- Automatically detect GNU NUL-terminated manifests and support zero-delimited output.
- Configure Git-tag versions with setuptools-scm; planned first alpha is v0.0.1.a0.
