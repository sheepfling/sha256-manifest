# sha256-manifest

Parse and write GNU `SHA256SUMS` manifests, hash files, and verify files against manifests.
A typed Python library for GNU checksum files, requiring Python 3.11 or later
and no runtime dependencies. Import it as `sha256_manifest`.

## Install

Install the first alpha from PyPI:

```sh
python -m pip install sha256-manifest==0.0.1a0
```

For development, install from a local checkout of the revision you want
to use. GitHub access is required to clone the repository.

```sh
git clone https://github.com/sheepfling/sha256-manifest.git
cd sha256-manifest
python -m pip install .
```

## Quick start

Create a sample file, hash it, write its manifest, read the record back, and
verify the file. This example uses a temporary directory so it does not
overwrite any existing files.

```python
from pathlib import Path
from tempfile import TemporaryDirectory

from sha256_manifest import Entry, hash_file, read_manifest, verify_file, write_manifest

with TemporaryDirectory() as directory:
    file = Path(directory) / "hello.txt"
    file.write_bytes(b"hello\n")
    manifest = file.with_name("SHA256SUMS")
    write_manifest(manifest, [Entry(file.name, hash_file(file))])

    row, = read_manifest(manifest)
    result = verify_file(file, row.digest)
    if not result.verified:
        raise SystemExit(result.message)
    print(result.message)  # Verified: ...
```

## Read and write a manifest

```python
from sha256_manifest import read_manifest, write_manifest

rows = read_manifest("SHA256SUMS")  # iterator of Entry objects, in file order
for row in rows:
    print(repr(row.filename), row.digest)

write_manifest("SHA256SUMS.copy", read_manifest("SHA256SUMS"))
```

Each Entry is a frozen dataclass with filename, digest and mode. Both reading
and parsing yield entries lazily, without requiring a list or mapping.
Repeated filenames remain separate, including conflicting digests. Use
`list(read_manifest(path))` if you need a reusable collection.
It detects NUL-separated records from GNU sha256sum -z automatically, and handles
LF/CRLF records, GNU filename escaping, and non-UTF-8 filename bytes internally.
The writer emits LF endings by default, preserves each record's text,
binary or tagged layout, and normalizes hexadecimal digits to lowercase.
Comments and blank lines are not rows and are not written back.
**Writing replaces an existing destination file.** Use a new path unless
you intend to overwrite it; writing is not an atomic replacement.

### NUL-terminated manifests

The same reader accepts files produced by `sha256sum -z` (also `--zero`).
NUL-delimited filenames are literal, including backslashes, newlines and
trailing carriage returns. A nonempty NUL-delimited stream must end with a
NUL; malformed or empty records are rejected. An empty file has no format marker.

```python
rows = read_manifest("SHA256SUMS.zero")
write_manifest("SHA256SUMS.zero.copy", rows, zero=True)
```

The writer does not infer a format from the filename; use `zero=True` explicitly.
GNU escaping and comment/blank-line handling apply only to newline-delimited
manifests. Parse errors report the one-based line or NUL record number.

For already-decoded text, use `parse_manifest(text)` and
`format_manifest(rows)`. The file functions handle decoding and encoding for you.
The reader pre-scans in bounded chunks to detect the delimiter, then streams records.
Iterators are single-use; parse errors surface during iteration, so consume
the entire iterator to validate a manifest. Exhaust the reader or call
`rows.close()` when stopping early. File paths may be strings or `os.PathLike[str]` objects.

## Find repeated filenames

```python
from sha256_manifest import duplicate_filenames, read_manifest

rows = read_manifest("SHA256SUMS")
for name, matches in duplicate_filenames(rows).items():
    print(name, len(matches), [row.digest for row in matches])
```

The result maps repeated filenames to all matching rows. Resolve conflicting
digests before relying on the manifest; a repeated identical digest may be harmless.

## Create rows and hash a file

```python
from sha256_manifest import Entry, hash_file, write_manifest

rows = [Entry("release.tar.gz", hash_file("release.tar.gz", chunk_size=1024 * 1024))]
write_manifest("SHA256SUMS", rows)
```

`hash_file` reads raw bytes in bounded chunks (1 MiB by default); the size
changes memory use and throughput, not the digest. A nonpositive chunk size
raises `ValueError`.

## Verify a file

```python
from sha256_manifest import read_manifest, verify_file

rows = read_manifest("SHA256SUMS")
matches = [row for row in rows if row.filename == "release.tar.gz"]
if len({row.digest for row in matches}) != 1:
    raise ValueError("Missing or conflicting checksum")

result = verify_file("release.tar.gz", matches[0].digest)
if not result.verified:
    raise SystemExit(result.message)
print(result.message)
```

| Status         | Meaning                                   |
| -------------- | ----------------------------------------- |
| `verified`     | The computed digest matches.              |
| `mismatch`     | The file was read but its digest differs. |
| `missing_file` | The file could not be found.              |
| `read_error`   | The file could not be read.               |

The result is a frozen dataclass containing `status`, `verified`, `expected`, `actual`, `path` and
`message`. Ordinary verification failures return a result rather than raising. Always check
`result.verified` before accepting a file; `bool(result)` is also true only on success.
The actual digest is absent if the file could not be read.
Only a passed-in path is opened, never a filename automatically taken from a manifest.
Malformed digest arguments raise `ManifestError`.

## Supported format

The parser accepts default `sha256sum` output, `-b` output and `--tag` output,
including mixed formats in one manifest:

```text
<64 hex>  filename
<64 hex> *filename
SHA256 (filename) = <64 hex>
```

- A leading backslash means the filename is escaped. Valid escapes are `\\`, `\n` and `\r`.
  Other escapes are errors. Without that marker, backslashes are literal.
- Digests must be 64 ASCII hexadecimal characters and are normalized to lowercase.
  Only the exact label `SHA256` is accepted in tagged lines. Base64 digests and
  other algorithms are rejected.
- Lines are split only on `\n`. One trailing `\r` is removed from each line.
  Empty lines and lines starting with `#` are skipped. This agrees with
  `sha256sum --check --strict` in GNU coreutils 9.7, which also accepts those
  comments, empty lines and CRLF endings.
- A UTF-8 byte order mark at the start of a manifest is an error. To accept one,
  decode the input yourself with `utf-8-sig`.
- Empty filenames and filenames containing NUL characters are errors.
- An empty manifest, or one containing only blanks and comments, yields no entries.
- Duplicates remain separate rows, including rows with conflicting digests.
- Parse failures raise `ManifestError` with the one-based input line or record number;
  invalid hand-built rows have `line=None`.
- Verification always hashes raw bytes, regardless of the recorded mode.

**Ambiguous trailing carriage returns:** very old versions of GNU coreutils did
not escape a carriage return at the end of a filename. Such a name cannot be
distinguished from the same name written with a CRLF line ending. This parser
removes that trailing `\r`.

## Limitations

- A checksum obtained from the same server as the download detects corruption.
  It does not protect against a compromised server.
- Text-mode manifests produced by Windows tools that convert line endings may
  not match the raw bytes of a file. This library always checks raw bytes.
- Out of scope: this library does not download files, check signatures, support other algorithms,
  scan directories, or provide a command-line interface.

## Development

```sh
python -m pip install -e ".[dev]"
python -m scripts.ci --python-only
python -m scripts.ci --quality-only
```

Versions derive from Git tags through setuptools-scm. The first alpha
tag is `v0.0.1.a0`, normalized to package version `0.0.1a0`.

See the [changelog](CHANGELOG.md) for project history.

## License

MIT
