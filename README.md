# sha256-manifest

Parse and write GNU `SHA256SUMS` manifests, hash files, and verify files against manifests.
Install the `sha256-manifest` distribution and import `sha256_manifest`.
Requires Python 3.11 or later and has no runtime dependencies.

```sh
# Install from a local checkout
python -m pip install .
```

## Usage

```python
from pathlib import Path

from sha256_manifest import Manifest

manifest = Manifest.parse(Path("SHA256SUMS").read_bytes().decode("utf-8", "surrogateescape"))

print(manifest["release.tar.gz"])  # lowercase SHA-256 hex digest
manifest.verify("release.tar.gz", Path("release.tar.gz"))  # returns None or raises

for entry in manifest.entries:  # every record, including duplicates
    print(repr(entry.filename), entry.digest, entry.mode)
```

**Read the manifest as bytes.** `Path.read_text()` and other text-mode reads
translate a lone `\r` into `\n`. Reading bytes preserves such characters in
filenames, and `surrogateescape` preserves filename bytes that are not valid
UTF-8.

## Create a manifest

```python
from pathlib import Path

from sha256_manifest import Entry, Manifest, hash_file

names = ["release.tar.gz", "release-notes.txt"]
created = Manifest(Entry(name, hash_file(Path(name))) for name in names)

Path("SHA256SUMS").write_bytes(created.format().encode("utf-8", "surrogateescape"))
```

Pass `Manifest([])` to create an empty manifest. `Entry` defaults to text mode;
use `Mode.BINARY` to write a binary-mode record. Constructing a manifest raises
`ManifestError` for invalid entries, with `line` set to `None`.

`format()` always writes the default GNU layout with LF line endings, escaping
filenames as `sha256sum` does. It returns a string; the caller writes the file.
Write bytes as shown above: `write_text()` would produce CRLF on Windows.
Use `surrogateescape` to preserve filename bytes that are not valid UTF-8.

## Download, verify, then replace

Create the temporary file in the destination's directory so that `os.replace`
is atomic, and replace the destination only after verification succeeds.

```python
import os
import shutil
import tempfile
from pathlib import Path
from urllib.request import urlopen

from sha256_manifest import Manifest


def download_verified(url: str, destination: Path, manifest: Manifest, name: str) -> None:
    if name not in manifest:
        raise KeyError(name)
    fd, tmp = tempfile.mkstemp(dir=destination.parent, prefix=".download-")
    temporary = Path(tmp)
    try:
        with os.fdopen(fd, "wb") as out, urlopen(url, timeout=60) as response:
            shutil.copyfileobj(response, out)
        manifest.verify(name, temporary)
        os.replace(temporary, destination)
    finally:
        temporary.unlink(missing_ok=True)
```

`tempfile.mkstemp` creates a file readable only by its owner on POSIX systems.
Set other permissions on `temporary` before `os.replace` if you need them.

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
- An empty manifest, or one containing only empty lines and comments, parses to
  an empty mapping. The caller should check whether this is acceptable.
- Repeating a filename with the same digest keeps every record in `entries` and
  one key in the mapping. Different digests for the same filename are an error.
- `Manifest.parse` raises `ManifestError`, a `ValueError` whose `line` attribute
  is the one-based line number, or `None` for errors in hand-built entries.
- `verify` always hashes raw bytes, regardless of the recorded mode. It opens
  only the path you pass, never a path taken from the manifest. An unknown
  filename raises `KeyError`; a mismatch raises `DigestMismatch`, with
  `filename`, `path`, `expected` and `actual` attributes.

**Ambiguous trailing carriage returns:** very old versions of GNU coreutils did
not escape a carriage return at the end of a filename. Such a name cannot be
distinguished from the same name written with a CRLF line ending. This parser
removes that trailing `\r`.

## Limitations

- A checksum obtained from the same server as the download detects corruption.
  It does not protect against a compromised server.
- Text-mode manifests produced by Windows tools that convert line endings may
  not match the raw bytes of a file. This library always checks raw bytes.
- Out of scope: this library does not download files (the download above is
  example caller code), check signatures, support other algorithms, read or
  write NUL-terminated `-z` output, scan directories, or provide a command-line
  interface.

## Development

```sh
python -m pip install -e ".[dev]"
python -m scripts.ci --python-only
python -m scripts.ci --quality-only
```

See the [changelog](CHANGELOG.md) for project history.

## License

MIT
