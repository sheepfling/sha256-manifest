"""Build distributions and validate their metadata without publishing."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from scripts import repository_root


def main() -> int:
    """Build the sdist and wheel and run Twine against both."""
    root = repository_root()
    with TemporaryDirectory(prefix="sha256-manifest-build-") as temporary:
        output = Path(temporary)
        subprocess.run(
            [sys.executable, "-m", "build", "--outdir", str(output)],
            cwd=root,
            check=True,
        )
        distributions = sorted(str(path) for path in output.iterdir())
        if len(distributions) != 2:
            raise RuntimeError("Expected one sdist and one wheel")
        return subprocess.run(
            [sys.executable, "-m", "twine", "check", "--strict", *distributions], check=False
        ).returncode


if __name__ == "__main__":
    raise SystemExit(main())
