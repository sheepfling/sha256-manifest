"""Run the Python and repository checks locally and in GitHub Actions."""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path
from tempfile import TemporaryDirectory

from scripts import repository_root


def main(argv: Sequence[str] | None = None) -> int:
    """Run selected checks from the repository root."""
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--python-only", action="store_true", help="Run Python quality and test checks.")
    group.add_argument("--quality-only", action="store_true", help="Run repository and build checks.")
    args = parser.parse_args(argv)
    python = sys.executable
    root = repository_root()
    commands: list[tuple[str, ...]] = []
    if not args.quality_only:
        commands.extend(
            [
                (python, "-m", "compileall", "-q", "src", "scripts", "tests"),
                (python, "-m", "ruff", "check", "src", "scripts", "tests"),
                (python, "-m", "ruff", "format", "--check", "src", "scripts", "tests"),
                (python, "-m", "scripts.check_pyright"),
                (python, "-m", "pytest", "--cov=sha256_manifest", "--cov-report=term-missing"),
            ]
        )
    if not args.python_only:
        command_path = os.pathsep.join((str(Path(python).parent), os.environ.get("PATH", "")))
        rumdl = shutil.which("rumdl", path=command_path)
        if rumdl is None:
            raise FileNotFoundError("Install development dependencies to run rumdl.")
        commands.extend(
            [
                (python, "-m", "scripts.check_build"),
                (rumdl, "check", "."),
                (python, "-m", "mdrepo", "check", "."),
                (python, "-m", "pre_commit", "validate-config", ".pre-commit-config.yaml"),
                (python, "-m", "pre_commit", "run", "--all-files"),
            ]
        )
    temporary_root = root / "build" / "local-checks"
    temporary_root.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix="run-", dir=temporary_root) as temporary:
        environment = os.environ.copy()
        environment.update(
            {
                "PATH": os.pathsep.join((str(Path(python).parent), environment.get("PATH", ""))),
                "TEMP": temporary,
                "TMP": temporary,
                "TMPDIR": temporary,
                "PRE_COMMIT_HOME": str(root / ".pre-commit-cache"),
            }
        )
        for command in commands:
            print("$", " ".join(command), flush=True)
            result = subprocess.run(command, cwd=root, env=environment, check=False)
            if result.returncode:
                return result.returncode
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
