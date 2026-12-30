from __future__ import annotations

import shutil
import subprocess

import pytest


@pytest.fixture
def gnu() -> str:
    executable = shutil.which("sha256sum")
    if executable is None:
        pytest.skip("sha256sum is not installed")
    try:
        result = subprocess.run([executable, "--version"], capture_output=True, check=False)
    except OSError:
        pytest.skip("sha256sum cannot be run")
    if result.returncode != 0 or b"GNU coreutils" not in result.stdout:
        pytest.skip("GNU sha256sum is not available")
    return executable
