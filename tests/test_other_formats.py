from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from sha256_manifest import Entry, ManifestError, Mode, parse_manifest, verify_file

A = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

LABELS = [
    "MD5",
    "SHA1",
    "SHA224",
    "SHA384",
    "SHA512",
    "SM3",
    "BLAKE2b-256",
    "sha256",
    "Sha256",
    "SHA-256",
    "SHA2560",
    "SHA\uff12\uff15\uff16",
]

STATIC_OTHER = [
    "MD5 (file) = 900150983cd24fb0d6963f7d28e17f72",
    "SHA1 (file) = a9993e364706816aba3e25717850c26c9cd0d89d",
    "SHA512 (file) = "
    + "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
    + "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
    "SM3 (file) = 66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0",
    "BLAKE2b-256 (file) = bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319",
    "\\SM3 (e\\nx) = b9e036c07be7c1df36f69e63504da93b25f477601dc566253c0af43663583f84",
]

B64 = "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0="
STATIC_BASE64 = [
    f"{B64}  file",
    f"{B64} *file",
    f"SHA256 (file) = {B64}",
    "\\SHA256 (e\\nx) = LXEWQrcmsEQBYnyp+6wy9chTD7GQPMTbAiWHF5IaSIE=",
    "\\LXEWQrcmsEQBYnyp+6wy9chTD7GQPMTbAiWHF5IaSIE=  e\\nx",
]


def assert_rejected(line: str, message: str) -> None:
    text = "\n".join(["# header", f"{A}  earlier", "", line, f"{A}  later", ""])
    with pytest.raises(ManifestError) as info:
        list(parse_manifest(text))
    assert info.value.line == 4
    assert str(info.value).startswith("line 4: ")
    assert message in str(info.value)


@pytest.mark.parametrize("label", LABELS)
@pytest.mark.parametrize("prefix", ["", "\\"])
def test_other_labels_with_64_hex_digits(label: str, prefix: str) -> None:
    assert_rejected(f"{prefix}{label} (file) = {A}", "unsupported algorithm")


@pytest.mark.parametrize("line", STATIC_OTHER)
def test_static_other_algorithms(line: str) -> None:
    assert_rejected(line, "unsupported algorithm")


@pytest.mark.parametrize("line", STATIC_BASE64)
def test_static_base64(line: str) -> None:
    assert_rejected(line, "digest must be 64 ASCII hex characters")


@pytest.fixture
def cksum(tmp_path: Path) -> str:
    executable = shutil.which("cksum")
    if executable is None:
        pytest.skip("cksum is not installed")
    (tmp_path / "file").write_bytes(b"abc")
    try:
        result = subprocess.run([executable, "-a", "sha256", "file"], cwd=tmp_path, capture_output=True, check=False)
    except OSError:
        pytest.skip("cksum cannot be run")
    expected = "SHA256 (file) = " + A + "\n"
    if result.returncode != 0 or result.stdout != expected.encode("ascii"):
        pytest.skip("cksum does not support the required GNU options")
    return executable


def run_cksum(cksum: str, directory: Path, args: list[str], name: str = "file") -> str:
    result = subprocess.run([cksum, *args, "--", name], cwd=directory, capture_output=True, check=True)
    return result.stdout.decode("utf-8", "surrogateescape")


CKSUM_ALGORITHMS = [
    ["-a", "md5"],
    ["-a", "sha1"],
    ["-a", "sha224"],
    ["-a", "sha384"],
    ["-a", "sha512"],
    ["-a", "sm3"],
    ["-a", "blake2b"],
    ["-a", "blake2b", "--length=256"],
]


@pytest.mark.parametrize("args", CKSUM_ALGORITHMS, ids=" ".join)
def test_real_cksum_other_algorithms(cksum: str, tmp_path: Path, args: list[str]) -> None:
    probe = subprocess.run([cksum, *args, "file"], cwd=tmp_path, capture_output=True, check=False)
    if probe.returncode != 0:
        pytest.skip(f"cksum does not support {' '.join(args)}")
    line = probe.stdout.decode("ascii").removesuffix("\n")
    assert_rejected(line, "unsupported algorithm")


@pytest.mark.parametrize(
    "args",
    [
        ["-a", "sha256", "--base64"],
        ["-a", "sha256", "--base64", "--untagged"],
        ["-a", "sm3", "--base64"],
        ["-a", "md5", "--base64"],
        ["-a", "blake2b", "--length=256", "--base64"],
    ],
    ids=" ".join,
)
def test_real_cksum_base64(cksum: str, tmp_path: Path, args: list[str]) -> None:
    probe = subprocess.run([cksum, *args, "file"], cwd=tmp_path, capture_output=True, check=False)
    if probe.returncode != 0:
        pytest.skip(f"cksum does not support {' '.join(args)}")
    line = probe.stdout.decode("ascii").removesuffix("\n")
    message = (
        "digest must be 64 ASCII hex characters"
        if args[1] == "sha256" or "--untagged" in args
        else "unsupported algorithm"
    )
    assert_rejected(line, message)


@pytest.mark.parametrize(
    "args",
    [
        ["-a", "sm3"],
        ["-a", "sha256", "--base64"],
        ["-a", "sha256", "--base64", "--untagged"],
    ],
    ids=" ".join,
)
def test_real_cksum_escaped_names(cksum: str, tmp_path: Path, args: list[str]) -> None:
    name = "e\nx"
    try:
        (tmp_path / name).write_bytes(b"abc")
    except OSError:
        pytest.skip("filesystem does not support newlines in filenames")
    probe = subprocess.run([cksum, *args, "--", name], cwd=tmp_path, capture_output=True)
    if probe.returncode != 0:
        pytest.skip(f"cksum does not support {' '.join(args)}")
    line = probe.stdout.decode("ascii").removesuffix("\n")
    assert line.startswith("\\")
    assert_rejected(line, "unsupported algorithm" if args[1] != "sha256" else "digest must be")


def test_real_cksum_sha256_is_accepted(cksum: str, tmp_path: Path) -> None:
    manifest = list(parse_manifest(run_cksum(cksum, tmp_path, ["-a", "sha256"])))
    assert verify_file(tmp_path / "file", manifest[0].digest)


def test_gnu_strict_check_accepts_comments_blanks_and_crlf(cksum: str, tmp_path: Path) -> None:
    executable = shutil.which("sha256sum")
    if executable is None:
        pytest.skip("sha256sum is not installed")
    text = "# comment\r\n\r\n" + f"{A}  file\r\n" + f"SHA256 (file) = {A}\r\n"
    (tmp_path / "SHA256SUMS").write_bytes(text.encode("ascii"))
    result = subprocess.run(
        [executable, "--check", "--strict", "SHA256SUMS"],
        cwd=tmp_path,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert list(parse_manifest(text)) == [Entry("file", A, Mode.TEXT), Entry("file", A, None)]
