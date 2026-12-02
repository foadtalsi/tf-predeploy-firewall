"""Changed files are found and read whatever their names, and a file that cannot be read is
reported, never skipped.

Git quotes a path holding a tab, a quote, a backslash or a non-ASCII byte when it prints one
path per line. The scanner used to read those lines as paths, failed to find the files, and
skipped them without a word: a pull request adding é.tf with a hardcoded password passed with
"No risk patterns detected". Paths are now read NUL-separated.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from tfpdf.cli.main import main

HOSTILE_NAMES = [
    "é.tf",
    "tab\tname.tf",
    'quo"te.tf',
    "back\\slash.tf",
    " leading space.tf",
    "trailing space dir /main.tf",
    "dir with space/main.tf",
]

#: A file every scan must report: a hardcoded password at critical severity.
RISKY = 'resource "aws_db_instance" "db" {\n  password = "Sup3r-Secret-Value-42"\n}\n'


def _git(directory: Path, *arguments: str) -> None:
    subprocess.run(["git", *arguments], cwd=directory, check=True, capture_output=True)


def _repository(tmp_path: Path) -> Path:
    directory = tmp_path / "repository"
    directory.mkdir()
    _git(directory, "init", "-q", "-b", "main")
    _git(directory, "config", "user.email", "t@e.com")
    _git(directory, "config", "user.name", "t")
    _git(directory, "config", "core.quotepath", "true")
    _git(directory, "commit", "-q", "--allow-empty", "-m", "base")
    return directory


def _write(directory: Path, name: str, content: str = RISKY) -> None:
    path = directory / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)


def _scan(directory: Path, capsys: pytest.CaptureFixture[str], *mode: str) -> tuple[int, str]:
    code = main(
        [
            "--repo-dir",
            str(directory),
            *mode,
            "--config",
            os.devnull,
            "--format",
            "markdown",
            "--post-comment=false",
        ]
    )
    return code, capsys.readouterr().out


@pytest.mark.parametrize("name", HOSTILE_NAMES)
def test_a_pull_request_file_with_a_hostile_name_is_scanned(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], name: str
) -> None:
    directory = _repository(tmp_path)
    _write(directory, name)
    _git(directory, "add", "-A")
    _git(directory, "commit", "-q", "-m", "head")

    code, out = _scan(directory, capsys, "--base-ref", "HEAD~1", "--head-ref", "HEAD")

    assert code == 1
    assert "hardcoded" in out
    assert "No risk patterns detected" not in out


@pytest.mark.parametrize("name", HOSTILE_NAMES)
def test_a_staged_file_with_a_hostile_name_is_scanned(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], name: str
) -> None:
    directory = _repository(tmp_path)
    _write(directory, name)
    _git(directory, "add", "-A")

    code, out = _scan(directory, capsys, "--staged")

    assert code == 1
    assert "hardcoded" in out


@pytest.mark.parametrize("name", HOSTILE_NAMES)
def test_an_uncommitted_file_with_a_hostile_name_is_scanned(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], name: str
) -> None:
    directory = _repository(tmp_path)
    _write(directory, name)

    code, out = _scan(directory, capsys, "--uncommitted")

    assert code == 1
    assert "hardcoded" in out


def test_a_link_inside_the_repository_is_followed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    directory = _repository(tmp_path)
    _write(directory, "shared/locals.tf")
    (directory / "fixture").mkdir()
    (directory / "fixture" / "locals.tf").symlink_to(Path("..") / "shared" / "locals.tf")
    _git(directory, "add", "-A")
    _git(directory, "commit", "-q", "-m", "head")

    code, out = _scan(directory, capsys, "--base-ref", "HEAD~1", "--head-ref", "HEAD")

    assert code == 1
    assert "symbolic link" not in out
    assert out.count("hardcoded") >= 2, "the link is read as its target, not as a path"


def test_a_link_leaving_the_repository_in_a_pull_request_is_reported(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    directory = _repository(tmp_path)
    (directory / "x.tf").symlink_to("../../etc/hosts")
    _git(directory, "add", "-A")
    _git(directory, "commit", "-q", "-m", "head")

    code, out = _scan(directory, capsys, "--base-ref", "HEAD~1", "--head-ref", "HEAD")

    assert code == 1
    assert "pointing outside the repository" in out


def test_a_symbolic_link_is_reported_and_not_followed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    outside = tmp_path / "outside.txt"
    outside.write_text("TOP-SECRET-FIRST-TOKEN and more\n")
    directory = _repository(tmp_path)
    (directory / "x.tf").symlink_to(outside)

    for mode in (("--full-repo-scan",), ("--uncommitted",)):
        code, out = _scan(directory, capsys, *mode)

        assert code == 1, mode
        assert "symbolic link" in out, mode
        assert "TOP-SECRET-FIRST-TOKEN" not in out, mode


def test_a_file_nested_beyond_the_parser_is_reported(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    directory = _repository(tmp_path)
    depth = 3000
    _write(directory, "deep.tf", "locals {\n  x = " + "(" * depth + "1" + ")" * depth + "\n}\n")
    _write(directory, "deep.tfvars", "x = " + "[" * depth + "1" + "]" * depth + "\n")

    code, out = _scan(directory, capsys, "--uncommitted")

    assert code == 1
    assert out.count("could not parse") >= 2
