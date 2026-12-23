"""Credentials in the files a configuration loads. The invented tokens are written in two parts, so
that no scanner takes this file for a leak."""

from pathlib import Path

import pytest

from tfpdf.parser import parse_file
from tfpdf.rules.base import FileInput
from tfpdf.rules.loaded_files import CredentialInLoadedFileRule

GITHUB_TOKEN = "ghp_" + "a8Kd93LsQ02mZx7TbVn4RyHc61WpEf5GjUi0"


def findings(repository: Path, script: str, path: str = "init.sh") -> list[str]:
    (repository / "init.sh").write_text(script)
    source = (
        f'resource "aws_instance" "app" {{\n  user_data = file("${{path.module}}/{path}")\n}}\n'
    ).encode()
    file_input = FileInput(
        path="main.tf",
        head_resources=parse_file("main.tf", source),
        head_source=source,
        repo_dir=str(repository),
    )
    return [finding.message for finding in CredentialInLoadedFileRule().check(file_input, None)]


def test_names_the_file_and_the_line(tmp_path: Path) -> None:
    script = f"#!/bin/bash\ngit clone https://x-access-token:{GITHUB_TOKEN}@github.com/acme/app\n"
    [message] = findings(tmp_path, script)
    assert "init.sh" in message and "line 2" in message
    assert GITHUB_TOKEN not in message


@pytest.mark.parametrize(
    "script",
    [
        "export API_TOKEN=$TOKEN\n",
        'export DB_PASSWORD="${db_password}"\n',
        "export DB_PASSWORD=changeme-please\n",
        "mysql -u app -p -e 'select 1'\n",
        "curl https://github.com/acme/app\n",
    ],
)
def test_a_script_without_a_written_credential_is_silent(tmp_path: Path, script: str) -> None:
    assert findings(tmp_path, script) == []


def test_a_file_outside_the_repository_is_not_read(tmp_path: Path) -> None:
    repository = tmp_path / "repository"
    repository.mkdir()
    (tmp_path / "outside.sh").write_text(f"export GITHUB_TOKEN={GITHUB_TOKEN}\n")
    assert findings(repository, "true\n", "../outside.sh") == []
