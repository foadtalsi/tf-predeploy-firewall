"""The coding-agent hook: silent unless an edit leaves the branch blocked."""

from __future__ import annotations

import io
import json
import shutil
import subprocess
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from tfpdf import _httpjson, agenthook
from tfpdf.cli.main import main

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="the scan needs git")

_RISKY = """resource "aws_db_instance" "main" {
  engine              = "postgres-superfast"
  instance_class      = "db.t3.micro"
  skip_final_snapshot = true
}
"""


@pytest.fixture(autouse=True)
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*arguments: Any, **keywords: Any) -> Any:
        raise AssertionError("the hook tried to reach the network")

    monkeypatch.setattr(urllib.request, "urlopen", refuse)
    monkeypatch.setattr(_httpjson._OPENER, "open", refuse)
    for name in ("TFPDF_LICENSE_KEY", "SCANNER_CONFIG", "TFPDF_BASELINE"):
        monkeypatch.delenv(name, raising=False)


def _repository(tmp_path: Path) -> Path:
    def git(*arguments: str) -> None:
        subprocess.run(
            ["git", "-c", "user.email=t@e.com", "-c", "user.name=t", *arguments],
            cwd=tmp_path,
            check=True,
            capture_output=True,
        )

    git("init", "-q", "-b", "main")
    (tmp_path / "README.md").write_text("x\n")
    git("add", "-A")
    git("commit", "-q", "-m", "base")
    git("checkout", "-q", "-b", "agent")
    return tmp_path


def _run(event: dict[str, Any]) -> tuple[int, str]:
    output = io.StringIO()
    code = agenthook.run_hook(io.StringIO(json.dumps(event)), output)
    return code, output.getvalue()


def _edit(path: Path, cwd: Path) -> dict[str, Any]:
    return {
        "hook_event_name": "PostToolUse",
        "tool_name": "Write",
        "cwd": str(cwd),
        "tool_input": {"file_path": str(path)},
    }


def test_a_risky_terraform_edit_is_reported_to_the_agent(tmp_path: Path) -> None:
    repository = _repository(tmp_path)
    (repository / "database.tf").write_text(_RISKY)

    code, output = _run(_edit(repository / "database.tf", repository))

    assert code == 0
    decision = json.loads(output)
    assert decision["decision"] == "block"
    assert "database.tf" in decision["reason"]
    assert "scan_terraform" in decision["reason"]


def test_a_safe_edit_says_nothing(tmp_path: Path) -> None:
    repository = _repository(tmp_path)
    (repository / "variables.tf").write_text('variable "region" {\n  type = string\n}\n')

    assert _run(_edit(repository / "variables.tf", repository)) == (0, "")


def test_an_edit_to_another_kind_of_file_is_ignored(tmp_path: Path) -> None:
    repository = _repository(tmp_path)
    (repository / "database.tf").write_text(_RISKY)

    assert _run(_edit(repository / "README.md", repository)) == (0, "")


@pytest.mark.parametrize("stdin", ["", "not json", "[]", '{"tool_input": "x"}'])
def test_input_it_cannot_read_never_stops_the_agent(stdin: str) -> None:
    output = io.StringIO()

    assert agenthook.run_hook(io.StringIO(stdin), output) == 0
    assert output.getvalue() == ""


def test_a_directory_outside_git_is_left_alone(tmp_path: Path) -> None:
    (tmp_path / "database.tf").write_text(_RISKY)

    assert _run(_edit(tmp_path / "database.tf", tmp_path)) == (0, "")


def test_the_cli_runs_the_hook(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    repository = _repository(tmp_path)
    (repository / "database.tf").write_text(_RISKY)
    output = io.StringIO()
    monkeypatch.setattr(
        "sys.stdin", io.StringIO(json.dumps(_edit(repository / "database.tf", repository)))
    )
    monkeypatch.setattr("sys.stdout", output)

    assert main(["hook"]) == 0
    assert json.loads(output.getvalue())["decision"] == "block"
