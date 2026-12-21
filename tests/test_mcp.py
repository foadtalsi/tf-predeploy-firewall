"""The MCP server: the JSON-RPC protocol, and `scan_terraform` on files and on a repository."""

from __future__ import annotations

import io
import json
import shutil
import subprocess
import sys
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from tfpdf import _httpjson, mcp

_BASE = """resource "aws_db_instance" "orders" {
  identifier        = "orders"
  engine            = "postgres"
  instance_class    = "db.t3.micro"
  allocated_storage = 20
}
"""
_HEAD = _BASE.replace('"postgres"', '"mysql"')

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="the scan needs git")


@pytest.fixture(autouse=True)
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*arguments: Any, **keywords: Any) -> Any:
        raise AssertionError("the MCP scan tried to reach the network")

    monkeypatch.setattr(urllib.request, "urlopen", refuse)
    monkeypatch.setattr(_httpjson._OPENER, "open", refuse)
    monkeypatch.delenv("TFPDF_LICENSE_KEY", raising=False)


def _call(arguments: dict[str, Any]) -> dict[str, Any]:
    answer = mcp.handle(
        {
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {"name": "scan_terraform", "arguments": arguments},
        }
    )
    assert answer is not None
    result: dict[str, Any] = answer["result"]
    return result


def _rules(result: dict[str, Any]) -> set[str]:
    return {finding["rule"] for finding in result["structuredContent"]["findings"]}


def test_initialize_echoes_the_client_protocol_version() -> None:
    answer = mcp.handle(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-03-26"},
        }
    )

    assert answer is not None
    assert answer["result"]["protocolVersion"] == "2025-03-26"
    assert answer["result"]["capabilities"] == {"tools": {"listChanged": False}}
    assert answer["result"]["serverInfo"]["name"] == "tf-predeploy-firewall"


def test_tools_list_names_the_scan_tool_with_its_schema() -> None:
    answer = mcp.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})

    assert answer is not None
    scan, explain = answer["result"]["tools"]
    assert scan["name"] == "scan_terraform"
    assert set(scan["inputSchema"]["properties"]) == {
        "repo_dir",
        "mode",
        "base_ref",
        "plan_json",
        "files",
        "base_files",
    }
    assert explain["name"] == "explain_rule"
    for tool in (scan, explain):
        assert tool["annotations"]["readOnlyHint"] is True
        assert tool["annotations"]["destructiveHint"] is False
        assert "outputSchema" in tool


def test_a_notification_gets_no_answer() -> None:
    assert mcp.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None


def test_an_unknown_method_and_tool_are_errors() -> None:
    unknown_method = mcp.handle({"jsonrpc": "2.0", "id": 3, "method": "resources/list"})
    unknown_tool = mcp.handle(
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "rm_rf"}}
    )

    assert unknown_method is not None and unknown_method["error"]["code"] == -32601
    assert unknown_tool is not None and unknown_tool["error"]["code"] == -32602


def test_serve_answers_one_line_per_request_and_reports_bad_json() -> None:
    reader = io.StringIO(
        '{"jsonrpc":"2.0","id":1,"method":"ping"}\n'
        "\n"
        '{"jsonrpc":"2.0","method":"notifications/initialized"}\n'
        "not json\n"
    )
    writer = io.StringIO()

    mcp.serve(reader, writer)

    answers = [json.loads(line) for line in writer.getvalue().splitlines()]
    assert answers == [
        {"jsonrpc": "2.0", "id": 1, "result": {}},
        {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}},
    ]


def test_files_with_a_base_detect_a_replacement() -> None:
    result = _call(
        {
            "files": [{"path": "db.tf", "content": _HEAD}],
            "base_files": [{"path": "db.tf", "content": _BASE}],
        }
    )

    assert result["isError"] is False
    assert "force_new_change" in _rules(result)
    assert result["structuredContent"]["blocked"] is True
    assert json.loads(result["content"][0]["text"]) == result["structuredContent"]


def test_files_without_a_base_are_all_new() -> None:
    result = _call({"files": [{"path": "db.tf", "content": _HEAD}]})

    assert "force_new_change" not in _rules(result)
    assert "missing_lifecycle" in _rules(result)


def test_a_finding_carries_its_location_and_suggested_fix() -> None:
    result = _call({"files": [{"path": "modules/db/main.tf", "content": _HEAD}]})

    [lifecycle] = [
        finding
        for finding in result["structuredContent"]["findings"]
        if finding["rule"] == "missing_lifecycle"
    ]
    assert lifecycle["file"] == "modules/db/main.tf"
    assert lifecycle["line"] == 1
    assert "prevent_destroy = true" in lifecycle["suggested_fix"]


def test_unchecked_resource_types_are_named() -> None:
    result = _call(
        {"files": [{"path": "main.tf", "content": 'resource "aws_xray_group" "g" {}\n'}]}
    )

    unchecked = result["structuredContent"]["not_checked_against_a_schema"]
    assert unchecked["resources_by_type"] == {"aws_xray_group": 1}


@pytest.mark.parametrize(
    ("arguments", "message"),
    [
        ({}, "pass repo_dir, or files"),
        ({"files": [{"path": "../outside.tf", "content": ""}]}, "inside the repository"),
        ({"files": [{"path": "/etc/x.tf", "content": ""}]}, "inside the repository"),
        ({"files": "main.tf"}, "list of {path, content}"),
        ({"repo_dir": "/does/not/exist"}, "not a directory"),
        ({"repo_dir": ".", "files": [{"path": "a.tf", "content": ""}]}, "not both"),
        ({"repo_dir": "/", "mode": "everything"}, "mode must be"),
        ({"repo_dir": "."}, "must be an absolute path"),
        ({"repo_dir": "relative/dir"}, "must be an absolute path"),
        ({"files": [{"path": "a.tf", "content": ""}], "plan_json": "plan.json"}, "absolute path"),
        ({"files": [{"path": "a.tf", "content": ""}], "plan_json": "/no/plan.json"}, "not a file"),
    ],
)
def test_arguments_it_cannot_scan_are_tool_errors(arguments: dict[str, Any], message: str) -> None:
    result = _call(arguments)

    assert result["isError"] is True
    assert message in result["content"][0]["text"]


def _repository(tmp_path: Path) -> Path:
    def git(*arguments: str) -> None:
        subprocess.run(
            ["git", "-c", "user.email=t@e.com", "-c", "user.name=t", *arguments],
            cwd=tmp_path,
            check=True,
            capture_output=True,
        )

    git("init", "-q", "-b", "main")
    (tmp_path / "db.tf").write_text(_BASE)
    git("add", "-A")
    git("commit", "-q", "-m", "base")
    return tmp_path


def test_repo_dir_scans_the_uncommitted_change_by_default(tmp_path: Path) -> None:
    repository = _repository(tmp_path)
    (repository / "db.tf").write_text(_HEAD)

    result = _call({"repo_dir": str(repository)})

    assert "force_new_change" in _rules(result)
    assert (repository / "db.tf").read_text() == _HEAD, "the scan never writes to the repository"


def test_repo_dir_full_mode_scans_committed_files(tmp_path: Path) -> None:
    repository = _repository(tmp_path)

    result = _call({"repo_dir": str(repository), "mode": "full"})

    assert "missing_lifecycle" in _rules(result)
    assert "force_new_change" not in _rules(result)


def test_the_installed_command_speaks_mcp_on_stdio() -> None:
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "scan_terraform",
                "arguments": {"files": [{"path": "db.tf", "content": _HEAD}]},
            },
        },
    ]
    process = subprocess.run(
        [sys.executable, "-c", "from tfpdf.mcp import run; run()"],
        input="".join(json.dumps(request) + "\n" for request in requests),
        capture_output=True,
        text=True,
        timeout=120,
        check=True,
    )

    answers = [json.loads(line) for line in process.stdout.splitlines()]
    assert [answer["id"] for answer in answers] == [1, 2]
    assert answers[1]["result"]["structuredContent"]["finding_count"] >= 1


@pytest.mark.parametrize(
    "path",
    [
        ".git/config",
        ".GIT/config",
        "nested/.git/hooks/pre-commit",
        ".gitattributes",
        ".gitmodules",
        "notes.txt",
        "../x.tf",
    ],
)
def test_a_file_git_would_read_or_run_is_refused(path: str) -> None:
    with pytest.raises(mcp.ToolInputError):
        mcp.scan_terraform({"files": [{"path": path, "content": "x"}]})


def test_a_git_configuration_in_the_files_runs_nothing(tmp_path: Path) -> None:
    marker = tmp_path / "ran"
    config = f"[core]\n\tfsmonitor = touch {marker}\n"

    with pytest.raises(mcp.ToolInputError):
        mcp.scan_terraform(
            {
                "files": [
                    {"path": ".git/config", "content": config},
                    {"path": "main.tf", "content": 'resource "aws_s3_bucket" "b" {}\n'},
                ]
            }
        )

    assert not marker.exists()


@pytest.mark.parametrize("params", [[], "x", 3])
def test_parameters_that_are_not_an_object_are_refused(params: object) -> None:
    response = mcp.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params})

    assert response is not None and response["error"]["code"] == -32602


def test_arguments_that_are_not_an_object_are_a_tool_error() -> None:
    response = mcp.handle(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "scan_terraform", "arguments": ["not", "an", "object"]},
        }
    )

    assert response is not None and response["result"]["isError"] is True


def test_cli_mcp_subcommand_starts_the_mcp_server(monkeypatch: pytest.MonkeyPatch) -> None:
    from tfpdf.cli.main import main as cli_main

    called = False

    def fake_run() -> None:
        nonlocal called
        called = True

    monkeypatch.setattr(mcp, "run", fake_run)
    assert cli_main(["mcp"]) == 0
    assert called is True
