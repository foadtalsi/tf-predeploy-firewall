"""The MCP server as a coding agent uses it: committed work, configuration, order, failures."""

from __future__ import annotations

import json
import shutil
import subprocess
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from tfpdf import _httpjson, mcp
from tfpdf.cli.main import main as cli_main

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="the scan needs git")

_BUCKET = 'resource "aws_s3_bucket" "logs" {\n  bucket = "acme-logs"\n}\n'
_DATABASE = """resource "aws_db_instance" "main" {
  engine              = "postgres-superfast"
  instance_class      = "db.t3.micro"
  skip_final_snapshot = true
}
"""


@pytest.fixture(autouse=True)
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*arguments: Any, **keywords: Any) -> Any:
        raise AssertionError("the MCP scan tried to reach the network")

    monkeypatch.setattr(urllib.request, "urlopen", refuse)
    monkeypatch.setattr(_httpjson._OPENER, "open", refuse)
    for name in ("TFPDF_LICENSE_KEY", "SCANNER_CONFIG", "TFPDF_BASELINE"):
        monkeypatch.delenv(name, raising=False)


def _call(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    answer = mcp.handle(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        }
    )
    assert answer is not None
    result: dict[str, Any] = answer["result"]
    return result


def _scan(arguments: dict[str, Any]) -> dict[str, Any]:
    result = _call("scan_terraform", arguments)
    assert result["isError"] is False, result["content"][0]["text"]
    structured: dict[str, Any] = result["structuredContent"]
    return structured


def _git(repository: Path, *arguments: str) -> None:
    subprocess.run(
        ["git", "-c", "user.email=t@e.com", "-c", "user.name=t", *arguments],
        cwd=repository,
        check=True,
        capture_output=True,
    )


def _branch_with_committed_work(tmp_path: Path) -> Path:
    """A repository where the agent committed a risky database on a feature branch."""
    _git(tmp_path, "init", "-q", "-b", "main")
    (tmp_path / "main.tf").write_text(_BUCKET)
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-q", "-m", "base")
    _git(tmp_path, "checkout", "-q", "-b", "feature")
    (tmp_path / "database.tf").write_text(_DATABASE)
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-q", "-m", "add a database")
    return tmp_path


def test_work_the_agent_already_committed_is_scanned_by_default(tmp_path: Path) -> None:
    repository = _branch_with_committed_work(tmp_path)

    result = _scan({"repo_dir": str(repository)})

    assert result["blocked"] is True
    assert {finding["file"] for finding in result["findings"]} == {"database.tf"}
    assert "against main" in result["scanned"]


def test_branch_mode_also_counts_uncommitted_edits(tmp_path: Path) -> None:
    repository = _branch_with_committed_work(tmp_path)
    (repository / "extra.tf").write_text('resource "aws_s3_bucket" "extra" {}\n')

    result = _scan({"repo_dir": str(repository)})

    assert {"database.tf", "extra.tf"} <= {finding["file"] for finding in result["findings"]}


def test_uncommitted_mode_still_scans_only_the_working_tree(tmp_path: Path) -> None:
    repository = _branch_with_committed_work(tmp_path)

    result = _scan({"repo_dir": str(repository), "mode": "uncommitted"})

    assert result["finding_count"] == 0
    assert result["files_scanned"] == 0
    assert any("not an all-clear" in note for note in result["notes"])


def test_a_directory_inside_the_repository_scans_the_whole_branch(tmp_path: Path) -> None:
    repository = _branch_with_committed_work(tmp_path)
    (repository / "modules").mkdir()

    result = _scan({"repo_dir": str(repository / "modules")})

    assert result["blocked"] is True


def test_an_unknown_base_ref_is_a_tool_error(tmp_path: Path) -> None:
    repository = _branch_with_committed_work(tmp_path)

    result = _call("scan_terraform", {"repo_dir": str(repository), "base_ref": "nope"})

    assert result["isError"] is True
    assert "base_ref 'nope'" in result["content"][0]["text"]


def test_a_directory_outside_git_needs_mode_full(tmp_path: Path) -> None:
    (tmp_path / "main.tf").write_text(_DATABASE)

    refused = _call("scan_terraform", {"repo_dir": str(tmp_path)})
    full = _scan({"repo_dir": str(tmp_path), "mode": "full"})

    assert refused["isError"] is True
    assert "not inside a git repository" in refused["content"][0]["text"]
    assert full["blocked"] is True


def test_findings_come_most_severe_first_and_say_whether_they_block(tmp_path: Path) -> None:
    repository = _branch_with_committed_work(tmp_path)

    findings = _scan({"repo_dir": str(repository)})["findings"]

    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    ranks = [order[finding["severity"]] for finding in findings]
    assert ranks == sorted(ranks)
    assert all(
        finding["blocks"] == (finding["severity"] in ("high", "critical")) for finding in findings
    )


def test_the_repository_configuration_applies_like_in_ci(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repository = _branch_with_committed_work(tmp_path)
    _git(repository, "checkout", "-q", "main")
    (repository / "ci").mkdir()
    (repository / "ci" / "scanner.yml").write_text("block_threshold: critical\n")
    _git(repository, "add", "-A")
    _git(repository, "commit", "-q", "-m", "configure the scanner")
    _git(repository, "checkout", "-q", "feature")
    _git(repository, "merge", "-q", "--no-edit", "main")
    monkeypatch.setenv("SCANNER_CONFIG", "ci/scanner.yml")
    monkeypatch.chdir("/")

    result = _scan({"repo_dir": str(repository)})

    assert result["block_threshold"] == "critical"
    assert result["blocked"] is False


def test_an_agent_cannot_loosen_the_configuration_of_its_own_branch(tmp_path: Path) -> None:
    repository = _branch_with_committed_work(tmp_path)
    (repository / "config").mkdir()
    (repository / "config" / "default.yml").write_text("block_threshold: critical\n")

    result = _scan({"repo_dir": str(repository)})

    assert result["blocked"] is True
    assert "config/default.yml as it was before this branch changed it" in result["scanned"]


def test_the_baseline_accepts_findings_like_in_ci(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repository = _branch_with_committed_work(tmp_path)
    cli_main(
        [
            "--repo-dir",
            str(repository),
            "--full-repo-scan",
            "--write-baseline",
            str(repository / ".baseline.json"),
        ]
    )
    assert (repository / ".baseline.json").is_file()
    monkeypatch.setenv("TFPDF_BASELINE", ".baseline.json")

    result = _scan({"repo_dir": str(repository)})

    assert result["blocked"] is False
    assert result["accepted_count"] >= 1


def test_the_rule_pack_banner_is_not_sent_to_the_agent(tmp_path: Path) -> None:
    repository = _branch_with_committed_work(tmp_path)

    notes = _scan({"repo_dir": str(repository)}).get("notes", [])

    assert not any(note.startswith("rule packs [") for note in notes)


def test_a_fix_is_an_exact_edit_the_agent_can_apply() -> None:
    result = _scan(
        {"files": [{"path": "main.tf", "content": 'resource "aws_s3_bucket" "logs" {\n}\n'}]}
    )

    fixes = [finding["fix"] for finding in result["findings"] if "fix" in finding]
    assert fixes, "missing_lifecycle has an exact fix"
    fix = fixes[0]
    assert fix["file"] == "main.tf"
    assert 1 <= fix["start_line"] <= fix["end_line"]
    assert "prevent_destroy" in fix["replacement"]


def test_an_unexpected_error_is_reported_and_the_server_keeps_running(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def explode(arguments: dict[str, Any]) -> dict[str, Any]:
        raise KeyError("boom")

    monkeypatch.setattr(mcp, "scan_terraform", explode)
    result = _call("scan_terraform", {})
    pong = mcp.handle({"jsonrpc": "2.0", "id": 2, "method": "ping"})

    assert result["isError"] is True
    assert "internal scanner error" in result["content"][0]["text"]
    assert pong == {"jsonrpc": "2.0", "id": 2, "result": {}}


def test_an_unsupported_protocol_version_gets_the_server_version() -> None:
    answer = mcp.handle(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "1999-01-01"},
        }
    )

    assert answer is not None
    assert answer["result"]["protocolVersion"] == mcp.PROTOCOL_VERSION


def test_explain_rule_describes_a_rule_and_how_to_fix_it() -> None:
    result = _call("explain_rule", {"rule": "missing_lifecycle"})

    assert result["isError"] is False
    explained = result["structuredContent"]
    assert explained["category"] == "missing_lifecycle"
    assert explained.get("explanation") or explained.get("what_it_checks")
    json.dumps(explained)


def test_explain_rule_refuses_a_rule_that_does_not_exist() -> None:
    result = _call("explain_rule", {"rule": "made_up_rule"})

    assert result["isError"] is True
    assert "no rule or category" in result["content"][0]["text"]
