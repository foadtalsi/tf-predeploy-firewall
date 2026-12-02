"""A Model Context Protocol server exposing the scanner to coding agents.

A coding agent that writes Terraform can call `scan_terraform` before it opens a pull request,
and fix what the scanner finds while the change is still in front of it. The server speaks MCP
over stdio (newline-delimited JSON-RPC 2.0) with the standard library only, so it installs with
the scanner and needs nothing else:

    tf-predeploy-firewall-mcp

The tool runs the same pipeline as the CLI, in one of two ways:

* `repo_dir`: scan a repository the agent works in, by default its uncommitted changes, which is
  the change the agent is about to propose;
* `files`: scan file contents the agent passes directly, optionally with `base_files`, the
  same paths before the change. They are committed to a temporary git repository as two
  commits, so ForceNew replacements are detected exactly as on a pull request.

A license key in TFPDF_LICENSE_KEY, or signed packs in TFPDF_PACK_FILES, extend the coverage as
they do for the CLI. Nothing is written to the agent's repository and no comment is posted.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Any, TextIO

from .cli.arguments import build_parser
from .cli.config import Config, ConfigError, load_config
from .cli.goflags import normalize_argv
from .cli.pipeline import blocked_by, collect_findings, prepare_offline_mode
from .diff import GitError
from .report.finding import Finding
from .report.ruledocs import category_display

#: The protocol revision this server implements; an older client revision is echoed back.
PROTOCOL_VERSION = "2025-06-18"

SERVER_NAME = "tf-predeploy-firewall"

#: How many findings a result carries in full. An agent's context is the scarce resource, and a
#: full-repository scan of a large estate can report hundreds.
MAX_FINDINGS_RETURNED = 200

#: How much file content one call accepts, in bytes, across `files` and `base_files`.
MAX_FILES_BYTES = 8 << 20

SCAN_TOOL: dict[str, Any] = {
    "name": "scan_terraform",
    "title": "Scan Terraform before opening a pull request",
    "description": (
        "Check Terraform for changes that destroy data on apply (ForceNew replacements, "
        "missing prevent_destroy), arguments that do not exist, hardcoded credentials, "
        "resources opened to the internet and other risky settings. Call it on every Terraform "
        "change before proposing it. Pass repo_dir to scan a repository's uncommitted changes, "
        "or files (and base_files, the same paths before the change) to scan contents "
        "directly. Returns the findings with file, line, severity, message and, when one is "
        "safe, a suggested fix, plus whether the change would be blocked."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {
            "repo_dir": {
                "type": "string",
                "description": "Absolute path of a git repository to scan.",
            },
            "mode": {
                "type": "string",
                "enum": ["uncommitted", "staged", "full"],
                "description": (
                    "With repo_dir: uncommitted changes against HEAD (default), staged "
                    "changes, or every .tf file."
                ),
            },
            "files": {
                "type": "array",
                "description": "Terraform files after the change, when not scanning a repo_dir.",
                "items": {
                    "type": "object",
                    "properties": {"path": {"type": "string"}, "content": {"type": "string"}},
                    "required": ["path", "content"],
                },
            },
            "base_files": {
                "type": "array",
                "description": (
                    "The same files before the change. Without them, every file is new and "
                    "no replacement can be detected."
                ),
                "items": {
                    "type": "object",
                    "properties": {"path": {"type": "string"}, "content": {"type": "string"}},
                    "required": ["path", "content"],
                },
            },
        },
    },
}


class ToolInputError(ValueError):
    """The tool was called with arguments it cannot scan; reported to the agent as a tool error."""


def _server_version() -> str:
    try:
        return version("tf-predeploy-firewall")
    except PackageNotFoundError:  # pragma: no cover - running from a source tree
        return "dev"


def _finding_view(finding: Finding) -> dict[str, Any]:
    view: dict[str, Any] = {
        "severity": str(finding.severity),
        "rule": finding.rule_name or str(finding.category),
        "category": category_display(finding.category),
        "file": finding.file,
        "line": finding.line,
        "resource": finding.resource,
        "message": finding.message,
    }
    if finding.advisory:
        view["advisory"] = "rule not enforced yet: reported, never blocks"
    if finding.suggestion:
        view["suggested_fix"] = finding.suggestion
    if finding.doc_url:
        view["documentation"] = finding.doc_url
    return view


#: The files a call may pass. Only Terraform's own: anything else written into the temporary
#: repository could be read by Git (a .git/config naming a core.fsmonitor command, a
#: .gitattributes naming a filter) and run with the user's rights.
_ACCEPTED_SUFFIXES = (".tf", ".tf.json", ".tfvars", ".tfvars.json", ".hcl")


def _checked_path(raw: str) -> Path:
    """A relative path to a Terraform file, with no component Git or the system treats
    specially. Raise ToolInputError for anything else."""
    relative = Path(raw)
    if relative.is_absolute() or not relative.parts:
        raise ToolInputError(f"file path must be relative and inside the repository: {raw!r}")
    for part in relative.parts:
        # Case-folded and stripped of trailing dots and spaces, which some filesystems ignore,
        # so ".GIT" and ".git." are refused like ".git".
        if part == "..":
            raise ToolInputError(f"file path must be relative and inside the repository: {raw!r}")
        folded = part.casefold().rstrip(". ")
        if part in ("", ".") or folded.startswith(".git") or "\0" in part:
            raise ToolInputError(f"file path names a reserved component: {raw!r}")
    if not relative.name.endswith(_ACCEPTED_SUFFIXES):
        raise ToolInputError(
            f"only Terraform files can be passed ({', '.join(_ACCEPTED_SUFFIXES)}): {raw!r}"
        )
    return relative


def _write_files(root: Path, files: list[dict[str, str]]) -> None:
    for entry in files:
        target = root / _checked_path(entry["path"])
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(entry["content"], encoding="utf-8")


#: Settings that keep Git from running anything a repository or the user's configuration
#: names: a file system monitor, hooks, attribute filters, signing.
_SAFE_GIT_CONFIG = (
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "core.attributesFile=/dev/null",
    "-c",
    "commit.gpgsign=false",
    "-c",
    "user.email=scan@localhost",
    "-c",
    "user.name=scan",
)


def _git(directory: Path, *arguments: str) -> None:
    environment = {
        **os.environ,
        # The system and global configuration files are not read either: they can name the
        # same commands.
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TEMPLATE_DIR": "",
    }
    subprocess.run(
        ["git", *_SAFE_GIT_CONFIG, *arguments],
        cwd=directory,
        check=True,
        capture_output=True,
        env=environment,
    )


def _checked_files(value: object, name: str) -> list[dict[str, str]]:
    if value is None:
        return []
    if not isinstance(value, list) or not all(
        isinstance(entry, dict)
        and isinstance(entry.get("path"), str)
        and isinstance(entry.get("content"), str)
        for entry in value
    ):
        raise ToolInputError(f"{name} must be a list of {{path, content}} objects")
    return value


def _scan(argv: list[str], config: Config) -> dict[str, Any]:
    """Run the CLI pipeline on parsed arguments and shape its result for an agent."""
    arguments = build_parser().parse_args(normalize_argv(argv))
    notes = io.StringIO()
    with contextlib.redirect_stderr(notes):
        refusal = prepare_offline_mode(arguments)
        if refusal:
            raise ToolInputError(refusal)
        collected = collect_findings(arguments, config)
    findings = [finding for finding in collected.findings if not finding.waived]
    findings.sort(key=lambda finding: (finding.file, finding.line, finding.message))
    blocked = blocked_by(findings, config.block_threshold)
    result: dict[str, Any] = {
        "blocked": blocked,
        "block_threshold": str(config.block_threshold),
        "finding_count": len(findings),
        "findings": [_finding_view(finding) for finding in findings[:MAX_FINDINGS_RETURNED]],
    }
    if len(findings) > MAX_FINDINGS_RETURNED:
        result["findings_truncated"] = f"only the first {MAX_FINDINGS_RETURNED} are listed"
    unchecked = collected.unchecked
    if unchecked.resources_by_type:
        result["not_checked_against_a_schema"] = {
            "summary": unchecked.plain_summary(),
            "resources_by_type": dict(unchecked.types_by_count()),
        }
    scan_notes = [
        line.removeprefix("tf-predeploy-firewall: ")
        for line in notes.getvalue().splitlines()
        if line.strip()
    ]
    if scan_notes:
        result["notes"] = scan_notes
    return result


def _common_argv() -> list[str]:
    return ["--post-comment=false", "--cloud-read-access=false", "--autofix=false"]


def scan_terraform(arguments: dict[str, Any]) -> dict[str, Any]:
    """Run one `scan_terraform` call. Raise ToolInputError for arguments it cannot scan."""
    if not isinstance(arguments, dict):
        raise ToolInputError("arguments must be an object")
    repo_dir = arguments.get("repo_dir")
    files = _checked_files(arguments.get("files"), "files")
    base_files = _checked_files(arguments.get("base_files"), "base_files")

    if repo_dir is not None:
        if files or base_files:
            raise ToolInputError("pass either repo_dir or files, not both")
        if not isinstance(repo_dir, str) or not Path(repo_dir).is_dir():
            raise ToolInputError(f"repo_dir is not a directory: {repo_dir!r}")
        mode = arguments.get("mode", "uncommitted")
        mode_flags = {
            "uncommitted": ["--uncommitted"],
            "staged": ["--staged"],
            "full": ["--full-repo-scan"],
        }
        if mode not in mode_flags:
            raise ToolInputError("mode must be uncommitted, staged or full")
        config_path = Path(repo_dir) / "config" / "default.yml"
        config = load_config(str(config_path) if config_path.is_file() else os.devnull)
        return _scan(
            ["--repo-dir", repo_dir, *mode_flags[mode], *_common_argv()],
            config,
        )

    if not files:
        raise ToolInputError("pass repo_dir, or files with at least one Terraform file")
    total = sum(len(entry["content"].encode()) for entry in [*files, *base_files])
    if total > MAX_FILES_BYTES:
        raise ToolInputError(f"files are larger than {MAX_FILES_BYTES} bytes in total")

    with tempfile.TemporaryDirectory(prefix="tfpdf-mcp-") as temporary:
        repository = Path(temporary)
        _git(repository, "init", "-q", "-b", "main")
        _write_files(repository, base_files)
        _git(repository, "add", "-A")
        _git(repository, "commit", "-q", "--no-verify", "--allow-empty", "-m", "base")
        for entry in base_files:
            (repository / _checked_path(entry["path"])).unlink()
        _write_files(repository, files)
        _git(repository, "add", "-A")
        _git(repository, "commit", "-q", "--no-verify", "--allow-empty", "-m", "head")
        result = _scan(
            [
                "--repo-dir",
                str(repository),
                "--base-ref",
                "HEAD~1",
                "--head-ref",
                "HEAD",
                *_common_argv(),
            ],
            Config(),
        )
    return result


def _response(request_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _error(request_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def handle(message: Any) -> dict[str, Any] | None:
    """Answer one JSON-RPC message, or return None for a notification."""
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        return _error(None, -32600, "invalid JSON-RPC request")
    method = message.get("method")
    request_id = message.get("id")
    is_notification = "id" not in message
    parameters = message.get("params") or {}

    if is_notification:
        return None
    if not isinstance(parameters, dict):
        return _error(request_id, -32602, "params must be an object")
    if method == "initialize":
        requested = parameters.get("protocolVersion")
        return _response(
            request_id,
            {
                "protocolVersion": requested if isinstance(requested, str) else PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": _server_version()},
                "instructions": (
                    "Call scan_terraform on every Terraform change before proposing it, and "
                    "fix or explain each finding at or above the block threshold."
                ),
            },
        )
    if method == "ping":
        return _response(request_id, {})
    if method == "tools/list":
        return _response(request_id, {"tools": [SCAN_TOOL]})
    if method == "tools/call":
        if parameters.get("name") != SCAN_TOOL["name"]:
            return _error(request_id, -32602, f"unknown tool: {parameters.get('name')!r}")
        try:
            arguments = parameters.get("arguments") or {}
            if not isinstance(arguments, dict):
                raise ToolInputError("arguments must be an object")
            result = scan_terraform(arguments)
        except (ToolInputError, ConfigError, GitError, subprocess.CalledProcessError) as error:
            return _response(
                request_id,
                {"content": [{"type": "text", "text": f"scan failed: {error}"}], "isError": True},
            )
        return _response(
            request_id,
            {
                "content": [{"type": "text", "text": json.dumps(result, indent=1)}],
                "structuredContent": result,
                "isError": False,
            },
        )
    return _error(request_id, -32601, f"method not found: {method!r}")


def serve(reader: TextIO, writer: TextIO) -> None:
    """Read one JSON-RPC message per line until end of input, and write one answer per line."""
    for line in reader:
        if not line.strip():
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            answer: dict[str, Any] | None = _error(None, -32700, "parse error")
        else:
            answer = handle(message)
        if answer is not None:
            writer.write(json.dumps(answer) + "\n")
            writer.flush()


def run() -> None:
    """Run the installed `tf-predeploy-firewall-mcp` command on stdio."""
    serve(sys.stdin, sys.stdout)
