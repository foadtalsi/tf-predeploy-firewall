"""A Model Context Protocol server exposing the scanner to coding agents.

A coding agent that writes Terraform can call `scan_terraform` before it opens a pull request,
and fix what the scanner finds while the change is still in front of it. The server speaks MCP
over stdio (newline-delimited JSON-RPC 2.0) with the standard library only, so it installs with
the scanner and needs nothing else:

    tf-predeploy-firewall-mcp

Two tools:

* `scan_terraform` runs the same pipeline as the CLI, in one of two ways:

  - `repo_dir`: scan a repository the agent works in. By default this is everything its branch
    changes against the base branch, committed or not, which is what the pull request will
    contain. Coding agents commit as they go, so the uncommitted changes alone can be empty
    while the branch is full of risky Terraform;
  - `files`: scan file contents the agent passes directly, optionally with `base_files`, the
    same paths before the change. They are committed to a temporary git repository as two
    commits, so ForceNew replacements are detected exactly as on a pull request.

  A repository scan reads the same configuration, baseline and dashboard waivers as the CLI
  would in CI, so the agent is blocked by exactly what would block the pull request.

* `explain_rule` returns what a rule checks and how to satisfy it, so the agent fixes the cause
  instead of working around the message.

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

from . import ruledef
from .cli.arguments import build_parser
from .cli.basepolicy import version_before_the_branch
from .cli.config import Config, ConfigError, load_config
from .cli.goflags import normalize_argv
from .cli.organizationrules import follow_organization_rules
from .cli.orgpolicy import apply_waivers
from .cli.pipeline import _apply_baseline, blocked_by, collect_findings, prepare_offline_mode
from .cli.repository import repo_full_name
from .cli.terraformscan import Mode, changed_terraform, changed_terragrunt, changed_tfvars
from .diff import GitError
from .report.finding import Finding
from .report.ruledocs import category_display, category_title

#: The protocol revision this server prefers.
PROTOCOL_VERSION = "2025-06-18"

#: Revisions whose messages this server answers correctly. A client asking for one of them gets
#: it back; any other request gets PROTOCOL_VERSION, and the client decides whether to go on.
SUPPORTED_PROTOCOL_VERSIONS = ("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25")

SERVER_NAME = "tf-predeploy-firewall"

#: How many findings a result carries in full. An agent's context is the scarce resource, and a
#: full-repository scan of a large estate can report hundreds.
MAX_FINDINGS_RETURNED = 200

#: How much file content one call accepts, in bytes, across `files` and `base_files`.
MAX_FILES_BYTES = 8 << 20

_FILE_ITEM = {
    "type": "object",
    "properties": {"path": {"type": "string"}, "content": {"type": "string"}},
    "required": ["path", "content"],
}

#: Both tools only read: an agent's client may run them without asking each time.
_READ_ONLY = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}

_FINDING_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "severity": {"type": "string", "enum": ["critical", "high", "medium", "low"]},
        "rule": {"type": "string"},
        "category": {"type": "string"},
        "file": {"type": "string"},
        "line": {"type": "integer"},
        "resource": {"type": "string"},
        "message": {"type": "string"},
        "blocks": {"type": "boolean"},
        "advisory": {"type": "string"},
        "suggested_fix": {"type": "string"},
        "fix": {
            "type": "object",
            "description": "An exact edit: replace lines start_line to end_line of file.",
            "properties": {
                "file": {"type": "string"},
                "start_line": {"type": "integer"},
                "end_line": {"type": "integer"},
                "replacement": {"type": "string"},
                "note": {"type": "string"},
            },
            "required": ["file", "start_line", "end_line", "replacement"],
        },
        "documentation": {"type": "string"},
    },
    "required": ["severity", "rule", "category", "file", "line", "message", "blocks"],
}

SCAN_TOOL: dict[str, Any] = {
    "name": "scan_terraform",
    "title": "Scan Terraform before opening a pull request",
    "description": (
        "Check Terraform for changes that destroy data on apply (ForceNew replacements, "
        "missing prevent_destroy), arguments and resource types that do not exist, hardcoded "
        "credentials, resources opened to the internet and settings that fail on deploy. Call "
        "it after every Terraform edit and before proposing the change. Pass repo_dir (an "
        "absolute path) to scan what the branch changes against its base, committed or not, "
        "with the repository's own configuration, baseline and waivers; or pass files (and "
        "base_files, the same paths before the change) to scan contents directly. Findings are "
        "listed most severe first; each says whether it blocks the merge and, when one is safe, "
        "carries an exact fix to apply. Use explain_rule on a rule you do not understand."
    ),
    "annotations": {"title": "Scan Terraform", **_READ_ONLY},
    "inputSchema": {
        "type": "object",
        "properties": {
            "repo_dir": {
                "type": "string",
                "description": "Absolute path of the git repository (or a directory inside it).",
            },
            "mode": {
                "type": "string",
                "enum": ["branch", "uncommitted", "staged", "full"],
                "description": (
                    "With repo_dir. branch (default): everything the branch changes against "
                    "base_ref, committed or not, which is what the pull request will contain. "
                    "uncommitted: working-tree changes against HEAD only. staged: what git add "
                    "has staged. full: every Terraform file, changed or not."
                ),
            },
            "base_ref": {
                "type": "string",
                "description": (
                    "With mode branch: the branch the pull request will target. By default "
                    "the remote's default branch, then origin/main, origin/master, main, master."
                ),
            },
            "plan_json": {
                "type": "string",
                "description": (
                    "Absolute path to `terraform show -json <planfile>` output. Adds the "
                    "checks only a plan can answer: confirmed replacements, drift and how many "
                    "resources the apply destroys. The scanner never runs terraform itself."
                ),
            },
            "files": {
                "type": "array",
                "description": "Terraform files after the change, when not scanning a repo_dir.",
                "items": _FILE_ITEM,
            },
            "base_files": {
                "type": "array",
                "description": (
                    "The same files before the change. Without them, every file is new and "
                    "no replacement can be detected."
                ),
                "items": _FILE_ITEM,
            },
        },
    },
    "outputSchema": {
        "type": "object",
        "properties": {
            "blocked": {
                "type": "boolean",
                "description": "Whether the pull request would be blocked.",
            },
            "block_threshold": {"type": "string"},
            "scanned": {"type": "string", "description": "What was compared, in words."},
            "files_scanned": {"type": "integer"},
            "finding_count": {"type": "integer"},
            "findings": {"type": "array", "items": _FINDING_SCHEMA},
            "findings_truncated": {"type": "string"},
            "accepted_count": {
                "type": "integer",
                "description": "Findings accepted by the baseline or a dashboard waiver.",
            },
            "not_checked_against_a_schema": {"type": "object"},
            "notes": {"type": "array", "items": {"type": "string"}},
        },
        "required": ["blocked", "block_threshold", "finding_count", "findings"],
    },
}

EXPLAIN_TOOL: dict[str, Any] = {
    "name": "explain_rule",
    "title": "Explain a scanner rule",
    "description": (
        "Explain what a scan_terraform rule checks, why it matters and how to satisfy it. Pass "
        "the rule (or category) of a finding. Fix the cause it describes; do not silence the "
        "rule or rename things to get around it."
    ),
    "annotations": {"title": "Explain a rule", **_READ_ONLY},
    "inputSchema": {
        "type": "object",
        "properties": {
            "rule": {
                "type": "string",
                "description": "The rule or category of a finding, e.g. force_new_change.",
            }
        },
        "required": ["rule"],
    },
    "outputSchema": {
        "type": "object",
        "properties": {
            "rule": {"type": "string"},
            "category": {"type": "string"},
            "title": {"type": "string"},
            "severity": {"type": "string"},
            "what_it_checks": {"type": "string"},
            "how_to_fix": {"type": "string"},
            "explanation": {"type": "string"},
            "rules_in_category": {"type": "array", "items": {"type": "string"}},
        },
        "required": ["rule", "category"],
    },
}

TOOLS = (SCAN_TOOL, EXPLAIN_TOOL)


class ToolInputError(ValueError):
    """The tool was called with arguments it cannot scan; reported to the agent as a tool error."""


def _server_version() -> str:
    try:
        return version("tf-predeploy-firewall")
    except PackageNotFoundError:  # pragma: no cover - running from a source tree
        return "dev"


#: Most severe first, so a truncated result still carries every finding that blocks.
_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _finding_view(finding: Finding, threshold: str) -> dict[str, Any]:
    view: dict[str, Any] = {
        "severity": str(finding.severity),
        "rule": finding.rule_name or str(finding.category),
        "category": category_display(finding.category),
        "file": finding.file,
        "line": finding.line,
        "resource": finding.resource,
        "message": finding.message,
        "blocks": not finding.advisory and finding.severity.at_least(threshold),
    }
    if finding.advisory:
        view["advisory"] = "rule not enforced yet: reported, never blocks"
    if finding.suggestion:
        view["suggested_fix"] = finding.suggestion
    if finding.fix is not None:
        fix: dict[str, Any] = {
            "file": finding.file,
            "start_line": finding.fix.start_line,
            "end_line": finding.fix.end_line,
            "replacement": finding.fix.text(),
        }
        if finding.fix.note:
            fix["note"] = finding.fix.note
        view["fix"] = fix
    if finding.doc_url:
        view["documentation"] = finding.doc_url
    return view


#: The files a call may pass. Only Terraform's own: anything else written into the temporary
#: repository could be read by Git (a .git/config naming a core.fsmonitor command, a
#: .gitattributes naming a filter) and run with the user's rights.
_ACCEPTED_SUFFIXES = (
    ".tf",
    ".tf.json",
    ".tofu",
    ".tofu.json",
    ".tfvars",
    ".tfvars.json",
    ".tfbackend",
    ".hcl",
)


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


#: Notes the CLI prints that say nothing an agent can act on.
_NOISE_PREFIXES = ("rule packs [",)


def _files_scanned(repo_dir: str, arguments: Any) -> int:
    mode = Mode(
        staged=bool(arguments.staged),
        uncommitted=bool(arguments.uncommitted),
        full_repo=bool(arguments.full_repo_scan),
        base_ref=arguments.base_ref,
        head_ref=arguments.head_ref,
        uncommitted_against=getattr(arguments, "uncommitted_against", "") or "HEAD",
    )
    return sum(
        len(collect(repo_dir, mode))
        for collect in (changed_terraform, changed_terragrunt, changed_tfvars)
    )


def _scan(
    argv: list[str],
    config: Config,
    *,
    against: str = "",
    repository_policy: bool = False,
    scanned: str = "",
) -> dict[str, Any]:
    """Run the CLI pipeline on parsed arguments and shape its result for an agent.

    With `repository_policy`, the baseline and the dashboard waivers apply as they do in CI.
    """
    arguments = build_parser().parse_args(normalize_argv(argv))
    arguments.uncommitted_against = against
    notes = io.StringIO()
    with contextlib.redirect_stderr(notes):
        refusal = prepare_offline_mode(arguments)
        if refusal:
            raise ToolInputError(refusal)
        if repository_policy and arguments.license_key:
            arguments.repo_name = repo_full_name(arguments.repo_dir, arguments.repo_name)
            config, _ = follow_organization_rules(
                config, arguments.license_key, arguments.license_api_base, arguments.repo_name
            )
        collected = collect_findings(arguments, config)
        findings = collected.findings
        if repository_policy:
            findings = _apply_baseline(
                arguments.baseline, findings, arguments, config.locked_categories
            )
            if arguments.license_key:
                findings = apply_waivers(
                    findings, arguments.license_key, arguments.license_api_base, arguments.repo_name
                )
        files_scanned = _files_scanned(arguments.repo_dir, arguments)
    accepted_count = sum(1 for finding in findings if finding.waived)
    findings = [finding for finding in findings if not finding.waived]
    findings.sort(
        key=lambda finding: (
            _SEVERITY_ORDER.get(str(finding.severity), len(_SEVERITY_ORDER)),
            finding.file,
            finding.line,
            finding.message,
        )
    )
    threshold = str(config.block_threshold)
    blocked = blocked_by(findings, config.block_threshold)
    result: dict[str, Any] = {
        "blocked": blocked,
        "block_threshold": threshold,
        "files_scanned": files_scanned,
        "finding_count": len(findings),
        "findings": [
            _finding_view(finding, threshold) for finding in findings[:MAX_FINDINGS_RETURNED]
        ],
    }
    if scanned:
        result["scanned"] = scanned
    if accepted_count:
        result["accepted_count"] = accepted_count
    if len(findings) > MAX_FINDINGS_RETURNED:
        result["findings_truncated"] = (
            f"only the {MAX_FINDINGS_RETURNED} most severe are listed; fix them and scan again"
        )
    unchecked = collected.unchecked
    if unchecked.resources_by_type:
        result["not_checked_against_a_schema"] = {
            "summary": unchecked.plain_summary(),
            "resources_by_type": dict(unchecked.types_by_count()),
        }
    scan_notes = [
        note
        for note in (
            line.removeprefix("tf-predeploy-firewall: ")
            for line in notes.getvalue().splitlines()
            if line.strip()
        )
        if not note.startswith(_NOISE_PREFIXES)
    ]
    if files_scanned == 0:
        scan_notes.append(
            "no Terraform file differs in this comparison, so nothing was checked: this is not "
            "an all-clear. Scan with mode full, or pass files, to check existing code."
        )
    if scan_notes:
        result["notes"] = scan_notes
    return result


def _common_argv() -> list[str]:
    return ["--post-comment=false", "--autofix=false"]


#: Plan files larger than this are refused: an agent passing the wrong file should hear so.
MAX_PLAN_BYTES = 256 << 20


def _plan_argv(value: object) -> list[str]:
    if value is None or value == "":
        return []
    if not isinstance(value, str) or not Path(value).is_absolute():
        raise ToolInputError(f"plan_json must be an absolute path: {value!r}")
    plan = Path(value)
    if not plan.is_file():
        raise ToolInputError(f"plan_json is not a file: {value!r}")
    if plan.stat().st_size > MAX_PLAN_BYTES:
        raise ToolInputError(f"plan_json is larger than {MAX_PLAN_BYTES} bytes")
    return ["--plan-json", str(plan)]


def _git_output(repo_dir: str, *arguments: str) -> str | None:
    """Run a read-only git query in the agent's repository; None when it fails."""
    completed = subprocess.run(
        ["git", "-c", "core.fsmonitor=false", *arguments],
        cwd=repo_dir,
        capture_output=True,
        text=True,
        check=False,
    )
    if completed.returncode != 0:
        return None
    return completed.stdout.strip()


#: Where a pull request most often goes, tried in order when no base_ref is given.
_BASE_CANDIDATES = ("origin/main", "origin/master", "main", "master")


def _branch_base(repo_dir: str, base_ref: str) -> tuple[str, str]:
    """Return the commit the branch left its base at, and the base's name.

    Both are empty when no base branch exists, for example in a repository with no remote and
    no main branch: the caller then falls back to the uncommitted changes.
    """
    if base_ref:
        candidates: tuple[str, ...] = (base_ref,)
    else:
        default = _git_output(repo_dir, "symbolic-ref", "-q", "--short", "refs/remotes/origin/HEAD")
        candidates = ((default,) if default else ()) + _BASE_CANDIDATES
    for candidate in candidates:
        if _git_output(repo_dir, "rev-parse", "--verify", "-q", f"{candidate}^{{commit}}") is None:
            continue
        merge_base = _git_output(repo_dir, "merge-base", candidate, "HEAD")
        if merge_base:
            return merge_base, candidate
    if base_ref:
        raise ToolInputError(f"base_ref {base_ref!r} is not a commit this repository knows")
    return "", ""


def _repository_config(root: str, branch_point: str) -> tuple[Config, list[str], str]:
    """Load the configuration and baseline the CLI would use in CI, resolved against the
    repository root rather than the server's working directory. A configuration the branch
    modifies is read at `branch_point`, and the last value returned says so."""
    config_setting = os.environ.get("SCANNER_CONFIG", "config/default.yml")
    config_path = Path(config_setting)
    if not config_path.is_absolute():
        config_path = Path(root) / config_path
    config = load_config(str(config_path) if config_path.is_file() else os.devnull)
    message = ""
    if branch_point:
        is_modified, base_content = version_before_the_branch(root, branch_point, config_path)
        if is_modified:
            with tempfile.TemporaryDirectory() as directory:
                copy = Path(directory) / "config.yml"
                copy.write_bytes(base_content or b"")
                config = load_config(str(copy))
            message = f"; {config_setting} as it was before this branch changed it, like in CI"
    baseline_argv: list[str] = []
    baseline_setting = os.environ.get("TFPDF_BASELINE", "")
    if baseline_setting:
        baseline_path = Path(baseline_setting)
        if not baseline_path.is_absolute():
            baseline_path = Path(root) / baseline_path
        baseline_argv = ["--baseline", str(baseline_path)]
    return config, baseline_argv, message


def _scan_repository(
    repo_dir: object, arguments: dict[str, Any], plan_argv: list[str]
) -> dict[str, Any]:
    if not isinstance(repo_dir, str) or not Path(repo_dir).is_absolute():
        # A relative path resolves against the server's own directory, which is not the
        # agent's: the scan would look somewhere else and report nothing.
        raise ToolInputError(f"repo_dir must be an absolute path: {repo_dir!r}")
    if not Path(repo_dir).is_dir():
        raise ToolInputError(f"repo_dir is not a directory: {repo_dir!r}")
    mode = arguments.get("mode", "branch")
    if mode not in ("branch", "uncommitted", "staged", "full"):
        raise ToolInputError("mode must be branch, uncommitted, staged or full")
    base_ref = arguments.get("base_ref") or ""
    if not isinstance(base_ref, str):
        raise ToolInputError("base_ref must be a string")

    root = _git_output(repo_dir, "rev-parse", "--show-toplevel")
    if root is None:
        if mode != "full":
            raise ToolInputError(
                f"repo_dir is not inside a git repository: {repo_dir!r}. Use mode full to scan "
                "every Terraform file in it, or pass files."
            )
        root = repo_dir

    against = ""
    if mode == "branch":
        against, base_name = _branch_base(root, base_ref)
        if against:
            mode_argv = ["--uncommitted"]
            scanned = (
                f"everything this branch changes against {base_name} (from {against[:12]}), "
                "committed or not"
            )
        else:
            mode_argv = ["--uncommitted"]
            scanned = (
                "uncommitted changes against HEAD only: no base branch was found "
                "(pass base_ref to compare against one)"
            )
    elif mode == "uncommitted":
        mode_argv = ["--uncommitted"]
        scanned = "uncommitted changes against HEAD"
    elif mode == "staged":
        mode_argv = ["--staged"]
        scanned = "staged changes against HEAD"
    else:
        mode_argv = ["--full-repo-scan"]
        scanned = "every Terraform file in the repository"
    config, baseline_argv, config_message = _repository_config(root, against)

    return _scan(
        ["--repo-dir", root, *mode_argv, *baseline_argv, *plan_argv, *_common_argv()],
        config,
        against=against,
        repository_policy=True,
        scanned=scanned + config_message,
    )


def explain_rule(arguments: dict[str, Any]) -> dict[str, Any]:
    """Run one `explain_rule` call. Raise ToolInputError for a rule the scanner does not know."""
    if not isinstance(arguments, dict):
        raise ToolInputError("arguments must be an object")
    name = arguments.get("rule")
    if not isinstance(name, str) or not name.strip():
        raise ToolInputError("pass rule, the rule or category of a finding")
    name = name.strip()
    pack = ruledef.builtin()
    rule = pack.by_id(name)
    category = rule.category if rule is not None else name
    rules_in_category = sorted(
        candidate.id for candidate in pack.rules if candidate.category == category and candidate.id
    )
    doc = pack.docs_for(category)
    if rule is None and doc is None and not rules_in_category:
        raise ToolInputError(
            f"no rule or category named {name!r}; pass the rule field of a scan_terraform finding"
        )
    result: dict[str, Any] = {"rule": name, "category": category}
    title = category_title(category)
    if title:
        result["title"] = title
    if rule is not None:
        if rule.severity:
            result["severity"] = rule.severity
        if rule.message:
            result["what_it_checks"] = rule.message
        if rule.suggestion:
            result["how_to_fix"] = rule.suggestion
    if doc is not None:
        result["explanation"] = doc.markdown or doc.full_description
    if rules_in_category:
        result["rules_in_category"] = rules_in_category
    return result


def scan_terraform(arguments: dict[str, Any]) -> dict[str, Any]:
    """Run one `scan_terraform` call. Raise ToolInputError for arguments it cannot scan."""
    if not isinstance(arguments, dict):
        raise ToolInputError("arguments must be an object")
    repo_dir = arguments.get("repo_dir")
    files = _checked_files(arguments.get("files"), "files")
    base_files = _checked_files(arguments.get("base_files"), "base_files")

    plan_argv = _plan_argv(arguments.get("plan_json"))

    if repo_dir is not None:
        if files or base_files:
            raise ToolInputError("pass either repo_dir or files, not both")
        return _scan_repository(repo_dir, arguments, plan_argv)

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
                *plan_argv,
                *_common_argv(),
            ],
            Config(),
            scanned="the files passed, against base_files",
        )
    return result


def _tool_failure(request_id: Any, text: str) -> dict[str, Any]:
    return _response(request_id, {"content": [{"type": "text", "text": text}], "isError": True})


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
        agreed = requested if requested in SUPPORTED_PROTOCOL_VERSIONS else PROTOCOL_VERSION
        return _response(
            request_id,
            {
                "protocolVersion": agreed,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": _server_version()},
                "instructions": (
                    "Call scan_terraform with repo_dir after every Terraform edit and before "
                    "you commit, push or open a pull request. Fix each finding whose blocks is "
                    "true, applying its fix when it has one, then scan again until blocked is "
                    "false. Call explain_rule on any rule you do not understand. Never silence "
                    "a rule, edit the baseline or rename resources to get around a finding; "
                    "if a finding is wrong, say so to the user."
                ),
            },
        )
    if method == "ping":
        return _response(request_id, {})
    if method == "tools/list":
        return _response(request_id, {"tools": list(TOOLS)})
    if method == "tools/call":
        implementations = {"scan_terraform": scan_terraform, "explain_rule": explain_rule}
        implementation = implementations.get(str(parameters.get("name")))
        if implementation is None:
            return _error(request_id, -32602, f"unknown tool: {parameters.get('name')!r}")
        try:
            arguments = parameters.get("arguments") or {}
            if not isinstance(arguments, dict):
                raise ToolInputError("arguments must be an object")
            result = implementation(arguments)
        except (ToolInputError, ConfigError, GitError, subprocess.CalledProcessError) as error:
            return _tool_failure(request_id, f"scan failed: {error}")
        except Exception as error:  # one bad call must not take the server down
            return _tool_failure(
                request_id,
                f"internal scanner error: {type(error).__name__}: {error}. The server is still "
                "running; report this at https://github.com/foadtalsi/tf-predeploy-firewall/issues",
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
            try:
                answer = handle(message)
            except Exception as error:  # keep serving the next message
                request_id = message.get("id") if isinstance(message, dict) else None
                answer = _error(request_id, -32603, f"internal error: {error}")
        if answer is not None:
            writer.write(json.dumps(answer) + "\n")
            writer.flush()


def run() -> None:
    """Run the installed `tf-predeploy-firewall-mcp` command on stdio."""
    serve(sys.stdin, sys.stdout)
