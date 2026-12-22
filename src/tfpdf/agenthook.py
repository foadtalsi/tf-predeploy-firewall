"""A coding-agent hook: scan the branch after every Terraform edit.

Claude Code runs a PostToolUse hook after each file edit and passes the edit as JSON on stdin.
`tf-predeploy-firewall hook` reads it, and when the edited file is Terraform, scans everything
the branch changes, the same scan as the MCP tool's default. When the change would be blocked,
it answers with a PostToolUse block decision: the reason, listing what blocks, is put next to
the edit's result, so the agent sees it at once instead of only if it remembers to scan.

The hook never stands in the way of an edit it cannot judge. A file that is not Terraform, a
directory outside git or a scan that fails ends silently with exit code 0.
"""

from __future__ import annotations

import contextlib
import io
import json
import sys
from pathlib import Path
from typing import Any, TextIO

#: The file types a scan reads; an edit to anything else is ignored.
TERRAFORM_SUFFIXES = (
    ".tf",
    ".tf.json",
    ".tofu",
    ".tofu.json",
    ".tfvars",
    ".tfvars.json",
    ".tfbackend",
    ".hcl",
)

#: How many blocking findings the reason lists. The agent can scan for the rest.
MAX_LISTED = 10


def _edited_path(event: dict[str, Any]) -> Path | None:
    tool_input = event.get("tool_input")
    if not isinstance(tool_input, dict):
        return None
    raw = tool_input.get("file_path") or tool_input.get("path")
    if not isinstance(raw, str) or not raw:
        return None
    path = Path(raw)
    if not path.is_absolute():
        cwd = event.get("cwd")
        if not isinstance(cwd, str) or not cwd:
            return None
        path = Path(cwd) / path
    return path


def blocking_reason(result: dict[str, Any]) -> str:
    """Describe what blocks, in the words the agent will read next to its edit."""
    blocking = [finding for finding in result.get("findings", []) if finding.get("blocks")]
    lines = [
        f"tf-predeploy-firewall: this branch would be blocked at {result.get('block_threshold')} "
        f"({len(blocking)} blocking finding(s)). Fix them before you commit or open a pull "
        "request:"
    ]
    for finding in blocking[:MAX_LISTED]:
        line = (
            f"- {finding['severity']} {finding['file']}:{finding['line']} [{finding['rule']}] "
            f"{finding['message']}"
        )
        if "fix" in finding:
            fix = finding["fix"]
            line += f" (exact fix available for lines {fix['start_line']}-{fix['end_line']})"
        lines.append(line)
    if len(blocking) > MAX_LISTED:
        lines.append(f"- and {len(blocking) - MAX_LISTED} more")
    lines.append(
        "Call the scan_terraform MCP tool for the full list and the exact fixes, and "
        "explain_rule for any rule you do not understand. Do not silence a rule to get around "
        "it; if a finding is wrong, tell the user."
    )
    return "\n".join(lines)


def run_hook(reader: TextIO, writer: TextIO) -> int:
    """Handle one hook event. Always returns 0: the decision, if any, is in the JSON written."""
    try:
        event = json.loads(reader.read() or "{}")
    except json.JSONDecodeError:
        return 0
    if not isinstance(event, dict):
        return 0
    path = _edited_path(event)
    if path is None or not path.name.endswith(TERRAFORM_SUFFIXES):
        return 0

    from .mcp import scan_terraform

    directory = path.parent if path.parent.is_dir() else Path(str(event.get("cwd") or "."))
    try:
        with contextlib.redirect_stderr(io.StringIO()):
            result = scan_terraform({"repo_dir": str(directory.resolve())})
    except Exception:
        # The hook judges edits; a scan it cannot run is not a reason to stop the agent.
        return 0
    if not result.get("blocked"):
        return 0
    writer.write(json.dumps({"decision": "block", "reason": blocking_reason(result)}) + "\n")
    writer.flush()
    return 0


def run() -> int:
    """Run `tf-predeploy-firewall hook` on stdin and stdout."""
    return run_hook(sys.stdin, sys.stdout)
