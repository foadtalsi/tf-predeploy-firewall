"""Request AI fixes, from the hosted service or from the customer's own model; write local
files only after the user accepts the diff.

Two sources of corrections:

* the hosted service (`/v1/autofix`), which calls Bedrock in the US or, with
  `--autofix-region eu`, in the EU;
* the customer's own model, with `--autofix-endpoint`: any server speaking the OpenAI chat
  completions API (vLLM, Ollama, Azure OpenAI, Mistral and others). The code then goes only to
  that endpoint. The hosted service is asked once whether the license key includes auto-fix,
  with nothing but the key.
"""

from __future__ import annotations

import argparse
import os
import sys
from difflib import SequenceMatcher, unified_diff
from pathlib import Path

from .. import parser
from .._httpjson import HTTPError, get_json, send_json
from ..configfile import is_json_configuration
from ..hcl.diagnostics import HCLParseError
from ..report.finding import Finding, Fix, Severity
from . import terraformscan

#: Hosting regions of the hosted auto-fix.
AUTOFIX_REGIONS = ("us", "eu")

#: The customer's model can be slower than Bedrock, and runs on hardware the customer sized.
OWN_MODEL_TIMEOUT = 120.0

#: The instruction given to the customer's model; the hosted service gives Bedrock the same one.
OWN_MODEL_INSTRUCTION = (
    "Fix the Terraform code below with the smallest changes needed to address the findings. "
    "Preserve every unrelated resource, attribute and comment. Return the complete file. "
    "Return only the corrected code, without explanations or Markdown fences."
)


def _finding_fields(findings: list[Finding], source: bytes) -> dict[str, str]:
    return {
        "rule_id": ", ".join(f.rule_name or str(f.category) for f in findings),
        "severity": str(findings[0].severity),
        "message": "\n".join(f"Line {f.line}: {f.message}" for f in findings),
        "file_path": findings[0].file,
        "code_to_fix": source.decode("utf-8"),
    }


def _validated(code: object, file_path: str) -> str:
    """Return the correction if it is non-empty Terraform that parses; raise otherwise."""
    if not isinstance(code, str) or not code.strip() or "```" in code:
        raise ValueError("empty correction or Markdown instead of Terraform")
    parser.parse_file(file_path, code.encode())
    return code


def request_fix(
    findings: list[Finding], source: bytes, key: str, api_base: str, region: str = "us"
) -> str:
    """Send a file and its findings to the hosted service, which checks the plan and calls
    Bedrock in the given region."""
    response = send_json(
        "POST",
        api_base.rstrip("/") + "/v1/autofix",
        {"Authorization": "Bearer " + key},
        {**_finding_fields(findings, source), "region": region},
        want_response=True,
    )
    code = response.get("fixed_code") if isinstance(response, dict) else None
    return _validated(code, findings[0].file)


def check_entitlement(key: str, api_base: str) -> None:
    """Ask the hosted service whether the key's plan includes auto-fix. Only the key is sent.
    Raise HTTPError when it does not."""
    get_json(api_base.rstrip("/") + "/v1/autofix/entitlement", {"Authorization": "Bearer " + key})


def _without_one_fence(text: str) -> str:
    """Remove a single Markdown fence around the whole answer, which chat models add despite
    being told not to. Anything else is left for validation to judge."""
    stripped = text.strip()
    lines = stripped.splitlines()
    if len(lines) >= 2 and lines[0].startswith("```") and lines[-1].strip() == "```":
        return "\n".join(lines[1:-1]) + "\n"
    return text


def request_fix_from_own_model(
    findings: list[Finding], source: bytes, endpoint: str, model: str, endpoint_key: str
) -> str:
    """Ask the customer's OpenAI-compatible endpoint for a correction."""
    fields = _finding_fields(findings, source)
    prompt = (
        f"Rule ID: {fields['rule_id']}\nSeverity: {fields['severity']}\n"
        f"Message: {fields['message']}\nFile Path: {fields['file_path']}\n"
        f"Code to Fix:\n{fields['code_to_fix']}"
    )
    headers = {"Authorization": "Bearer " + endpoint_key} if endpoint_key else {}
    response = send_json(
        "POST",
        endpoint.rstrip("/") + "/chat/completions",
        headers,
        {
            "model": model,
            "temperature": 0.2,
            "messages": [
                {"role": "system", "content": OWN_MODEL_INSTRUCTION},
                {"role": "user", "content": prompt},
            ],
        },
        timeout=OWN_MODEL_TIMEOUT,
        want_response=True,
    )
    try:
        content = response["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError) as error:
        raise ValueError(
            "the model endpoint did not answer in the chat completions format"
        ) from error
    if not isinstance(content, str):
        raise ValueError("the model endpoint returned no text")
    return _validated(_without_one_fence(content), findings[0].file)


def replacement(source: str, corrected: str, origin: str = "Bedrock proposal") -> Fix | None:
    """Reduce the corrected file to a line range suitable for a GitHub suggestion."""
    before, after = source.splitlines(), corrected.splitlines()
    changes = [
        op
        for op in SequenceMatcher(None, before, after, autojunk=False).get_opcodes()
        if op[0] != "equal"
    ]
    if not changes:
        return None
    _, start, _, new_start, _ = changes[0]
    _, _, end, _, new_end = changes[-1]
    # GitHub insertions must anchor to an existing line.
    if start == end:
        if start:
            start -= 1
            new_start -= 1
        else:
            end = 1
            new_end += 1
    return Fix(
        start + 1,
        end,
        after[new_start:new_end],
        f"{origin}: review before accepting, then run the scan again.",
    )


def accept_local(path: Path, source: bytes, corrected: str) -> None:
    """Show the diff and write it after confirmation, provided the source has not changed."""
    print(
        "".join(
            unified_diff(
                source.decode().splitlines(True),
                corrected.splitlines(True),
                fromfile=str(path),
                tofile=str(path),
            )
        ),
        end="",
    )
    if not sys.stdin.isatty():
        print("Auto-fix: preview only; run in a terminal to accept a correction.", file=sys.stderr)
        return
    if input("Apply this correction? [y/N] ").strip().lower() not in {"y", "yes", "o", "oui"}:
        return
    if path.is_symlink() or path.read_bytes() != source:
        raise ValueError("file differs from the scanned version; scan it again before applying")
    path.write_bytes(corrected.encode())
    print("Correction applied. Review, stage if needed, and run the scan again.", file=sys.stderr)


def propose(args: argparse.Namespace, findings: list[Finding], post_comment: bool) -> None:
    """Propose one fix per file. Pull request fixes are accepted through the code host."""
    if not args.license_key:
        print("Auto-fix requires an active Starter, Growth or Scale license key.", file=sys.stderr)
        return
    own_endpoint = args.autofix_endpoint.strip()
    if own_endpoint:
        if not args.autofix_model.strip():
            print("--autofix-endpoint needs --autofix-model.", file=sys.stderr)
            return
        if not own_endpoint.startswith("https://"):
            print(
                f"Auto-fix: {own_endpoint} is not HTTPS; Terraform files will cross the network "
                "unencrypted.",
                file=sys.stderr,
            )
        try:
            check_entitlement(args.license_key, args.license_api_base)
        except HTTPError as exc:
            print(f"Auto-fix unavailable: {exc}", file=sys.stderr)
            return
    sources = {
        f.path: f.head_content
        for f in terraformscan.changed_terraform(
            args.repo_dir,
            terraformscan.Mode(
                args.staged, args.uncommitted, args.full_repo_scan, args.base_ref, args.head_ref
            ),
        )
    }
    grouped: dict[str, list[Finding]] = {}
    for finding in sorted(findings, key=lambda f: list(Severity).index(f.severity), reverse=True):
        if (
            not finding.waived
            and finding.file in sources
            and not is_json_configuration(finding.file)
        ):
            grouped.setdefault(finding.file, []).append(finding)
    for filename, file_findings in grouped.items():
        try:
            path = Path(args.repo_dir) / filename
            if (
                not path.resolve().is_relative_to(Path(args.repo_dir).resolve())
                or path.is_symlink()
            ):
                raise ValueError("file is outside the repository or is a symlink")
            source = sources[filename]
            if own_endpoint:
                corrected = request_fix_from_own_model(
                    file_findings,
                    source,
                    own_endpoint,
                    args.autofix_model,
                    os.environ.get("TFPDF_AUTOFIX_ENDPOINT_KEY", ""),
                )
                origin = "Proposal from your model"
            else:
                corrected = request_fix(
                    file_findings,
                    source,
                    args.license_key,
                    args.license_api_base,
                    args.autofix_region,
                )
                origin = "Bedrock proposal"
            fix = replacement(source.decode(), corrected, origin)
            if fix is None:
                continue
            for finding in file_findings:
                finding.fix = None
            file_findings[0].fix = fix
            file_findings[0].suggestion = corrected
            if not post_comment:
                accept_local(path, source, corrected)
        except (HTTPError, OSError, ValueError, EOFError, HCLParseError) as exc:
            print(f"Auto-fix unavailable for {filename}: {exc}", file=sys.stderr)
            break
