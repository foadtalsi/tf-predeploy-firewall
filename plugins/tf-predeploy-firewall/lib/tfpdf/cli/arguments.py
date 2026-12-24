"""CLI options and their default values."""

from __future__ import annotations

import argparse
import os

from .repository import default_base_ref, default_post_comment

_LICENSE_API_BASE_DEFAULT = "https://api.tfpredeployfirewall.com"

CLI_DESCRIPTION = """Scan Terraform changes for risky configuration before deployment.

Compare Git revisions, staged files, working-tree changes, or a full repository.
Optionally publish findings as pull request comments and machine-readable reports.

Exit codes:
    0  no unaccepted finding reaches the blocking threshold
    1  a finding reaches the blocking threshold
    2  the scan could not run (invalid options, configuration, or Git failure)
"""


def _env_or(key: str, fallback: str) -> str:
    return os.environ.get(key) or fallback


def _go_bool(value: str) -> bool:
    """Parse an attached boolean value using Go's strconv.ParseBool conventions."""
    if value in ("1", "t", "T", "true", "TRUE", "True"):
        return True
    if value in ("0", "f", "F", "false", "FALSE", "False"):
        return False
    raise argparse.ArgumentTypeError(f"must be true or false, got {value!r}")


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI parser, including attached booleans such as --full-repo-scan=false."""
    parser = argparse.ArgumentParser(
        prog="tf-predeploy-firewall",
        description=CLI_DESCRIPTION,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    def flag_bool(name: str, default: bool, help_: str) -> None:
        parser.add_argument(name, nargs="?", const=True, default=default, type=_go_bool, help=help_)

    parser.add_argument("--repo-dir", default=".", help="path to the git repository to scan")
    parser.add_argument(
        "--base-ref",
        default=default_base_ref(),
        help="git ref to diff against (PR/MR base)",
    )
    parser.add_argument("--head-ref", default="HEAD", help="git ref containing the changes")
    flag_bool(
        "--full-repo-scan",
        False,
        "scan every .tf file in repo-dir instead of just the PR diff — for a scheduled "
        "drift audit of already-merged code (e.g. cron), not a PR check. ForceNew-change "
        "detection naturally finds nothing (there's no diff), but unknown-attribute, "
        "tutorial-pattern and missing-lifecycle findings run at full strength against "
        "current content.",
    )
    parser.add_argument(
        "--config",
        default=_env_or("SCANNER_CONFIG", "config/default.yml"),
        help="path to YAML config",
    )
    flag_bool(
        "--post-comment",
        default_post_comment(),
        "post/update a PR/MR comment with the results",
    )
    parser.add_argument(
        "--sarif-output",
        default="",
        help="write SARIF 2.1.0 JSON to this file (for GitHub Code Scanning)",
    )
    parser.add_argument(
        "--codequality-output",
        default="",
        help="write a GitLab Code Quality report to this file — declare it under "
        "artifacts:reports:codequality and findings render in the MR widget, no token "
        "needed",
    )
    parser.add_argument(
        "--format",
        default=_env_or("TFPDF_FORMAT", "auto"),
        choices=("auto", "text", "markdown", "json"),
        help='how the report is printed to stdout. "auto" (default) picks the compact '
        "text layout when stdout is a terminal and the PR-comment markdown otherwise; "
        '"json" prints a stable machine-readable JSON document with fingerprints, notes '
        "and fixes. The PR comment, SARIF and Code Quality outputs are unaffected either way.",
    )
    parser.add_argument(
        "--plan-json",
        default="",
        help="path to `terraform show -json <planfile>` output (phase 2: adds "
        "confirmed-replace, drift and blast-radius findings). Optional — this tool never "
        "runs terraform itself; you run the plan, it only reads the file.",
    )
    parser.add_argument(
        "--license-key",
        default=_env_or("TFPDF_LICENSE_KEY", ""),
        help="paid-plan API key. Entirely optional — leave unset to run the scanner "
        "exactly as the free, open-source tool it has always been.",
    )
    parser.add_argument(
        "--pack-file",
        action="append",
        default=[path for path in _env_or("TFPDF_PACK_FILES", "").split(",") if path.strip()],
        metavar="PATH",
        help="a signed extended pack file, downloaded from the hosted API on a connected "
        "machine, to scan without network access. Repeat it for each provider. With it, the scan makes no call to "
        "the hosted service: the license key is ignored, and there is no usage reporting, "
        "waivers, history or auto-fix. An expired or untrusted file leaves its provider on "
        "the embedded pack. TFPDF_PACK_FILES takes a comma-separated list.",
    )
    parser.add_argument(
        "--repo-name",
        default=_env_or("TFPDF_REPO_NAME", ""),
        help='the "owner/repo" this scan is reported under, for usage, waivers and '
        "history. Only read with a license key. Normally resolved on its own — from "
        "GITHUB_REPOSITORY or CI_PROJECT_PATH on CI, and from the origin remote "
        "otherwise — so pass this only when neither is right.",
    )
    parser.add_argument(
        "--license-api-base",
        default=_env_or("TFPDF_LICENSE_API_BASE", _LICENSE_API_BASE_DEFAULT),
        help="control-plane API base URL, override for self-hosted/staging deployments",
    )
    parser.add_argument(
        "--baseline",
        default=_env_or("TFPDF_BASELINE", ""),
        help="path to a committed baseline file of accepted pre-existing findings. They "
        "stay visible in the PR comment but don't block a merge; anything new does. "
        "Missing file = no baseline.",
    )
    flag_bool(
        "--fail-on-baseline-change",
        _env_or("TFPDF_FAIL_ON_BASELINE_CHANGE", "") == "true",
        "exit with code 2 when this pull request modifies the baseline file to accept "
        "findings that were not accepted at --base-ref.",
    )
    flag_bool(
        "--require-report",
        _env_or("TFPDF_REQUIRE_REPORT", "") == "true",
        "exit with code 2 if writing a requested report (--sarif-output, "
        "--codequality-output) or posting the PR comment fails.",
    )
    flag_bool(
        "--show-suppressed",
        _env_or("TFPDF_SHOW_SUPPRESSED", "") == "true",
        "report on stderr how many findings were suppressed by inline or config ignore rules.",
    )
    flag_bool(
        "--redact",
        _env_or("TFPDF_REDACT", "") == "true",
        "mask quoted values and raw syntax snippets in finding messages before rendering.",
    )
    parser.add_argument(
        "--write-baseline",
        default="",
        help="write the current findings to this path as the new baseline and exit "
        "without failing. Run once when adopting the scanner on an existing repo, then "
        "commit the file.",
    )
    parser.add_argument(
        "--providers",
        default=_env_or("TFPDF_PROVIDERS", "auto"),
        help="comma-separated providers to fetch extended rule packs for "
        '("aws,azurerm,google,google-beta,kubernetes,helm,cloudflare"), or "auto" to detect them from the resource '
        "types and provider arguments in the scanned files.",
    )
    flag_bool(
        "--staged",
        False,
        "scan the staged changes (git index vs HEAD) instead of a ref diff — what a "
        "pre-commit hook wants: the findings arrive before the secret enters history, "
        "while removing it is still an edit and not a rotation",
    )
    flag_bool(
        "--uncommitted",
        False,
        "scan working-tree changes vs HEAD — staged, unstaged and untracked .tf files "
        'alike. The "what would the firewall say?" mode for local use, no refs needed',
    )
    flag_bool(
        "--rules-dry-run",
        False,
        "test the config's custom_rules against the whole repo without failing anything: "
        "prints what each rule matched (including 'matched nothing', which is what a rule "
        "author most needs to see) and exits 0.",
    )
    parser.add_argument(
        "--rules",
        default=_env_or("TFPDF_RULES", ""),
        help="path to a rule pack (YAML) to use INSTEAD of the built-in one. Start from "
        "--print-rules rather than a blank file.",
    )
    flag_bool(
        "--print-rules",
        False,
        "print the built-in rule pack to stdout and exit — the starting point for a "
        '--rules file, and the honest answer to "what exactly does this thing look for?"',
    )
    flag_bool(
        "--autofix",
        False,
        "send Terraform to Bedrock for reviewable corrections (Starter, Growth and Scale plans)",
    )
    parser.add_argument(
        "--autofix-region",
        default=_env_or("TFPDF_AUTOFIX_REGION", "us"),
        choices=("us", "eu"),
        help='where the hosted auto-fix runs the model: "us" (default) or "eu", which keeps '
        "the Terraform files sent for correction inside the EU. Ignored with "
        "--autofix-endpoint.",
    )
    parser.add_argument(
        "--autofix-endpoint",
        default=_env_or("TFPDF_AUTOFIX_ENDPOINT", ""),
        help="base URL of your own OpenAI-compatible model API (vLLM, Ollama, Azure OpenAI, "
        'Mistral…), such as "https://llm.internal/v1". Corrections are then requested from '
        "it, and the Terraform files never reach the hosted service, which is only asked "
        "whether the license key includes auto-fix. Needs --autofix-model; a bearer token, "
        "if the endpoint wants one, goes in TFPDF_AUTOFIX_ENDPOINT_KEY.",
    )
    parser.add_argument(
        "--autofix-model",
        default=_env_or("TFPDF_AUTOFIX_MODEL", ""),
        help="the model name your --autofix-endpoint serves",
    )
    parser.add_argument(
        "--provider-upgrade",
        default=_env_or("TFPDF_PROVIDER_UPGRADE", ""),
        metavar="PROVIDER[@VERSION]",
        help="instead of scanning a change, report what moving a provider to another version "
        'breaks in the whole repository: "aws" for its latest version, "aws@6" for the latest '
        "6.x. Needs a license key (Starter and above). Exits with 1 when something breaks.",
    )
    flag_bool("--version", False, "print the version and exit")
    return parser
