"""CLI entry point. Exit codes: 0 success, 1 blocked, 2 scan error."""

from __future__ import annotations

import sys

#: "dev" means a from-source build, matching the Go binary's unstamped default.
from importlib.metadata import PackageNotFoundError, version

from .. import (
    diff,
    report,
    ruledef,
)
from .arguments import _env_or as _env_or
from .arguments import build_parser as build_parser
from .basepolicy import settings_of_the_base_branch
from .config import ConfigError, load_config, warn_unknown_threshold
from .dryrun import run_rules_dry_run
from .goflags import normalize_argv
from .pipeline import _die, _warn, execute_scan, prepare_offline_mode
from .pipeline import blocked_by as blocked_by
from .pipeline import load_knowledge_base as load_knowledge_base
from .pipeline import load_ruleset as load_ruleset
from .providerupgrade import ProviderUpgradeError, run_provider_upgrade
from .repository import repo_full_name

try:
    VERSION = version("tf-predeploy-firewall")
except PackageNotFoundError:  # pragma: no cover
    VERSION = "dev"


def main(argv: list[str] | None = None) -> int:
    """Run the CLI and return an exit code so callers can test it without exiting the process."""
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv == ["hook"]:
        # A coding-agent hook (Claude Code PostToolUse): see tfpdf.agenthook.
        from ..agenthook import run as run_hook

        return run_hook()
    if raw_argv in (["mcp"], ["--mcp"]):
        from ..mcp import run as run_mcp

        run_mcp()
        return 0

    parser = build_parser()
    arguments = parser.parse_args(normalize_argv(raw_argv))

    if arguments.version:
        print("tf-predeploy-firewall " + VERSION)
        return 0
    if arguments.print_rules:
        sys.stdout.buffer.write(ruledef.builtin_yaml())
        return 0
    report.set_tool_version(VERSION)

    if sum((arguments.staged, arguments.uncommitted, arguments.full_repo_scan)) > 1:
        return _die("--staged, --uncommitted and --full-repo-scan are mutually exclusive")
    post_comment = bool(arguments.post_comment)
    if arguments.staged or arguments.uncommitted:
        # A local scan has no PR to comment on. GITHUB_TOKEN being exported in a
        # developer's shell is common enough that leaving the default in place
        # would make the hook try (and fail) to post somewhere.
        post_comment = False

    try:
        config = load_config(arguments.config)
    except ConfigError as exc:
        return _die(str(exc))

    if arguments.rules_dry_run:
        return run_rules_dry_run(arguments.config, arguments.repo_dir)

    offline_refusal = prepare_offline_mode(arguments)
    if offline_refusal:
        return _die(offline_refusal)

    arguments.repo_name = repo_full_name(arguments.repo_dir, arguments.repo_name)

    if arguments.provider_upgrade:
        try:
            return run_provider_upgrade(arguments)
        except ProviderUpgradeError as error:
            return _die(str(error))

    try:
        with settings_of_the_base_branch(arguments) as replaced_settings:
            if replaced_settings:
                config = load_config(arguments.config)
                for message in replaced_settings:
                    _warn(message)
            warn_unknown_threshold(config.block_threshold)
            return execute_scan(arguments, config, post_comment, replaced_settings)
    except (ConfigError, diff.GitError) as exc:
        return _die(str(exc))
    except Exception as exc:
        import traceback

        traceback.print_exc(file=sys.stderr)
        return _die(f"internal scanner error: {exc}")


def run() -> None:
    """Run the installed console script."""
    sys.exit(main())


if __name__ == "__main__":  # pragma: no cover
    run()
