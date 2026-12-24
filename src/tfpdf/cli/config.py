"""Scanner configuration. Environment variables override the local file."""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .. import customrules, ignore
from ..report.finding import Category, Severity
from . import pathcontext


class ConfigError(ValueError):
    """A configuration file that could not be read or validated. Stop rather than scan with
    unintended settings.
    """


@dataclass(slots=True)
class IgnorePathConfig:
    """A path exclusion; an empty category list excludes all categories."""

    path: str = ""
    categories: list[Category | str] = field(default_factory=list)


@dataclass(slots=True)
class Config:
    # Free text for legacy threshold handling; see Severity.at_least.
    block_threshold: Severity | str = Severity.HIGH
    ignore_rules: list[Category | str] = field(default_factory=list)
    plan_blast_radius_threshold: int = 10

    # Exclude paths, optionally by category. Supports ** across directory levels.
    ignore_paths: list[IgnorePathConfig] = field(default_factory=list)

    # Request reviewers for critical findings. Enforcing approval still requires repository
    # branch protection.
    require_second_reviewer_users: list[str] = field(default_factory=list)
    require_second_reviewer_teams: list[str] = field(default_factory=list)

    # Post exact fixes as inline suggestions by default; disable to keep only the summary
    # report.
    suggestions: bool = True

    # Validated rules whose findings may block a merge. Stable rules always may; experimental
    # rules never do.
    enforce_rules: list[str] = field(default_factory=list)

    # Turns every contextual severity adjustment off: ports, deletion protection and paths.
    contextual_severity: bool = True

    # Providers whose required_providers constraint may exclude the schema version the scanner
    # carries, such as Cloudflare pinned to v4. For them, findings judged against that schema
    # are dropped with a note; otherwise the drop is reported as a blocking finding.
    accept_provider_version_mismatch: list[str] = field(default_factory=list)

    # Contextual severity by directory. Findings under a non-production path drop to low, except
    # credentials, unreadable files and custom rules; data-loss findings under a production path
    # rise one level. An empty list turns that adjustment off.
    nonproduction_paths: list[str] = field(
        default_factory=lambda: list(pathcontext.DEFAULT_NONPRODUCTION_PATHS)
    )
    production_paths: list[str] = field(
        default_factory=lambda: list(pathcontext.DEFAULT_PRODUCTION_PATHS)
    )

    # Categories the organization's rules keep on. Never read from the file: see
    # `organizationrules.py`.
    locked_categories: list[str] = field(default_factory=list)

    def ignore_path_rules(self) -> list[ignore.PathRule]:
        return [
            ignore.PathRule(pattern=p.path, categories=list(p.categories))
            for p in self.ignore_paths
        ]


#: Every key a configuration file may hold. Any other key is a typo or a setting this version
#: does not have, and either way the file would not do what its author believes: refused.
KNOWN_KEYS = frozenset(
    {
        "block_threshold",
        "ignore_rules",
        "plan_blast_radius_threshold",
        "ignore_paths",
        "require_second_reviewer_users",
        "require_second_reviewer_teams",
        "suggestions",
        "enforce_rules",
        "contextual_severity",
        "nonproduction_paths",
        "production_paths",
        "accept_provider_version_mismatch",
        "custom_rules",
    }
)


def _as_str_list(v: Any, field_name: str = "value") -> list[str]:
    """A list of strings, or an empty list for a missing value. Anything else is refused: a
    single string read as "no entries" turned `categories: credential` into "every category"
    on an ignore_paths entry."""
    if v is None:
        return []
    if not isinstance(v, list) or not all(isinstance(x, (str, int, float)) for x in v):
        raise ConfigError(f"{field_name} must be a list of strings, got {v!r}")
    return [str(x) for x in v]


def _as_bool(v: Any, field_name: str) -> bool:
    if not isinstance(v, bool):
        raise ConfigError(f"{field_name} must be true or false, got {v!r}")
    return v


def load_config(path: str) -> Config:
    """Load YAML and environment overrides, keeping defaults when the file is absent."""
    config = Config()

    data: bytes | None
    try:
        data = Path(path).read_bytes()
    except FileNotFoundError:
        data = None
    except OSError as exc:
        raise ConfigError(f"reading config {path}: {exc}") from exc

    if data is not None:
        try:
            document = yaml.safe_load(data)
        except yaml.YAMLError as exc:
            raise ConfigError(f"parsing config {path}: {exc}") from exc
        if document is not None and not isinstance(document, dict):
            raise ConfigError(f"parsing config {path}: top level is not a mapping")
        if isinstance(document, dict):
            _apply_yaml(config, document)
        if not config.block_threshold:
            config.block_threshold = Severity.HIGH

    _apply_env(config)
    return config


def _apply_yaml(config: Config, document: dict[str, Any]) -> None:
    """Override only fields explicitly present in the YAML document."""
    unknown = sorted(str(key) for key in document if key not in KNOWN_KEYS)
    if unknown:
        raise ConfigError(f"unknown configuration key(s): {', '.join(unknown)}")
    if "block_threshold" in document:
        config.block_threshold = str(document["block_threshold"] or "")
    for name in (
        "ignore_rules",
        "enforce_rules",
        "require_second_reviewer_users",
        "require_second_reviewer_teams",
        "nonproduction_paths",
        "production_paths",
        "accept_provider_version_mismatch",
    ):
        if name in document:
            setattr(config, name, _as_str_list(document[name], name))
    if document.get("plan_blast_radius_threshold") is not None:
        threshold = document["plan_blast_radius_threshold"]
        if not isinstance(threshold, int) or isinstance(threshold, bool):
            raise ConfigError(f"plan_blast_radius_threshold must be an integer, got {threshold!r}")
        config.plan_blast_radius_threshold = threshold
    if document.get("suggestions") is not None:
        config.suggestions = _as_bool(document["suggestions"], "suggestions")
    if document.get("contextual_severity") is not None:
        config.contextual_severity = _as_bool(
            document["contextual_severity"], "contextual_severity"
        )
    if "ignore_paths" in document:
        raw_entries = document["ignore_paths"] or []
        if not isinstance(raw_entries, list):
            raise ConfigError("ignore_paths must be a list of {path, categories} entries")
        entries: list[IgnorePathConfig] = []
        for raw in raw_entries:
            if not isinstance(raw, dict):
                raise ConfigError(f"each ignore_paths entry must be a mapping, got {raw!r}")
            extra = sorted(str(key) for key in raw if key not in ("path", "categories"))
            if extra:
                raise ConfigError(f"unknown ignore_paths key(s): {', '.join(extra)}")
            path = raw.get("path")
            if not isinstance(path, str) or not path.strip():
                raise ConfigError(f"each ignore_paths entry needs a path, got {raw!r}")
            entries.append(
                IgnorePathConfig(
                    path=path,
                    categories=_as_str_list(raw.get("categories"), "ignore_paths categories"),
                )
            )
        config.ignore_paths = entries


def _apply_env(config: Config) -> None:
    import os

    if env := os.environ.get("SCANNER_BLOCK_THRESHOLD"):
        config.block_threshold = env
    if env := os.environ.get("SCANNER_PLAN_BLAST_RADIUS_THRESHOLD"):
        try:
            config.plan_blast_radius_threshold = int(env)
        except ValueError as exc:
            raise ConfigError(
                f"SCANNER_PLAN_BLAST_RADIUS_THRESHOLD must be an integer, got {env!r}: {exc}"
            ) from exc
    if env := os.environ.get("SCANNER_SUGGESTIONS"):
        config.suggestions = parse_go_bool(env, "SCANNER_SUGGESTIONS")
    if env := os.environ.get("SCANNER_CONTEXTUAL_SEVERITY"):
        config.contextual_severity = parse_go_bool(env, "SCANNER_CONTEXTUAL_SEVERITY")


def parse_go_bool(v: str, what: str) -> bool:
    """Parse true/false, 1/0, t/f, and their supported case variants."""
    if v in ("1", "t", "T", "true", "TRUE", "True"):
        return True
    if v in ("0", "f", "F", "false", "FALSE", "False"):
        return False
    raise ConfigError(f"{what} must be true or false, got {v!r}")


def warn_unknown_threshold(threshold: Severity | str) -> None:
    """Warn that an unknown threshold retains legacy behavior: every severity exceeds it."""
    if str(threshold) in tuple(Severity):
        return
    print(
        f"tf-predeploy-firewall: block threshold {str(threshold)!r} is not one of "
        "low/medium/high/critical — every finding will be treated as reaching it",
        file=sys.stderr,
    )


def load_custom_rules(path: str) -> customrules.Config | None:
    """Read custom_rules from the scanner's YAML configuration file."""
    try:
        data = Path(path).read_bytes()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ConfigError(f"reading config {path}: {exc}") from exc

    try:
        config = customrules.load(data)
    except customrules.CustomRuleError as exc:
        raise ConfigError(f"loading custom rules from {path}: {exc}") from exc
    return config if config.rules else None
