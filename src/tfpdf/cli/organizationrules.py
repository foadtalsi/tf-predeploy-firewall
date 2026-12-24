"""Make a scan follow the rules its organization shares between repositories.

The organization sets a minimum. A repository may be stricter, never looser: its configuration
file, its comments, its baseline and its own rule pack stay in effect wherever they do not weaken
that minimum.
"""

from __future__ import annotations

import sys
from collections.abc import Sequence
from dataclasses import replace
from datetime import UTC, datetime

from .. import ruledef, rules
from ..licensing.organizationrules import (
    BLOCK_THRESHOLD,
    OrganizationRules,
    OrganizationRulesError,
    fetch_organization_rules,
)
from ..report.finding import Category, Severity
from .config import Config, ConfigError

#: Categories a provider version mismatch silences.
_SCHEMA_CATEGORIES = frozenset(
    {Category.UNKNOWN_ATTRIBUTE, Category.FORCE_NEW_CHANGE, Category.INCOMPLETE_ANALYSIS}
)


def follow_organization_rules(
    config: Config, license_key: str, api_base: str, repo_full_name: str
) -> tuple[Config, list[str]]:
    """Return the settings to scan with, and what to tell the reader about them. The messages are
    also printed on stderr.

    Rules that cannot be read never stop a scan: the repository's own settings apply.
    """
    try:
        organization_rules, warning = fetch_organization_rules(
            api_base, license_key, repo_full_name
        )
    except OrganizationRulesError as error:
        messages = [
            f"the organization rules could not be read ({error}): this scan uses the "
            "repository's own settings"
        ]
        _print(messages)
        return config, messages

    messages = [warning] if warning else []
    if organization_rules is not None:
        config, applied = apply_organization_rules(config, organization_rules, datetime.now(UTC))
        messages += applied
    _print(messages)
    return config, messages


def _print(messages: list[str]) -> None:
    for message in messages:
        print("tf-predeploy-firewall: " + message, file=sys.stderr)


def apply_organization_rules(
    config: Config, organization_rules: OrganizationRules, now: datetime
) -> tuple[Config, list[str]]:
    """Raise a repository's settings to the organization's minimum."""
    exceptions = {
        exception.rule: exception for exception in organization_rules.exceptions_in_force(now)
    }
    messages = [
        f"exception to the organization rules until {exception.expires_at.date().isoformat()}: "
        f"{exception.rule} ({exception.reason})"
        for exception in exceptions.values()
    ]
    locked = [
        category for category in organization_rules.locked_categories if category not in exceptions
    ]

    threshold = config.block_threshold
    if BLOCK_THRESHOLD not in exceptions:
        threshold = stricter_threshold(threshold, organization_rules.block_threshold)

    # Where a file sits can lower its findings, so a repository cannot widen that list. One that
    # turned the adjustment off keeps its findings as they are, which is stricter.
    defaults = Config()
    nonproduction_paths = [
        path for path in config.nonproduction_paths if path in defaults.nonproduction_paths
    ]
    if not config.contextual_severity:
        nonproduction_paths = []

    followed = replace(
        config,
        block_threshold=threshold,
        locked_categories=locked,
        ignore_rules=[category for category in config.ignore_rules if str(category) not in locked],
        contextual_severity=True,
        nonproduction_paths=nonproduction_paths,
        production_paths=list(
            dict.fromkeys([*config.production_paths, *defaults.production_paths])
        ),
    )
    if Category.LARGE_BLAST_RADIUS in locked:
        followed.plan_blast_radius_threshold = min(
            config.plan_blast_radius_threshold, defaults.plan_blast_radius_threshold
        )
    if _SCHEMA_CATEGORIES.intersection(locked):
        followed.accept_provider_version_mismatch = []

    summary = f"organization rules applied: findings block from {threshold}"
    if locked:
        summary += f"; a repository cannot turn off {', '.join(locked)}"
    messages.append(summary)
    return followed, messages


def stricter_threshold(repository: Severity | str, organization: str) -> Severity | str:
    """The threshold that blocks more. One the scanner does not know blocks everything."""
    known = [str(severity) for severity in Severity]
    if str(repository) not in known:
        return repository
    if known.index(str(repository)) <= known.index(organization):
        return repository
    return Severity(organization)


def with_locked_rules(pack: ruledef.Pack, locked_categories: Sequence[str]) -> ruledef.Pack:
    """Put the built-in rules of the locked categories back in a repository's own rule pack,
    which could otherwise disable them, lower them or leave them out."""
    builtin = rules.builtin_pack()
    locked_rules = [rule for rule in builtin.rules if rule.category in locked_categories]
    locked_ids = {rule.id for rule in locked_rules}
    documented = {doc.category for doc in pack.docs}
    combined = ruledef.Pack(
        version=pack.version,
        # The built-in rules come first: in a group, the first rule that matches wins.
        rules=[*locked_rules, *(rule for rule in pack.rules if rule.id not in locked_ids)],
        docs=[*pack.docs, *(doc for doc in builtin.docs if doc.category not in documented)],
    )
    try:
        combined.index()
    except ruledef.RulePackError as error:
        raise ConfigError(
            f"the rule pack cannot be combined with the organization rules: {error}"
        ) from error
    return combined
