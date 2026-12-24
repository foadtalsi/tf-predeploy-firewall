"""Adjust severities by where a file lives: non-production directories and production ones.

The same finding weighs differently in `examples/` and in `envs/prod/`. In an example or a test
fixture, a missing `prevent_destroy` protects nothing anyone depends on; in production, the same
gap is how a database gets deleted. The directories are configurable (`nonproduction_paths`,
`production_paths`); the defaults below match the usual layouts.
"""

from __future__ import annotations

import posixpath

from .. import ignore
from ..report.finding import Category, Finding, Severity
from ..rules.context import raise_one_level, set_severity

DEFAULT_NONPRODUCTION_PATHS = [
    f"{prefix}{directory}/**"
    for directory in (
        "examples",
        "example",
        # CloudDrove and others keep theirs in `_example/`, sorted first in a listing.
        "_examples",
        "_example",
        "test",
        "tests",
        "testdata",
        "fixtures",
        "samples",
        "demo",
        "demos",
        "codelabs",
        "sandbox",
    )
    for prefix in ("", "**/")
]

DEFAULT_PRODUCTION_PATHS = [
    f"{prefix}{directory}/**"
    for directory in ("prod", "production", "prd")
    for prefix in ("", "**/")
]

#: Rules whose finding means data can be lost. Production raises them one level.
DATA_LOSS_RULES = frozenset(
    {
        "missing_lifecycle",
        "skip_final_snapshot",
        "s3_force_destroy",
        "deletion_protection_disabled",
        "destroy_deletes_contents",
        "force_new_change",
        "stateful_resource_destroyed",
        "provider_location_changed",
    }
)

#: Plan findings name the plan file, not a Terraform file, so where they sit says nothing about
#: the environment.
PLAN_CATEGORIES = frozenset(
    {Category.CONFIRMED_REPLACE, Category.UNEXPECTED_DRIFT, Category.LARGE_BLAST_RADIUS}
)


#: Credential rules that judge by the attribute's name alone. In an example or a test, a literal
#: under `password` is the value the example runs with, written to be read; a value in the
#: format of a real key (credential_value_*) is still a key wherever it sits.
NAME_ONLY_CREDENTIAL_RULES = frozenset({"hardcoded_credential", "helm_set_secret_literal"})


def keeps_its_severity_outside_production(finding: Finding) -> bool:
    """Check whether a finding stays as it is in a non-production directory.

    A key in a recognized credential format is disclosed wherever the file sits, a file the
    scanner could not read is unverified wherever it sits, and a custom rule says exactly what
    its author meant.
    """
    return (
        ("credential" in finding.rule_name and finding.rule_name not in NAME_ONLY_CREDENTIAL_RULES)
        or finding.rule_name.startswith("custom:")
        or str(finding.category) == Category.INCOMPLETE_ANALYSIS
    )


def is_nonproduction(finding: Finding, nonproduction_paths: list[str]) -> bool:
    """Whether the finding sits in a non-production directory, or judges a value an example or a
    test passed to the module it reports on."""
    return _matches(finding.file, nonproduction_paths) or bool(
        finding.value_set_in and _matches(finding.value_set_in, nonproduction_paths)
    )


def _matches(path: str, patterns: list[str]) -> bool:
    clean = posixpath.normpath(path)
    return any(ignore.glob_to_regexp(pattern).search(clean) for pattern in patterns)


def adjust_for_path_context(
    findings: list[Finding], nonproduction_paths: list[str], production_paths: list[str]
) -> None:
    """Lower findings in non-production directories, or judged with a value an example passes, to
    low, and raise data-loss findings in production directories one level. A file matching both
    is treated as non-production: `prod/examples/` is still an example."""
    for finding in findings:
        if str(finding.category) in PLAN_CATEGORIES:
            continue
        if is_nonproduction(finding, nonproduction_paths):
            if keeps_its_severity_outside_production(finding):
                continue
            set_severity(finding, Severity.LOW, "non-production path")
        elif finding.rule_name in DATA_LOSS_RULES and _matches(finding.file, production_paths):
            if finding.rule_name == "force_new_change" and finding.severity == Severity.LOW:
                continue  # an unverified expression, not a confirmed replacement
            set_severity(finding, raise_one_level(finding.severity), "production path")
