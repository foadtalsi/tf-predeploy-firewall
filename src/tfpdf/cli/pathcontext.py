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
    }
)

#: Plan findings name the plan file, not a Terraform file, so where they sit says nothing about
#: the environment.
PLAN_CATEGORIES = frozenset(
    {Category.CONFIRMED_REPLACE, Category.UNEXPECTED_DRIFT, Category.LARGE_BLAST_RADIUS}
)


def keeps_its_severity_outside_production(finding: Finding) -> bool:
    """Check whether a finding stays as it is in a non-production directory.

    A committed credential is disclosed wherever the file sits, a file the scanner could not
    read is unverified wherever it sits, and a custom rule says exactly what its author meant.
    """
    return (
        "credential" in finding.rule_name
        or finding.rule_name.startswith("custom:")
        or str(finding.category) == Category.INCOMPLETE_ANALYSIS
    )


def _matches(path: str, patterns: list[str]) -> bool:
    clean = posixpath.normpath(path)
    return any(ignore.glob_to_regexp(pattern).search(clean) for pattern in patterns)


def adjust_for_path_context(
    findings: list[Finding], nonproduction_paths: list[str], production_paths: list[str]
) -> None:
    """Lower findings in non-production directories to low, and raise data-loss findings in
    production directories one level. A file matching both is treated as non-production:
    `prod/examples/` is still an example."""
    for finding in findings:
        if str(finding.category) in PLAN_CATEGORIES:
            continue
        if _matches(finding.file, nonproduction_paths):
            if keeps_its_severity_outside_production(finding):
                continue
            set_severity(finding, Severity.LOW, "non-production path")
        elif finding.rule_name in DATA_LOSS_RULES and _matches(finding.file, production_paths):
            if finding.rule_name == "force_new_change" and finding.severity == Severity.LOW:
                continue  # an unverified expression, not a confirmed replacement
            set_severity(finding, raise_one_level(finding.severity), "production path")
