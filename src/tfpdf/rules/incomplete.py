"""Findings for files the scanner could not analyse.

A file the scanner cannot read is not a file without risk. Reporting nothing for it would let one
syntax error, or one construct this parser rejects, hide every other problem in the file, so each
of these is a finding of its own. Their definitions in ruledef/rules.py carry the same severities.
"""

from __future__ import annotations

from ..diff.git import BROKEN_LINK
from ..hcl import HCLParseError
from ..providerversion import ProviderPin
from ..report.finding import Category, Finding, Severity

#: Blocks at the default threshold. A file Terraform itself rejects cannot be applied, so blocking
#: it costs nothing; a file Terraform accepts and this parser rejects is a parser defect, and
#: blocking is what makes it visible instead of silently unscanned.
UNPARSABLE_FILE_SEVERITY = Severity.HIGH

#: The repository pinned this version before the change, so nobody is hiding anything with it.
UNCHANGED_VERSION_SEVERITY = Severity.MEDIUM

#: The head revision was analysed; only the comparison with the base revision, which ForceNew
#: detection needs, is missing.
UNPARSABLE_BASE_FILE_SEVERITY = Severity.LOW

#: Blocks like a file that does not parse. Reported without blocking, it would let a pull
#: request carry a resource past every rule by writing it in JSON the scanner cannot read.
UNSUPPORTED_FILE_FORMAT_SEVERITY = Severity.HIGH


def error_line(error: Exception) -> int:
    """Return the line of the first located parse error, or 1 when the error has no position."""
    if isinstance(error, HCLParseError):
        for diagnostic in error.diags:
            if diagnostic.subject is not None and diagnostic.subject.start.line > 0:
                return diagnostic.subject.start.line
    return 1


def unparsable_file(path: str, error: Exception, file_format: str = "HCL") -> Finding:
    """Report a file whose head revision could not be parsed, so that no rule ran on it."""
    return Finding(
        file=path,
        line=error_line(error),
        category=Category.INCOMPLETE_ANALYSIS,
        rule_name="unparsable_file",
        severity=UNPARSABLE_FILE_SEVERITY,
        resource="-",
        message=(
            f"could not parse file as {file_format}: {error} — no rule ran on this file, so "
            "nothing in it was checked"
        ),
    )


def unreadable_file(path: str, reason: str) -> Finding:
    """Report a changed file whose content could not be read, so that no rule ran on it."""
    return Finding(
        file=path,
        line=1,
        category=Category.INCOMPLETE_ANALYSIS,
        rule_name="unreadable_file",
        severity=Severity.MEDIUM if reason == BROKEN_LINK else UNPARSABLE_FILE_SEVERITY,
        resource="-",
        message=f"this changed file {reason} — no rule ran on it, so nothing in it was checked",
    )


def too_complex_file(path: str) -> Finding:
    """Report a file nested more deeply than the parser follows, so that no rule ran on it."""
    return Finding(
        file=path,
        line=1,
        category=Category.INCOMPLETE_ANALYSIS,
        rule_name="unparsable_file",
        severity=UNPARSABLE_FILE_SEVERITY,
        resource="-",
        message=(
            "could not parse file: it is nested more deeply than the scanner follows — no rule "
            "ran on this file, so nothing in it was checked"
        ),
    )


def schema_version_mismatch(
    path: str, provider: str, pin: ProviderPin, version: str, dropped: int, *, under_review: bool
) -> Finding:
    """Report schema findings removed because the scanned files exclude the schema's version.

    It blocks when the change under review writes the version constraint, which would otherwise
    be a way to switch the schema checks off. A version the repository already used says nothing
    about the change: it is reported without blocking.
    """
    consequence = (
        "The constraint is part of the change under review, so this is not accepted silently"
        if under_review
        else "The change under review does not touch the version, so this does not block"
    )
    return Finding(
        file=path,
        line=1,
        category=Category.INCOMPLETE_ANALYSIS,
        rule_name="schema_version_mismatch",
        severity=UNPARSABLE_FILE_SEVERITY if under_review else UNCHANGED_VERSION_SEVERITY,
        resource="-",
        message=(
            f'{provider} is constrained to "{pin.constraint}" in {" and ".join(pin.origins)}, '
            f"which excludes {version}, the {provider} schema this scan checks against: "
            f"{dropped} unknown-argument or ForceNew finding(s) were not reported. "
            f"{consequence}; if the version is right, "
            f"add {provider} to accept_provider_version_mismatch in the scanner configuration"
        ),
    )


def unparsable_base_file(path: str, error: Exception) -> Finding:
    """Report a file whose base revision could not be parsed, so that ForceNew changes in it went
    unchecked.
    """
    return Finding(
        file=path,
        line=1,
        category=Category.INCOMPLETE_ANALYSIS,
        rule_name="unparsable_base_file",
        severity=UNPARSABLE_BASE_FILE_SEVERITY,
        resource="-",
        message=(
            f"could not parse the previous version of this file as HCL: {error} — the new "
            "version was checked, but changes that force a resource to be replaced were not"
        ),
    )


def unsupported_file_format(path: str, reason: Exception) -> Finding:
    """Report a JSON configuration file whose content could not be read as Terraform."""
    syntax = (
        "OpenTofu JSON syntax (.tofu.json)"
        if path.endswith(".tofu.json")
        else "Terraform JSON syntax (.tf.json)"
    )
    return Finding(
        file=path,
        line=1,
        category=Category.INCOMPLETE_ANALYSIS,
        rule_name="unsupported_file_format",
        severity=UNSUPPORTED_FILE_FORMAT_SEVERITY,
        resource="-",
        message=(
            f"this file in {syntax} could not be read as a configuration: {reason} — nothing in "
            "it was checked"
        ),
    )
