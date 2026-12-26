"""Choose what a reader should fix first."""

from __future__ import annotations

from collections import Counter

from .finding import Finding, Severity

#: A longer report starts with, or ends on, this many findings to fix first.
FIX_FIRST = 10

_ORDER = (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW)


def by_file_then_line(finding: Finding) -> tuple[str, int, str, str]:
    """Sort findings deterministically by file, line, and remaining tie-breakers."""
    return (finding.file, finding.line, str(finding.category), finding.message)


def by_severity_then_file(finding: Finding) -> tuple[int, str, int, str, str]:
    return (_ORDER.index(finding.severity), *by_file_then_line(finding))


def to_fix_first(findings: list[Finding], threshold: Severity | str) -> list[Finding]:
    """The findings to fix first: those that block, then the most severe.

    At equal severity each rule is shown once before any rule is shown twice, so that one mistake
    made a hundred times does not hide the others.
    """
    already_seen: Counter[tuple[Severity, str]] = Counter()
    ranked: list[tuple[bool, int, int, Finding]] = []
    for finding in sorted(findings, key=by_file_then_line):
        blocks = not finding.advisory and finding.severity.at_least(threshold)
        rule = (finding.severity, finding.rule_name or str(finding.category))
        ranked.append((not blocks, _ORDER.index(finding.severity), already_seen[rule], finding))
        already_seen[rule] += 1
    ranked.sort(key=lambda entry: entry[:3])
    return [finding for *_, finding in ranked[:FIX_FIRST]]


def count_by_severity(findings: list[Finding]) -> str:
    """ "2 critical, 5 low", most severe first."""
    counts = Counter(finding.severity for finding in findings)
    return ", ".join(f"{counts[severity]} {severity}" for severity in _ORDER if counts[severity])
