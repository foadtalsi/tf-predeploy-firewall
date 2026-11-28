"""Render the GitLab Code Quality report."""

from __future__ import annotations

import hashlib
from typing import Any

from ._json import marshal_indent
from .coverage import UncheckedResources, unchecked_code_quality_issue
from .finding import Finding, Severity

#: Maps onto GitLab's accepted set (info/minor/major/critical/blocker).
#: "blocker" is reserved: this tool's notion of blocking lives in its exit code
#: and threshold, and claiming the word in a UI that did not consult the
#: threshold would misstate the tool.
SEVERITY_TO_CODE_QUALITY = {
    Severity.LOW: "info",
    Severity.MEDIUM: "minor",
    Severity.HIGH: "major",
    Severity.CRITICAL: "critical",
}


def render_code_quality(
    findings: list[Finding], unchecked: UncheckedResources | None = None
) -> bytes:
    """Render GitLab Code Quality findings. Fingerprints include the message but omit line numbers
    to survive moved code.

    `unchecked` adds one "info" issue naming the resources no schema pack could check.
    """
    issues: list[dict[str, Any]] = []
    for finding in findings:
        if finding.waived:
            continue  # accepted findings are decisions, not open issues
        key = "\x00".join([str(finding.category), finding.resource, finding.file, finding.message])
        issues.append(
            {
                "description": finding.resource + ": " + finding.message,
                "check_name": str(finding.category),
                "fingerprint": hashlib.sha256(key.encode()).hexdigest(),
                "severity": SEVERITY_TO_CODE_QUALITY.get(finding.severity, ""),
                "location": {"path": finding.file, "lines": {"begin": finding.line}},
            }
        )
    unchecked_issue = unchecked_code_quality_issue(unchecked)
    if unchecked_issue is not None:
        issues.append(unchecked_issue)
    return marshal_indent(issues)
