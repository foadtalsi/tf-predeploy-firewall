"""Native machine-readable JSON output for CI, IDEs, and coding agents."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from typing import Any

from .coverage import UncheckedResources
from .finding import Finding, Severity


def finding_fingerprint(finding: Finding) -> str:
    """Stable content-addressed identifier for a finding across line shifts."""
    raw = f"{finding.rule_name}\x00{finding.category}\x00{finding.resource}\x00{finding.file}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def render_json(
    findings: Sequence[Finding],
    block_threshold: Severity | str,
    blocked: bool,
    unchecked: UncheckedResources | None = None,
    notes: Sequence[str] = (),
    suppressed_count: int = 0,
) -> str:
    """Render findings and scan metadata as a stable, deterministic JSON document."""
    counts = {
        sev.value: 0 for sev in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW)
    }
    serialized: list[dict[str, Any]] = []
    for finding in findings:
        sev = str(finding.severity)
        if sev in counts:
            counts[sev] += 1
        item: dict[str, Any] = {
            "fingerprint": finding_fingerprint(finding),
            "rule": finding.rule_name,
            "category": str(finding.category),
            "severity": sev,
            "file": finding.file,
            "line": finding.line,
            "resource": finding.resource,
            "message": finding.message,
            "suggestion": finding.suggestion,
            "waived": finding.waived,
            "advisory": finding.advisory,
        }
        if finding.fix is not None:
            item["fix"] = {
                "start_line": finding.fix.start_line,
                "end_line": finding.fix.end_line,
                "lines": list(finding.fix.lines),
                "note": finding.fix.note,
            }
        serialized.append(item)

    document: dict[str, Any] = {
        "schema_version": 1,
        "blocked": blocked,
        "block_threshold": str(block_threshold),
        "summary": {
            "total": len(findings),
            "suppressed": suppressed_count,
            "by_severity": counts,
        },
        "notes": list(notes),
        "findings": serialized,
    }
    if unchecked is not None and unchecked.resources_by_type:
        document["unchecked_resources"] = dict(sorted(unchecked.resources_by_type.items()))

    return json.dumps(document, indent=2, sort_keys=False) + "\n"
