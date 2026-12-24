"""Render the pull request summary in Markdown."""

from __future__ import annotations

from . import sanitize
from .coverage import UncheckedResources, render_unchecked_markdown
from .finding import Category, Finding, Severity
from .ruledocs import category_display

# Stable marker used to find and update the existing summary comment.
MARKER = "<!-- tf-predeploy-firewall:report -->"

SEVERITY_EMOJI = {
    Severity.LOW: "🔵",
    Severity.MEDIUM: "🟡",
    Severity.HIGH: "🟠",
    Severity.CRITICAL: "🔴",
}


# Appended to the detail of a finding whose rule is not enforced yet.
ADVISORY_NOTE = " _(rule not enforced yet: reported, never blocks)_"


#: GitHub refuses a comment over 65,536 characters.
MAX_RECOMMENDED_SETTINGS = 50


def _by_file_then_line(finding: Finding) -> tuple[str, int, str, str]:
    """Sort findings deterministically by file, line, and remaining tie-breakers."""
    return (finding.file, finding.line, str(finding.category), finding.message)


def render_markdown(
    findings: list[Finding],
    threshold: Severity | str,
    blocked: bool,
    unchecked: UncheckedResources | None = None,
) -> str:
    """Build the complete pull request summary for a set of findings.

    `unchecked` adds an informational section naming the resources no schema pack could check.
    """
    sections: list[str] = [MARKER + "\n", "## TF Pre-Deploy Firewall\n\n"]

    active = [finding for finding in findings if not finding.waived]
    waived = [finding for finding in findings if finding.waived]

    if not active and not waived:
        sections.append("No risk patterns detected in the changed Terraform files. ✅\n")
        sections.append(render_unchecked_markdown(unchecked))
        return "".join(sections)

    # Break file/line ties by category and message for deterministic output.
    active.sort(key=_by_file_then_line)

    if not active:
        sections.append(
            f"✅ No blocking findings — {len(waived)} finding(s) previously "
            "accepted (see below).\n\n"
        )
    elif blocked:
        enforced = [finding for finding in active if not finding.advisory]
        sections.append(
            f"🚫 **Merge blocked** — findings at or above `{highest_severity(enforced)}` "
            f"severity (threshold: `{threshold}`).\n\n"
        )
    elif any(finding.advisory and finding.severity.at_least(threshold) for finding in active):
        sections.append(
            f"⚠️ {len(active)} finding(s), none from an enforced rule reaches the `{threshold}` "
            "blocking threshold.\n\n"
        )
    else:
        sections.append(
            f"⚠️ {len(active)} finding(s), none reach the `{threshold}` blocking threshold.\n\n"
        )

    recommended = [finding for finding in active if _is_recommended_setting(finding)]
    problems = [finding for finding in active if not _is_recommended_setting(finding)]
    if problems:
        sections.append("| Severity | File | Line | Category | Resource | Detail |\n")
        sections.append("|---|---|---|---|---|---|\n")
        for finding in problems:
            sections.append(
                f"| {SEVERITY_EMOJI.get(finding.severity, '')} {finding.severity} | "
                f"{sanitize.markdown_code(finding.file)} | "
                f"{finding.line} | {category_display(finding.category)} | {resource_cell(finding)} | "
                f"{sanitize.markdown_cell(finding.message)}"
                f"{ADVISORY_NOTE if finding.advisory else ''} |\n"
            )

    _render_suggestions(sections, problems)
    _render_recommended_settings(sections, recommended)
    _render_waivers(sections, waived)
    sections.append(render_unchecked_markdown(unchecked))

    return "".join(sections)


def _is_recommended_setting(finding: Finding) -> bool:
    return finding.category == Category.RECOMMENDED_SETTING


def _render_recommended_settings(sections: list[str], recommended: list[Finding]) -> None:
    """Fold away the settings worth adding, so that they never hide a problem."""
    if not recommended:
        return
    sections.append(
        f"\n<details><summary>{len(recommended)} recommended setting(s) not enabled — advice, "
        "never blocks</summary>\n\n"
    )
    sections.append("| File | Line | Resource | Detail |\n|---|---|---|---|\n")
    for finding in recommended[:MAX_RECOMMENDED_SETTINGS]:
        sections.append(
            f"| {sanitize.markdown_code(finding.file)} | {finding.line} | "
            f"{resource_cell(finding)} | {sanitize.markdown_cell(finding.message)} |\n"
        )
    hidden = len(recommended) - MAX_RECOMMENDED_SETTINGS
    if hidden > 0:
        sections.append(f"\n{hidden} more in the JSON and SARIF reports.\n")
    sections.append(
        "\nTurn them off with `ignore_rules: [recommended_setting]` in `.github/tf-firewall.yml`.\n"
        "\n</details>\n"
    )


def _render_waivers(sections: list[str], waived: list[Finding]) -> None:
    """List findings accepted by administrators through hosted waivers."""
    if not waived:
        return
    waived = sorted(waived, key=_by_file_then_line)

    sections.append(
        f"\n<details><summary>{len(waived)} accepted finding(s) — excluded from "
        "the block decision</summary>\n\n"
    )
    sections.append(
        "| Severity | File | Line | Category | Resource | Detail | Accepted because |\n"
    )
    sections.append("|---|---|---|---|---|---|---|\n")
    for finding in waived:
        sections.append(
            f"| {SEVERITY_EMOJI.get(finding.severity, '')} {finding.severity} | "
            f"{sanitize.markdown_code(finding.file)} | "
            f"{finding.line} | {category_display(finding.category)} | {resource_cell(finding)} | "
            f"{sanitize.markdown_cell(finding.message)} | "
            f"{sanitize.markdown_cell(finding.waiver_note)} |\n"
        )
    sections.append("\n</details>\n")


def resource_cell(f: Finding) -> str:
    """Render a resource address, linking its type to provider documentation when available."""
    if not f.doc_url:
        return sanitize.markdown_code(f.resource)
    return f"[{sanitize.markdown_code(f.resource)}]({f.doc_url})"


def _render_suggestions(sections: list[str], sorted_findings: list[Finding]) -> None:
    """Add a collapsible Suggested fixes block for each finding with a suggestion."""
    if not any(finding.suggestion for finding in sorted_findings):
        return

    sections.append("\n### Suggested fixes\n\n")
    for finding in sorted_findings:
        if not finding.suggestion:
            continue
        fence = sanitize.fence_for(finding.suggestion)
        sections.append(
            f"<details><summary><code>{sanitize.html_text(finding.resource)}</code> "
            f"({sanitize.html_text(finding.file)}:{finding.line})</summary>"
            f"\n\n{fence}hcl\n{finding.suggestion}\n{fence}\n\n</details>\n\n"
        )


def highest_severity(findings: list[Finding]) -> Severity:
    highest = Severity.LOW
    for finding in findings:
        if finding.severity.at_least(highest):
            highest = finding.severity
    return highest
