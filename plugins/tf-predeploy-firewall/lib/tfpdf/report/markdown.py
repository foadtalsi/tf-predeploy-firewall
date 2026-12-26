"""Render the pull request summary in Markdown."""

from __future__ import annotations

from . import sanitize
from .coverage import UncheckedResources, render_unchecked_markdown
from .finding import Category, Finding, Severity
from .priority import (
    FIX_FIRST,
    by_file_then_line,
    by_severity_then_file,
    count_by_severity,
    to_fix_first,
)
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


MAX_RECOMMENDED_SETTINGS = 50

#: GitHub refuses a comment over 65,536 characters. The forge clients add a few of their own.
MAX_COMMENT_LENGTH = 65_000


def render_comment(
    findings: list[Finding],
    threshold: Severity | str,
    blocked: bool,
    unchecked: UncheckedResources | None = None,
) -> str:
    """The summary, with its lists shortened as far as needed for the forge to accept it. The
    findings to fix first are always there."""
    comment = render_markdown(findings, threshold, blocked, unchecked)
    for max_rows in (200, 100, 50, 20, 5, 0):
        if len(comment) <= MAX_COMMENT_LENGTH:
            break
        comment = render_markdown(findings, threshold, blocked, unchecked, max_rows)
    return comment


def render_markdown(
    findings: list[Finding],
    threshold: Severity | str,
    blocked: bool,
    unchecked: UncheckedResources | None = None,
    max_rows: int | None = None,
) -> str:
    """Build the complete pull request summary for a set of findings.

    `unchecked` adds an informational section naming the resources no schema pack could check.
    `max_rows` shortens every list but the findings to fix first.
    """
    sections: list[str] = [MARKER + "\n", "## TF Pre-Deploy Firewall\n\n"]

    active = [finding for finding in findings if not finding.waived]
    waived = [finding for finding in findings if finding.waived]

    if not active and not waived:
        sections.append("No risk patterns detected in the changed Terraform files. ✅\n")
        sections.append(render_unchecked_markdown(unchecked))
        return "".join(sections)

    # Break file/line ties by category and message for deterministic output.
    active.sort(key=by_file_then_line)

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
    if len(problems) > FIX_FIRST:
        first = to_fix_first(problems, threshold)
        others = [finding for finding in problems if not any(finding is chosen for chosen in first)]
        others.sort(key=by_severity_then_file)
        sections.append(f"### The {FIX_FIRST} to fix first\n\n")
        _render_problems(sections, first)
        sections.append(
            f"\n<details><summary>{len(others)} more finding(s) — {count_by_severity(others)}"
            "</summary>\n\n"
        )
        _render_problems(sections, others[:max_rows])
        _render_left_out(sections, len(others), max_rows)
        sections.append("\n</details>\n")
        problems = [*first, *others]
    elif problems:
        _render_problems(sections, problems)

    _render_suggestions(sections, problems, max_rows)
    _render_recommended_settings(sections, recommended, max_rows)
    _render_waivers(sections, waived, max_rows)
    sections.append(render_unchecked_markdown(unchecked, max_rows))

    return "".join(sections)


def _render_problems(sections: list[str], problems: list[Finding]) -> None:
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


def _render_left_out(sections: list[str], total: int, max_rows: int | None) -> None:
    """Say how many entries of a list were left out."""
    if max_rows is not None and total > max_rows:
        sections.append(f"\n{total - max_rows} more in the JSON report (`--format json`).\n")


def _is_recommended_setting(finding: Finding) -> bool:
    return finding.category == Category.RECOMMENDED_SETTING


def _render_recommended_settings(
    sections: list[str], recommended: list[Finding], max_rows: int | None
) -> None:
    """Fold away the settings worth adding, so that they never hide a problem."""
    if not recommended:
        return
    sections.append(
        f"\n<details><summary>{len(recommended)} recommended setting(s) not enabled — advice, "
        "never blocks</summary>\n\n"
    )
    sections.append("| File | Line | Resource | Detail |\n|---|---|---|---|\n")
    shown = (
        min(max_rows, MAX_RECOMMENDED_SETTINGS)
        if max_rows is not None
        else MAX_RECOMMENDED_SETTINGS
    )
    for finding in recommended[:shown]:
        sections.append(
            f"| {sanitize.markdown_code(finding.file)} | {finding.line} | "
            f"{resource_cell(finding)} | {sanitize.markdown_cell(finding.message)} |\n"
        )
    hidden = len(recommended) - shown
    if hidden > 0:
        sections.append(f"\n{hidden} more in the JSON and SARIF reports.\n")
    sections.append(
        "\nTurn them off with `ignore_rules: [recommended_setting]` in `.github/tf-firewall.yml`.\n"
        "\n</details>\n"
    )


def _render_waivers(sections: list[str], waived: list[Finding], max_rows: int | None) -> None:
    """List findings accepted by administrators through hosted waivers."""
    if not waived:
        return
    waived = sorted(waived, key=by_file_then_line)

    sections.append(
        f"\n<details><summary>{len(waived)} accepted finding(s) — excluded from "
        "the block decision</summary>\n\n"
    )
    sections.append(
        "| Severity | File | Line | Category | Resource | Detail | Accepted because |\n"
    )
    sections.append("|---|---|---|---|---|---|---|\n")
    for finding in waived[:max_rows]:
        sections.append(
            f"| {SEVERITY_EMOJI.get(finding.severity, '')} {finding.severity} | "
            f"{sanitize.markdown_code(finding.file)} | "
            f"{finding.line} | {category_display(finding.category)} | {resource_cell(finding)} | "
            f"{sanitize.markdown_cell(finding.message)} | "
            f"{sanitize.markdown_cell(finding.waiver_note)} |\n"
        )
    _render_left_out(sections, len(waived), max_rows)
    sections.append("\n</details>\n")


def resource_cell(f: Finding) -> str:
    """Render a resource address, linking its type to provider documentation when available."""
    if not f.doc_url:
        return sanitize.markdown_code(f.resource)
    return f"[{sanitize.markdown_code(f.resource)}]({f.doc_url})"


def _render_suggestions(
    sections: list[str], sorted_findings: list[Finding], max_rows: int | None
) -> None:
    """Add a collapsible Suggested fixes block for each finding with a suggestion."""
    with_a_suggestion = [finding for finding in sorted_findings if finding.suggestion]
    if not with_a_suggestion or max_rows == 0:
        return

    sections.append("\n### Suggested fixes\n\n")
    for finding in with_a_suggestion[:max_rows]:
        fence = sanitize.fence_for(finding.suggestion)
        sections.append(
            f"<details><summary><code>{sanitize.html_text(finding.resource)}</code> "
            f"({sanitize.html_text(finding.file)}:{finding.line})</summary>"
            f"\n\n{fence}hcl\n{finding.suggestion}\n{fence}\n\n</details>\n\n"
        )
    _render_left_out(sections, len(with_a_suggestion), max_rows)


def highest_severity(findings: list[Finding]) -> Severity:
    highest = Severity.LOW
    for finding in findings:
        if finding.severity.at_least(highest):
            highest = finding.severity
    return highest
