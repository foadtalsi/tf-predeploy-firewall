"""Findings and their output formats."""

from .codequality import SEVERITY_TO_CODE_QUALITY, render_code_quality
from .coverage import TRIAL_URL, UncheckedResources
from .finding import Category, Finding, Fix, Severity
from .json_report import finding_fingerprint, render_json
from .markdown import (
    MARKER,
    SEVERITY_EMOJI,
    highest_severity,
    render_comment,
    render_markdown,
    resource_cell,
)
from .review import (
    FIX_MARKER_PREFIX,
    fix_marker,
    gitlab_suggestion_body,
    has_fix_marker,
    review_comment_body,
)
from .ruledocs import (
    CUSTOM_CATEGORY_PREFIX,
    DOCS_BASE_URL,
    RuleHelp,
    category_display,
    category_title,
    lookup_rule_help,
    render_rule_docs,
    rule_help_uri,
)
from .sarif import (
    SARIF_RULES,
    SEVERITY_TO_SARIF_LEVEL,
    SarifRule,
    described_rules,
    render_sarif,
    set_tool_version,
)
from .terminal import render_terminal, wants_color

__all__ = [
    "CUSTOM_CATEGORY_PREFIX",
    "DOCS_BASE_URL",
    "FIX_MARKER_PREFIX",
    "MARKER",
    "SARIF_RULES",
    "SEVERITY_EMOJI",
    "SEVERITY_TO_CODE_QUALITY",
    "SEVERITY_TO_SARIF_LEVEL",
    "TRIAL_URL",
    "Category",
    "Finding",
    "Fix",
    "RuleHelp",
    "SarifRule",
    "Severity",
    "UncheckedResources",
    "category_display",
    "category_title",
    "described_rules",
    "finding_fingerprint",
    "fix_marker",
    "gitlab_suggestion_body",
    "has_fix_marker",
    "highest_severity",
    "lookup_rule_help",
    "render_code_quality",
    "render_comment",
    "render_json",
    "render_markdown",
    "render_rule_docs",
    "render_sarif",
    "render_terminal",
    "resource_cell",
    "review_comment_body",
    "rule_help_uri",
    "set_tool_version",
    "wants_color",
]
