"""Inline, category, and path-based finding suppression."""

from __future__ import annotations

import posixpath
import re
from collections.abc import Collection, Iterable, Sequence
from dataclasses import dataclass, field
from functools import lru_cache

from .hcl.lexer import Lexer
from .report.finding import Category, Finding

DIRECTIVE_PREFIX = "tf-firewall-ignore:"

# Pseudo-category that suppresses all findings on a line.
_ALL = "all"

# Safety-net findings that a contributor must never be able to hide with an inline
# `# tf-firewall-ignore: all` comment in a pull request (e.g. deliberately broken HCL).
_INLINE_PROTECTED_CATEGORIES = frozenset({str(Category.INCOMPLETE_ANALYSIS)})


def parse_comments(source: bytes) -> dict[int, set[str]]:
    """Map one-based source lines to categories suppressed by inline directives.

    Directives are read from the comments the HCL lexer finds, never from raw lines: a `#`
    inside a string or a heredoc is not a comment, and reading it as one let a value such as
    `password = "hunter2#tf-firewall-ignore: all,"` suppress its own finding.
    """
    out: dict[int, set[str]] = {}
    if DIRECTIVE_PREFIX.encode() not in source:
        return out
    lexer = Lexer(source)
    lexer.tokens()
    for comment in lexer.comments:
        text = comment.text
        if text.startswith("#"):
            body = text[1:]
        elif text.startswith("//"):
            body = text[2:]
        else:
            continue  # block comments carry no directive
        body = body.strip()
        if not body.startswith(DIRECTIVE_PREFIX):
            continue
        cats = _parse_category_list(body[len(DIRECTIVE_PREFIX) :])
        line_num = comment.range.start.line
        # Suppress this line and the next so directives can sit above an attribute.
        for n in (line_num, line_num + 1):
            out.setdefault(n, set()).update(cats)
    return out


def _parse_category_list(s: str) -> list[str]:
    # Support optional human justification after `--`, e.g.
    # `# tf-firewall-ignore: public_exposure -- internal ALB behind VPN`.
    head, _, _reason = s.partition("--")
    return [part.strip() for part in head.split(",") if part.strip()]


def apply_with_count(
    findings: Iterable[Finding],
    inline_by_file: dict[str, dict[int, set[str]]],
    global_ignore: Sequence[Category | str],
    locked_categories: Collection[str] = (),
) -> tuple[list[Finding], int]:
    """Remove findings covered by inline directives or global category exclusions and return
    (retained, suppressed_count). Nothing removes a finding of a locked category."""
    global_set = {str(c) for c in global_ignore}

    out: list[Finding] = []
    suppressed = 0
    for finding in findings:
        if str(finding.category) in locked_categories:
            out.append(finding)
            continue
        if str(finding.category) in global_set:
            suppressed += 1
            continue
        line_map = inline_by_file.get(finding.file, {}).get(finding.line)
        if line_map is not None:
            cat = str(finding.category)
            # `_ALL` (`# tf-firewall-ignore: all`) never suppresses safety-net categories such as
            # `incomplete_analysis`; suppressing them requires naming the category explicitly.
            if cat in line_map or (_ALL in line_map and cat not in _INLINE_PROTECTED_CATEGORIES):
                suppressed += 1
                continue
        out.append(finding)
    return out, suppressed


def apply(
    findings: Iterable[Finding],
    inline_by_file: dict[str, dict[int, set[str]]],
    global_ignore: Sequence[Category | str],
) -> list[Finding]:
    """Remove findings covered by inline directives or global category exclusions."""
    retained, _ = apply_with_count(findings, inline_by_file, global_ignore)
    return retained


@dataclass(slots=True)
class PathRule:
    """A path exclusion supporting ** across zero or more segments, plus * and ? within a segment."""

    pattern: str
    # Accept built-in categories and custom:<id> strings from configuration.
    categories: list[Category | str] = field(default_factory=list)

    def suppresses(self, category: Category | str) -> bool:
        """Return whether this rule covers the category."""
        if not self.categories:
            return True
        return any(str(c) == str(category) for c in self.categories)


@lru_cache(maxsize=256)
def glob_to_regexp(pattern: str) -> re.Pattern[str]:
    """Compile and cache an anchored path expression with ** support for repeated finding checks."""
    parts = ["^"]
    i = 0
    while i < len(pattern):
        if pattern.startswith("**", i):
            parts.append(".*")
            i += 2
        elif pattern[i] == "*":
            parts.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            parts.append("[^/]")
            i += 1
        else:
            parts.append(re.escape(pattern[i]))
            i += 1
    parts.append("$")
    return re.compile("".join(parts))


def apply_path_rules(
    findings: Sequence[Finding],
    rules: Sequence[PathRule],
    locked_categories: Collection[str] = (),
) -> list[Finding]:
    """Remove findings matching a path rule and one of its covered categories, except those of a
    locked category."""
    if not rules:
        return list(findings)

    out: list[Finding] = []
    for finding in findings:
        # Git and configuration use forward slashes on every platform; use posixpath for
        # matching.
        clean = posixpath.normpath(finding.file)
        if str(finding.category) not in locked_categories and any(
            r.suppresses(finding.category) and glob_to_regexp(r.pattern).search(clean)
            for r in rules
        ):
            continue
        out.append(finding)
    return out
