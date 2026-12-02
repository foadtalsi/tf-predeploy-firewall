"""Make text from a pull request safe to place in a report.

File paths, resource addresses and messages come from the change under review: a file name
can hold a `|` or a backtick, a value can hold three backticks or an ANSI escape sequence.
Placed in a report as they are, they split a Markdown table, close a suggestion fence and let
the rest of the text pass for the scanner's own, or rewrite the reviewer's terminal.
"""

from __future__ import annotations

import html
import re

#: C0 and C1 control characters and DEL. Escape sequences start with ESC (\x1b), so removing
#: it disarms them.
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_LINE_BREAK = re.compile(r"[\t\r\n]+")
_BACKTICK_RUN = re.compile(r"`+")


def plain(text: str) -> str:
    """One line of text with no control character: for the terminal and for table cells."""
    return _CONTROL.sub("", _LINE_BREAK.sub(" ", text))


def markdown_cell(text: str) -> str:
    """Text for a Markdown table cell, outside a code span: no line break, no column separator,
    no HTML tag."""
    return html.escape(plain(text), quote=False).replace("|", "\\|")


def markdown_code(text: str) -> str:
    """A code span holding text, for a table cell: delimited by more backticks than the text
    holds, so the text cannot end it."""
    value = plain(text).replace("|", "\\|")
    longest = max((len(run) for run in _BACKTICK_RUN.findall(value)), default=0)
    fence = "`" * (longest + 1)
    padding = " " if value.startswith("`") or value.endswith("`") else ""
    return f"{fence}{padding}{value}{padding}{fence}"


def html_text(text: str) -> str:
    """Text for an HTML element, such as a <summary>."""
    return html.escape(plain(text))


def fence_for(content: str) -> str:
    """A code fence longer than any run of backticks in content, at least three long, so the
    content cannot close the block it sits in."""
    longest = max((len(run) for run in _BACKTICK_RUN.findall(content)), default=0)
    return "`" * max(3, longest + 1)
