"""Read an expression with the locals it names written out.

Several rules judge a policy by its text, because a policy that names a resource's ARN cannot be
evaluated before the plan. `policy = jsonencode(local.document)` has no text to judge until
`local.document` is replaced by what the `locals` block assigns to it.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import replace
from functools import lru_cache

from .. import hcl
from ..hcl import HCLParseError
from ..parser import Attribute, parse_file_with_context
from .base import FileInput

_LOCAL_REFERENCE_RE = re.compile(r"(?<![\w.-])local\.([A-Za-z_][A-Za-z0-9_-]*)")

#: Locals naming other locals are followed this deep.
_MAX_DEPTH = 8
#: Locals that repeat each other can grow without end; no real policy comes near this.
_MAX_TEXT_LENGTH = 256 * 1024


def written_locals(sources: Mapping[str, bytes]) -> dict[str, str]:
    """Each local's value as written in a module's files, by name."""
    texts: dict[str, str] = {}
    for path, source in sources.items():
        try:
            file, diagnostics = hcl.parse_config(source, path)
        except RecursionError:
            continue
        if diagnostics.has_errors():
            continue
        for block in file.body.blocks_of_type("locals"):
            for name, attribute in block.body.attributes.items():
                text = attribute.expr.range.slice(source).decode("utf-8", errors="replace")
                # The end marker of a heredoc has to stay alone on its line.
                texts[name] = f"{text}\n" if text.startswith("<<") else without_comments(text)
    return texts


def with_locals_written_out(text: str, locals_by_name: Mapping[str, str]) -> str:
    """`text` with each `local.name` replaced by that local's own text."""
    if not locals_by_name or "local." not in text:
        return text
    written_out = text if "<<" in text else without_comments(text)
    for _ in range(_MAX_DEPTH):
        following = _LOCAL_REFERENCE_RE.sub(
            lambda match: locals_by_name.get(match.group(1), match.group(0)), written_out
        )
        if following == written_out or len(following) > _MAX_TEXT_LENGTH:
            break
        written_out = following
    return written_out


def attribute_with_locals_written_out(
    file_input: FileInput, attribute: Attribute
) -> Attribute | None:
    """The attribute as if its locals were written in place, or None when it names none.

    Every line of the result is the line of the original attribute: a reader has to start there,
    not at a line of text that no file holds.
    """
    text = attribute.range.slice(file_input.head_source).decode("utf-8", errors="replace")
    written_out = with_locals_written_out(text, written_locals(module_sources(file_input)))
    if written_out == text:
        return None
    source = f'resource "written_out" "policy" {{\n{written_out}\n}}\n'.encode()
    try:
        resources = parse_file_with_context(file_input.path, source, file_input.scope)
    except (HCLParseError, RecursionError):
        return None
    parsed = resources[0].attributes.get(attribute.name) if resources else None
    return replace(parsed, range=attribute.range) if parsed is not None else None


def module_sources(file_input: FileInput) -> dict[str, bytes]:
    """The files of the module being scanned, or the scanned file alone."""
    return file_input.module_sources or {file_input.path: file_input.head_source}


@lru_cache(maxsize=4096)
def without_comments(body: str) -> str:
    """Replace HCL comments (`#`, `//`, `/* ... */`) outside quoted strings with spaces,
    preserving newlines so line-offset calculations remain exact."""
    out: list[str] = []
    i = 0
    n = len(body)
    in_string = False
    while i < n:
        ch = body[i]
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(body[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
        elif ch == "#" or (ch == "/" and i + 1 < n and body[i + 1] == "/"):
            while i < n and body[i] != "\n":
                out.append(" ")
                i += 1
        elif ch == "/" and i + 1 < n and body[i + 1] == "*":
            out.append("  ")
            i += 2
            while i < n and not (body[i] == "*" and i + 1 < n and body[i + 1] == "/"):
                out.append("\n" if body[i] == "\n" else " ")
                i += 1
            if i + 1 < n:
                out.append("  ")
                i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)
