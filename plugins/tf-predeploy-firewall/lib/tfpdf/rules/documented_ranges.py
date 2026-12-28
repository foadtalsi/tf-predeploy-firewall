"""A number out of the range the provider's documentation gives, which the provider lets through."""

from __future__ import annotations

import re
from collections.abc import Iterator

from ..parser import Resource
from ..schema.signatures import documented_ranges
from .apply_checks import Holder, Problem
from .missing_protection import value


def out_of_range(resource: Resource) -> Iterator[Problem]:
    ranges = documented_ranges(resource.type)
    if not ranges:
        return
    for holder, path, name in _arguments(resource):
        written = value(holder, name) or ""
        if path not in ranges or not _WHOLE_NUMBER.fullmatch(written):
            continue
        lowest, highest = ranges[path]
        if not lowest <= int(written) <= highest:
            yield (
                holder.attributes[name].range.start.line,
                f"{name} = {written}: it goes from {lowest} to {highest}",
            )


def numbers(resource: Resource) -> Iterator[tuple[str, int]]:
    """Every whole number written, by path: `rule.priority`."""
    for holder, path, name in _arguments(resource):
        written = value(holder, name) or ""
        if _WHOLE_NUMBER.fullmatch(written):
            yield path, int(written)


#: 0 and -1 are left out: they often turn the setting off, whatever its range.
_WHOLE_NUMBER = re.compile(r"(?!0$|-1$)-?\d+")


def _arguments(holder: Holder, blocks: str = "") -> Iterator[tuple[Holder, str, str]]:
    for name in holder.attributes:
        yield holder, blocks + name, name
    for block in holder.blocks:
        yield from _arguments(block, f"{blocks}{block.type}.")
