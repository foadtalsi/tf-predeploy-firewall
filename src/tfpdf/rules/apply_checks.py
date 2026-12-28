"""What the checks of `refused_at_apply` share: a check yields the line and the reason."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator

from ..parser import Attribute, NestedBlock, Resource
from .missing_protection import value, values

#: The line to report, and why the settings are refused.
Problem = tuple[int, str]
Holder = Resource | NestedBlock


def line_of(holder: Holder, argument: str) -> int:
    return holder.attributes[argument].range.start.line


def first_line(holder: Holder) -> int:
    return (holder.def_range if isinstance(holder, Resource) else holder.range).start.line


def has(holder: Holder, *names: str) -> bool:
    """Whether it sets one of these arguments or blocks, written out or `dynamic`."""
    return any(name in holder.attributes for name in names) or any(
        block.type in names or set(names) & set(block.labels) for block in holder.blocks
    )


def surely_has(holder: Holder, name: str) -> bool:
    """Whether the block is there: a `dynamic` one may give nothing."""
    return any(block.type == name and not block.may_be_absent for block in holder.blocks)


def number(holder: Holder, argument: str) -> int | None:
    written = value(holder, argument) or ""
    return int(written) if re.fullmatch(r"-?\d+", written) else None


def is_given(holder: Holder, argument: str) -> bool:
    """Whether the argument has a known value that is not null, empty or zero."""
    return value(holder, argument) not in (None, "", "0", "null")


def is_surely_given(attribute: Attribute) -> bool:
    """Whether an argument holds something: a variable may be null or empty."""
    is_a_resource = any(
        root.startswith(("aws_", "azurerm_", "google_")) for root in attribute.reference_roots
    )
    return is_a_resource or any(values(attribute))


def known_list(holder: Holder, argument: str) -> list[str] | None:
    """The elements of a list, or None when one of them is not known."""
    attribute = holder.attributes.get(argument)
    if attribute is None or not attribute.is_literal:
        return None
    return [element for element in values(attribute) if element]


Check = Callable[[Resource], Iterator[Problem]]
