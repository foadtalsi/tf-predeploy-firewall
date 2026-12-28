"""An argument set, or left out, against what the provider's documentation says of it.

"Required when `type` is `CUSTOM`" and "Only valid for `gp3`" are read in the documentation by
`tools/update_documented_needs.py`. `terraform validate` accepts these mistakes. Some are refused
by the plan, and the others by the cloud.
"""

from __future__ import annotations

from collections.abc import Iterator

from ..parser import Resource
from ..schema.signatures import DocumentedNeed, documented_needs
from .apply_checks import Holder, Problem, first_line, has, is_surely_given, line_of, surely_has
from .missing_protection import value


def documented_needs_missed(resource: Resource) -> Iterator[Problem]:
    apart: set[str] = set()
    for need in documented_needs(resource.type):
        # The documentation often says it on both arguments.
        if need.kind == "apart" and need.argument in apart:
            continue
        for problem in missed(resource, need):
            apart.update(need.others)
            yield problem


def missed(resource: Resource, need: DocumentedNeed) -> Iterator[Problem]:
    for holders in _holders((resource,), need.blocks):
        problem = _CHECKS[need.kind](holders, need)
        if problem is not None:
            yield problem


def _holders(around: tuple[Holder, ...], blocks: list[str]) -> Iterator[tuple[Holder, ...]]:
    """The blocks at the end of a path, each after the ones it is in."""
    if not blocks:
        yield around
        return
    for block in around[-1].blocks:
        if block.type == blocks[0]:
            yield from _holders((*around, block), blocks[1:])


# --- what is written ------------------------------------------------------


def _is_used(holder: Holder, name: str) -> bool:
    """Whether it is surely set to something: `false` and `0` ask for nothing."""
    attribute = holder.attributes.get(name)
    if attribute is None:
        return surely_has(holder, name)
    return is_surely_given(attribute) and value(holder, name) not in ("", "0", "false", "null")


def _line(holder: Holder, name: str) -> int:
    if name in holder.attributes:
        return line_of(holder, name)
    for block in holder.blocks:
        if block.type == name:
            return first_line(block)
    return first_line(holder)


def _known_value(holders: tuple[Holder, ...], need: DocumentedNeed) -> str | None:
    """The value given in the closest block, else the default one, or None when it is not known."""
    name = need.others[0]
    for holder in reversed(holders):
        if name in holder.attributes:
            written = value(holder, name)
            is_a_list = bool(holder.attributes[name].elements)
            return None if is_a_list or written in ("", "null") else written
    return need.default or None


def _by_default(holders: tuple[Holder, ...], name: str) -> str:
    return "" if any(name in holder.attributes for holder in holders) else " by default"


def _is_one_of(written: str, values: list[str]) -> bool:
    return written.lower() in {value.lower() for value in values}


# --- the kinds of conditions ----------------------------------------------


def _needed(holders: tuple[Holder, ...], need: DocumentedNeed) -> Problem | None:
    holder, other = holders[-1], need.others[0]
    if has(holder, need.argument):
        return None
    if not need.values:
        if any(_is_used(around, other) for around in holders):
            return first_line(holder), f"{other} needs {need.argument} beside it"
        return None
    written = _known_value(holders, need)
    if written is None or not _is_one_of(written, need.values):
        return None
    return _line(
        holder, other
    ), f'{other} = "{written}"{_by_default(holders, other)} needs {need.argument}'


def _only(holders: tuple[Holder, ...], need: DocumentedNeed) -> Problem | None:
    holder, other = holders[-1], need.others[0]
    if not _is_used(holder, need.argument):
        return None
    line = _line(holder, need.argument)
    if not need.values:
        if any(has(around, other) for around in holders):
            return None
        return line, f"{need.argument} is only for a resource with {other}"
    written = _known_value(holders, need)
    if written is None or _is_one_of(written, need.values):
        return None
    accepted = " or ".join(f'"{value}"' for value in need.values)
    return line, (
        f'{need.argument} is only for {other} = {accepted}, and it is "{written}"'
        + _by_default(holders, other)
    )


def _refused(holders: tuple[Holder, ...], need: DocumentedNeed) -> Problem | None:
    holder, other = holders[-1], need.others[0]
    if not _is_used(holder, need.argument):
        return None
    line = _line(holder, need.argument)
    if not need.values:
        if any(_is_used(around, other) for around in holders):
            return line, f"{need.argument} does not go with {other}"
        return None
    written = _known_value(holders, need)
    if written is None or not _is_one_of(written, need.values):
        return None
    return line, (
        f'{need.argument} does not go with {other} = "{written}"{_by_default(holders, other)}'
    )


def _apart(holders: tuple[Holder, ...], need: DocumentedNeed) -> Problem | None:
    holder = holders[-1]
    if not _is_used(holder, need.argument):
        return None
    for other in need.others:
        if _is_used(holder, other):
            return _line(holder, need.argument), f"{need.argument} does not go with {other}"
    return None


_CHECKS = {
    "needed": _needed,
    "only": _only,
    "refused": _refused,
    "apart": _apart,
}
