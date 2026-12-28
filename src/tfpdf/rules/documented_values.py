"""A value written almost like one the provider's documentation lists: `postgres_14`.

The lists of the documentation are often older than the cloud, so a value that is not in them is
not a mistake by itself. One that differs from a listed value by its case, its separators or its
ending is.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from ..parser import Resource
from ..schema import KnowledgeBase
from ..schema.signatures import documented_values
from .apply_checks import Holder, Problem, line_of
from .missing_protection import values


def _letters(value: str) -> str:
    """`Greater-Than` as `greaterthan`, and `ENABLED` as `enable`."""
    return re.sub(r"[^a-z0-9]", "", value.lower()).removesuffix("d").removesuffix("s")


def misspelled_values(
    resource: Resource, knowledge_base: KnowledgeBase | None
) -> Iterator[Problem]:
    listed = documented_values(resource.type)
    if not listed:
        return
    arguments = knowledge_base.arguments(resource.type) if knowledge_base else None
    # `value_not_accepted` reports what the provider itself refuses.
    known = {name for level in (arguments or {}).values() for name in level.values}
    yield from _misspelled(
        resource, {name: accepted for name, accepted in listed.items() if name not in known}
    )


def _misspelled(holder: Holder, listed: dict[str, list[str]]) -> Iterator[Problem]:
    for name in listed.keys() & holder.attributes.keys():
        for written in values(holder.attributes[name]):
            if written in listed[name]:
                continue
            for accepted in listed[name]:
                if _letters(written) == _letters(accepted):
                    yield line_of(holder, name), f'{name} = "{written}": write "{accepted}"'
                    break
    for block in holder.blocks:
        yield from _misspelled(block, listed)
