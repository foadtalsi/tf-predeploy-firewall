"""Walks over a parsed file: every expression, every argument, every reference."""

from __future__ import annotations

import dataclasses
from collections.abc import Iterator
from typing import Any

from .. import hcl
from ..hcl import Expression
from ..hcl.ast import (
    Block,
    IndexExpr,
    ObjectConsItem,
    RelativeTraversalExpr,
    ScopeTraversalExpr,
)
from ..hcl.traversal import Traversal, TraverseIndex


def expressions_within(expression: Expression) -> Iterator[Expression]:
    """An expression and every expression inside it."""
    pending: list[Any] = [expression]
    while pending:
        node = pending.pop()
        if node is None:
            continue
        if type(node) is list:
            pending.extend(node)
            continue
        if type(node) is not ObjectConsItem:
            yield node
        for name in fields_with_expressions(type(node)):
            pending.append(getattr(node, name))


_FIELDS_BY_CLASS: dict[type, tuple[str, ...]] = {}


def fields_with_expressions(class_: type) -> tuple[str, ...]:
    """The fields of a class of the syntax tree that hold an expression, a list of them or None."""
    if class_ not in _FIELDS_BY_CLASS:
        _FIELDS_BY_CLASS[class_] = tuple(
            field.name
            for field in dataclasses.fields(class_)
            if "Expression" in str(field.type) or "ObjectConsItem" in str(field.type)
        )
    return _FIELDS_BY_CLASS[class_]


def attributes_within(block: Block) -> Iterator[tuple[str, hcl.Attribute]]:
    """The arguments of a block and of the blocks inside it."""
    yield from block.body.attributes.items()
    for nested in block.body.blocks:
        yield from attributes_within(nested)


def with_its_index(node: Expression) -> Traversal | None:
    """The reference a node makes. `aws_eip.a[0].id` is parsed in two pieces, put together here."""
    if isinstance(node, ScopeTraversalExpr):
        return node.traversal
    if (
        isinstance(node, RelativeTraversalExpr)
        and isinstance(node.source, IndexExpr)
        and isinstance(node.source.collection, ScopeTraversalExpr)
    ):
        index = TraverseIndex(hcl.DYNAMIC_VAL, node.source.key.range)
        return Traversal([*node.source.collection.traversal, index, *node.traversal])
    return None
