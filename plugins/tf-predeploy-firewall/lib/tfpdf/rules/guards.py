"""Find the conditions under which a piece of an expression is evaluated.

`aws_iam_role.this[0]` fails when the role has `count = 0`, unless the read only happens when the
role exists: in the right branch of a conditional, or in a `dynamic` block generated under the
same condition.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Iterator

from .. import hcl
from ..hcl.ast import (
    Body,
    ConditionalExpr,
    Expression,
    ForExpr,
    IndexExpr,
    LiteralValueExpr,
    ObjectConsExpr,
    ObjectConsItem,
    ParenthesesExpr,
    ScopeTraversalExpr,
    TupleConsExpr,
)
from ..hcl.traversal import TraverseAttr


def conditions_of_reads(source: bytes, path: str, address: str, line: int) -> list[list[str]]:
    """For each `address[0]` written on a line, the conditions that hold when it is evaluated."""
    try:
        file, diagnostics = hcl.parse_config(source, path)
        if diagnostics.has_errors():
            return []
        return list(_reads_in_body(file.body, source, address, line, []))
    except RecursionError:
        return []


def _reads_in_body(
    body: Body, source: bytes, address: str, line: int, conditions: list[str]
) -> Iterator[list[str]]:
    for attribute in body.attributes.values():
        if attribute.src_range.start.line <= line <= attribute.src_range.end.line:
            yield from _reads(attribute.expr, source, address, line, conditions)
    for block in body.blocks:
        if not block.open_brace_range.start.line <= line <= block.close_brace_range.end.line:
            continue
        inside = conditions
        if block.type == "dynamic" and "for_each" in block.body.attributes:
            repetition = block.body.attributes["for_each"].expr
            inside = conditions + _conditions_of_a_nonempty(repetition, source)
        yield from _reads_in_body(block.body, source, address, line, inside)


def _reads(
    expression: Expression, source: bytes, address: str, line: int, conditions: list[str]
) -> Iterator[list[str]]:
    if _is_first_instance(expression, address) and expression.range.start.line == line:
        yield conditions
        return
    if isinstance(expression, ConditionalExpr):
        condition = expression.condition
        yield from _reads(condition, source, address, line, conditions)
        yield from _reads(
            expression.true_result,
            source,
            address,
            line,
            conditions + _when_true(condition, source),
        )
        yield from _reads(
            expression.false_result,
            source,
            address,
            line,
            conditions + _when_false(condition, source),
        )
        return
    for child in _children(expression):
        yield from _reads(child, source, address, line, conditions)


def _children(expression: Expression | ObjectConsItem) -> Iterator[Expression]:
    for field in dataclasses.fields(expression):  # type: ignore[arg-type]
        value = getattr(expression, field.name)
        for element in value if isinstance(value, list) else [value]:
            if isinstance(element, Expression):
                yield element
            elif isinstance(element, ObjectConsItem):
                yield from _children(element)


def _is_first_instance(expression: Expression, address: str) -> bool:
    """Whether an expression is `address[0]`."""
    if not isinstance(expression, IndexExpr):
        return False
    collection, key = expression.collection, expression.key
    if not isinstance(collection, ScopeTraversalExpr) or not isinstance(key, LiteralValueExpr):
        return False
    name = collection.traversal[1] if len(collection.traversal) == 2 else None
    return (
        isinstance(name, TraverseAttr)
        and f"{collection.traversal.root_name}.{name.name}" == address
        and key.value_.type is hcl.NUMBER
        and key.value_.as_number_string() == "0"
    )


def _conditions_of_a_nonempty(repetition: Expression, source: bytes) -> list[str]:
    """What holds inside a block repeated over an expression: it has at least one element."""
    repetition = _unwrapped(repetition)
    if isinstance(repetition, ConditionalExpr):
        if _is_empty(repetition.false_result):
            return _when_true(repetition.condition, source)
        if _is_empty(repetition.true_result):
            return _when_false(repetition.condition, source)
    if isinstance(repetition, ForExpr) and repetition.condition is not None:
        return _when_true(repetition.condition, source)
    return []


def _is_empty(expression: Expression) -> bool:
    expression = _unwrapped(expression)
    return (isinstance(expression, TupleConsExpr) and not expression.exprs) or (
        isinstance(expression, ObjectConsExpr) and not expression.items
    )


def _when_true(condition: Expression, source: bytes) -> list[str]:
    text = _text(condition, source)
    # `a || b` holds without telling which of the two does.
    return [] if "||" in text else [text]


def _when_false(condition: Expression, source: bytes) -> list[str]:
    text = _text(condition, source)
    if "&&" in text or "||" in text:
        return []
    if text.startswith("!") and not text.startswith("!("):
        return [text[1:].strip()]
    for operator, opposite in ((" == ", " != "), (" != ", " == ")):
        if operator in text:
            return [text.replace(operator, opposite, 1)]
    return [f"!{text}"]


def _unwrapped(expression: Expression) -> Expression:
    while isinstance(expression, ParenthesesExpr):
        expression = expression.wrapped
    return expression


def _text(expression: Expression, source: bytes) -> str:
    written = _unwrapped(expression).range.slice(source).decode("utf-8", errors="replace")
    return " ".join(written.split())
