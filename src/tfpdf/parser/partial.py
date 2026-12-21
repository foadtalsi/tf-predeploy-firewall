"""Read what is certain in an expression that cannot be evaluated as a whole.

`["0.0.0.0/0", aws_vpc.main.cidr_block]` has no known value before plan, yet it admits the whole
internet whatever the VPC's range turns out to be. A script holding one interpolation still holds
the access key written next to it. These functions return the parts whose value is certain, so a
rule can judge them without guessing at the rest.
"""

from __future__ import annotations

from ..hcl import EvalContext, Expression, to_string
from ..hcl.ast import (
    ConditionalExpr,
    FunctionCallExpr,
    LiteralValueExpr,
    ParenthesesExpr,
    ScopeTraversalExpr,
    TemplateExpr,
    TemplateWrapExpr,
    TupleConsExpr,
)

#: Functions whose result holds every element of their list arguments.
_KEEPS_EVERY_ELEMENT = frozenset(
    {"compact", "concat", "distinct", "flatten", "reverse", "setunion", "sort", "tolist", "toset"}
)

#: Functions whose text arguments end up in the result, possibly encoded.
_CARRIES_ITS_TEXT = frozenset(
    {"base64encode", "base64gzip", "format", "join", "sensitive", "nonsensitive", "trimspace"}
    | {"chomp", "indent", "replace", "tostring", "textencodebase64", "try", "coalesce"}
)

#: Deeper than this and a chain of locals is circular or deeper than any real one.
_MAX_DEPTH = 12


def certain_elements(expression: Expression, context: EvalContext | None) -> tuple[str, ...]:
    """The text of every element a list is sure to hold, whatever its unknown parts become."""
    return tuple(dict.fromkeys(_certain_elements(expression, context, 0)))


def _certain_elements(expression: Expression, context: EvalContext | None, depth: int) -> list[str]:
    if depth > _MAX_DEPTH:
        return []
    value, diagnostics = expression.value(context)
    if not diagnostics.has_errors() and isinstance(value.raw, tuple):
        return [text for text, ok in map(to_string, value.raw) if ok]

    if isinstance(expression, (ParenthesesExpr, TemplateWrapExpr)):
        return _certain_elements(expression.wrapped, context, depth + 1)
    if isinstance(expression, TupleConsExpr):
        found: list[str] = []
        for item in expression.exprs:
            item_value, item_diagnostics = item.value(context)
            text, is_primitive = to_string(item_value)
            if not item_diagnostics.has_errors() and is_primitive:
                found.append(text)
            else:
                # A list inside the list, as `flatten` takes them.
                found.extend(_certain_elements(item, context, depth + 1))
        return found
    if isinstance(expression, FunctionCallExpr) and expression.name in _KEEPS_EVERY_ELEMENT:
        return [
            element
            for argument in expression.args
            for element in _certain_elements(argument, context, depth + 1)
        ]
    if isinstance(expression, ScopeTraversalExpr):
        traversal = expression.traversal
        if traversal.root_name == "local" and len(traversal) == 2:
            local_expressions = getattr(context, "local_expressions", {})
            local_expression = local_expressions.get(getattr(traversal[1], "name", ""))
            if local_expression is not None:
                return _certain_elements(local_expression, context, depth + 1)
    return []


def literal_fragments(expression: Expression) -> tuple[str, ...]:
    """The pieces of text written in an expression that builds a string: the literal parts of a
    template, and those given to a function that carries them into its result."""
    fragments: list[str] = []

    def visit(node: Expression, depth: int) -> None:
        if depth > _MAX_DEPTH:
            return
        if isinstance(node, LiteralValueExpr):
            if isinstance(node.value_.raw, str):
                fragments.append(node.value_.raw)
        elif isinstance(node, TemplateExpr):
            # Consecutive literal parts are one text: the lexer splits a heredoc by line.
            run: list[str] = []
            for part in node.parts:
                if isinstance(part, LiteralValueExpr) and isinstance(part.value_.raw, str):
                    run.append(part.value_.raw)
                    continue
                if run:
                    fragments.append("".join(run))
                    run = []
                visit(part, depth + 1)
            if run:
                fragments.append("".join(run))
        elif isinstance(node, (ParenthesesExpr, TemplateWrapExpr)):
            visit(node.wrapped, depth + 1)
        elif isinstance(node, ConditionalExpr):
            visit(node.true_result, depth + 1)
            visit(node.false_result, depth + 1)
        elif isinstance(node, FunctionCallExpr) and node.name in _CARRIES_ITS_TEXT:
            for argument in node.args:
                visit(argument, depth + 1)
        elif isinstance(node, TupleConsExpr):
            for item in node.exprs:
                visit(item, depth + 1)

    visit(expression, 0)
    return tuple(fragments)
