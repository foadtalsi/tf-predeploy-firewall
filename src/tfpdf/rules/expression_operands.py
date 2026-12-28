"""Operators, conditions and loops given a value of a kind they do not take.

What Terraform converts, `"5" + 1` or `"true" ? a : b`, is never reported.
"""

from __future__ import annotations

from collections.abc import Iterator

from ..hcl import Expression
from ..hcl.ast import (
    Attribute,
    BinaryOpExpr,
    Block,
    ConditionalExpr,
    ForExpr,
    FunctionCallExpr,
    LiteralValueExpr,
    ObjectConsKeyExpr,
    ScopeTraversalExpr,
    TemplateExpr,
    UnaryOpExpr,
)
from ..hcl.exprutil import expr_as_keyword
from ..hcl.traversal import TraverseAttr
from ..report.finding import Finding
from ..schema import KnowledgeBase
from .base import FileInput
from .expression_validity import address_of, locals_of, refused_finding
from .guards import children_of
from .known_aws import closest_known
from .validity import Declarations, parse_body, whole_module
from .value_kinds import BOOLEAN_TEXTS, KindReader, is_number, written_text

_SHOWN = {
    "string": "a text",
    "number": "a number",
    "bool": "true or false",
    "list": "a list",
    "map": "a map",
}
_ON_NUMBERS = ("+", "-", "*", "/", "%", "<", ">", "<=", ">=")
#: What each of Terraform's own objects holds.
_OWN_VALUES = {
    "count": ("index",),
    "each": ("key", "value"),
    "path": ("cwd", "module", "root"),
    "terraform": ("applying", "workspace"),
}


class ExpressionRefusedRule:
    """`"a" + "b"`, `var.a ? [1] : { b = 1 }`, `"ids: ${[1]}"`, `path.modul`."""

    reads_only_the_text = True

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        body = parse_body(file_input.path, file_input.head_source)
        if body is None:
            return []
        reader = KindReader(
            whole_module(file_input) or Declarations(), locals_of(file_input), knowledge_base
        )
        findings = []
        for block in body.blocks:
            for name, attribute, iterators in _arguments_within(block, frozenset()):
                if name in ("depends_on", "ignore_changes", "provider", "providers", "type"):
                    continue
                for node in _always_evaluated(attribute.expr):
                    if (
                        isinstance(node, ScopeTraversalExpr)
                        and node.traversal.root_name in iterators
                    ):
                        continue
                    problem = _problem_with(node, reader)
                    if problem:
                        findings.append(_finding(file_input, node, block, problem))
            for node in _self_out_of_place(block, False):
                problem = "self only exists in a provisioner, a connection or a postcondition"
                findings.append(_finding(file_input, node, block, problem))
        return findings


def _arguments_within(
    block: Block, iterators: frozenset[str]
) -> Iterator[tuple[str, Attribute, frozenset[str]]]:
    """The arguments of a block and of those inside it, with the names `dynamic` gives a value:
    in `dynamic "path"`, `path.value` is not Terraform's own path."""
    for name, attribute in block.body.attributes.items():
        yield name, attribute, iterators
    if block.type == "dynamic" and block.labels:
        chosen = block.body.attributes.get("iterator")
        name = expr_as_keyword(chosen.expr) if chosen is not None else ""
        iterators |= {name or block.labels[0]}
    for nested in block.body.blocks:
        yield from _arguments_within(nested, iterators)


def _finding(file_input: FileInput, node: Expression, block: Block, problem: str) -> Finding:
    return refused_finding(
        file_input,
        node.range.start.line,
        "expression_refused",
        address_of(block),
        f"{problem} — terraform validate refuses it",
    )


def _always_evaluated(expression: Expression) -> Iterator[Expression]:
    """An expression and those inside it, but what try() and can() are given to test."""
    if isinstance(expression, FunctionCallExpr) and expression.name in ("try", "can"):
        return
    if isinstance(expression, ObjectConsKeyExpr) and expr_as_keyword(expression):
        return  # In `{ self = 1 }`, self is a name.
    yield expression
    for child in children_of(expression):
        for node in _always_evaluated(child):
            if not _is_the_variable_of(expression, node):
                yield node


def _is_the_variable_of(loop: Expression, node: Expression) -> bool:
    """`each` in `[for each in var.names : each.id]`."""
    return (
        isinstance(loop, ForExpr)
        and isinstance(node, ScopeTraversalExpr)
        and node.traversal.root_name in (loop.key_var, loop.value_var)
    )


def _problem_with(node: Expression, reader: KindReader) -> str:
    if isinstance(node, BinaryOpExpr):
        for side in (node.lhs, node.rhs):
            problem = ""
            if node.op in _ON_NUMBERS:
                problem = _not_a_number(side, reader)
            elif node.op in ("&&", "||"):
                problem = _not_a_boolean(side, reader)
            if problem:
                advice = ""
                if node.op == "+" and "a text" in problem:
                    advice = '; join texts with "${a}${b}"'
                elif node.op == "+" and "a list" in problem:
                    advice = "; join lists with concat()"
                return f"{node.op} {problem}{advice}"
    if isinstance(node, UnaryOpExpr):
        problem = (_not_a_boolean if node.op == "!" else _not_a_number)(node.operand, reader)
        return f"{node.op} {problem}" if problem else ""
    if isinstance(node, ConditionalExpr):
        problem = _not_a_boolean(node.condition, reader)
        if problem:
            return f"the condition of ? {problem}"
        kinds = [reader.kind(node.true_result), reader.kind(node.false_result)]
        if all(kinds) and kinds[0] != kinds[1] and {"list", "map"} & {*kinds}:
            return (
                f"one side of ? : is {_SHOWN[kinds[0]]} and the other {_SHOWN[kinds[1]]}, and "
                "both must be of the same kind"
            )
    if isinstance(node, ForExpr):
        kind = reader.kind(node.collection)
        if kind in ("string", "number", "bool"):
            return f"a for loop goes through a list or a map, and is given {_SHOWN[kind]}"
        if node.is_object and node.key_expr is None:
            return "a for loop between { } gives a key and a value: { for x in y : x => ... }"
        problem = _not_a_boolean(node.condition, reader) if node.condition is not None else ""
        if problem:
            return f"the if of a for loop {problem}"
    if isinstance(node, TemplateExpr) and len(node.parts) > 1:
        for part in node.parts:
            if isinstance(part, LiteralValueExpr) and part.value_.is_unknown():
                return ""  # A "%{ for }" is not read here.
            kind = reader.kind(part)
            if kind in ("list", "map"):
                return (
                    f"{_SHOWN[kind]} is written inside a text: turn it into one with join() or "
                    "jsonencode()"
                )
            if isinstance(part, LiteralValueExpr) and part.value_.is_null():
                return "null is written inside a text"
    if isinstance(node, ScopeTraversalExpr) and len(node.traversal) > 1:
        root, step = node.traversal.root_name, node.traversal[1]
        known = _OWN_VALUES.get(root)
        if known and isinstance(step, TraverseAttr) and step.name not in known:
            closest = closest_known(step.name, set(known), 2)
            if (root, step.name) == ("terraform", "env"):
                closest = "workspace"
            hint = f", did you mean {root}.{closest}?" if closest else ""
            return f"{root}.{step.name} does not exist{hint}"
    return ""


def _not_a_number(expression: Expression, reader: KindReader) -> str:
    kind = reader.kind(expression)
    if kind in ("list", "map", "bool"):
        return f"takes numbers, and is given {_SHOWN[kind]}"
    text = written_text(expression)
    if text is not None and not is_number(text):
        return f'takes numbers, and is given a text, "{text[:40]}"'
    return ""


def _not_a_boolean(expression: Expression, reader: KindReader) -> str:
    kind = reader.kind(expression)
    if kind in ("list", "map", "number"):
        return f"takes true or false, and is given {_SHOWN[kind]}"
    text = written_text(expression)
    if text is not None and text not in BOOLEAN_TEXTS:
        return f'takes true or false, and is given a text, "{text[:40]}"'
    return ""


def _self_out_of_place(block: Block, is_allowed: bool) -> Iterator[Expression]:
    is_allowed = is_allowed or block.type in ("connection", "postcondition", "provisioner")
    if is_allowed:
        return
    for attribute in block.body.attributes.values():
        for node in _always_evaluated(attribute.expr):
            if isinstance(node, ScopeTraversalExpr) and node.traversal.root_name == "self":
                yield node
    for nested in block.body.blocks:
        yield from _self_out_of_place(nested, is_allowed)


__all__ = ["ExpressionRefusedRule"]
