"""Find the conditions under which `address[0]` is read, and those under which it exists.

`aws_iam_role.this[0]` fails when the role has `count = 0`, unless the read only happens when the
role exists: in the right branch of a conditional, in a block repeated under the same condition,
or inside `try`.

A condition is compared by its form, which leaves out spaces, parentheses and the locals it goes
through: `local.create` and `var.create` are the same one after `create = var.create`.
"""

from __future__ import annotations

import dataclasses
from collections.abc import Callable, Iterator
from dataclasses import dataclass

from .. import hcl
from ..hcl import Value
from ..hcl.ast import (
    BinaryOpExpr,
    Block,
    Body,
    ConditionalExpr,
    Expression,
    ForExpr,
    FunctionCallExpr,
    IndexExpr,
    LiteralValueExpr,
    ObjectConsExpr,
    ObjectConsItem,
    ParenthesesExpr,
    RelativeTraversalExpr,
    ScopeTraversalExpr,
    SplatExpr,
    TemplateExpr,
    TupleConsExpr,
    UnaryOpExpr,
)
from ..hcl.traversal import Traversal, TraverseAttr, TraverseRoot
from .walk import fields_with_expressions

Conditions = frozenset[str]

_NOTHING: Conditions = frozenset()

#: Blocks that name an instance without reading its attributes.
_BLOCKS_THAT_ONLY_NAME = frozenset({"moved", "import", "removed"})

#: Arguments that name what to wait for, what to ignore or what to follow.
_ARGUMENTS_THAT_ONLY_NAME = frozenset({"depends_on", "ignore_changes", "replace_triggered_by"})

#: Functions that return a fallback when their argument cannot be evaluated.
_FUNCTIONS_THAT_CATCH_ERRORS = frozenset({"try", "can"})

#: Functions whose result has an element exactly when their argument has one.
_FUNCTIONS_THAT_KEEP_EMPTINESS = frozenset(
    {"length", "toset", "tolist", "tomap", "keys", "values", "distinct", "sort", "reverse"}
)

#: Functions that say nothing more than their first argument: `try(var.x, null) == null` and
#: `var.x == null` are the same condition.
_FUNCTIONS_THAT_SAY_THEIR_ARGUMENT = frozenset({"try", "sensitive", "nonsensitive"})


@dataclass(frozen=True, slots=True)
class FirstInstanceRead:
    """One `address[0]` written in a file."""

    address: str
    line: int
    #: The block that reads it: "aws_eip.nat", "output.arn", "module.network", "locals".
    reader: str
    #: What holds whenever the read is evaluated.
    conditions: Conditions


class Guards:
    """Reads conditions, following the locals of the module."""

    def __init__(self, local_expressions: dict[str, Expression]) -> None:
        self._local_expressions = local_expressions
        #: The locals being followed, so that two that read each other do not loop.
        self._following: list[str] = []

    # --- What an expression says ------------------------------------------

    def when(self, condition: Expression, holds: bool) -> Conditions:
        """What is known when a condition is true, or when it is false."""
        condition = _unwrapped(condition)
        if isinstance(condition, UnaryOpExpr) and condition.op == "!":
            return self.when(condition.operand, not holds)
        if isinstance(condition, BinaryOpExpr):
            if condition.op == ("&&" if holds else "||"):
                return self.when(condition.lhs, holds) | self.when(condition.rhs, holds)
            compared = self._comparison(condition, holds)
            if compared is not None:
                return compared
        followed = self._follow(condition, lambda expression: self.when(expression, holds))
        if followed is not None:
            return followed
        return frozenset({_form(condition) if holds else f"not {_form(condition)}"})

    def when_not_empty(self, repetition: Expression) -> Conditions:
        """What is known when a `count` is not zero, or a collection has an element."""
        repetition = _unwrapped(repetition)
        if isinstance(repetition, ConditionalExpr):
            if _is_empty(repetition.false_result):
                return self.when(repetition.condition, True) | self.when_not_empty(
                    repetition.true_result
                )
            if _is_empty(repetition.true_result):
                return self.when(repetition.condition, False) | self.when_not_empty(
                    repetition.false_result
                )
            return _NOTHING
        if isinstance(repetition, ForExpr):
            known = self.when_not_empty(repetition.collection)
            if repetition.condition is not None:
                known |= self.when(repetition.condition, True)
            return known
        if isinstance(repetition, RelativeTraversalExpr) and isinstance(
            repetition.source, SplatExpr
        ):
            repetition = repetition.source
        if isinstance(repetition, SplatExpr):
            return self.when_not_empty(repetition.source)
        if (
            isinstance(repetition, FunctionCallExpr)
            and repetition.name in _FUNCTIONS_THAT_KEEP_EMPTINESS
            and len(repetition.args) == 1
        ):
            return self.when_not_empty(repetition.args[0])
        if isinstance(repetition, LiteralValueExpr | TupleConsExpr | ObjectConsExpr):
            return _NOTHING
        followed = self._follow(repetition, self.when_not_empty)
        if followed is not None:
            return followed
        return frozenset({_not_empty(_form(repetition))})

    def needed_by(self, count: Expression) -> Conditions:
        """What must be known for a `count` not to be zero. The size of a list that a condition
        lets through is not asked for: `var.create ? length(var.zones) : 0` needs `var.create`."""
        count = _unwrapped(count)
        followed = self._follow(count, self.needed_by)
        if followed is not None:
            return followed
        if not isinstance(count, ConditionalExpr):
            return self.when_not_empty(count)
        for branch, other, holds in (
            (count.true_result, count.false_result, True),
            (count.false_result, count.true_result, False),
        ):
            if _is_empty(other):
                needed = self.when(count.condition, holds)
                if isinstance(_unwrapped(branch), ConditionalExpr):
                    needed |= self.needed_by(branch)
                return needed
        return _NOTHING

    def _comparison(self, condition: BinaryOpExpr, holds: bool) -> Conditions | None:
        """What `==`, `!=` and `length(x) > 0` say. None for any other operator."""
        left, right = _unwrapped(condition.lhs), _unwrapped(condition.rhs)
        operator = condition.op
        says_not_empty = operator in (">", "!=") if holds else operator == "=="
        if (
            says_not_empty
            and _is_number(right, 0)
            and isinstance(left, FunctionCallExpr)
            and left.name == "length"
        ):
            return self.when_not_empty(left)
        if operator not in ("==", "!="):
            return None
        equal = (operator == "==") is holds
        for value, compared in ((right, left), (left, right)):
            if isinstance(value, LiteralValueExpr) and value.value_.type is hcl.BOOL:
                if value.value_.is_null():
                    continue
                return self.when(compared, value.value_.true() is equal)
        sides = " and ".join(sorted((_form(left), _form(right))))
        return frozenset({f"{'equal' if equal else 'different'}: {sides}"})

    def _follow(
        self, expression: Expression, read: Callable[[Expression], Conditions]
    ) -> Conditions | None:
        """What `read` says of the expression a local stands for, or None when it is not one."""
        if not isinstance(expression, ScopeTraversalExpr) or len(expression.traversal) != 2:
            return None
        attribute = expression.traversal[1]
        if expression.traversal.root_name != "local" or not isinstance(attribute, TraverseAttr):
            return None
        written = self._local_expressions.get(attribute.name)
        if written is None or attribute.name in self._following:
            return None
        self._following.append(attribute.name)
        try:
            return read(written)
        finally:
            self._following.pop()

    # --- Where the first instance is read ---------------------------------

    def reads(self, body: Body) -> Iterator[FirstInstanceRead]:
        """Every `address[0]` of a file that can fail."""
        for block in body.blocks:
            if block.type not in _BLOCKS_THAT_ONLY_NAME:
                yield from self._reads_in_block(block, _name_of(block), _NOTHING)

    def _reads_in_block(
        self, block: Block, reader: str, conditions: Conditions
    ) -> Iterator[FirstInstanceRead]:
        repetition = None
        if block.type in ("resource", "data", "module", "dynamic"):
            attributes = block.body.attributes
            repetition = attributes.get("count") or attributes.get("for_each")
        inside = conditions
        if repetition is not None:
            inside = conditions | self.when_not_empty(repetition.expr)
        for name, attribute in block.body.attributes.items():
            if name not in _ARGUMENTS_THAT_ONLY_NAME:
                known = conditions if attribute is repetition else inside
                yield from self._reads_in(attribute.expr, reader, known)
        for nested in block.body.blocks:
            yield from self._reads_in_block(nested, reader, inside)

    def _reads_in(
        self, expression: Expression, reader: str, conditions: Conditions
    ) -> Iterator[FirstInstanceRead]:
        address = _address_of_first_instance(expression)
        if address:
            yield FirstInstanceRead(address, expression.range.start.line, reader, conditions)
            return
        if (
            isinstance(expression, FunctionCallExpr)
            and expression.name in _FUNCTIONS_THAT_CATCH_ERRORS
        ):
            return
        if isinstance(expression, ConditionalExpr):
            condition = expression.condition
            yield from self._reads_in(condition, reader, conditions)
            for branch, holds in ((expression.true_result, True), (expression.false_result, False)):
                yield from self._reads_in(branch, reader, conditions | self.when(condition, holds))
            return
        if isinstance(expression, ForExpr):
            yield from self._reads_in(expression.collection, reader, conditions)
            inside = conditions | self.when_not_empty(expression)
            for part in (expression.key_expr, expression.value_expr):
                if part is not None:
                    yield from self._reads_in(part, reader, inside)
            return
        for child in children_of(expression):
            yield from self._reads_in(child, reader, conditions)


def references_with_a_fallback(body: Body) -> set[int]:
    """Where each reference inside `try` or `can` starts, in bytes: when what it names does not
    exist, the fallback is used."""
    starts: set[int] = set()
    for attribute in body.attributes.values():
        expressions: list[Expression] = [attribute.expr]
        while expressions:
            expression = expressions.pop()
            if (
                isinstance(expression, FunctionCallExpr)
                and expression.name in _FUNCTIONS_THAT_CATCH_ERRORS
            ):
                starts |= {traversal.range.start.byte for traversal in expression.variables()}
            else:
                expressions.extend(children_of(expression))
    for block in body.blocks:
        starts |= references_with_a_fallback(block.body)
    return starts


def says_it_exists(conditions: Conditions, address: str) -> bool:
    """Whether the conditions count the instances of a resource: `length(aws_eip.nat) > 0`."""
    return _not_empty(address) in conditions


def _not_empty(form: str) -> str:
    return f"not empty: {form}"


def _name_of(block: Block) -> str:
    if block.type == "resource":
        return ".".join(block.labels)
    return ".".join([block.type, *block.labels])


def children_of(expression: Expression | ObjectConsItem) -> Iterator[Expression]:
    """The expressions written directly inside another."""
    for name in fields_with_expressions(type(expression)):
        value = getattr(expression, name)
        for element in value if type(value) is list else [value]:
            if type(element) is ObjectConsItem:
                yield from children_of(element)
            elif element is not None:
                yield element


def _address_of_first_instance(expression: Expression) -> str:
    """ "aws_eip.nat" for `aws_eip.nat[0]`, and "" for any other expression."""
    if not isinstance(expression, IndexExpr) or not _is_number(expression.key, 0):
        return ""
    collection = expression.collection
    if not isinstance(collection, ScopeTraversalExpr) or len(collection.traversal) != 2:
        return ""
    return _form(collection)


def _is_number(expression: Expression, number: int) -> bool:
    return (
        isinstance(expression, LiteralValueExpr)
        and expression.value_.type is hcl.NUMBER
        and not expression.value_.is_null()
        and expression.value_.as_decimal() == number
    )


def _is_empty(expression: Expression) -> bool:
    """Whether an expression is written as zero, as null or as an empty collection."""
    expression = _unwrapped(expression)
    if isinstance(expression, FunctionCallExpr) and len(expression.args) == 1:
        return expression.name in _FUNCTIONS_THAT_KEEP_EMPTINESS and _is_empty(expression.args[0])
    return (
        _is_number(expression, 0)
        or (isinstance(expression, LiteralValueExpr) and expression.value_.is_null())
        or (isinstance(expression, TupleConsExpr) and not expression.exprs)
        or (isinstance(expression, ObjectConsExpr) and not expression.items)
    )


def _unwrapped(expression: Expression) -> Expression:
    while isinstance(expression, ParenthesesExpr):
        expression = expression.wrapped
    return expression


def _form(node: object) -> str:
    """What an expression says, without its spaces, its parentheses and its place in the file."""
    if isinstance(node, Expression):
        node = _unwrapped(node)
    if isinstance(node, FunctionCallExpr) and node.name in _FUNCTIONS_THAT_SAY_THEIR_ARGUMENT:
        return _form(node.args[0]) if node.args else ""
    if isinstance(node, ScopeTraversalExpr):
        return _form(node.traversal)
    if isinstance(node, RelativeTraversalExpr):
        return f"{_form(node.source)}.{_form(node.traversal)}"
    if isinstance(node, IndexExpr):
        return f"{_form(node.collection)}.{_form(node.key)}"
    if isinstance(node, TemplateExpr) and len(node.parts) == 1:
        return _form(node.parts[0])
    if isinstance(node, LiteralValueExpr):
        return _form(node.value_)
    if isinstance(node, Value):
        # x["name"] and x.name are the same attribute.
        is_name = node.type is hcl.STRING and not node.is_null() and node.is_wholly_known()
        return node.as_string() if is_name else repr(node)
    if isinstance(node, Traversal):
        return ".".join(
            step.name if isinstance(step, TraverseRoot | TraverseAttr) else _form(step.key)
            for step in node
        )
    if isinstance(node, list):
        return f"[{', '.join(_form(element) for element in node)}]"
    if isinstance(node, Expression | ObjectConsItem) and dataclasses.is_dataclass(node):
        parts = [getattr(node, field.name) for field in dataclasses.fields(node)]
        written = ", ".join(_form(part) for part in parts if not isinstance(part, hcl.Range))
        return f"{type(node).__name__}({written})"
    return repr(node)
