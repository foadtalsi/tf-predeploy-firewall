"""List the values an expression the static evaluator refuses can still take.

The evaluator deliberately stops at function calls and at conditions it cannot decide, because
claiming one value would be a guess. A guard rule does not need one value, though: it needs to
know whether any value the expression can take is the unsafe one. For the shapes generated
Terraform writes most, that set is small and readable:

    var.create ? try(aws_iam_openid_connect_provider.this[0].arn, "") : var.existing_arn

has three possible outcomes: an ARN the provider computes, the empty string, and the default of
`var.existing_arn`. None of them is "*", so a wildcard-principal guard has nothing left to check.

Only conditionals, `try()`, `coalesce()`, parentheses, list constructors and references to
locals are followed. Anything else is an outcome nobody can read, and it keeps the value
reported as unverified.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from .. import hcl
from ..hcl import EvalContext, Expression, Value
from ..hcl.ast import (
    ConditionalExpr,
    FunctionCallExpr,
    IndexExpr,
    ParenthesesExpr,
    RelativeTraversalExpr,
    ScopeTraversalExpr,
    SplatExpr,
    TupleConsExpr,
)

#: Reference roots whose value a person sets or chooses. Any other root is a resource, a data
#: source or a module output: a value the provider computes at apply time.
SETTABLE_REFERENCE_ROOTS = frozenset({"var", "local", "each", "count", "terraform"})

#: Functions whose result is one of their arguments: `try` returns the first that evaluates,
#: `coalesce` the first that is neither null nor empty.
_ONE_OF_ITS_ARGUMENTS = frozenset({"try", "coalesce"})

#: Deeper than this and a chain of locals is circular or deeper than any real one.
_MAX_DEPTH = 12


@dataclass(frozen=True, slots=True)
class Outcome:
    """One value an expression can take.

    `value` is set when the value is known. Otherwise `computed` says whether it is something
    the provider computes at apply time (an ARN, an id), which is never a literal a guard rule
    looks for, or something nobody can read statically.
    """

    value: Value | None = None
    computed: bool = False

    @property
    def unreadable(self) -> bool:
        return self.value is None and not self.computed


_UNREADABLE = Outcome()
_COMPUTED = Outcome(computed=True)


def element_outcomes(
    expression: Expression,
    context: EvalContext | None,
    local_expressions: Mapping[str, Expression],
) -> list[Outcome]:
    """Return the outcomes of each element of a list-valued expression, flattened.

    `[local.a, "x"]` gives the outcomes of `local.a` followed by `"x"`; an expression that is not
    a list constructor gives its own outcomes, with a known list value split into its elements.
    """
    return _element_outcomes(expression, context, local_expressions, 0)


def _element_outcomes(
    expression: Expression,
    context: EvalContext | None,
    local_expressions: Mapping[str, Expression],
    depth: int,
) -> list[Outcome]:
    if isinstance(expression, TupleConsExpr):
        out: list[Outcome] = []
        for item in expression.exprs:
            out.extend(_outcomes(item, context, local_expressions, depth + 1))
        return out
    out = []
    for outcome in _outcomes(expression, context, local_expressions, depth):
        if outcome.value is not None and isinstance(outcome.value.raw, tuple):
            out.extend(Outcome(value=element) for element in outcome.value.raw)
        else:
            out.append(outcome)
    return out


def _outcomes(
    expression: Expression,
    context: EvalContext | None,
    local_expressions: Mapping[str, Expression],
    depth: int,
) -> list[Outcome]:
    if depth > _MAX_DEPTH:
        return [_UNREADABLE]

    value, diagnostics = expression.value(context)
    if not diagnostics.has_errors() and value.is_wholly_known():
        return [Outcome(value=value)]

    if isinstance(expression, ParenthesesExpr):
        return _outcomes(expression.wrapped, context, local_expressions, depth + 1)

    if isinstance(expression, ConditionalExpr):
        condition, condition_diagnostics = expression.condition.value(context)
        if (
            not condition_diagnostics.has_errors()
            and condition.is_wholly_known()
            and not condition.is_null()
            and condition.type is hcl.BOOL
        ):
            branch = expression.true_result if condition.true() else expression.false_result
            return _outcomes(branch, context, local_expressions, depth + 1)
        return _outcomes(expression.true_result, context, local_expressions, depth + 1) + _outcomes(
            expression.false_result, context, local_expressions, depth + 1
        )

    if isinstance(expression, FunctionCallExpr):
        if expression.name not in _ONE_OF_ITS_ARGUMENTS or expression.expand_final:
            return [_UNREADABLE]
        out: list[Outcome] = []
        for argument in expression.args:
            argument_outcomes = _outcomes(argument, context, local_expressions, depth + 1)
            out.extend(argument_outcomes)
            # `try` stops at the first argument that evaluates; a known value always does.
            if expression.name == "try" and all(o.value is not None for o in argument_outcomes):
                break
        return out or [_UNREADABLE]

    if isinstance(expression, ScopeTraversalExpr):
        traversal = expression.traversal
        root = traversal.root_name
        if root == "local" and len(traversal) == 2:
            step = traversal[1]
            name = getattr(step, "name", "")
            local_expression = local_expressions.get(name)
            if local_expression is not None:
                return _outcomes(local_expression, context, local_expressions, depth + 1)
        if context is not None and context.lookup(root) is not None:
            # The iterator of a `dynamic` block: chosen by the configuration, not computed.
            return [_UNREADABLE]
        if root and root not in SETTABLE_REFERENCE_ROOTS and root != "path":
            return [_COMPUTED]
        return [_UNREADABLE]

    if isinstance(expression, (IndexExpr, RelativeTraversalExpr, SplatExpr)):
        roots = [traversal.root_name for traversal in expression.variables()]
        if roots and all(root and root not in SETTABLE_REFERENCE_ROOTS for root in roots):
            return [_COMPUTED]
        return [_UNREADABLE]

    return [_UNREADABLE]
