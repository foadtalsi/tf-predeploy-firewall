"""A `count` or a `for_each` made from what a provider only tells once the resource exists.

`for_each = toset(aws_subnet.private[*].id)` passes `terraform validate`, and passes on a machine
where the subnets already exist. The first plan of a new environment fails: Terraform must know how
many instances there are, and under which keys, before it creates anything.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass, replace
from enum import IntEnum

from .. import hcl, providerversion
from ..hcl import EvalContext, Expression, Value
from ..hcl.ast import (
    BinaryOpExpr,
    Block,
    ConditionalExpr,
    ForExpr,
    FunctionCallExpr,
    IndexExpr,
    ObjectConsExpr,
    ObjectConsKeyExpr,
    ParenthesesExpr,
    ScopeTraversalExpr,
    SplatExpr,
    TemplateExpr,
    TemplateWrapExpr,
    TupleConsExpr,
    UnaryOpExpr,
)
from ..hcl.traversal import TraverseAttr
from ..report.finding import Finding
from ..schema import KnowledgeBase
from .attribute_reads import Mark, Path, path_of
from .base import FileInput
from .expression_validity import address_of, locals_of, refused_finding
from .refused_references import followed
from .validity import Declarations, called_module, parse_body, whole_module
from .value_kinds import written_text


class _State(IntEnum):
    KNOWN = 0
    #: A list or a map whose size and keys are known, and some of its values not.
    VALUES_UNKNOWN = 1
    UNKNOWN = 2


@dataclass(frozen=True, slots=True)
class _Judged:
    state: _State
    #: What is not known: "aws_subnet.private.id".
    culprit: str = ""
    #: The text a value is certain to start with, "" for a value that is only certain not to be
    #: null, and None when even that is not known.
    prefix: str | None = None


_KNOWN = _Judged(_State.KNOWN)

#: Attributes the provider computes during the plan already.
_COMPUTED_BY_THE_PLAN = frozenset(
    {"effective_annotations", "effective_labels", "tags_all", "terraform_labels"}
)
#: Found by planning, with each provider, a resource of every type it accepts.
_KNOWN_AT_PLAN = frozenset(
    {
        ("aws_acm_certificate", "domain_validation_options"),
        ("google_service_account", "email"),
        ("google_service_account", "member"),
    }
)
#: Types whose computed attributes come from their arguments.
_TYPES_KNOWN_AT_PLAN = frozenset({"terraform_data"})

#: Functions whose result has as many elements as what they are given.
_KEEP_THE_SIZE = frozenset(
    {"chunklist", "concat", "flatten", "formatlist", "merge", "reverse", "slice", "sort", "tolist"}
    | {"tomap", "values", "sensitive", "nonsensitive"}
)
#: Functions that say nothing of an unknown value.
_NOT_FOLLOWED = frozenset({"can", "contains", "element", "lookup", "one"})
_MAX_DEPTH = 20


class KnownAfterApplyRule:
    """`count = length(aws_x.a.ids)`, `for_each = toset([aws_x.a.id])`."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        body = parse_body(file_input.path, file_input.head_source)
        declarations = whole_module(file_input)
        if body is None or declarations is None or knowledge_base is None:
            return []
        judge = _Judge(
            declarations, locals_of(file_input), knowledge_base, file_input, {}, file_input.scope
        )
        findings = []
        for block in body.blocks:
            if block.type not in ("resource", "data", "module", "ephemeral"):
                continue
            if block.type == "module":
                for name, problem in judge.problems_inside_the_module(block):
                    findings.append(
                        refused_finding(
                            file_input,
                            block.body.attributes[name].src_range.start.line,
                            "known_after_apply",
                            address_of(block),
                            problem,
                        )
                    )
            for name in ("count", "for_each"):
                written = block.body.attributes.get(name)
                if written is None:
                    continue
                judged = judge.judge(written.expr, {}, {}, 0)
                if judged.state is not _State.UNKNOWN:
                    continue
                asked = "how many" if name == "count" else "which keys"
                findings.append(
                    refused_finding(
                        file_input,
                        written.src_range.start.line,
                        "known_after_apply",
                        address_of(block),
                        f"{name} on {address_of(block)} is made from {judged.culprit}, which is "
                        f"only known once it is created, and Terraform must know {asked} before — "
                        "the first plan of a new environment fails; use names written in the "
                        "configuration",
                    )
                )
        return findings


@dataclass(frozen=True, slots=True)
class _Judge:
    declarations: Declarations
    locals_by_name: dict[str, Expression]
    knowledge_base: KnowledgeBase
    #: None inside a called module: the modules it calls are not followed.
    file_input: FileInput | None
    #: What the caller gives to the variables, in a called module.
    arguments: dict[str, _Judged]
    #: What the variables are worth, as far as the repository says.
    scope: EvalContext | None

    def problems_inside_the_module(self, block: Block) -> Iterator[tuple[str, str]]:
        """`vpc_id = aws_vpc.main.id` given to a module that has `count = var.vpc_id == "" ? 1 : 0`:
        the argument, and what is wrong with it."""
        called = called_module(self.file_input, block) if self.file_input is not None else None
        if called is None:
            return
        arguments: dict[str, _Judged] = {}
        for name, attribute in block.body.attributes.items():
            if name not in called.variables:
                continue
            judged = self.judge(attribute.expr, {}, {}, 0)
            declared = called.variables[name].body.attributes.get("type")
            is_a_set = (
                declared is not None
                and isinstance(declared.expr, FunctionCallExpr)
                and declared.expr.name == "set"
            )
            is_one_element = isinstance(attribute.expr, TupleConsExpr) and (
                len(attribute.expr.exprs) == 1
            )
            if is_a_set and judged.state is _State.VALUES_UNKNOWN and not is_one_element:
                judged = _Judged(_State.UNKNOWN, judged.culprit)
            if judged.state is not _State.KNOWN:
                arguments[name] = judged
        if not arguments:
            return
        scope = self._scope_of_a_module(block, called)
        inside = _Judge(called, called.local_values, self.knowledge_base, None, arguments, scope)
        reported = set()
        for loop, values in (("count", called.counts), ("for_each", called.for_eachs)):
            for address, expression in values.items():
                judged = inside.judge(expression, {}, {}, 0)
                given = [name for name in arguments if arguments[name].culprit == judged.culprit]
                if judged.state is not _State.UNKNOWN or not given or given[0] in reported:
                    continue
                reported.add(given[0])
                yield (
                    given[0],
                    f"{given[0]} is given {judged.culprit}, which is only known once it is created, "
                    f"and the module makes the {loop} of {address} from it — the first plan of a "
                    "new environment fails",
                )

    def judge(
        self,
        expression: Expression,
        loops: dict[str, Path],
        elements: dict[str, _Judged],
        depth: int,
    ) -> _Judged:
        """`loops` holds the loop variables that stand for a resource, `elements` the others."""
        if depth > _MAX_DEPTH:
            return _KNOWN

        def inside(inner: Expression) -> _Judged:
            return self.judge(inner, loops, elements, depth + 1)

        if isinstance(expression, (ParenthesesExpr, TemplateWrapExpr, ObjectConsKeyExpr)):
            return inside(expression.wrapped)
        if isinstance(expression, ScopeTraversalExpr):
            root = expression.traversal.root_name
            if root in elements:
                return elements[root] if len(expression.traversal) == 1 else _KNOWN
            step = expression.traversal[1] if len(expression.traversal) == 2 else None
            if root == "var" and isinstance(step, TraverseAttr):
                return self.arguments.get(step.name, _KNOWN)
            if root == "local" and root not in loops:
                given = followed(expression, self.locals_by_name)
                return self.judge(given, {}, {}, depth + 1) if given is not None else _KNOWN
        path = path_of(expression, loops)
        if path is not None:
            read = self._read_of_a_resource(path)
            if read is not None:
                return read
        if isinstance(expression, TupleConsExpr):
            return _values(inside(element) for element in expression.exprs)
        if isinstance(expression, ObjectConsExpr):
            keys = [inside(item.key) for item in expression.items if not _is_a_name(item.key)]
            unknown = _worst(keys)
            if unknown.state is not _State.KNOWN:
                return _Judged(_State.UNKNOWN, unknown.culprit)
            return _values(inside(item.value_expr) for item in expression.items)
        if isinstance(expression, ForExpr):
            return self._judge_loop(expression, loops, elements, depth)
        if isinstance(expression, ConditionalExpr):
            condition = inside(expression.condition)
            if condition.state is _State.UNKNOWN:
                branches = (expression.true_result, expression.false_result)
                return _KNOWN if all(self._is_null(one) for one in branches) else condition
            chosen = self._is_true(expression.condition)
            if chosen is not None:
                return inside(expression.true_result if chosen else expression.false_result)
            return _worst([inside(expression.true_result), inside(expression.false_result)])
        if isinstance(expression, FunctionCallExpr):
            return _result_of(expression.name, [inside(argument) for argument in expression.args])
        if isinstance(expression, (SplatExpr, IndexExpr)):
            source = inside(
                expression.source if isinstance(expression, SplatExpr) else expression.collection
            )
            return source if source.state is _State.UNKNOWN else _KNOWN
        if isinstance(expression, (BinaryOpExpr, UnaryOpExpr, TemplateExpr)):
            if isinstance(expression, BinaryOpExpr):
                parts = [expression.lhs, expression.rhs]
                # `var.enabled && ...` is false whatever follows when var.enabled is.
                settles = {"&&": False, "||": True}.get(expression.op)
                if settles is not None and settles in [self._is_true(part) for part in parts]:
                    return _KNOWN
            elif isinstance(expression, UnaryOpExpr):
                parts = [expression.operand]
            else:
                parts = expression.parts
            each_judged = [inside(part) for part in parts]
            judged = _worst(each_judged)
            if judged.state is not _State.UNKNOWN:
                return _KNOWN
            if isinstance(expression, BinaryOpExpr) and expression.op in ("==", "!="):
                other = parts[1 - each_judged.index(judged)]
                return _KNOWN if self._cannot_be(judged, other) else judged
            start = written_text(TemplateExpr(parts[:1])) if len(parts) > 1 else None
            is_a_text = isinstance(expression, TemplateExpr)
            return replace(judged, prefix=(start or "") if is_a_text else None)
        return _KNOWN

    def _is_null(self, expression: Expression) -> bool:
        value, diagnostics = expression.value(self.scope or EvalContext())
        return not diagnostics.has_errors() and value.is_null()

    def _cannot_be(self, unknown: _Judged, other: Expression) -> bool:
        """`"logs-${aws_s3_bucket.a.id}" == ""` is false whatever the bucket."""
        if unknown.prefix is None:
            return False
        value, diagnostics = other.value(self.scope or EvalContext())
        if diagnostics.has_errors() or not value.is_wholly_known():
            return False
        if value.is_null():
            return True
        return value.type is hcl.STRING and not value.as_string().startswith(unknown.prefix)

    def _is_true(self, condition: Expression) -> bool | None:
        """What a condition is worth, or None when the repository does not say."""
        if self.scope is None:
            return None
        value, diagnostics = condition.value(self.scope)
        if diagnostics.has_errors() or not value.is_wholly_known() or value.is_null():
            return None
        return value.true() if value.type is hcl.BOOL else None

    def _scope_of_a_module(self, block: Block, called: Declarations) -> EvalContext:
        """The variables of a called module: what the caller writes, and else their default."""
        values: dict[str, Value] = {}
        for name, variable in called.variables.items():
            given = block.body.attributes.get(name)
            written = given or variable.body.attributes.get("default")
            if written is None:
                continue
            value, diagnostics = written.expr.value(self.scope if given else EvalContext())
            if not diagnostics.has_errors() and value.is_wholly_known():
                values[name] = value
        return EvalContext({"var": hcl.object_val(values)})

    def _judge_loop(
        self,
        loop: ForExpr,
        loops: dict[str, Path],
        elements: dict[str, _Judged],
        depth: int,
    ) -> _Judged:
        collection = self.judge(loop.collection, loops, elements, depth + 1)
        if collection.state is _State.UNKNOWN:
            return collection
        names = (loop.key_var, loop.value_var)
        inner_loops = {name: path for name, path in loops.items() if name not in names}
        inner_elements = {name: known for name, known in elements.items() if name not in names}
        path = path_of(loop.collection, loops)
        if path is not None and path.steps[0] not in ("local", "var"):
            inner_loops[loop.value_var] = path.then(Mark.EACH)
        else:  # Which of the values are unknown is not kept.
            inner_elements[loop.value_var] = _KNOWN
        if loop.key_var:
            inner_elements[loop.key_var] = _KNOWN
        for part in (loop.condition, loop.key_expr):
            judged = (
                self.judge(part, inner_loops, inner_elements, depth + 1)
                if part is not None
                else _KNOWN
            )
            if judged.state is not _State.KNOWN:
                return _Judged(_State.UNKNOWN, judged.culprit)
        return _values([self.judge(loop.value_expr, inner_loops, inner_elements, depth + 1)])

    def _read_of_a_resource(self, path: Path) -> _Judged | None:
        """What a path reads, or None when it does not start with a resource of this module."""
        if path.steps[0] == "module" and self.file_input is not None:
            return self._output_of_a_module(path, self.file_input)
        address = ".".join(step for step in path.steps[:2] if isinstance(step, str))
        type_ = str(path.steps[0])
        if type_ == "data" or address not in self.declarations.names or len(path.steps) < 2:
            return None
        steps = path.steps[2:]
        is_for_each_instance = False
        if address in self.declarations.loops:
            while steps[:1] == (Mark.AS_LIST,):
                steps = steps[1:]
            is_for_each_instance = steps[:1] == (Mark.EACH,)
            steps = steps[1:]
        elif steps[:1] == (Mark.EACH,):
            is_for_each_instance = True
            steps = steps[1:]
        if not steps or not isinstance(steps[0], str):
            return _KNOWN
        name = steps[0]
        if (type_, name) in _KNOWN_AT_PLAN:
            return _KNOWN
        if type_ in _TYPES_KNOWN_AT_PLAN or name in _COMPUTED_BY_THE_PLAN:
            return _KNOWN
        provider = providerversion.schema_provider_of(
            type_, self.declarations.provider_references.get(address, "")
        )
        constraints = self.knowledge_base.constraints(type_, provider)
        if constraints is None or (name != "id" and name not in constraints.read_only):
            return _KNOWN
        culprit = f"{address}.{name}"
        # `aws_subnet.a[*].id` has as many elements as there are subnets.
        if is_for_each_instance and not path.through_a_loop:
            return _Judged(_State.VALUES_UNKNOWN, culprit)
        return _Judged(_State.UNKNOWN, culprit)

    def _output_of_a_module(self, path: Path, file_input: FileInput) -> _Judged:
        """`module.network.subnet_ids`, for a module of the same repository."""
        _, module, *steps = path.steps
        block = self.declarations.modules.get(str(module))
        called = called_module(file_input, block) if block is not None else None
        if (
            block is None
            or called is None
            or f"module.{module}" in self.declarations.loops
            or len(steps) != 1
        ):
            return _KNOWN
        value = called.output_values.get(str(steps[0]))
        if value is None:
            return _KNOWN
        scope = self._scope_of_a_module(block, called)
        judged = _Judge(called, called.local_values, self.knowledge_base, None, {}, scope).judge(
            value, {}, {}, 0
        )
        if judged.state is _State.KNOWN:
            return judged
        return _Judged(judged.state, f"module.{module}.{steps[0]} ({judged.culprit})")


def _is_a_name(key: Expression) -> bool:
    """`a` in `{ a = 1 }`, which is not a reference."""
    return isinstance(key, ObjectConsKeyExpr) and not key.variables()


def _worst(judged: list[_Judged]) -> _Judged:
    return max(judged, key=lambda one: one.state, default=_KNOWN)


def _values(judged: Iterable[_Judged]) -> _Judged:
    """What a list or a map is, from what its values are."""
    worst = _worst(list(judged))
    if worst.state is _State.KNOWN:
        return _KNOWN
    return _Judged(_State.VALUES_UNKNOWN, worst.culprit)


def _result_of(name: str, arguments: list[_Judged]) -> _Judged:
    if name in _NOT_FOLLOWED or not arguments:
        return _KNOWN
    if name == "try":
        return arguments[0]
    worst = _worst(arguments)
    if name in _KEEP_THE_SIZE or worst.state is _State.KNOWN:
        return worst
    if name in ("length", "keys"):
        return worst if worst.state is _State.UNKNOWN else _KNOWN
    if name == "zipmap" and arguments[0].state is _State.KNOWN:
        return worst
    # toset() merges the elements that are equal, and join() needs each of them.
    # The text of jsonencode() is never empty.
    prefix = "{" if name == "jsonencode" else ""
    return _Judged(_State.UNKNOWN, worst.culprit, prefix)


__all__ = ["KnownAfterApplyRule"]
