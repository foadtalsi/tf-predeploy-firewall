"""Arguments of the wrong kind, missing, repeated or with a value the provider does not know.

What each provider accepts comes from its schema, and from the answers it gives to wrong values:
`schema/arguments.py` says how it is recorded. Everything here is refused by `terraform validate`.
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass
from decimal import Decimal

from .. import hcl, providerversion
from ..hcl import Expression
from ..hcl.ast import (
    Block,
    Body,
    ForExpr,
    FunctionCallExpr,
    ObjectConsExpr,
    ParenthesesExpr,
    ScopeTraversalExpr,
    TupleConsExpr,
)
from ..hcl.exprutil import expr_as_keyword
from ..hcl.traversal import TraverseAttr
from ..report.finding import Finding
from ..schema import KnowledgeBase, signatures
from ..schema.arguments import (
    BLOCKS,
    BLOCKS_WRITTEN_ONCE,
    LIST_BLOCK,
    Arguments,
    ArgumentsAt,
)
from .base import FileInput
from .expression_validity import (
    address_of,
    conversion_problem,
    locals_of,
    mismatch,
    refused_finding,
)
from .guards import children_of
from .known_aws import closest_known
from .schema_constraints import is_a_known_conflict
from .terraform_functions import ARGUMENT_KINDS
from .validity import (
    Declarations,
    called_module,
    judged_resources,
    may_be_installed,
    parse_body,
    provider_reference_of,
    schema_finding,
    whole_module,
    written_blocks,
)
from .value_kinds import (
    BOOLEAN_TEXTS,
    KindReader,
    is_number,
    wanted_shape,
    written_number,
    written_text,
)
from .walk import attributes_within

#: Terraform's own names at the top of a block.
_META_ARGUMENTS = frozenset(
    {"alias", "count", "depends_on", "for_each", "lifecycle", "provider", "version"}
)
_META_BLOCKS = frozenset({"connection", "dynamic", "lifecycle", "provisioner"})


@dataclass(slots=True)
class _Level:
    """One block, or one object, as written, and what the provider accepts there."""

    address: str
    #: The type and the path inside it, "aws_lb_listener.default_action".
    where: str
    line: int
    accepted: ArgumentsAt
    #: Name -> what each argument is given.
    written: dict[str, tuple[Expression, int]]
    #: The name and line of each block, a `dynamic` one counting as what it generates.
    blocks: list[tuple[str, int, bool]]
    #: Whether this is an object, `{ ... }`, and not a block.
    is_object: bool = False
    #: Whether a `dynamic` block generates it.
    is_generated: bool = False
    #: Whether this is inside a block of the resource that reads something else, `var.port`.
    is_beside_a_reference: bool = False

    def refusal(self, value: Expression | None = None) -> str:
        """Who refuses the mistake. `terraform validate` does not read the blocks a `dynamic` one
        generates."""
        if self.is_generated:
            return "Terraform refuses the block as soon as it is generated"
        return who_refuses(value) if value is not None else "terraform validate refuses it"

    def refusal_by_the_provider(self) -> str:
        """The same for what only the provider knows: it does not look inside a block before it has
        every value of it."""
        if self.is_beside_a_reference and not self.is_generated:
            return "the plan fails"
        return self.refusal()


def arguments_of(
    block: Block, file_input: FileInput, knowledge_base: KnowledgeBase | None
) -> Arguments | None:
    """What the provider accepts in a block, or None when the module runs with another version of
    the provider than the one described."""
    if block.type not in ("provider", "data", "resource") or not block.labels:
        return None
    type_ = block.labels[0]
    if block.type == "provider":
        provider = type_
        arguments = signatures.provider_arguments(provider)
    else:
        provider = providerversion.schema_provider_of(type_, provider_reference_of(block))
        arguments = signatures.data_source_arguments(provider, type_)
    version = signatures.provider_version(provider)
    if block.type == "resource":
        arguments = knowledge_base.arguments(type_, provider) if knowledge_base else None
    is_described = may_be_installed(provider, version, file_input.provider_constraints)
    return arguments if is_described else None


def _levels(file_input: FileInput, knowledge_base: KnowledgeBase | None) -> Iterator[_Level]:
    body = parse_body(file_input.path, file_input.head_source)
    for block in body.blocks if body is not None else []:
        arguments = arguments_of(block, file_input, knowledge_base)
        if arguments is None:
            continue
        address = address_of(block)
        yield from _levels_of(block.body, "", block, address, block.labels[0], arguments)


def _levels_of(
    body: Body,
    path: str,
    block: Block,
    address: str,
    type_: str,
    arguments: Arguments,
    is_generated: bool = False,
    is_beside_a_reference: bool = False,
) -> Iterator[_Level]:
    accepted = arguments.get(path)
    if accepted is None:
        return
    blocks = []
    inner: list[tuple[str, Body, Block]] = []
    for nested in body.blocks:
        if not path and nested.type in _META_BLOCKS and nested.type != "dynamic":
            continue
        is_dynamic = nested.type == "dynamic" and len(nested.labels) == 1
        name = nested.labels[0] if is_dynamic else nested.type
        blocks.append((name, nested.def_range().start.line, is_dynamic))
        contents = nested.body.blocks_of_type("content") if is_dynamic else [nested]
        inner += [(name, content.body, nested) for content in contents]
    prefix = f"{path}." if path else ""
    where = f"{type_}.{path}" if path else type_
    yield _Level(
        address,
        where,
        block.def_range().start.line,
        accepted,
        {
            name: (attribute.expr, attribute.src_range.start.line)
            for name, attribute in body.attributes.items()
            if path or name not in _META_ARGUMENTS
        },
        blocks,
        is_generated=is_generated,
        is_beside_a_reference=is_beside_a_reference,
    )
    reading = {name for name, _, nested in inner if _reads_something(nested)}
    for name, content, nested in inner:
        yield from _levels_of(
            content,
            prefix + name,
            nested,
            address,
            type_,
            arguments,
            is_generated or nested.type == "dynamic",
            is_beside_a_reference or (not path and name in reading),
        )
    for name, attribute in body.attributes.items():
        yield from _levels_of_objects(
            attribute.expr,
            prefix + name,
            address,
            type_,
            arguments,
            attribute.src_range.start.line,
            is_generated,
        )


def _reads_something(block: Block) -> bool:
    return any(attribute.expr.variables() for _, attribute in attributes_within(block))


def _levels_of_objects(
    expression: Expression,
    path: str,
    address: str,
    type_: str,
    arguments: Arguments,
    line: int,
    is_generated: bool,
) -> Iterator[_Level]:
    """The objects of an argument written as `name = { ... }` or `name = [{ ... }]`."""
    accepted = arguments.get(path)
    while isinstance(expression, ParenthesesExpr):
        expression = expression.wrapped
    if accepted is None:
        return
    if isinstance(expression, TupleConsExpr):
        for element in expression.exprs:
            yield from _levels_of_objects(
                element, path, address, type_, arguments, line, is_generated
            )
        return
    if isinstance(expression, ForExpr) and not expression.is_object:
        yield from _levels_of_objects(
            expression.value_expr, path, address, type_, arguments, line, is_generated
        )
        return
    if not isinstance(expression, ObjectConsExpr):
        return
    written: dict[str, tuple[Expression, int]] = {}
    for item in expression.items:
        name = _name_of_key(item.key)
        if not name:
            return  # A name known only at plan may be any of them.
        written[name] = (item.value_expr, item.value_expr.range.start.line)
    yield _Level(
        address,
        f"{type_}.{path}",
        expression.range.start.line,
        accepted,
        written,
        [],
        is_object=True,
        is_generated=is_generated,
    )
    for name, (value, value_line) in written.items():
        yield from _levels_of_objects(
            value, f"{path}.{name}", address, type_, arguments, value_line, is_generated
        )


def _name_of_key(key: Expression) -> str:
    keyword = expr_as_keyword(key)
    if keyword:
        return keyword
    value, diagnostics = key.value(None)
    if diagnostics.has_errors() or value.is_null() or value.type is not hcl.STRING:
        return ""
    return value.as_string()


# --- missing --------------------------------------------------------------


class MissingRequiredArgumentRule:
    """A resource, a data source or a block without an argument or block its provider requires."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for judged in judged_resources(file_input, knowledge_base):
            written = {
                *judged.block.body.attributes,
                *(n for n, _ in written_blocks(judged.block)),
            }
            missing = [name for name in judged.constraints.required if name not in written]
            if not missing:
                continue
            names = ", ".join(f'"{name}"' for name in missing)
            findings.append(
                schema_finding(
                    file_input,
                    judged.resource,
                    judged.resource.def_range.start.line,
                    "missing_required_argument",
                    f"{judged.resource.address()} does not set {names}, which "
                    f"{judged.resource.type} requires — terraform validate refuses it",
                )
            )
        return [*findings, *_missing_inside(file_input, knowledge_base)]


def _missing_inside(file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
    """What a data source, a block inside a resource or an object is refused without, and the
    arguments of which one is needed. MissingRequiredArgumentRule reads the top of a resource."""
    findings: list[Finding] = []

    def report(level: _Level, problem: str, refusal: str) -> None:
        findings.append(
            refused_finding(
                file_input,
                level.line,
                "missing_required_argument",
                level.address,
                f"{level.address} {problem} — {refusal}",
            )
        )

    for level in _levels(file_input, knowledge_base):
        is_top_of_resource = "." not in level.where and not level.address.startswith("data.")
        if level.address.startswith("provider."):
            continue
        judged_by_schema = level.is_object or not level.accepted.is_object_type
        present = {*level.written, *(name for name, _, _ in level.blocks)}
        needed = level.accepted.required
        if not judged_by_schema:
            # The provider only looks into the block when it knows every value of it.
            is_known = all(_is_known(value) for value, _ in level.written.values())
            needed = level.accepted.required_in_block if is_known else []
        missing = [name for name in needed if name not in present]
        if missing and not is_top_of_resource:
            names = ", ".join(f'"{name}"' for name in missing)
            refusal = level.refusal() if judged_by_schema else level.refusal_by_the_provider()
            report(level, f"does not set {names}, which {level.where} requires", refusal)
        for group in level.accepted.one_of:
            if not present & set(group):
                names = ", ".join(f'"{name}"' for name in group)
                problem = f"sets none of {names}: {level.where} needs one of them"
                if len(group) == 1:
                    problem = f"does not set {names}, which {level.where} requires"
                report(level, problem, level.refusal_by_the_provider())
    return findings


# --- a block or an argument -----------------------------------------------


class UnknownBlockRule:
    """A block its resource type does not have, or written as an argument, or an argument written as a
    block."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for judged in judged_resources(file_input, knowledge_base):
            allowed = set(judged.schema.top_level)
            for name, line in written_blocks(judged.block):
                if name in allowed:
                    continue
                closest = closest_known(name, allowed, 2)
                hint = f', did you mean "{closest}"?' if closest else ""
                findings.append(
                    schema_finding(
                        file_input,
                        judged.resource,
                        line,
                        "unknown_block",
                        f'block "{name}" is not a known block of {judged.resource.type}{hint} — '
                        "terraform validate refuses it",
                    )
                )
        return [*findings, *_blocks_and_arguments_exchanged(file_input, knowledge_base)]


def _blocks_and_arguments_exchanged(
    file_input: FileInput, knowledge_base: KnowledgeBase | None
) -> list[Finding]:
    """`ports { ... }` where the provider takes `ports = [{ ... }]`, and the other way round."""
    findings = []
    for level in _levels(file_input, knowledge_base):
        for name, line, _ in level.blocks:
            kind = level.accepted.kinds.get(name, LIST_BLOCK)
            # Terraform reads the older kind of list of objects written as blocks.
            if kind in BLOCKS or kind in ("list(object)", "set(object)", "list(any)", "set(any)"):
                continue
            shown = {
                "object": "{ ... }",
                "list(nested)": "[{ ... }]",
                "set(nested)": "[{ ... }]",
            }.get(kind, "...")
            if kind.startswith("map"):
                shown = "{ ... }"
            findings.append(
                refused_finding(
                    file_input,
                    line,
                    "unknown_block",
                    level.address,
                    f"{name} is an argument of {level.where}, not a block: write "
                    f"{name} = {shown} — {level.refusal()}",
                )
            )
        if level.is_object:
            continue
        for name, (_, line) in level.written.items():
            if level.accepted.kinds.get(name) in BLOCKS:
                findings.append(
                    refused_finding(
                        file_input,
                        line,
                        "unknown_block",
                        level.address,
                        f"{name} is a block of {level.where}, not an argument: write "
                        f"{name} {{ ... }}, without the equals sign — {level.refusal()}",
                    )
                )
    return findings


class BlockWrittenTwiceRule:
    """A second `versioning { }` in a bucket: the provider takes this block once."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings = []
        for level in _levels(file_input, knowledge_base):
            written = Counter(name for name, _, is_dynamic in level.blocks if not is_dynamic)
            for name, times in written.items():
                if times == 1 or level.accepted.kinds.get(name) not in BLOCKS_WRITTEN_ONCE:
                    continue
                line = [line for given, line, is_dynamic in level.blocks if given == name][1]
                findings.append(
                    refused_finding(
                        file_input,
                        line,
                        "block_written_twice",
                        level.address,
                        f"{level.where} takes one {name} block and is given {times} — "
                        f"{level.refusal()}",
                    )
                )
        return findings


class CombinationNotAcceptedRule:
    """Two arguments the provider refuses together, and one it refuses without another."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []

        def report(level: _Level, line: int, problem: str) -> None:
            findings.append(
                refused_finding(
                    file_input,
                    line,
                    "combination_not_accepted",
                    level.address,
                    f"{problem} on {level.where} — {level.refusal_by_the_provider()}",
                )
            )

        for level in _levels(file_input, knowledge_base):
            # The provider compares what it knows: a reference may turn out to be null.
            certain = {
                name: line
                for name, (value, line) in level.written.items()
                if _is_certainly_set(value)
            }
            certain |= {name: line for name, line, is_dynamic in level.blocks if not is_dynamic}
            present = {*level.written, *(name for name, _, _ in level.blocks)}
            type_ = level.where if not level.address.startswith("data.") else ""
            for name, line in certain.items():
                for other in level.accepted.excluded.get(name, ()):
                    # conflicting_arguments reports these.
                    if other in certain and not is_a_known_conflict(type_, name, other):
                        report(
                            level,
                            max(line, certain[other]),
                            f'"{name}" and "{other}" cannot both be set',
                        )
                missing = [n for n in level.accepted.needs.get(name, ()) if n not in present]
                if missing:
                    names = " and ".join(f'"{other}"' for other in missing)
                    report(level, line, f'"{name}" needs {names}, which is not set')
        return findings


def _is_known(value: Expression) -> bool:
    known, diagnostics = value.value(None)
    return not diagnostics.has_errors() and known.is_wholly_known()


def _is_certainly_set(value: Expression) -> bool:
    """Whether a value is written in full, or is a list or an object, whatever is inside."""
    while isinstance(value, ParenthesesExpr):
        value = value.wrapped
    if isinstance(value, (TupleConsExpr, ObjectConsExpr)):
        return True
    known, diagnostics = value.value(None)
    return not diagnostics.has_errors() and known.is_wholly_known() and not known.is_null()


# --- kinds ----------------------------------------------------------------


class InvalidArgumentTypeRule:
    """A text where the provider wants a number, a list where it wants a text."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for judged in judged_resources(file_input, knowledge_base):
            if judged.kinds_are_known:
                continue  # _arguments_of_the_wrong_kind reads this one.
            for name, attribute in judged.block.body.attributes.items():
                # Read as written: a value that comes from a variable is that variable's doing.
                value, diagnostics = attribute.expr.value(None)
                if diagnostics.has_errors() or value.is_null() or not value.is_wholly_known():
                    continue
                if value.type is not hcl.STRING:
                    continue
                text = value.as_string()
                if name in judged.constraints.numbers and not is_number(text):
                    wanted = "a number"
                elif name in judged.constraints.booleans and text not in BOOLEAN_TEXTS:
                    wanted = "true or false"
                else:
                    continue
                findings.append(
                    schema_finding(
                        file_input,
                        judged.resource,
                        attribute.src_range.start.line,
                        "invalid_argument_type",
                        f'"{name}" on {judged.resource.type} takes {wanted}, not "{text[:60]}" — '
                        "terraform validate refuses it",
                    )
                )
        return [*findings, *_arguments_of_the_wrong_kind(file_input, knowledge_base)]


_NAMES = {"string": "a text", "number": "a number", "bool": "true or false"}
_SHAPES = {"list": "a list", "map": "a map"}


def _why_refused(expression: Expression, wanted: str, reader: KindReader) -> str:
    """How a value differs from the kind its argument wants, or "" when Terraform converts it."""
    while isinstance(expression, ParenthesesExpr):
        expression = expression.wrapped
    given = reader.kind(expression)
    shape = wanted_shape(wanted)
    if not given or shape == "any":
        return ""
    if shape in _NAMES:
        if given in _SHAPES:
            return f"takes {_NAMES[shape]}, and is given {_SHAPES[given]}"
        text = written_text(expression)
        if text is None or shape == "string":
            return ""
        converts = text in BOOLEAN_TEXTS if shape == "bool" else is_number(text)
        return "" if converts else f'takes {_NAMES[shape]}, not "{text[:60]}"'
    if given != shape:
        return f"takes {_SHAPES[shape]}, and is given {(_NAMES | _SHAPES)[given]}"
    inner = wanted.partition("(")[2].rstrip(")")
    if inner not in _NAMES:
        return ""
    if isinstance(expression, TupleConsExpr):
        elements = [(f"element {n}", element) for n, element in enumerate(expression.exprs)]
    elif isinstance(expression, ObjectConsExpr):
        elements = [
            (f'"{_name_of_key(item.key) or "a value"}"', item.value_expr)
            for item in expression.items
        ]
    else:
        return ""
    for name, element in elements:
        problem = _why_refused(element, inner, reader)
        if problem:
            return f"takes {_SHAPES[shape]} of {inner}s, and {name} {problem.partition(', ')[2]}"
    return ""


def _arguments_of_the_wrong_kind(
    file_input: FileInput, knowledge_base: KnowledgeBase | None
) -> list[Finding]:
    declarations = whole_module(file_input)
    reader = KindReader(declarations or Declarations(), locals_of(file_input), knowledge_base)
    findings = []
    for level in _levels(file_input, knowledge_base):
        for name, (expression, line) in level.written.items():
            wanted = level.accepted.kinds.get(name, "any")
            if wanted in BLOCKS:
                continue
            problem = _why_refused(expression, wanted, reader)
            if problem:
                findings.append(
                    refused_finding(
                        file_input,
                        line,
                        "invalid_argument_type",
                        level.address,
                        f'"{name}" on {level.where} {problem} — {level.refusal(expression)}',
                    )
                )
    return findings


class ModuleArgumentTypeRule:
    """`subnet_ids = "subnet-1"` for a module of the repository that declares a list(string)."""

    reads_only_the_text = True

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        body = parse_body(file_input.path, file_input.head_source)
        if body is None or not file_input.repo_dir:
            return []
        declarations = whole_module(file_input) or Declarations()
        reader = KindReader(declarations, locals_of(file_input), knowledge_base)
        findings = []
        for block in body.blocks_of_type("module"):
            called = called_module(file_input, block)
            for name, attribute in block.body.attributes.items():
                variable = called.variables.get(name) if called is not None else None
                declared = variable.body.attributes.get("type") if variable is not None else None
                if declared is None:
                    continue
                problem = mismatch(attribute.expr, declared.expr, f'"{name}"', reader.kind)
                given = _declared_type(attribute.expr, declarations)
                if not problem and given is not None:
                    problem = conversion_problem(given, declared.expr, f'"{name}"')
                if problem:
                    findings.append(
                        refused_finding(
                            file_input,
                            attribute.src_range.start.line,
                            "module_argument_type",
                            address_of(block),
                            f"{address_of(block)}: {problem} — the module declares another type, "
                            f"and {who_refuses(attribute.expr)}",
                        )
                    )
        return findings


def _declared_type(expression: Expression, declarations: Declarations) -> Expression | None:
    """The type the module declares for `var.name`, when it is given as it is."""
    while isinstance(expression, ParenthesesExpr):
        expression = expression.wrapped
    if not isinstance(expression, ScopeTraversalExpr) or len(expression.traversal) != 2:
        return None
    step = expression.traversal[1]
    if expression.traversal.root_name != "var" or not isinstance(step, TraverseAttr):
        return None
    variable = declarations.variables.get(step.name)
    type_ = variable.body.attributes.get("type") if variable is not None else None
    return type_.expr if type_ is not None else None


_KINDS_TAKEN = {
    "list": ("a list", {"list"}),
    "map": ("a map", {"map"}),
    "scalar": ("a text", {"string", "number", "bool"}),
    "number": ("a number", {"string", "number"}),
    "sized": ("a list, a map or a text", {"list", "map", "string"}),
}


class FunctionArgumentTypeRule:
    """`join(",", var.name)` where var.name is a text, `merge([...], [...])`."""

    reads_only_the_text = True

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        body = parse_body(file_input.path, file_input.head_source)
        if body is None:
            return []
        declarations = whole_module(file_input) or Declarations()
        reader = KindReader(declarations, locals_of(file_input), knowledge_base)
        findings = []
        for block in body.blocks:
            for name, attribute in attributes_within(block):
                if block.type == "variable" and name == "type":
                    continue  # list(string) is a type, not a call.
                for call in _calls_that_must_work(attribute.expr):
                    problem = _problem_with_arguments(call, reader)
                    if problem:
                        findings.append(
                            refused_finding(
                                file_input,
                                call.range.start.line,
                                "function_argument_type",
                                address_of(block),
                                f"{problem} — Terraform fails when it evaluates this call",
                            )
                        )
        return findings


def _calls_that_must_work(expression: Expression) -> Iterator[FunctionCallExpr]:
    """The calls of an expression, but those try() and can() are given to test."""
    if isinstance(expression, FunctionCallExpr):
        if expression.name in ("try", "can"):
            return
        yield expression
    for child in children_of(expression):
        yield from _calls_that_must_work(child)


def _problem_with_arguments(call: FunctionCallExpr, reader: KindReader) -> str:
    name = call.name.removeprefix("core::")
    if name == "index" and call.args and written_text(call.args[0]) is not None:
        return ""  # `var.a == "" ? index("error:", "a is missing") : 0` is meant to fail.
    kinds = ARGUMENT_KINDS.get(name, ())
    # `merge(local.all...)`: the last argument is a list of arguments.
    arguments = call.args[:-1] if call.expand_final else call.args
    for position, argument in enumerate(arguments if kinds else []):
        wanted, accepted = _KINDS_TAKEN.get(kinds[min(position, len(kinds) - 1)], ("", set()))
        given = reader.kind(argument)
        if wanted and given and given not in accepted:
            return (
                f"argument {position + 1} of {name}() is {wanted}, and is given "
                f"{(_NAMES | _SHAPES)[given]}"
            )
    return ""


def who_refuses(value: Expression) -> str:
    """`terraform validate` does not know the value of a resource, and leaves it to the plan."""
    if any(
        traversal.root_name not in ("var", "each", "count", "path")
        for traversal in value.variables()
    ):
        return "the plan fails"
    return "terraform validate refuses it"


# --- values ---------------------------------------------------------------


class ValueNotAcceptedRule:
    """`ip_address_type = "public"` where Azure knows "Public", "Private" and "None"."""

    reads_only_the_text = True

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings = []
        for level in _levels(file_input, knowledge_base):
            for name, (expression, line) in level.written.items():
                problem = _value_problem(expression, name, level.accepted)
                if problem:
                    findings.append(
                        refused_finding(
                            file_input,
                            line,
                            "value_not_accepted",
                            level.address,
                            f'"{name}" on {level.where} {problem} — '
                            f"{level.refusal_by_the_provider()}",
                        )
                    )
        return findings


def _value_problem(expression: Expression, name: str, accepted: ArgumentsAt) -> str:
    """Why the provider refuses a value written in full, or "" when it does not."""
    elements = expression.exprs if isinstance(expression, TupleConsExpr) else [expression]
    for element in elements:
        number = written_number(element)
        text = written_text(element)
        problem = ""
        if number is not None:
            problem = _number_problem(number, name, accepted)
        elif text:
            # Providers take an empty text for an argument that is not written.
            problem = _text_problem(text, name, accepted)
        if problem:
            return problem
    return ""


def _number_problem(number: Decimal, name: str, accepted: ArgumentsAt) -> str:
    if name in accepted.whole and number != number.to_integral_value():
        return f"takes a whole number, not {number}"
    listed = accepted.values.get(name, [])
    if listed and all(value.isdigit() for value in listed) and number not in map(Decimal, listed):
        return f"cannot be {number}: the provider accepts {', '.join(listed)}"
    lowest, highest = accepted.ranges.get(name, (None, None))
    if lowest is not None and number < lowest:
        return f"cannot be {number}: the lowest value is {lowest:g}"
    if highest is not None and number > highest:
        return f"cannot be {number}: the highest value is {highest:.15g}"
    return ""


def _text_problem(text: str, name: str, accepted: ArgumentsAt) -> str:
    shown = text if len(text) <= 60 else f"{text[:57]}..."
    if name in accepted.values:
        return _not_among(text, accepted.values[name], name in accepted.any_case)
    shortest, longest = accepted.lengths.get(name, (None, None))
    if shortest is not None and len(text) < shortest:
        return f'cannot be "{shown}": it has {len(text)} characters, and needs {shortest}'
    if longest is not None and len(text) > longest:
        return f'cannot be "{shown}": it has {len(text)} characters, and {longest} is the most'
    refused = next((c for c in accepted.refused_characters.get(name, "") if c in text), "")
    if refused:
        held = {" ": "a space", "A": "a capital letter"}.get(refused, f'"{refused}"')
        return f'cannot be "{shown}": it cannot hold {held}'
    pattern = accepted.patterns.get(name, "")
    if pattern and not re.search(pattern, text):
        return f'cannot be "{shown}": it must match {pattern}'
    format_ = accepted.formats.get(name, "")
    if format_ and not _has_format(text, format_):
        described = _FORMATS.get(format_, f"an identifier such as {format_}")
        return f'cannot be "{shown}": it takes {described}'
    return ""


def _not_among(text: str, known: list[str], in_any_case: bool) -> str:
    if text in known:
        return ""
    same = next((value for value in known if value.lower() == text.lower()), "")
    if same and in_any_case:
        return ""
    closest = same or closest_known(text, set(known), 2)
    if closest:
        return f'cannot be "{text}", did you mean "{closest}"?'
    shown = ", ".join(f'"{value}"' for value in known[:8])
    more = f" and {len(known) - 8} more" if len(known) > 8 else ""
    return f'cannot be "{text}": the provider accepts {shown}{more}'


_FORMATS = {
    "arn": "an ARN, arn:aws:...",
    "cidr": "a CIDR block such as 10.0.0.0/16",
    "ip": "an IP address",
    "json": "JSON",
    "rfc3339": "a date such as 2026-01-31T00:00:00Z",
    "uuid": "a UUID",
}


def _has_format(text: str, format_: str) -> bool:
    if format_ == "arn":
        return text.startswith("arn:") and text.count(":") >= 5
    if format_ == "uuid":
        return re.fullmatch(r"[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", text) is not None
    if format_ == "rfc3339":
        # Terraform's own functions refuse a date without a time zone too.
        return re.match(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d", text) is not None
    if format_ == "json":
        try:
            json.loads(text)
        except ValueError:
            return False
        return True
    if format_ in ("cidr", "ip"):
        try:
            if format_ == "ip":
                ipaddress.ip_address(text)
            else:
                ipaddress.ip_network(text, strict=False)
        except ValueError:
            return False
        return format_ == "ip" or "/" in text
    return text.count("/") == format_.count("/")
