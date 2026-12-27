"""Expressions Terraform refuses: calls to functions that do not exist, cycles, loops over the wrong
kind of value, defaults of the wrong type, and secrets in outputs that do not say so.

Like the checks of validity.py, each one speaks only when every file it depends on can be read and
the answer is certain, and starts `experimental`.
"""

from __future__ import annotations

import dataclasses
import re
from collections.abc import Iterator, Mapping

from .. import hcl
from ..hcl import Expression
from ..hcl.ast import (
    Block,
    Body,
    ConditionalExpr,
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
    TemplateWrapExpr,
    TupleConsExpr,
)
from ..hcl.exprutil import expr_as_keyword
from ..hcl.traversal import Traversal, TraverseAttr
from ..providerversion import allows_major_or_later
from ..report.finding import Category, Finding, Severity
from ..schema import KnowledgeBase
from .base import FileInput
from .known_aws import closest_known
from .terraform_functions import ARGUMENT_COUNTS, RETURNED_KINDS
from .validity import Declarations, parse_body, references_in, whole_module

#: How far a value is followed from one local to the next.
_MAX_DEPTH = 10

_LOOPING_BLOCKS = ("resource", "data", "module", "ephemeral")


def refused_finding(
    file_input: FileInput, line: int, rule_name: str, resource: str, message: str
) -> Finding:
    return Finding(
        file=file_input.path,
        line=line,
        category=Category.UNKNOWN_ATTRIBUTE,
        rule_name=rule_name,
        severity=Severity.HIGH,
        resource=resource,
        message=message,
    )


def address_of(block: Block) -> str:
    if block.type == "resource":
        return ".".join(block.labels)
    prefix = {"variable": "var"}.get(block.type, block.type)
    return ".".join((prefix, *block.labels))


def expressions_within(expression: Expression) -> Iterator[Expression]:
    """An expression and every expression inside it."""
    pending: list[object] = [expression]
    while pending:
        node = pending.pop()
        if isinstance(node, list):
            pending.extend(node)
        elif isinstance(node, (Expression, ObjectConsItem)):
            if isinstance(node, Expression):
                yield node
            names = [item.name for item in dataclasses.fields(node)]  # type: ignore[arg-type]
            pending.extend(getattr(node, name) for name in names)


def attributes_within(block: Block) -> Iterator[tuple[str, hcl.Attribute]]:
    """The arguments of a block and of the blocks inside it."""
    yield from block.body.attributes.items()
    for nested in block.body.blocks:
        yield from attributes_within(nested)


# --- functions ------------------------------------------------------------


class UnknownFunctionCallRule:
    """A call to a function that does not exist, or with the wrong number of arguments."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        body = parse_body(file_input.path, file_input.head_source)
        if body is None:
            return []
        known = dict(ARGUMENT_COUNTS)
        if _accepts_terraform_before_0_15(file_input):
            known.update(dict.fromkeys(_REMOVED_FUNCTIONS, (0, None)))
        findings: list[Finding] = []
        for block in body.blocks:
            for name, attribute in attributes_within(block):
                if block.type == "variable" and name == "type":
                    continue  # list(string) is a type, not a call.
                for node in expressions_within(attribute.expr):
                    if not isinstance(node, FunctionCallExpr):
                        continue
                    problem = _problem_with_call(node, known)
                    if problem:
                        findings.append(
                            refused_finding(
                                file_input,
                                node.range.start.line,
                                "unknown_function_call",
                                address_of(block),
                                f"{problem} — Terraform fails when it evaluates this call",
                            )
                        )
        return sorted(findings, key=lambda finding: finding.line)


#: Functions Terraform 0.15 removed, and what replaces them.
_REMOVED_FUNCTIONS = {"list": "tolist([...])", "map": "tomap({...})"}


def _accepts_terraform_before_0_15(file_input: FileInput) -> bool:
    """Whether the module's `required_version` names a 0.x version it was written for."""
    for path, source in file_input.module_sources.items():
        body = parse_body(path, source)
        for block in body.blocks_of_type("terraform") if body is not None else []:
            required = block.body.attributes.get("required_version")
            if required is None:
                continue
            value, diagnostics = required.expr.value(None)
            if not diagnostics.has_errors() and not allows_major_or_later(
                hcl.to_string(value)[0], 1
            ):
                return True
    return False


def _problem_with_call(call: FunctionCallExpr, known: Mapping[str, tuple[int, int | None]]) -> str:
    name = call.name.removeprefix("core::")
    if "::" in name:
        return ""  # A provider's own function.
    if name not in known:
        if name in _REMOVED_FUNCTIONS:
            return f"Terraform 0.15 removed {name}(), use {_REMOVED_FUNCTIONS[name]}"
        closest = closest_known(name, set(known), 2)
        hint = f", did you mean {closest}()?" if closest else ""
        return f"Terraform has no function named {name}(){hint}"
    fewest, most = known[name]
    given = len(call.args)
    if call.expand_final:
        # `max(var.numbers...)`: the last argument stands for any number of them.
        given -= 1
        fewest = 0
    if fewest <= given and (most is None or given <= most):
        return _format_mismatch(call) if name == "format" else ""
    if most is None:
        expected = f"at least {fewest}"
    else:
        expected = str(fewest) if fewest == most else f"{fewest} to {most}"
    return f"{name}() takes {expected} argument(s) and is given {given}"


#: What format() replaces with a value: "%s", "%03d", "%.2f". "%%" is a percent sign.
_FORMAT_VERB_RE = re.compile(r"%(?:%|[-+# 0]*\d*(?:\.\d+)?[a-zA-Z])")


def _format_mismatch(call: FunctionCallExpr) -> str:
    """`format("%s-%s", var.name)`. Says nothing of a text that is not written there in full, or that
    numbers its values, "%[1]s"."""
    written = call.args[0]
    if call.expand_final or not isinstance(written, TemplateExpr):
        return ""
    if not all(isinstance(part, LiteralValueExpr) for part in written.parts):
        return ""
    text = "".join(str(part.value_.raw) for part in written.parts)  # type: ignore[attr-defined]
    if "%[" in text or "*" in "".join(re.findall(r"%\S{0,4}", text)):
        return ""
    wanted = sum(verb != "%%" for verb in _FORMAT_VERB_RE.findall(text))
    given = len(call.args) - 1
    if wanted == given:
        return ""
    return f"the text of format() takes {wanted} value(s) and is given {given}"


# --- cycles ---------------------------------------------------------------


class DependencyCycleRule:
    """Locals and resources that each need the other to be known first."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        declarations = whole_module(file_input)
        if declarations is None:
            return []
        needs: dict[str, list[str]] = {}
        for path, source in file_input.module_sources.items():
            body = parse_body(path, source)
            if body is not None:
                _add_dependencies(needs, body, declarations)
        findings: list[Finding] = []
        for members in _cycles(needs):
            # The cycle is reported once, where its first member is declared.
            first = min(members, key=lambda address: declarations.names[address])
            path, line = declarations.names[first]
            if path != file_input.path:
                continue
            start = members.index(first)
            shown = " → ".join([*members[start:], *members[:start], first])
            message = (
                f"{first} refers to itself"
                if len(members) == 1
                else f"these need each other to be known first: {shown}"
            )
            findings.append(
                refused_finding(
                    file_input,
                    line,
                    "dependency_cycle",
                    first,
                    f"{message} — Terraform refuses a cycle",
                )
            )
        return findings


def _add_dependencies(needs: dict[str, list[str]], body: Body, declarations: Declarations) -> None:
    """Record what each local, resource and data source of a file reads.

    Modules are left out: two modules may each read an output of the other, as long as those
    outputs do not depend on each other.
    """

    def add(address: str, traversals: Iterator[Traversal]) -> None:
        targets = needs.setdefault(address, [])
        for traversal in traversals:
            target = _node(traversal)
            if target in declarations.names and target not in targets:
                targets.append(target)

    for block in body.blocks:
        if block.type == "locals":
            for name, attribute in block.body.attributes.items():
                add(f"local.{name}", iter(attribute.expr.variables()))
        elif block.type in ("resource", "data") and len(block.labels) == 2:
            address = address_of(block)
            add(address, references_in(_without_provisioners(block), frozenset()))
            # A provisioner runs once its resource exists, so it may read it by name.
            for nested in block.body.blocks:
                if nested.type in _PROVISIONER_BLOCKS:
                    add(
                        address,
                        (t for t in references_in(nested, frozenset()) if _node(t) != address),
                    )


_PROVISIONER_BLOCKS = ("connection", "provisioner")


def _without_provisioners(block: Block) -> Block:
    kept = [nested for nested in block.body.blocks if nested.type not in _PROVISIONER_BLOCKS]
    return dataclasses.replace(block, body=dataclasses.replace(block.body, blocks=kept))


def _node(traversal: Traversal) -> str:
    """The local, resource or data source a reference reads, or ""."""
    names = [traversal.root_name]
    for step in traversal[1:3]:
        if not isinstance(step, TraverseAttr):
            break
        names.append(step.name)
    if names[0] in ("var", "module", "each", "count", "self", "path", "terraform"):
        return ""
    wanted = 3 if names[0] == "data" else 2
    return ".".join(names[:wanted]) if len(names) >= wanted else ""


def _cycles(needs: dict[str, list[str]]) -> list[list[str]]:
    """One cycle for each group of addresses that need each other, in the order they are read."""
    finished: set[str] = set()
    cycles: list[list[str]] = []
    for start in sorted(needs):
        if start in finished:
            continue
        path = [start]
        position = {start: 0}
        remaining = [iter(needs[start])]
        while path:
            following = next(remaining[-1], None)
            if following is None:
                remaining.pop()
                done = path.pop()
                del position[done]
                finished.add(done)
            elif following in position:
                members = path[position[following] :]
                if not any(set(members) & set(known) for known in cycles):
                    cycles.append(members)
            elif following not in finished and following in needs:
                position[following] = len(path)
                path.append(following)
                remaining.append(iter(needs[following]))
    return cycles


# --- loops ----------------------------------------------------------------


class InvalidForEachTypeRule:
    """A `for_each` over a list, a number or a text: it takes a map or a set."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        body = parse_body(file_input.path, file_input.head_source)
        declarations = whole_module(file_input)
        if body is None or declarations is None:
            return []
        locals_by_name = locals_of(file_input)
        findings: list[Finding] = []
        for block in body.blocks:
            # A `dynamic` block does take a list.
            written = block.body.attributes.get("for_each")
            if written is None or block.type not in _LOOPING_BLOCKS:
                continue
            kind = _kind(written.expr, declarations, locals_by_name, 0)
            if kind in ("", "map"):
                continue
            fix = "wrap it in toset(), or build a map" if kind == "list" else "give it a map or set"
            findings.append(
                refused_finding(
                    file_input,
                    written.src_range.start.line,
                    "invalid_for_each_type",
                    address_of(block),
                    f"for_each on {address_of(block)} is given a {kind}, and takes a map or a set of "
                    f"strings — {fix}",
                )
            )
        return findings


def locals_of(file_input: FileInput) -> dict[str, Expression]:
    """What each local of the module is given."""
    found: dict[str, Expression] = {}
    for path, source in file_input.module_sources.items():
        body = parse_body(path, source)
        for block in body.blocks_of_type("locals") if body is not None else []:
            for name, attribute in block.body.attributes.items():
                found[name] = attribute.expr
    return found


def _kind(
    expression: Expression,
    declarations: Declarations,
    locals_by_name: dict[str, Expression],
    depth: int,
) -> str:
    """The kind of value an expression is certain to give: "list", "map", "string", "number" or
    "bool", or "" when that is not certain."""
    if depth > _MAX_DEPTH:
        return ""

    def kind_of(inner: Expression) -> str:
        return _kind(inner, declarations, locals_by_name, depth + 1)

    if isinstance(expression, (ParenthesesExpr, TemplateWrapExpr)):
        return kind_of(expression.wrapped)
    if isinstance(expression, (TupleConsExpr, SplatExpr)):
        return "list"
    if isinstance(expression, ObjectConsExpr):
        return "map"
    if isinstance(expression, ForExpr):
        return "map" if expression.is_object else "list"
    if isinstance(expression, TemplateExpr):
        return "string"
    if isinstance(expression, LiteralValueExpr):
        value = expression.value_
        if value.is_null():
            return ""
        kinds = {hcl.STRING: "string", hcl.NUMBER: "number", hcl.BOOL: "bool"}
        return next((name for kind, name in kinds.items() if value.type is kind), "")
    if isinstance(expression, FunctionCallExpr):
        return RETURNED_KINDS.get(expression.name.removeprefix("core::"), "")
    if isinstance(expression, ConditionalExpr):
        kind = kind_of(expression.true_result)
        return kind if kind == kind_of(expression.false_result) else ""
    if isinstance(expression, ScopeTraversalExpr) and len(expression.traversal) == 2:
        step = expression.traversal[1]
        if not isinstance(step, TraverseAttr):
            return ""
        if expression.traversal.root_name == "local" and step.name in locals_by_name:
            return kind_of(locals_by_name[step.name])
        if expression.traversal.root_name == "var" and step.name in declarations.variables:
            declared = declarations.variables[step.name].body.attributes.get("type")
            return _declared_kind(declared.expr) if declared is not None else ""
    return ""


def _declared_kind(constraint: Expression) -> str:
    """The kind of value a variable's `type` admits."""
    name = (
        constraint.name if isinstance(constraint, FunctionCallExpr) else expr_as_keyword(constraint)
    )
    return {
        "list": "list",
        "tuple": "list",
        "map": "map",
        "object": "map",
        "string": "string",
        "number": "number",
        "bool": "bool",
    }.get(name, "")


class LoopValueOutsideLoopRule:
    """`count.index` or `each.key` where no `count` or `for_each` gives them a value."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        body = parse_body(file_input.path, file_input.head_source)
        if body is None:
            return []
        findings: list[Finding] = []
        for block in body.blocks:
            if block.type not in (*_LOOPING_BLOCKS, "locals", "output"):
                continue
            loops = block.type in _LOOPING_BLOCKS
            reported: set[str] = set()
            for traversal in references_in(block, frozenset()):
                root = traversal.root_name
                argument = {"count": "count", "each": "for_each"}.get(root)
                if argument is None or root in reported:
                    continue
                if loops and argument in block.body.attributes:
                    continue
                reported.add(root)
                where = (
                    f"{address_of(block)} has no {argument}"
                    if loops
                    else f"a {block.type} block cannot have one"
                )
                findings.append(
                    refused_finding(
                        file_input,
                        traversal.range.start.line,
                        "loop_value_outside_loop",
                        address_of(block),
                        f"{traversal.render()} only exists in a block with {argument}, and {where} "
                        "— terraform validate refuses it",
                    )
                )
        return findings


# --- variable defaults ----------------------------------------------------


class InvalidVariableDefaultRule:
    """A variable whose default is not of the type it declares."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        body = parse_body(file_input.path, file_input.head_source)
        if body is None:
            return []
        findings: list[Finding] = []
        for block in body.blocks_of_type("variable"):
            constraint = block.body.attributes.get("type")
            default = block.body.attributes.get("default")
            if constraint is None or default is None:
                continue
            problem = _mismatch(default.expr, constraint.expr, "the default")
            if problem:
                findings.append(
                    refused_finding(
                        file_input,
                        default.src_range.start.line,
                        "invalid_variable_default",
                        address_of(block),
                        f"{address_of(block)}: {problem} — terraform validate refuses it",
                    )
                )
        return findings


def _mismatch(written: Expression, constraint: Expression, what: str) -> str:
    """Why a written value does not convert to a type, or "" when it does or may."""
    while isinstance(written, (ParenthesesExpr, TemplateWrapExpr)):
        written = written.wrapped
    if isinstance(written, TupleConsExpr):
        kind = "list"
    elif isinstance(written, ObjectConsExpr):
        kind = "map"
    else:
        value, diagnostics = written.value(None)
        if diagnostics.has_errors() or not value.is_wholly_known() or value.is_null():
            return ""
        kinds = {hcl.STRING: "string", hcl.NUMBER: "number", hcl.BOOL: "bool"}
        kind = next((name for type_, name in kinds.items() if value.type is type_), "")
        text, _ = hcl.to_string(value)

    wanted = (
        constraint.name if isinstance(constraint, FunctionCallExpr) else expr_as_keyword(constraint)
    )
    if not kind or wanted in ("", "any"):
        return ""
    if wanted in ("string", "number", "bool"):
        if kind in ("list", "map"):
            return f"{what} is a {kind}, not a {wanted}"
        if wanted == "string" or kind == wanted:
            return ""
        converts = kind == "string" and (
            _reads_as_number(text) if wanted == "number" else text in ("true", "false", "1", "0")
        )
        return "" if converts else f'{what} "{text}" is not a {wanted}'
    if wanted in ("list", "set", "tuple") and kind != "list":
        return f"{what} is a {kind}, not a {wanted}"
    if wanted in ("map", "object") and kind != "map":
        return f"{what} is a {kind}, not a {wanted}"
    if not isinstance(constraint, FunctionCallExpr) or len(constraint.args) != 1:
        return ""
    inner = constraint.args[0]
    if isinstance(written, TupleConsExpr):
        return _tuple_mismatch(written, inner, wanted, what)
    if isinstance(written, ObjectConsExpr):
        return _object_mismatch(written, inner, wanted, what)
    return ""


def _tuple_mismatch(written: TupleConsExpr, inner: Expression, wanted: str, what: str) -> str:
    if wanted != "tuple":
        types = [inner] * len(written.exprs)
    elif isinstance(inner, TupleConsExpr):
        types = inner.exprs
        if len(types) != len(written.exprs):
            return f"{what} has {len(written.exprs)} element(s), and its type {len(types)}"
    else:
        return ""
    for position, (element, type_) in enumerate(zip(written.exprs, types, strict=True)):
        problem = _mismatch(element, type_, f"element {position} of {what}")
        if problem:
            return problem
    return ""


def _object_mismatch(written: ObjectConsExpr, inner: Expression, wanted: str, what: str) -> str:
    values: dict[str, Expression] = {}
    for item in written.items:
        key, diagnostics = item.key.value(None)
        if diagnostics.has_errors() or key.type is not hcl.STRING or key.is_null():
            return ""
        values[key.as_string()] = item.value_expr
    if wanted == "map":
        types = dict.fromkeys(values, inner)
    elif isinstance(inner, ObjectConsExpr):
        types = {expr_as_keyword(item.key): item.value_expr for item in inner.items}
    else:
        return ""
    for name, type_ in types.items():
        if isinstance(type_, FunctionCallExpr) and type_.name == "optional":
            if not type_.args:
                return ""
            type_ = type_.args[0]
        elif name and name not in values:
            return f'{what} has no "{name}", which its type requires'
        if name in values:
            problem = _mismatch(values[name], type_, f'"{name}" in {what}')
            if problem:
                return problem
    return ""


def _reads_as_number(text: str) -> bool:
    try:
        float(text)
    except ValueError:
        return False
    return text.strip().lower().lstrip("+-") not in ("nan", "inf", "infinity")


# --- outputs --------------------------------------------------------------

#: Attributes their provider marks as sensitive. A short list of the ones people do output.
_SENSITIVE_ATTRIBUTES: dict[str, frozenset[str]] = {
    "random_password": frozenset({"result", "bcrypt_hash"}),
    "tls_private_key": frozenset(
        {"private_key_pem", "private_key_openssh", "private_key_pem_pkcs8"}
    ),
    "aws_db_instance": frozenset({"password"}),
    "aws_rds_cluster": frozenset({"master_password"}),
    "aws_iam_access_key": frozenset({"secret", "ses_smtp_password_v4"}),
    "aws_secretsmanager_secret_version": frozenset({"secret_string", "secret_binary"}),
    "aws_ssm_parameter": frozenset({"value"}),
    "azurerm_storage_account": frozenset(
        {"primary_access_key", "secondary_access_key", "primary_connection_string"}
    ),
    "azurerm_kubernetes_cluster": frozenset({"kube_config_raw", "kube_admin_config_raw"}),
    "google_service_account_key": frozenset({"private_key"}),
}


class SensitiveOutputNotMarkedRule:
    """An output of a root module that shows a sensitive value without `sensitive = true`."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        # In a called module the mark follows the value to the caller, and nothing is refused.
        if file_input.is_called_module or "modules" in file_input.path.split("/")[:-1]:
            return []
        body = parse_body(file_input.path, file_input.head_source)
        declarations = whole_module(file_input)
        if body is None or declarations is None:
            return []
        locals_by_name = locals_of(file_input)
        findings: list[Finding] = []
        for block in body.blocks_of_type("output"):
            value = block.body.attributes.get("value")
            if value is None or {"sensitive", "ephemeral"} & block.body.attributes.keys():
                continue
            source = _sensitive_source(value.expr, declarations, locals_by_name, 0)
            if source:
                findings.append(
                    refused_finding(
                        file_input,
                        value.src_range.start.line,
                        "sensitive_output_not_marked",
                        address_of(block),
                        f"{address_of(block)} shows {source}, which is sensitive, without "
                        "sensitive = true — the plan fails",
                    )
                )
        return findings


def _sensitive_source(
    expression: Expression,
    declarations: Declarations,
    locals_by_name: dict[str, Expression],
    depth: int,
) -> str:
    """The sensitive value an expression is certain to carry, or ""."""
    nodes = list(expressions_within(expression))
    if depth > _MAX_DEPTH or any(
        isinstance(node, (ForExpr, SplatExpr))
        or (isinstance(node, FunctionCallExpr) and node.name in ("nonsensitive", "issensitive"))
        for node in nodes
    ):
        return ""
    for node in nodes:
        traversal = _attribute_read(node)
        if traversal is None:
            continue
        names = [step.name for step in traversal[1:] if isinstance(step, TraverseAttr)]
        root = traversal.root_name
        if root == "var" and names and names[0] in declarations.variables:
            marked = declarations.variables[names[0]].body.attributes.get("sensitive")
            if marked is not None and _is_true(marked.expr):
                return f"var.{names[0]}"
        elif root == "local" and len(traversal) == 2 and names and names[0] in locals_by_name:
            source = _sensitive_source(
                locals_by_name[names[0]], declarations, locals_by_name, depth + 1
            )
            if source:
                return source
        else:
            path = [root, *names]
            if root == "data":
                path = path[1:]
            if len(path) >= 3 and path[2] in _SENSITIVE_ATTRIBUTES.get(path[0], ()):
                return ".".join([*(["data"] if root == "data" else []), *path[:3]])
    return ""


def _attribute_read(node: Expression) -> Traversal | None:
    """The reference a node makes. `random_password.db[0].result` is read as if it had no index."""
    if isinstance(node, ScopeTraversalExpr):
        return node.traversal
    if (
        isinstance(node, RelativeTraversalExpr)
        and isinstance(node.source, IndexExpr)
        and isinstance(node.source.collection, ScopeTraversalExpr)
    ):
        return Traversal([*node.source.collection.traversal, *node.traversal])
    return None


def _is_true(expression: Expression) -> bool:
    value, diagnostics = expression.value(None)
    return not diagnostics.has_errors() and hcl.to_string(value)[0] == "true"


__all__ = [
    "DependencyCycleRule",
    "InvalidForEachTypeRule",
    "InvalidVariableDefaultRule",
    "LoopValueOutsideLoopRule",
    "SensitiveOutputNotMarkedRule",
    "UnknownFunctionCallRule",
]
