"""What a configuration reads of a resource or a data source, followed to the end of its path.

`undeclared_reference` checks the first name, `aws_eks_cluster.main.endpoint`. This rule checks what
comes after it, `aws_eks_cluster.main.certificate_authority[0].data`, and what is read through a loop:
`[for eip in aws_eip.main : eip.id]`, `values(aws_eip.main)[*].id`, `each.value.id`.

An output that shows a sensitive value without saying so is found the same way.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, replace
from enum import Enum, auto

from .. import hcl, providerversion
from ..hcl import Expression
from ..hcl.ast import (
    Block,
    ForExpr,
    FunctionCallExpr,
    IndexExpr,
    ObjectConsExpr,
    ParenthesesExpr,
    RelativeTraversalExpr,
    ScopeTraversalExpr,
    SplatExpr,
    TupleConsExpr,
)
from ..hcl.exprutil import expr_as_keyword
from ..hcl.traversal import TraverseAttr, TraverseIndex, TraverseRoot
from ..report.finding import Finding
from ..schema import KnowledgeBase, signatures
from ..schema.arguments import BLOCKS, OBJECT_BLOCK, SET_BLOCK, SINGLE_SET_BLOCK, Arguments
from .base import FileInput
from .expression_validity import address_of, locals_of, refused_finding
from .guards import children_of
from .known_aws import closest_known
from .validity import Declarations, may_be_installed, parse_body, whole_module
from .walk import expressions_within


class Mark(Enum):
    #: Each element in turn: `[*]`, or the variable of a loop.
    EACH = auto()
    #: One element, by a number or a key.
    INDEX = auto()
    #: `tolist(...)`: a set can then be read with a number.
    AS_LIST = auto()


@dataclass(frozen=True, slots=True)
class Path:
    """A reference: its names, and between them how elements are taken."""

    steps: tuple[str | Mark, ...]
    line: int
    #: Whether a loop variable stands for the first names.
    through_a_loop: bool = False
    #: Whether the next `[0]` takes one of the values read so far, as in `aws_eip.a.*.id[0]`.
    is_a_list_of_values: bool = False
    #: Whether it is inside a try() or a can().
    is_tested: bool = False

    @property
    def is_direct(self) -> bool:
        """Whether nothing in the path depends on how many elements there are."""
        return not self.through_a_loop and Mark.EACH not in self.steps

    def then(self, *steps: str | Mark) -> Path:
        return replace(self, steps=(*self.steps, *steps))


#: How far a value is followed from one local to the next.
_MAX_DEPTH = 10

#: The variable of a loop -> what it stands for. "each" and the iterator of a `dynamic` block hold
#: the element under `.value`.
_Loops = dict[str, Path]
_HOLDS_A_VALUE = " value"


def path_of(node: Expression, loops: _Loops) -> Path | None:
    """The reference an expression makes, or None when it is something else."""
    if isinstance(node, ParenthesesExpr):
        return path_of(node.wrapped, loops)
    if isinstance(node, ScopeTraversalExpr):
        root = node.traversal.root_name
        steps = _steps(node.traversal[1:])
        line = node.range.start.line
        if root in loops:
            known = loops[root]
        elif steps[:1] == ("value",) and root + _HOLDS_A_VALUE in loops:
            known, steps = loops[root + _HOLDS_A_VALUE], steps[1:]
        else:
            return Path((root, *steps), line)
        return Path((*known.steps, *steps), line, through_a_loop=True)
    if isinstance(node, RelativeTraversalExpr):
        path = path_of(node.source, loops)
        return path.then(*_steps(node.traversal)) if path is not None else None
    if isinstance(node, IndexExpr):
        path = path_of(node.collection, loops)
        if path is None:
            return None
        if path.is_a_list_of_values:
            return replace(path, is_a_list_of_values=False)
        # `aws_vpc.main["id"]` reads an attribute.
        key, diagnostics = node.key.value(None)
        is_a_name = not diagnostics.has_errors() and key.type is hcl.STRING and not key.is_null()
        return path.then(Mark.INDEX if not is_a_name else key.as_string())
    if isinstance(node, SplatExpr):
        path = path_of(node.source, loops)
        if path is None:
            return None
        return replace(path.then(Mark.EACH), is_a_list_of_values=node.is_older_form)
    if isinstance(node, FunctionCallExpr) and node.args:
        path = path_of(node.args[0], loops)
        if path is None:
            return None
        if node.name in ("one", "element"):
            if path.steps[-1] is Mark.EACH:
                return Path(path.steps, path.line, through_a_loop=True)
            if Mark.EACH in path.steps:
                return None  # One of the values read from the instances: not followed.
            return Path((*path.steps, Mark.EACH), path.line, through_a_loop=True)
        if node.name in ("tolist", "values"):
            return Path((*path.steps, Mark.AS_LIST), path.line, through_a_loop=True)
    return None


def _steps(traversal: list[TraverseRoot | TraverseAttr | TraverseIndex]) -> tuple[str | Mark, ...]:
    return tuple(Mark.INDEX if isinstance(s, TraverseIndex) else s.name for s in traversal)


def _paths_in(node: Expression, loops: _Loops) -> Iterator[Path]:
    """Every whole reference inside an expression."""
    if isinstance(node, FunctionCallExpr) and node.name in ("try", "can"):
        # The fallback replaces what fails during the plan, and `terraform validate` comes before.
        for argument in node.args:
            for tested in _paths_in(argument, loops):
                if tested.is_direct:
                    yield replace(tested, is_tested=True)
        return
    path = path_of(node, loops)
    if path is not None:
        yield path
    if isinstance(node, ForExpr):
        yield from _paths_in(node.collection, loops)
        inner = {name: known for name, known in loops.items() if name != node.key_var}
        inner.pop(node.value_var, None)
        collection = path_of(node.collection, loops)
        if collection is not None:
            inner[node.value_var] = collection.then(Mark.EACH)
        for part in (node.key_expr, node.value_expr, node.condition):
            yield from _paths_in(part, inner) if part is not None else ()
        return
    for child in children_of(node):
        if path is None or path_of(child, loops) is None:
            yield from _paths_in(child, loops)


def _paths_of_block(block: Block, loops: _Loops) -> Iterator[Path]:
    repeated = block.body.attributes.get("for_each")
    source = path_of(repeated.expr, loops) if repeated is not None else None
    name = "each"
    if block.type == "dynamic" and block.labels:
        named = block.body.attributes.get("iterator")
        roots = [t.root_name for t in named.expr.variables()] if named is not None else []
        name = roots[0] if roots else block.labels[0]
    inner = loops
    if repeated is not None:
        inner = {known: path for known, path in loops.items() if known != name + _HOLDS_A_VALUE}
        if source is not None:
            inner[name + _HOLDS_A_VALUE] = source.then(Mark.EACH)
    for argument, attribute in block.body.attributes.items():
        if argument not in ("depends_on", "ignore_changes", "iterator", "provider", "providers"):
            yield from _paths_in(attribute.expr, loops if argument == "for_each" else inner)
    for nested in block.body.blocks:
        yield from _paths_of_block(nested, inner)


class AttributeMisreadRule:
    """`aws_eks_cluster.main.certificate_authority.data`: certificate_authority is a list, and its
    element is read with [0]."""

    reads_only_the_text = True

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        body = parse_body(file_input.path, file_input.head_source)
        declarations = whole_module(file_input)
        findings: list[Finding] = []
        if body is None or declarations is None:
            return findings
        reported: set[str] = set()
        for block in body.blocks:
            if block.type in ("variable", "moved", "import", "removed", "check"):
                continue
            for path in _paths_of_block(block, {}):
                if path.steps[0] == "var" and not path.is_tested:
                    problem = _read_of_a_variable(path, declarations)
                    if problem and problem not in reported:
                        reported.add(problem)
                        findings.append(
                            refused_finding(
                                file_input,
                                path.line,
                                "attribute_misread",
                                address_of(block),
                                f"{problem} — Terraform refuses it",
                            )
                        )
                    continue
                resolved = _resolve(path, declarations, file_input, knowledge_base)
                problem = _follow(resolved, path.through_a_loop) if resolved is not None else ""
                if problem and problem not in reported:
                    reported.add(problem)
                    findings.append(
                        refused_finding(
                            file_input,
                            path.line,
                            "attribute_misread",
                            address_of(block),
                            f"{problem} — "
                            + (
                                "terraform validate refuses it"
                                if path.is_direct
                                else "the plan fails"
                            ),
                        )
                    )
        return findings


@dataclass(frozen=True, slots=True)
class _Resolved:
    """The resource or data source a path starts from, and what is read of one instance of it."""

    shown: str
    arguments: Arguments
    steps: tuple[str | Mark, ...]


def _resolve(
    path: Path,
    declarations: Declarations,
    file_input: FileInput,
    knowledge_base: KnowledgeBase | None,
) -> _Resolved | None:
    is_data = path.steps[0] == "data"
    size = 3 if is_data else 2
    named, steps = path.steps[:size], path.steps[size:]
    address = ".".join(step for step in named if isinstance(step, str))
    if len(named) < size or address not in declarations.names:
        return None
    type_ = str(named[-2])
    provider = providerversion.schema_provider_of(
        type_, declarations.provider_references.get(address, "")
    )
    version = signatures.provider_version(provider)
    if not may_be_installed(provider, version, file_input.provider_constraints):
        return None
    if is_data:
        arguments = signatures.data_source_arguments(provider, type_)
    else:
        arguments = knowledge_base.arguments(type_, provider) if knowledge_base else None
    if arguments is None or type_ == "terraform_remote_state":
        return None
    shown = address
    if address in declarations.loops:
        # The first element is an instance. Other rules say when it is missing.
        while steps[:1] == (Mark.AS_LIST,):
            steps = steps[1:]
        if not steps:
            return _Resolved(shown, arguments, ())
        if isinstance(steps[0], str) and steps[0] in arguments[""].kinds:
            return None
        if isinstance(steps[0], str):
            shown += f'["{steps[0]}"]'
        else:
            shown += "[*]" if steps[0] is Mark.EACH else "[0]"
        steps = steps[1:]
    elif steps and steps[0] in (Mark.EACH, Mark.INDEX, Mark.AS_LIST):
        return None  # A loop over the attributes of the only instance.
    return _Resolved(shown, arguments, steps)


_WHAT = {"string": "a text", "number": "a number", "bool": "true or false"}


def _follow(resolved: _Resolved, through_a_loop: bool) -> str:
    """Read a path step by step, and say where it stops making sense."""
    shown, arguments = resolved.shown, resolved.arguments
    kind = "object"
    inside = ""
    for position, step in enumerate(resolved.steps):
        outer, _, held = kind.partition("(")
        held = held.rstrip(")")
        if outer in _WHAT:
            if step is Mark.EACH or step is Mark.AS_LIST:
                return ""  # `[*]` makes a list of a single value.
            read = f'has no attribute "{step}"' if isinstance(step, str) else "has no element"
            return f"{shown} is {_WHAT[outer]} and {read}"
        if outer == "map":
            if step is not Mark.AS_LIST:
                shown += f".{step}" if isinstance(step, str) else "[...]"
                if held not in _WHAT:
                    return ""  # What is inside a map has no path of its own.
                kind = held
            continue
        is_a_set = kind in (SET_BLOCK, SINGLE_SET_BLOCK) or outer == "set"
        if outer in ("list", "set") or (kind in BLOCKS and kind != OBJECT_BLOCK):
            if step is Mark.AS_LIST:
                kind = "block" if kind in BLOCKS else f"list({held})"
                continue
            if isinstance(step, str):
                return _read_without_an_element(shown, step, is_a_set)
            if step is Mark.INDEX and is_a_set:
                return f"{shown} is a set and has no numbered element, write one({shown})"
            shown += "[*]" if step is Mark.EACH else "[0]"
            kind = "object" if kind in BLOCKS or held in ("object", "nested") else held
            continue
        if kind not in ("object", OBJECT_BLOCK) or inside not in arguments:
            return ""
        if not isinstance(step, str):
            return ""
        known = arguments[inside].kinds
        if step not in known:
            # undeclared_reference reports the first name when it is read directly.
            if (position == 0 and not through_a_loop) or step in ("id", "timeouts"):
                return ""
            closest = closest_known(step, set(known), 2)
            hint = f", did you mean {closest}?" if closest else ""
            return f'{shown} has no attribute "{step}"{hint}'
        kind = known[step]
        inside = f"{inside}.{step}" if inside else step
        shown += f".{step}"
    return ""


def _read_of_a_variable(path: Path, declarations: Declarations) -> str:
    """Follow a path through the `type` of a variable, and say where it stops making sense."""
    name = path.steps[1] if len(path.steps) > 1 else None
    if not isinstance(name, str) or name not in declarations.variables:
        return ""
    declared = declarations.variables[name].body.attributes.get("type")
    constraint: Expression | None = declared.expr if declared is not None else None
    shown = f"var.{name}"
    for step in path.steps[2:]:
        if constraint is None:
            return ""
        if isinstance(constraint, FunctionCallExpr) and constraint.name == "optional":
            constraint = constraint.args[0]
        if not isinstance(constraint, FunctionCallExpr):
            kind = expr_as_keyword(constraint)
            if kind not in _WHAT or not isinstance(step, str):
                return ""
            return f'{shown} is {_WHAT[kind]} and has no attribute "{step}"'
        if len(constraint.args) != 1:
            return ""
        held = constraint.args[0]
        if constraint.name == "object" and isinstance(held, ObjectConsExpr):
            if not isinstance(step, str):
                return ""  # A loop over its attributes, or a key known at plan.
            types = {expr_as_keyword(item.key): item.value_expr for item in held.items}
            if step not in types:
                closest = closest_known(step, set(types), 2)
                hint = f", did you mean {closest}?" if closest else ""
                return f'the type of {shown} has no attribute "{step}"{hint}'
            shown += f".{step}"
            constraint = types[step]
        elif constraint.name == "map":
            if step is not Mark.AS_LIST:
                shown += f".{step}" if isinstance(step, str) else "[...]"
                constraint = held
        elif constraint.name in ("list", "set"):
            if step is Mark.AS_LIST:
                return ""
            if isinstance(step, str):
                return _read_without_an_element(shown, step, constraint.name == "set")
            shown += "[*]" if step is Mark.EACH else "[...]"
            constraint = held
        else:
            return ""
    return ""


def _read_without_an_element(shown: str, name: str, is_a_set: bool) -> str:
    if is_a_set:
        return (
            f"{shown} is a set: {name} is read from each of its elements, "
            f"{shown}[*].{name}, or from the only one, one({shown}).{name}"
        )
    return f"{shown} is a list: write {shown}[0].{name}, or {shown}[*].{name} for all"


# --- sensitive outputs ----------------------------------------------------

#: Attributes their provider marks as sensitive, for the types whose schema is not in this package.
_SENSITIVE_ATTRIBUTES: dict[str, frozenset[str]] = {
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

#: What these functions give is never sensitive, whatever they are given.
_HIDE_NOTHING = ("nonsensitive", "issensitive", "try", "can")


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

        def source_of(expression: Expression, depth: int = 0) -> str:
            """The sensitive value an expression is certain to carry, or ""."""
            if depth > _MAX_DEPTH or any(
                isinstance(node, FunctionCallExpr) and node.name in _HIDE_NOTHING
                for node in expressions_within(expression)
            ):
                return ""
            for path in _paths_in(expression, {}):
                root, *names = path.steps
                name = names[0] if names and isinstance(names[0], str) else ""
                if root == "var" and name in declarations.variables:
                    marked = declarations.variables[name].body.attributes.get("sensitive")
                    if marked is not None and _is_true(marked.expr):
                        return f"var.{name}"
                elif root == "local" and len(names) == 1 and name in locals_by_name:
                    source = source_of(locals_by_name[name], depth + 1)
                    if source:
                        return source
                else:
                    read = _resolve(path, declarations, file_input, knowledge_base)
                    source = _sensitive_attribute(path, read)
                    if source:
                        return source
            for path in _shown_whole(expression):
                read = _resolve(path, declarations, file_input, knowledge_base)
                if read is not None and not read.steps and read.arguments[""].sensitive:
                    return f"{read.shown} and its {read.arguments[''].sensitive[0]}"
            return ""

        findings: list[Finding] = []
        for block in body.blocks_of_type("output"):
            value = block.body.attributes.get("value")
            if value is None or {"sensitive", "ephemeral"} & block.body.attributes.keys():
                continue
            source = source_of(value.expr)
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


def _sensitive_attribute(path: Path, read: _Resolved | None) -> str:
    """The sensitive attribute a path goes through, or ""."""
    if read is None:
        names = [step for step in path.steps if isinstance(step, str) and step != "data"]
        if len(names) >= 3 and names[2] in _SENSITIVE_ATTRIBUTES.get(names[0], ()):
            return ".".join(names[:3])
        return ""
    inside = ""
    for step in read.steps:
        if isinstance(step, str) and inside in read.arguments:
            path_of_step = f"{inside}.{step}" if inside else step
            if step in read.arguments[inside].sensitive:
                return f"{read.shown}.{path_of_step}"
            inside = path_of_step
    return ""


def _shown_whole(expression: Expression) -> Iterator[Path]:
    """The references an output shows as they are: alone, or as an element of a list or an object."""
    if isinstance(expression, TupleConsExpr):
        for element in expression.exprs:
            yield from _shown_whole(element)
    elif isinstance(expression, ObjectConsExpr):
        for item in expression.items:
            yield from _shown_whole(item.value_expr)
    else:
        path = path_of(expression, {})
        if path is not None:
            yield path


def _is_true(expression: Expression) -> bool:
    value, diagnostics = expression.value(None)
    return not diagnostics.has_errors() and hcl.to_string(value)[0] == "true"


__all__ = ["AttributeMisreadRule", "SensitiveOutputNotMarkedRule"]
