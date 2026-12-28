"""The blocks of the Terraform language itself, written in a way it refuses.

What each block takes was read from the answers of Terraform 1.14.3. An argument that a later
version or OpenTofu added is never reported.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

from ..hcl import Expression
from ..hcl.ast import (
    Attribute,
    Block,
    Body,
    FunctionCallExpr,
    IndexExpr,
    LiteralValueExpr,
    ObjectConsExpr,
    RelativeTraversalExpr,
    ScopeTraversalExpr,
    TemplateExpr,
    TupleConsExpr,
)
from ..hcl.exprutil import expr_as_keyword
from ..report.finding import Finding
from ..schema import KnowledgeBase
from .base import FileInput
from .expression_validity import address_of, locals_of, refused_finding
from .known_aws import closest_known
from .validity import Declarations, parse_body, provider_reference_of, whole_module
from .value_kinds import KindReader, is_number, written_number, written_text
from .walk import attributes_within, expressions_within


@dataclass(frozen=True, slots=True)
class _Form:
    """What a block takes."""

    arguments: frozenset[str]
    blocks: frozenset[str] = frozenset()
    #: Known to another version of Terraform, or to OpenTofu.
    elsewhere: frozenset[str] = frozenset()


def _names(text: str) -> frozenset[str]:
    return frozenset(text.split())


#: How many names each block of a file is followed by.
_LABELS = {
    "check": 1,
    "data": 2,
    "ephemeral": 2,
    "import": 0,
    "locals": 0,
    "module": 1,
    "moved": 0,
    "output": 1,
    "provider": 1,
    "removed": 0,
    "resource": 2,
    "terraform": 0,
    "variable": 1,
}
#: Blocks of a more recent version than those above.
_RECENT_BLOCKS = frozenset({"action", "language", "list"})

_CONDITION = _Form(_names("condition error_message"))
_FORMS = {
    "check": _Form(frozenset(), _names("assert data")),
    "import": _Form(_names("for_each id identity provider to")),
    "moved": _Form(_names("from to")),
    "output": _Form(
        _names("depends_on description ephemeral sensitive value"),
        _names("precondition"),
        _names("deprecated type"),
    ),
    "removed": _Form(_names("from"), _names("connection lifecycle provisioner")),
    "terraform": _Form(
        _names("experiments language required_version"),
        _names("backend cloud provider_meta required_providers"),
        _names("encryption state_store"),
    ),
    "variable": _Form(
        _names("default description ephemeral nullable sensitive type"),
        _names("validation"),
        _names("const deprecated"),
    ),
}
_LIFECYCLE = _Form(
    _names("create_before_destroy ignore_changes prevent_destroy replace_triggered_by"),
    _names("postcondition precondition"),
    _names("action_trigger destroy enabled"),
)
_DYNAMIC = _Form(_names("for_each iterator labels"), _names("content"))
_CONDITION_BLOCKS = {
    "check": ("assert",),
    "lifecycle": ("postcondition", "precondition"),
    "output": ("precondition",),
    "variable": ("validation",),
}

#: Terraform reads these before any variable has a value.
_LITERAL_ARGUMENTS = {
    "output": _names("description ephemeral sensitive"),
    "provider": _names("alias"),
    "terraform": _names("required_version"),
    "variable": _names("default description ephemeral nullable sensitive"),
}
#: Names a module call gives a meaning to.
_RESERVED_VARIABLES = _names("count depends_on for_each lifecycle locals providers source version")
_NAME = re.compile(r"[^\W\d][\w-]*")

#: Line, and what is wrong.
_Problem = tuple[int, str]


class TerraformBlockRefusedRule:
    """`variables "a" {}`, `output "a.b"`, a `lifecycle` argument that does not exist."""

    reads_only_the_text = True

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        body = parse_body(file_input.path, file_input.head_source)
        # OpenTofu takes more than Terraform, and Terraform does not read its files.
        if body is None or ".tofu" in file_input.path:
            return []
        # The other half of a block may be in an override file.
        is_complete = whole_module(file_input) is not None
        is_json = file_input.path.endswith(".json")
        reader = KindReader(
            whole_module(file_input) or Declarations(), locals_of(file_input), knowledge_base
        )
        findings = []
        for block in body.blocks:
            problems = [] if is_json else [*_problems_of_the_header(block)]
            if not problems:
                problems += _problems_inside(block, is_complete)
                problems += _problems_with_repetition(block, reader)
                problems += _problems_with_literals(block)
                if not is_json:
                    problems += _problems_with_addresses(block)
                    problems += _problems_with_ignore_changes(block, knowledge_base)
                if block.type == "resource":
                    for provisioner in block.body.blocks_of_type("provisioner"):
                        problems += _problems_with_provisioner(provisioner)
            for line, problem in problems:
                findings.append(
                    refused_finding(
                        file_input,
                        line,
                        "terraform_block_refused",
                        address_of(block),
                        f"{problem} — terraform validate refuses it",
                    )
                )
        return findings


def _problems_of_the_header(block: Block) -> Iterator[_Problem]:
    line = block.def_range().start.line
    if block.type in _RECENT_BLOCKS:
        return
    if block.type not in _LABELS:
        closest = closest_known(block.type, set(_LABELS), 2)
        hint = f', did you mean "{closest}"?' if closest else ""
        yield line, f'Terraform has no block "{block.type}"{hint}'
        return
    expected = _LABELS[block.type]
    if len(block.labels) != expected:
        wanted = {0: "no name", 1: "one name", 2: "a type and a name"}[expected]
        yield (
            line,
            f"a {block.type} block is followed by {wanted}, and this one by {len(block.labels)}",
        )
        return
    if block.type == "provider" or not block.labels:
        return
    name = block.labels[-1]
    if not _NAME.fullmatch(name):
        yield (
            line,
            f'"{name}" cannot be the name of a {block.type}: a name starts with a letter or '
            "an underscore, and holds letters, digits, underscores and dashes",
        )
    elif block.type == "variable" and name in _RESERVED_VARIABLES:
        yield line, f'a variable cannot be called "{name}", which a module block already uses'


# --- what a block holds ---------------------------------------------------


def _problems_inside(block: Block, is_complete: bool) -> Iterator[_Problem]:
    line = block.def_range().start.line
    form = _FORMS.get(block.type)
    if form is not None:
        yield from _unknown_names(block, form, f"a {block.type} block")
    if block.type == "module":
        for nested in block.body.blocks:
            yield (
                nested.def_range().start.line,
                f"a module block holds arguments only: write {nested.type} = {{ ... }}, if the "
                f"module has a variable {nested.type}",
            )
    if block.type == "locals":
        for nested in block.body.blocks:
            yield (
                nested.def_range().start.line,
                f"a locals block holds no block: write {nested.type} = {{ ... }}",
            )
    if not is_complete:
        return
    arguments = block.body.attributes
    for name in {"moved": ("from", "to"), "removed": ("from",), "import": ("to",)}.get(
        block.type, ()
    ):
        if name not in arguments:
            yield line, f'this {block.type} block does not set "{name}"'
    if block.type == "import" and "to" in arguments and not {"id", "identity"} & {*arguments}:
        yield line, 'this import block sets neither "id" nor "identity"'
    if block.type == "check" and not block.body.blocks_of_type("assert"):
        yield line, "this check block has no assert block"
    if block.type == "terraform":
        requirements = block.body.blocks_of_type("required_providers")
        for repeated in requirements[1:]:
            yield repeated.def_range().start.line, "required_providers is written twice"
    if block.type in ("resource", "data", "ephemeral"):
        lifecycles = block.body.blocks_of_type("lifecycle")
        for repeated in lifecycles[1:]:
            yield repeated.def_range().start.line, "this block has two lifecycle blocks"
        for lifecycle in lifecycles:
            yield from _unknown_names(lifecycle, _LIFECYCLE, "a lifecycle block")
            if block.type == "data":
                for name in lifecycle.body.attributes.keys() & _LIFECYCLE.arguments:
                    yield (
                        lifecycle.body.attributes[name].src_range.start.line,
                        f'"{name}" is for a resource, and this is a data source',
                    )
        written = arguments.get("lifecycle")
        if written is not None:
            yield written.src_range.start.line, "lifecycle is a block: write it without ="
    yield from _problems_with_nested(block)


def _problems_with_nested(block: Block, is_top: bool = True) -> Iterator[_Problem]:
    for nested in block.body.blocks:
        line = nested.def_range().start.line
        if nested.type in _CONDITION_BLOCKS.get(block.type, ()):
            yield from _unknown_names(nested, _CONDITION, f"a {nested.type} block")
            for name in ("condition", "error_message"):
                if name not in nested.body.attributes:
                    yield line, f'this {nested.type} block does not set "{name}"'
            condition = nested.body.attributes.get("condition")
            if condition is not None and not condition.expr.variables():
                yield line, f"the condition of this {nested.type} block refers to nothing"
        if nested.type == "dynamic" and len(nested.labels) == 1:
            yield from _unknown_names(nested, _DYNAMIC, "a dynamic block")
            if "for_each" not in nested.body.attributes:
                yield line, 'this dynamic block does not set "for_each"'
            if not nested.body.blocks_of_type("content"):
                yield line, "this dynamic block has no content block"
            if is_top and nested.labels[0] in ("lifecycle", "provisioner", "connection"):
                yield line, f"a {nested.labels[0]} block cannot be dynamic"
        if (
            nested.type not in ("lifecycle", "provisioner", "connection", "backend", "cloud")
            or nested.type == "lifecycle"
        ):
            yield from _problems_with_nested(nested, is_top=False)


def _unknown_names(block: Block, form: _Form, where: str) -> Iterator[_Problem]:
    known = form.arguments | form.blocks
    written = [(name, a.src_range.start.line) for name, a in block.body.attributes.items()]
    written += [(nested.type, nested.def_range().start.line) for nested in block.body.blocks]
    for name, line in written:
        if name in known or name in form.elsewhere:
            continue
        closest = closest_known(name, set(known), 3)
        hint = f', did you mean "{closest}"?' if closest else ""
        yield line, f'{where} has no "{name}"{hint}'
    for name in block.body.attributes.keys() & form.blocks:
        yield (
            block.body.attributes[name].src_range.start.line,
            f"{name} is a block: write it without =",
        )
    for nested in block.body.blocks:
        if nested.type in form.arguments:
            yield (
                nested.def_range().start.line,
                f"{nested.type} is an argument: write {nested.type} = ...",
            )


# --- count and for_each ---------------------------------------------------


def _problems_with_repetition(block: Block, reader: KindReader) -> Iterator[_Problem]:
    if block.type not in ("resource", "data", "module", "ephemeral"):
        return
    count = block.body.attributes.get("count")
    for_each = block.body.attributes.get("for_each")
    if count is not None and for_each is not None:
        yield for_each.src_range.start.line, "count and for_each cannot be used together"
    if count is not None:
        problem = _problem_with_count(count.expr, reader)
        if problem:
            yield count.src_range.start.line, f"count takes a whole number, {problem}"
    if for_each is not None:
        given = for_each.expr
        if isinstance(given, FunctionCallExpr) and given.name == "toset" and len(given.args) == 1:
            elements = given.args[0].exprs if isinstance(given.args[0], TupleConsExpr) else []
            if elements and all(reader.kind(element) == "number" for element in elements):
                yield (
                    for_each.src_range.start.line,
                    "for_each takes a set of texts, and is given numbers",
                )
        if _is_null(given):
            yield for_each.src_range.start.line, "for_each is null, and takes a map or a set"


def _problem_with_count(count: Expression, reader: KindReader) -> str:
    if _is_null(count):
        return "and is null"
    kind = reader.kind(count)
    if kind in ("list", "map"):
        return f"and is given a {kind} — count its elements with length()"
    if kind == "bool":
        return "and is given true or false — write condition ? 1 : 0"
    text = written_text(count)
    if text is not None and not is_number(text):
        return f'not "{text}"'
    number = written_number(count)
    if number is None:
        return ""
    if number < 0:
        return "and is given a negative one"
    return "" if number == number.to_integral_value() else "and is given a fraction"


def _is_null(expression: Expression) -> bool:
    return isinstance(expression, LiteralValueExpr) and expression.value_.is_null()


# --- what must be written in full -----------------------------------------


def _problems_with_literals(block: Block) -> Iterator[_Problem]:
    for name in _LITERAL_ARGUMENTS.get(block.type, ()):
        written = block.body.attributes.get(name)
        if written is not None:
            yield from _not_literal(written, f"{name} of a {block.type} block")


def _not_literal(written: Attribute, what: str) -> Iterator[_Problem]:
    line = written.src_range.start.line
    if written.expr.variables():
        yield line, f"the {what} refers to a value, and Terraform reads it before any has one"
    elif any(isinstance(node, FunctionCallExpr) for node in expressions_within(written.expr)):
        yield line, f"the {what} calls a function, and takes a value written in full"


# --- addresses ------------------------------------------------------------


def _problems_with_addresses(block: Block) -> Iterator[_Problem]:
    if block.type in ("moved", "import", "removed"):
        for name in ("from", "to"):
            written = block.body.attributes.get(name)
            if written is not None and isinstance(written.expr, TemplateExpr):
                yield (
                    written.src_range.start.line,
                    f'"{name}" of a {block.type} block is an address: write it without quotes',
                )
    if block.type in ("resource", "data", "module", "output"):
        written = block.body.attributes.get("depends_on")
        if written is not None:
            yield from _problems_with_depends_on(written)
    for lifecycle in block.body.blocks_of_type("lifecycle"):
        written = lifecycle.body.attributes.get("replace_triggered_by")
        if written is None:
            continue
        elements = written.expr.exprs if isinstance(written.expr, TupleConsExpr) else [written.expr]
        if elements == [written.expr] or any(written_text(element) for element in elements):
            yield (
                written.src_range.start.line,
                "replace_triggered_by takes a list of resources, without quotes",
            )
        for traversal in written.expr.variables():
            root = traversal.root_name
            if root in ("var", "local", "data", "module", "path", "terraform"):
                yield (
                    written.src_range.start.line,
                    f"replace_triggered_by names resources of this module, and {root} is not one "
                    "— pass the value through a terraform_data resource",
                )


def _problems_with_depends_on(written: Attribute) -> Iterator[_Problem]:
    line = written.src_range.start.line
    if not isinstance(written.expr, TupleConsExpr):
        yield line, "depends_on takes a list written in full: depends_on = [aws_vpc.main]"
        return
    names = (ScopeTraversalExpr, IndexExpr, RelativeTraversalExpr, TemplateExpr)
    for element in written.expr.exprs:
        if not isinstance(element, names):
            yield (
                element.range.start.line,
                "depends_on names resources and modules, and this one is computed",
            )


def _problems_with_ignore_changes(
    block: Block, knowledge_base: KnowledgeBase | None
) -> Iterator[_Problem]:
    if knowledge_base is None or block.type != "resource":
        return
    provider = provider_reference_of(block) or block.labels[0].partition("_")[0]
    arguments = knowledge_base.arguments(block.labels[0], provider)
    for lifecycle in block.body.blocks_of_type("lifecycle"):
        written = lifecycle.body.attributes.get("ignore_changes")
        if written is None:
            continue
        if not isinstance(written.expr, TupleConsExpr):
            if expr_as_keyword(written.expr) != "all":
                yield (
                    written.src_range.start.line,
                    "ignore_changes takes a list between brackets, or all without them",
                )
            continue
        for element in written.expr.exprs:
            if written_text(element) == "*":
                yield element.range.start.line, 'ignore_changes = ["*"] is now written all'
            if not isinstance(element, ScopeTraversalExpr):
                continue
            name = element.traversal.root_name
            line = element.range.start.line
            if name == "all" and len(element.traversal) == 1:
                yield line, "ignore_changes = all is written without brackets"
            elif arguments is not None and name not in arguments[""].kinds:
                known = {*arguments[""].kinds}
                if name in ("timeouts", block.labels[0]):
                    continue
                closest = closest_known(name, known, 2)
                hint = f', did you mean "{closest}"?' if closest else ""
                yield line, f'ignore_changes names "{name}", which {block.labels[0]} has not{hint}'


# --- provisioners ---------------------------------------------------------

_KNOWN_PROVISIONERS = ("file", "local-exec", "remote-exec")
#: What a destroy provisioner can read: the resource itself is all that is left by then.
_READ_AT_DESTROY = ("self", "count", "each", "path", "terraform")


def _problems_with_provisioner(provisioner: Block) -> Iterator[_Problem]:
    if len(provisioner.labels) != 1:
        return
    kind = provisioner.labels[0]
    line = provisioner.def_range().start.line
    arguments = provisioner.body.attributes
    if kind not in _KNOWN_PROVISIONERS:
        closest = closest_known(kind, set(_KNOWN_PROVISIONERS), 2)
        if closest:
            yield line, f'Terraform has no provisioner "{kind}", did you mean "{closest}"?'
        return
    if kind == "local-exec" and "command" not in arguments:
        yield line, "a local-exec provisioner needs a command"
    if kind == "file" and "destination" not in arguments:
        yield line, "a file provisioner needs a destination"
    if kind == "remote-exec" and len(arguments.keys() & {"inline", "script", "scripts"}) != 1:
        yield line, "a remote-exec provisioner needs one of inline, script or scripts"
    when = arguments.get("when")
    if when is None or expr_as_keyword(when.expr) != "destroy":
        return
    for name, attribute in attributes_within(provisioner):
        if name in ("when", "on_failure"):
            continue  # Words of Terraform: `destroy`, `continue`.
        for traversal in attribute.expr.variables():
            if traversal.root_name not in _READ_AT_DESTROY:
                yield (
                    attribute.src_range.start.line,
                    f"a provisioner run at destroy reads {traversal.root_name}, and can only read "
                    "self, count.index and each.key",
                )


# --- versions and sources -------------------------------------------------

_CONSTRAINT = re.compile(
    r"\s*(?:=|!=|>|<|>=|<=|~>)?\s*(v?)(\d+(?:\.\d+)*)(?:-[\w.-]+)?(?:\+[\w.-]+)?\s*"
)


class InvalidVersionConstraintRule:
    """`version = "latest"`, `"^5.0"`, `">= 1.0 < 2.0"`, and a provider source that is a URL."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        body = parse_body(file_input.path, file_input.head_source)
        findings = []
        for address, line, problem in _version_problems(body) if body is not None else []:
            findings.append(
                refused_finding(
                    file_input,
                    line,
                    "invalid_version_constraint",
                    address,
                    f"{problem} — terraform init fails",
                )
            )
        return findings


def _version_problems(body: Body) -> Iterator[tuple[str, int, str]]:
    for module in body.blocks_of_type("module"):
        yield from _written_constraint(address_of(module), module.body.attributes.get("version"))
    for block in body.blocks_of_type("terraform"):
        yield from _written_constraint("terraform", block.body.attributes.get("required_version"))
        for requirements in block.body.blocks_of_type("required_providers"):
            for name, attribute in requirements.body.attributes.items():
                yield from _requirement_problems(name, attribute)


def _written_constraint(address: str, written: Attribute | None) -> Iterator[tuple[str, int, str]]:
    text = written_text(written.expr) if written is not None else None
    if written is not None and text is not None:
        problem = _problem_with_constraint(text, for_a_provider=False)
        if problem:
            yield address, written.src_range.start.line, problem


def _requirement_problems(name: str, attribute: Attribute) -> Iterator[tuple[str, int, str]]:
    address = f"terraform.required_providers.{name}"
    line = attribute.src_range.start.line
    text = written_text(attribute.expr)
    if text is not None:
        problem = _problem_with_constraint(text, for_a_provider=True)
        if problem:
            yield address, line, problem
        return
    if not isinstance(attribute.expr, ObjectConsExpr):
        return
    for item in attribute.expr.items:
        key = expr_as_keyword(item.key) or written_text(item.key) or ""
        line = item.value_expr.range.start.line
        value = written_text(item.value_expr)
        if key and key not in ("source", "version", "configuration_aliases"):
            yield address, line, f'a required provider has no "{key}", only source and version'
        elif key == "version" and value is not None:
            problem = _problem_with_constraint(value, for_a_provider=True)
            if problem:
                yield address, line, problem
        elif key == "source" and value is not None:
            problem = _problem_with_source(value)
            if problem:
                yield address, line, problem


def _problem_with_constraint(text: str, for_a_provider: bool) -> str:
    for part in text.split(","):
        read = _CONSTRAINT.fullmatch(part)
        if read is None:
            return (
                f'"{text}" is not a version constraint: write ">= 1.2.0", "~> 1.2", or several '
                "separated by commas"
            )
        if for_a_provider and read[1]:
            return f'"{text}": the version of a provider is written without "v"'
        if for_a_provider and read[2].count(".") > 2:
            return f'"{text}": the version of a provider has three numbers at most'
    return ""


def _problem_with_source(source: str) -> str:
    parts = source.split("/")
    if "://" in source or not 1 <= len(parts) <= 3 or not all(parts) or " " in source:
        return f'"{source}" is not the source of a provider, which is written "hashicorp/aws"'
    if parts[0] in (".", ".."):
        return f'"{source}" is a path, and the source of a provider is written "hashicorp/aws"'
    if parts[-1].startswith("terraform-provider-"):
        name = parts[-1].removeprefix("terraform-provider-")
        return f'"{source}" names the repository of the provider: write "{"/".join([*parts[:-1], name])}"'
    return ""


__all__ = ["InvalidVersionConstraintRule", "TerraformBlockRefusedRule"]
