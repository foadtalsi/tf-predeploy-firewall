"""References that name something in a way Terraform refuses, or that quietly names nothing.

Each of these was found in the history of public repositories, in a commit that repairs it: an
instance read without its key, an address with a typing mistake in a `moved` block, a reference
written between quotes, a key an object does not have. What Terraform does with each form was
checked by running it.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Iterator

from .. import hcl
from ..hcl import Expression
from ..hcl.ast import (
    Attribute,
    BinaryOpExpr,
    Block,
    ConditionalExpr,
    ForExpr,
    FunctionCallExpr,
    IndexExpr,
    LiteralValueExpr,
    ObjectConsExpr,
    ObjectConsKeyExpr,
    ParenthesesExpr,
    ScopeTraversalExpr,
    TemplateExpr,
    TupleConsExpr,
)
from ..hcl.exprutil import expr_as_keyword
from ..hcl.traversal import Traversal, TraverseAttr
from ..report.finding import Category, Finding, Severity
from ..schema import KnowledgeBase
from .base import FileInput
from .expression_validity import address_of, locals_of, refused_finding
from .generated_files import generated_texts
from .guards import children_of, references_with_a_fallback
from .known_aws import closest_known
from .validity import Declarations, called_module, parse_body, references, whole_module
from .walk import attributes_within, expressions_within

# --- instances ------------------------------------------------------------

#: Blocks whose addresses are judged by MovedToNothingRule, or name what is no longer there.
_BLOCKS_THAT_ONLY_NAME = frozenset({"import", "moved", "removed", "terraform"})
#: Arguments that name a resource without reading it.
_ARGUMENTS_THAT_ONLY_NAME = frozenset(
    {"depends_on", "ignore_changes", "provider", "providers", "replace_triggered_by"}
)


class InstanceKeyMismatchRule:
    """`aws_eip.nat.id` when `aws_eip.nat` has a `count`, or `aws_eip.nat[0]` when it has none."""

    reads_only_the_text = True

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        body = parse_body(file_input.path, file_input.head_source)
        declarations = whole_module(file_input)
        if body is None or declarations is None:
            return []
        with_a_fallback = references_with_a_fallback(body)
        findings: list[Finding] = []
        reported: set[str] = set()
        for block in body.blocks:
            if block.type in _BLOCKS_THAT_ONLY_NAME:
                continue
            for name, attribute in attributes_within(block):
                if name in _ARGUMENTS_THAT_ONLY_NAME:
                    continue
                for node in expressions_within(attribute.expr):
                    past_the_end = _index_past_the_end(node, declarations)
                    if past_the_end:
                        findings.append(
                            refused_finding(
                                file_input,
                                node.range.start.line,
                                "instance_key_mismatch",
                                address_of(block),
                                past_the_end,
                            )
                        )
                    read = _instance_read(node, declarations)
                    if read is None:
                        continue
                    address, following = read
                    # `try` catches what a module does not give, but not a resource read wrongly.
                    if address.startswith("module.") and node.range.start.byte in with_a_fallback:
                        continue
                    problem = _problem_with_key(file_input, address, following, declarations)
                    if problem and problem not in reported:
                        reported.add(problem)
                        findings.append(
                            refused_finding(
                                file_input,
                                node.range.start.line,
                                "instance_key_mismatch",
                                address_of(block),
                                problem,
                            )
                        )
        return findings


def _index_past_the_end(node: Expression, declarations: Declarations) -> str:
    """`aws_eip.nat[var.zones].id` when `aws_eip.nat` has `count = var.zones`."""
    if not isinstance(node, IndexExpr) or not isinstance(node.collection, ScopeTraversalExpr):
        return ""
    address = _declared_address(node.collection, declarations)
    count = declarations.counts.get(address)
    if not isinstance(count, ScopeTraversalExpr) or not isinstance(node.key, ScopeTraversalExpr):
        return ""
    number = _address_text(count)
    if not number or _address_text(node.key) != number:
        return ""
    return (
        f"{address} has count = {number}, and its instances are numbered from 0: "
        f"{address}[{number}] is one past the last, so the plan fails"
    )


def _instance_read(node: Expression, declarations: Declarations) -> tuple[str, str | None] | None:
    """The declared address a node reads, and the attribute that follows it, None standing for an
    instance key."""
    if isinstance(node, IndexExpr):
        if not isinstance(node.collection, ScopeTraversalExpr):
            return None
        traversal = node.collection.traversal
        address = _declared_address(node.collection, declarations)
        # A text can also name what is read: `module.network["vpc_id"]` is its output, and a text
        # known only at plan, `aws_vpc.main["${local.name}"]`, is an attribute of the resource.
        is_number = isinstance(node.key, LiteralValueExpr)
        if not is_number and (address.startswith("module.") or not _literal_text(node.key)):
            return None
        return (address, None) if address and len(traversal) == address.count(".") + 1 else None
    if not isinstance(node, ScopeTraversalExpr):
        return None
    address = _declared_address(node, declarations)
    position = address.count(".") + 1
    if not address or len(node.traversal) <= position:
        return None
    step = node.traversal[position]
    return address, step.name if isinstance(step, TraverseAttr) else None


def _declared_address(node: ScopeTraversalExpr, declarations: Declarations) -> str:
    """The resource, data source or module a reference starts with, or "" for anything else."""
    root = node.traversal.root_name
    if root in ("var", "local", "output"):
        return ""
    length = {"module": 2, "data": 3, "ephemeral": 3}.get(root, 2)
    steps = node.traversal[1:length]
    if len(steps) < length - 1 or not all(isinstance(step, TraverseAttr) for step in steps):
        return ""
    address = ".".join([root, *(step.name for step in steps if isinstance(step, TraverseAttr))])
    is_repeated = any(address == repeated for repeated, _, _ in declarations.repeated)
    return address if address in declarations.names and not is_repeated else ""


def _problem_with_key(
    file_input: FileInput, address: str, attribute: str | None, declarations: Declarations
) -> str:
    loop = declarations.loops.get(address, "")
    if attribute is None:
        if loop:
            return ""
        return (
            f"{address} is read with an instance key, and has neither count nor for_each — the "
            f"plan fails; read {address} without the key"
        )
    if loop == "":
        return ""
    if address.startswith("module.") and loop == "for_each":
        # `module.a.b` may be the instance "b". It is not when the module has an output "b".
        called = called_module(file_input, declarations.modules[address.partition(".")[2]])
        if called is None or attribute not in called.outputs:
            return ""
    fix = (
        f"write {address}[0].{attribute}, or {address}[*].{attribute} for all of them"
        if loop == "count"
        else f"give the key of one, as in {address}[each.key].{attribute}"
    )
    return (
        f"{address} has {loop}, so {address}.{attribute} names none of its instances and the plan "
        f"fails — {fix}"
    )


# --- settings of Terraform itself -----------------------------------------


class LifecycleNotLiteralRule:
    """`prevent_destroy = var.protected`: Terraform reads it before any variable has a value. And
    `prevent_destroy = "yes"`, which is neither true nor false."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        body = parse_body(file_input.path, file_input.head_source)
        # OpenTofu does accept a variable there.
        if body is None or file_input.path.endswith((".tofu", ".tofu.json")):
            return []
        findings: list[Finding] = []
        for block in body.blocks_of_type("resource"):
            for lifecycle in block.body.blocks_of_type("lifecycle"):
                for name in ("prevent_destroy", "create_before_destroy"):
                    attribute = lifecycle.body.attributes.get(name)
                    if attribute is None:
                        continue
                    problem = (
                        f"{name} on {address_of(block)} is taken from a variable or a local — "
                        "Terraform reads it before they have a value, and refuses the "
                        "configuration; write true or false"
                        if attribute.expr.variables()
                        else f"{name} on {address_of(block)} is neither true nor false — "
                        "terraform validate refuses it"
                    )
                    if not attribute.expr.variables() and _is_true_or_false(attribute.expr):
                        continue
                    findings.append(
                        refused_finding(
                            file_input,
                            attribute.src_range.start.line,
                            "lifecycle_not_literal",
                            address_of(block),
                            problem,
                        )
                    )
        return findings


def _is_true_or_false(expression: Expression) -> bool:
    value, diagnostics = expression.value(None)
    if diagnostics.has_errors() or value.is_unknown():
        return True  # A function: Terraform calls it, and this parser does not.
    if value.is_null() or value.type is hcl.NUMBER:
        return False
    return value.type is hcl.BOOL or hcl.to_string(value)[0] in ("true", "false", "1", "0")


#: What each block cannot do without.
_REQUIRED_ARGUMENTS = {"output": "value", "module": "source"}


class IncompleteBlockRule:
    """An output without a value, or a module without a source."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        body = parse_body(file_input.path, file_input.head_source)
        # The other half of a block may be in an override file.
        if body is None or whole_module(file_input) is None:
            return []
        return [
            refused_finding(
                file_input,
                block.def_range().start.line,
                "incomplete_block",
                address_of(block),
                f"{address_of(block)} has no {_REQUIRED_ARGUMENTS[block.type]} — terraform "
                "validate refuses it",
            )
            for block in body.blocks
            if block.type in _REQUIRED_ARGUMENTS
            and _REQUIRED_ARGUMENTS[block.type] not in block.body.attributes
        ]


# --- moved and import -----------------------------------------------------


class MovedToNothingRule:
    """A `moved` or `import` block whose destination does not exist, often by a typing mistake.

    Terraform accepts a `moved` block to a resource that is not in the configuration: it moves the
    resource there, finds it is no longer wanted, and destroys it.
    """

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        body = parse_body(file_input.path, file_input.head_source)
        declarations = whole_module(file_input)
        if body is None or declarations is None:
            return []
        left_behind = _addresses_left_behind(file_input)
        findings: list[Finding] = []
        for block in body.blocks:
            destination = block.body.attributes.get("to")
            if block.type not in ("moved", "import") or destination is None:
                continue
            written = _address_text(destination.expr)
            missing = _missing_name(file_input, written, declarations)
            if not missing or written in left_behind:
                continue
            closest = closest_known(missing, set(declarations.names), 2)
            hint = f" (did you mean {closest}?)" if closest else ""
            consequence = (
                "Terraform destroys the resource it moves there"
                if block.type == "moved"
                else "the plan fails, unless it is asked to write the configuration"
            )
            findings.append(
                Finding(
                    file=file_input.path,
                    line=destination.src_range.start.line,
                    category=Category.UNKNOWN_ATTRIBUTE,
                    rule_name="moved_to_nothing",
                    severity=Severity.HIGH if block.type == "moved" else Severity.MEDIUM,
                    resource=written,
                    message=(
                        f"the {block.type} block names {written}, and {missing} is not in the "
                        f"configuration{hint} — {consequence}"
                    ),
                )
            )
        return findings


def _addresses_left_behind(file_input: FileInput) -> set[str]:
    """Every `from` of the module: a destination may itself be moved or removed later."""
    addresses: set[str] = set()
    for path, source in file_input.module_sources.items():
        body = parse_body(path, source)
        for block in body.blocks if body is not None else []:
            origin = block.body.attributes.get("from")
            if block.type in ("moved", "removed") and origin is not None:
                addresses.add(_address_text(origin.expr))
    return addresses


def _address_text(expression: Expression) -> str:
    """An address without its instance keys: "module.network.aws_vpc.main"."""
    traversals = expression.variables()
    if not traversals:
        return ""
    names = [step.name for step in traversals[0][1:] if isinstance(step, TraverseAttr)]
    return ".".join([traversals[0].root_name, *names])


def _missing_name(file_input: FileInput, address: str, declarations: Declarations) -> str:
    """The first part of an address that nothing declares, or ""."""
    parts = address.split(".")
    if parts[0] != "module":
        return address if len(parts) == 2 and address not in declarations.names else ""
    module = ".".join(parts[:2])
    if module not in declarations.names:
        return module
    called = called_module(file_input, declarations.modules[parts[1]])
    inside = ".".join(parts[2:])
    # A module inside the module is not followed.
    if called is None or len(parts) != 4 or parts[2] == "module" or inside in called.names:
        return ""
    return address


# --- references written as text -------------------------------------------

#: Arguments read by a person, or where Terraform itself accepts a quoted name.
_ARGUMENTS_OF_TEXT = frozenset(
    {*_ARGUMENTS_THAT_ONLY_NAME, "type", "description", "error_message", "comment"}
)
_REFERENCE_TEXT_RE = re.compile(
    r"(?P<address>(?:var|local|module)\.[A-Za-z_][\w-]*|(?:data\.)?[a-z]\w*_\w+\.[A-Za-z_][\w-]*)"
    r"(?P<rest>(?:\[[^\]]*\]|\.[A-Za-z_][\w-]*)*)"
)


class ReferenceInQuotesRule:
    """`role = "aws_iam_role.app.arn"`: the quotes turn a reference into plain text."""

    reads_only_the_text = True

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        body = parse_body(file_input.path, file_input.head_source)
        declarations = whole_module(file_input)
        if body is None or declarations is None:
            return []
        findings: list[Finding] = []
        for block in body.blocks:
            if block.type in _BLOCKS_THAT_ONLY_NAME:
                continue
            for name, attribute in attributes_within(block):
                if name == "depends_on":
                    findings += _quoted_dependencies(file_input, block, attribute, declarations)
                if name in _ARGUMENTS_OF_TEXT:
                    continue
                for node in _values_within(attribute.expr):
                    written = _literal_text(node)
                    found = _REFERENCE_TEXT_RE.fullmatch(written)
                    if found is None or found.group("address") not in declarations.names:
                        continue
                    # A resource alone, "aws_iam_role.app", is how people name one in a sentence.
                    is_a_name = found.group("address").startswith(("var.", "local."))
                    if not is_a_name and not found.group("rest"):
                        continue
                    findings.append(
                        Finding(
                            file=file_input.path,
                            line=node.range.start.line,
                            category=Category.UNKNOWN_ATTRIBUTE,
                            rule_name="reference_in_quotes",
                            severity=Severity.HIGH,
                            resource=address_of(block),
                            message=(
                                f'{name} is given the text "{written}", not the value it names — '
                                "remove the quotes"
                            ),
                        )
                    )
        return findings


def _quoted_dependencies(
    file_input: FileInput, block: Block, attribute: hcl.Attribute, declarations: Declarations
) -> Iterator[Finding]:
    """`depends_on = ["helm_release.monitoring"]`, which Terraform still reads as a reference."""
    for node in _values_within(attribute.expr):
        found = _REFERENCE_TEXT_RE.fullmatch(_literal_text(node))
        if found is None or found.group("address") in declarations.names:
            continue
        address = found.group("address")
        yield refused_finding(
            file_input,
            node.range.start.line,
            "reference_in_quotes",
            address_of(block),
            f"depends_on names {address}, which is not declared in this module — terraform "
            "validate refuses it",
        )


def _values_within(expression: Expression) -> Iterator[Expression]:
    """The expressions that give a value, which leaves out the keys of objects."""
    keys = {
        id(inner)
        for node in expressions_within(expression)
        if isinstance(node, ObjectConsKeyExpr)
        for inner in expressions_within(node)
    }
    return (node for node in expressions_within(expression) if id(node) not in keys)


def _literal_text(node: Expression) -> str:
    """The text between two quotes, or "" when it holds a reference or is not text."""
    if not isinstance(node, TemplateExpr):
        return ""
    value, diagnostics = node.value(None)
    if diagnostics.has_errors() or value.is_unknown() or value.type is not hcl.STRING:
        return ""
    return value.as_string()


#: Names that stand alone for Terraform itself: `when = destroy`, `ignore_changes = all`.
_WORDS_OF_TERRAFORM = frozenset(
    {
        *("all", "any", "bool", "number", "string", "destroy", "create", "continue", "fail"),
        *("before_create", "after_create", "before_update", "after_update"),
        *("before_destroy", "after_destroy"),
    }
)


class TextWithoutQuotesRule:
    """`metric_name = login-errors`: without quotes, Terraform looks for something of that name."""

    reads_only_the_text = True

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        body = parse_body(file_input.path, file_input.head_source)
        if body is None:
            return []
        # The name a "%{ for name in … }" gives looks like any other. The parser reads a directive
        # as an unknown value, and nothing is judged in a text that has one.
        in_a_text = {
            traversal.range.start.byte
            for block in body.blocks
            for _, attribute in attributes_within(block)
            for node in expressions_within(attribute.expr)
            if isinstance(node, TemplateExpr) and _has_a_directive(node)
            for traversal in node.variables()
        }
        declared = whole_module(file_input)
        names = declared.names if declared is not None else frozenset()

        def advice(name: str) -> str:
            for address in (f"var.{name}", f"local.{name}"):
                if address in names:
                    return f"is not declared: write {address} — Terraform refuses it"
            return (
                "is written without quotes, so Terraform reads it as a reference and refuses it — "
                f'write "{name}"'
            )

        return [
            refused_finding(
                file_input,
                traversal.range.start.line,
                "text_without_quotes",
                owner,
                f"{traversal.root_name} {advice(traversal.root_name)}",
            )
            for owner, traversal in references(body)
            if traversal.range.start.byte not in in_a_text
            and (
                _misses_its_prefix(traversal, names)
                if len(traversal) > 1
                else traversal.root_name not in _WORDS_OF_TERRAFORM
            )
        ]


#: What the first name of a reference may be, besides a type of resource.
_ROOTS = frozenset(
    {
        *("count", "data", "each", "ephemeral", "local", "module", "path", "provider"),
        *("resource", "self", "terraform", "var"),
    }
)


def _misses_its_prefix(traversal: Traversal, names: Collection[str]) -> bool:
    """`network.id` where the module declares var.network, and no resource of type `network`."""
    root = traversal.root_name
    return (
        root not in _ROOTS
        and (f"var.{root}" in names or f"local.{root}" in names)
        and not any(name.startswith(f"{root}.") for name in names)
    )


def _has_a_directive(template: TemplateExpr) -> bool:
    """Whether a text holds a "%{ if … }" or a "%{ for … }"."""
    return any(
        isinstance(part, LiteralValueExpr) and part.value_.is_unknown() for part in template.parts
    )


class ProviderChosenByValueRule:
    """`provider = each.value`: Terraform must know the provider before it evaluates anything."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        body = parse_body(file_input.path, file_input.head_source)
        findings = []
        for block in body.blocks if body is not None else []:
            written = block.body.attributes.get("provider")
            if block.type not in ("resource", "data") or written is None:
                continue
            roots = {traversal.root_name for traversal in written.expr.variables()}
            if roots & {"each", "var", "local", "count", "module"}:
                findings.append(
                    refused_finding(
                        file_input,
                        written.src_range.start.line,
                        "provider_chosen_by_value",
                        address_of(block),
                        "provider takes the name of a provider configuration, such as aws.west, "
                        "and cannot be computed — terraform validate refuses it",
                    )
                )
        return findings


def _whole_beside_attributes(
    expression: Expression, declarations: Declarations
) -> Iterator[ScopeTraversalExpr]:
    """`[module.a.role_arn, module.b]`: one element is a module, the others are values of one."""
    for node in expressions_within(expression):
        if not isinstance(node, TupleConsExpr):
            continue
        whole = []
        gives_a_value = False
        for element in node.exprs:
            if not isinstance(element, ScopeTraversalExpr):
                continue
            address = _declared_address(element, declarations)
            if address and len(element.traversal) == address.count(".") + 1:
                whole.append(element)
            elif address:
                gives_a_value = True
        if gives_a_value:
            yield from whole


#: Providers none of whose arguments takes a whole resource.
_PROVIDERS_OF_PLAIN_VALUES = ("aws_", "azurerm_", "google_")


class WholeResourceAsValueRule:
    """`role = aws_iam_role.app`: the argument takes the name of the role, not the role."""

    reads_only_the_text = True

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        body = parse_body(file_input.path, file_input.head_source)
        declarations = whole_module(file_input)
        if body is None or declarations is None:
            return []
        findings: list[Finding] = []
        for block in body.blocks:
            for name, attribute in attributes_within(block):
                if name in _ARGUMENTS_THAT_ONLY_NAME or block.type != "module":
                    continue
                for node in _whole_beside_attributes(attribute.expr, declarations):
                    address = _declared_address(node, declarations)
                    findings.append(
                        refused_finding(
                            file_input,
                            node.range.start.line,
                            "whole_resource_as_value",
                            address_of(block),
                            f"{name} is given {address} as a whole, in a list whose other elements "
                            f"read one value each — write {address} with the attribute to read",
                        )
                    )
            if block.type not in ("resource", "data") or not block.labels[0].startswith(
                _PROVIDERS_OF_PLAIN_VALUES
            ):
                continue
            for name, attribute in attributes_within(block):
                if name in _ARGUMENTS_THAT_ONLY_NAME or name in ("count", "for_each"):
                    continue
                for node in _given_values(attribute.expr):
                    address = _declared_address(node, declarations)
                    is_whole = len(node.traversal) == address.count(".") + 1
                    if not address or address.startswith("module.") or not is_whole:
                        continue
                    findings.append(
                        refused_finding(
                            file_input,
                            node.range.start.line,
                            "whole_resource_as_value",
                            address_of(block),
                            f"{name} is given {address} as a whole, and takes one of its "
                            f"attributes, such as {address}.id or {address}.arn — the plan fails",
                        )
                    )
        return findings


def _given_values(expression: Expression) -> Iterator[ScopeTraversalExpr]:
    """The references an argument is given as they are, not those a function works on."""
    if isinstance(expression, ScopeTraversalExpr):
        yield expression
    elif isinstance(expression, ParenthesesExpr):
        yield from _given_values(expression.wrapped)
    elif isinstance(expression, ConditionalExpr):
        yield from _given_values(expression.true_result)
        yield from _given_values(expression.false_result)
    elif isinstance(expression, TupleConsExpr):
        for element in expression.exprs:
            yield from _given_values(element)


# --- keys of objects ------------------------------------------------------


def _attributes_always_read(block: Block) -> Iterator[tuple[str, hcl.Attribute]]:
    """The arguments of a block. What a `dynamic` block repeats is left out: its list can be empty."""
    yield from block.body.attributes.items()
    if block.type != "dynamic":
        for nested in block.body.blocks:
            yield from _attributes_always_read(nested)


class UnknownObjectKeyRule:
    """`local.settings.regoin` or `each.value.size` when the object written in the module does not
    have that key."""

    reads_only_the_text = True

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        body = parse_body(file_input.path, file_input.head_source)
        if body is None or whole_module(file_input) is None:
            return []
        locals_by_name = locals_of(file_input)
        findings: list[Finding] = []
        for block in body.blocks:
            if block.type in _BLOCKS_THAT_ONLY_NAME:
                continue
            for_each = block.body.attributes.get("for_each")
            items = _values_of_map(for_each, locals_by_name) if for_each is not None else []
            reported: set[str] = set()
            for name, attribute in _attributes_always_read(block):
                if name in _ARGUMENTS_THAT_ONLY_NAME:
                    continue
                for node in _always_evaluated(attribute.expr):
                    names = _names_read(node)
                    if names[:1] == ["local"] and len(names) > 2 and names[1] in locals_by_name:
                        problem = _missing_key(
                            locals_by_name[names[1]], names[2:], f"local.{names[1]}", locals_by_name
                        )
                    elif names[:2] == ["each", "value"] and len(names) > 2:
                        problems = (
                            _missing_key(item, names[2:], f'each.value of "{key}"', locals_by_name)
                            for key, item in items
                        )
                        problem = next((found for found in problems if found), "")
                    else:
                        continue
                    if problem and problem not in reported:
                        reported.add(problem)
                        findings.append(
                            refused_finding(
                                file_input,
                                node.range.start.line,
                                "unknown_object_key",
                                address_of(block),
                                f"{'.'.join(names)} does not exist: {problem} — the plan fails",
                            )
                        )
        return findings


def _names_read(node: Expression) -> list[str]:
    """["local", "sizes", "prod"] for `local.sizes.prod` and for `local.sizes["prod"]`, up to
    the first step that is not a name."""
    if isinstance(node, IndexExpr):
        key = _literal_text(node.key)
        return [*_names_read(node.collection), *([key] if key else [])]
    if not isinstance(node, ScopeTraversalExpr):
        return []
    names = [node.traversal.root_name]
    for step in node.traversal[1:]:
        if not isinstance(step, TraverseAttr):
            break
        names.append(step.name)
    return names


def _always_evaluated(expression: Expression) -> Iterator[Expression]:
    """The references that are read whatever the values are: not those in one branch of a
    condition, in a loop that may be empty, or in a call that catches the error."""
    if isinstance(expression, ScopeTraversalExpr):
        yield expression
    elif isinstance(expression, IndexExpr) and isinstance(
        expression.collection, ScopeTraversalExpr
    ):
        yield expression
        yield from _always_evaluated(expression.key)
    elif isinstance(expression, ConditionalExpr):
        yield from _always_evaluated(expression.condition)
    elif isinstance(expression, ForExpr):
        yield from _always_evaluated(expression.collection)
    elif isinstance(expression, BinaryOpExpr) and expression.op in ("&&", "||"):
        yield from _always_evaluated(expression.lhs)
    elif isinstance(expression, FunctionCallExpr) and expression.name in ("try", "can"):
        return
    else:
        for inner in children_of(expression):
            yield from _always_evaluated(inner)


def _object_items(
    expression: Expression, locals_by_name: dict[str, Expression]
) -> dict[str, Expression] | None:
    """What an object holds by key, or None when some of it is not written there."""
    written = followed(expression, locals_by_name)
    if not isinstance(written, ObjectConsExpr):
        return None
    items: dict[str, Expression] = {}
    for item in written.items:
        key = item.key.wrapped if isinstance(item.key, ObjectConsKeyExpr) else item.key
        name = expr_as_keyword(key) or _literal_text(key)
        if not name:
            return None
        items[name] = item.value_expr
    return items


def followed(expression: Expression, locals_by_name: dict[str, Expression]) -> Expression | None:
    """An expression, or what is written where it leads: `local.a.b` is the value of `b`."""
    for _ in range(10):
        if isinstance(expression, ParenthesesExpr):
            expression = expression.wrapped
            continue
        if not isinstance(expression, ScopeTraversalExpr):
            return expression
        steps = expression.traversal[1:]
        names = [step.name for step in steps if isinstance(step, TraverseAttr)]
        if expression.traversal.root_name != "local" or len(names) != len(steps) or not names:
            return None
        found = locals_by_name.get(names[0])
        for name in names[1:]:
            items = _object_items(found, {}) if found is not None else None
            found = items.get(name) if items is not None else None
        if found is None:
            return None
        expression = found
    return None


def _values_of_map(
    for_each: Attribute, locals_by_name: dict[str, Expression]
) -> list[tuple[str, Expression]]:
    items = _object_items(for_each.expr, locals_by_name)
    return list(items.items()) if items is not None else []


def _missing_key(
    expression: Expression, names: list[str], holder: str, locals_by_name: dict[str, Expression]
) -> str:
    """The key an object does not have on the way to `names`, or ""."""
    for name in names:
        items = _object_items(expression, locals_by_name)
        if items is None:
            return ""
        if name not in items:
            closest = closest_known(name, set(items), 2)
            hint = f", did you mean {closest}?" if closest else ""
            return f'{holder} has no "{name}"{hint}'
        expression = items[name]
        holder = f"{holder}.{name}"
    return ""


# --- providers --------------------------------------------------------------


class UndeclaredProviderRule:
    """`provider = aws.logs` in a folder that configures "aws" and has no provider with this alias.

    A folder without any provider "aws" receives them from the module that calls it. Terraform only
    warns when it does not announce them with `configuration_aliases`.
    """

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        body = parse_body(file_input.path, file_input.head_source)
        declarations = whole_module(file_input)
        if body is None or declarations is None or not file_input.repo_dir:
            return []
        if file_input.is_called_module or "modules" in file_input.path.split("/")[:-1]:
            return []
        configured = {
            name.split(".")[1] for name in declarations.names if name.startswith("provider.")
        }
        expected = _aliases_expected_from_the_caller(file_input)
        findings: list[Finding] = []
        generated: list[str] | None = None
        for block in body.blocks:
            for name, attribute in block.body.attributes.items():
                if block.type not in ("resource", "data", "module") or name not in (
                    "provider",
                    "providers",
                ):
                    continue
                for node in _values_within(attribute.expr):
                    address = _address_text(node) if isinstance(node, ScopeTraversalExpr) else ""
                    if (
                        address.count(".") != 1
                        or address.partition(".")[0] not in configured
                        or address in expected
                        or f"provider.{address}" in declarations.names
                    ):
                        continue
                    if generated is None:
                        folder = file_input.path.rpartition("/")[0]
                        generated = generated_texts(file_input.repo_dir, folder)
                    alias = address.partition(".")[2]
                    if generated is None or any(
                        re.search(rf'alias\s*=\s*"{re.escape(alias)}"', text) for text in generated
                    ):
                        continue
                    findings.append(
                        refused_finding(
                            file_input,
                            node.range.start.line,
                            "undeclared_provider",
                            address_of(block),
                            f"{address_of(block)} uses the provider {address}, and no provider block "
                            f'of this module has alias = "{alias}" — the plan fails',
                        )
                    )
        return findings


def _aliases_expected_from_the_caller(file_input: FileInput) -> set[str]:
    """`configuration_aliases = [aws.logs]`: the providers a module receives."""
    aliases: set[str] = set()
    for path, source in file_input.module_sources.items():
        body = parse_body(path, source)
        for block in body.blocks_of_type("terraform") if body is not None else []:
            for _, attribute in attributes_within(block):
                aliases |= {
                    _address_text(node)
                    for node in expressions_within(attribute.expr)
                    if isinstance(node, ScopeTraversalExpr)
                }
    return aliases


# --- values nothing recognizes ---------------------------------------------

#: A text nobody writes on purpose, and what is wrong with it. An interpolation reads as "…".
_MISTYPED_TEXTS = (
    (
        re.compile(r"pods/logs"),
        'Kubernetes names the logs of a pod "pods/log", so this grants nothing',
    ),
    (
        re.compile(r"v=spf1[^\s\"].*", re.IGNORECASE),
        'an SPF record starts with "v=spf1" and a space, so mail servers ignore this one',
    ),
    (
        re.compile(r"rate\((?!1 )\d+ (?:minute|hour|day)\)"),
        "AWS refuses this schedule: the unit is plural after any number but 1",
    ),
    (
        re.compile(r"arn:aws[\w-]*:(?!logs:)[a-z0-9-]+:[^:]*:[^:]*:log-group:.*"),
        'a log group belongs to the service "logs", so this ARN matches nothing',
    ),
    (
        re.compile(r".*feedback-smtp\.[^.]+\.amazonaws\.com"),
        "the mail server of Amazon SES is under amazonses.com, so bounces are lost",
    ),
    (
        re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d:\d\d.*"),
        "a date has hours, minutes and seconds, and this one has a fourth number",
    ),
)


class MistypedValueRule:
    """`resources = ["pods/logs"]`: accepted by Terraform, and grants nothing."""

    reads_only_the_text = True

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        body = parse_body(file_input.path, file_input.head_source)
        return [
            Finding(
                file=file_input.path,
                line=line,
                category=Category.TUTORIAL_PATTERN,
                rule_name="mistyped_value",
                severity=Severity.MEDIUM,
                resource=address_of(block),
                message=f"{name} on {address_of(block)} {problem}",
            )
            for block in (body.blocks if body is not None else [])
            if block.type != "variable"
            for name, attribute in attributes_within(block)
            for line, problem in (
                *_mistyped_texts(attribute.expr),
                *_variables_given_as_secrets(attribute.expr),
                *_condition_without_effect(name, attribute.expr),
                *_comparison_as_a_name(name, attribute.expr),
                *_remote_state_without_outputs(attribute.expr),
            )
        ]


def _mistyped_texts(expression: Expression) -> Iterator[tuple[int, str]]:
    for node in _values_within(expression):
        text = _text_with_gaps(node)
        for pattern, reason in _MISTYPED_TEXTS:
            if pattern.fullmatch(text):
                yield node.range.start.line, f'holds "{text}": {reason}'


def _condition_without_effect(name: str, expression: Expression) -> Iterator[tuple[int, str]]:
    """`for_each = local.enabled ? [1] : [0]`: a list of one element either way."""
    if name != "for_each" or not isinstance(expression, ConditionalExpr):
        return
    results = (expression.true_result, expression.false_result)
    if all(
        isinstance(result, TupleConsExpr)
        and len(result.exprs) == 1
        and isinstance(result.exprs[0], LiteralValueExpr)
        for result in results
    ):
        yield (
            expression.range.start.line,
            "repeats its block once whether the condition is true or not: an empty list, [], is "
            "what leaves the block out",
        )


_NAME_OF_A_TEXT_RE = re.compile(r".*(?:_|^)(?:arn|domain|host|hostname|url)")


def _comparison_as_a_name(name: str, expression: Expression) -> Iterator[tuple[int, str]]:
    """`replica_hostname = var.env == local.hostname`: a condition that lost its two results."""
    if (
        _NAME_OF_A_TEXT_RE.fullmatch(name)
        and isinstance(expression, BinaryOpExpr)
        and expression.op in ("==", "!=")
    ):
        yield (
            expression.range.start.line,
            "is given a comparison, so it is true or false: the two values to choose from, "
            "`? … : …`, are missing",
        )


#: What a terraform_remote_state data source gives.
_REMOTE_STATE_ATTRIBUTES = frozenset({"backend", "config", "defaults", "outputs", "workspace"})


def _remote_state_without_outputs(expression: Expression) -> Iterator[tuple[int, str]]:
    """`data.terraform_remote_state.network.vpc_id`, valid before Terraform 0.12."""
    for node in expressions_within(expression):
        if not isinstance(node, ScopeTraversalExpr) or node.traversal.root_name != "data":
            continue
        names = [step.name for step in node.traversal[1:4] if isinstance(step, TraverseAttr)]
        if (
            len(names) == 3
            and names[0] == "terraform_remote_state"
            and names[2] not in _REMOTE_STATE_ATTRIBUTES
        ):
            state = ".".join(["data", *names[:2]])
            yield (
                node.range.start.line,
                f"reads {state}.{names[2]}, which does not exist: the values of a state are under "
                f"{state}.outputs",
            )


def _variables_given_as_secrets(expression: Expression) -> Iterator[tuple[int, str]]:
    """`environment = [{ name = "KEY", valueFrom = … }]` in the definition of a container."""
    for node in expressions_within(expression):
        environment = (_object_items(node, {}) or {}).get("environment")
        for variable in environment.exprs if isinstance(environment, TupleConsExpr) else []:
            if "valueFrom" in (_object_items(variable, {}) or {}):
                yield (
                    variable.range.start.line,
                    "gives valueFrom to a variable of environment, which takes a value: a "
                    "reference to a secret goes in secrets",
                )


def _text_with_gaps(node: Expression) -> str:
    """What is written between two quotes, with "…" in place of each interpolation."""
    if not isinstance(node, TemplateExpr):
        return ""
    return "".join(
        str(part.value_.raw) if isinstance(part, LiteralValueExpr) else "…" for part in node.parts
    )


__all__ = [
    "IncompleteBlockRule",
    "InstanceKeyMismatchRule",
    "LifecycleNotLiteralRule",
    "MistypedValueRule",
    "MovedToNothingRule",
    "ReferenceInQuotesRule",
    "TextWithoutQuotesRule",
    "UndeclaredProviderRule",
    "UnknownObjectKeyRule",
    "WholeResourceAsValueRule",
]
