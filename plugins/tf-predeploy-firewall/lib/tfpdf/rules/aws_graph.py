"""Read how the AWS resources of one Terraform module refer to each other.

The rules built on this module judge wiring between resources: an EventBridge target pointing
at a queue, the KMS key that encrypts that queue, the policy that lets EventBridge write to it.
Terraform configurations rarely write those references directly. They write
`arn = each.value.target_arn` and keep the real reference in a `locals` map, so following a
reference here means following `for_each` into the local it iterates over.

Everything is read from the source text, never evaluated: a reference that goes through a
variable, a module output or a function this module does not follow is simply not found, and
the rules treat "not found" as "nothing to report".
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .. import hcl
from ..hcl.ast import (
    Expression,
    FunctionCallExpr,
    ObjectConsExpr,
    ObjectConsKeyExpr,
    ParenthesesExpr,
    ScopeTraversalExpr,
    TemplateWrapExpr,
    TupleConsExpr,
)
from ..parser import Attribute, Kind, NestedBlock, Resource
from .base import FileInput
from .cross_resource import _without_comments
from .localtext import with_locals_written_out, written_locals

#: A reference to a managed resource: `aws_sqs_queue.orders`, optionally followed by a static
#: instance key, `aws_sqs_queue.this["orders"]`.
_RESOURCE_REFERENCE_RE = re.compile(
    r'(?<![\w.])(aws_[a-z0-9_]+)\.([A-Za-z_][A-Za-z0-9_-]*)(?:\[\s*"([^"]*)"\s*\])?'
)
_LOCAL_REFERENCE_RE = re.compile(r"\blocal\.([A-Za-z_][A-Za-z0-9_-]*)")
_EACH_VALUE_FIELD_RE = re.compile(r"\b(?:each|[a-z_][a-z0-9_]*)\.value\.([A-Za-z_][A-Za-z0-9_-]*)")
_POLICY_DOCUMENT_REFERENCE_RE = re.compile(
    r"\bdata\.aws_iam_policy_document\.([A-Za-z_][A-Za-z0-9_-]*)"
)
_LOCALS_BLOCK_RE = re.compile(r"(?m)^\s*locals\s*\{")


@dataclass(frozen=True, slots=True)
class Reference:
    """One managed resource a piece of text points at. `key` is the static instance key, or
    empty when the text names every instance (`aws_sqs_queue.this`)."""

    type: str
    name: str
    key: str = ""

    def address(self) -> str:
        return f'{self.type}.{self.name}["{self.key}"]' if self.key else f"{self.type}.{self.name}"


class ModuleGraph:
    """The resources and sources of one module directory, with the lookups the wiring rules
    share."""

    def __init__(self, file_input: FileInput) -> None:
        self.resources: list[Resource] = file_input.module_resources or file_input.head_resources
        self.sources: dict[str, bytes] = file_input.module_sources or (
            {file_input.path: file_input.head_source} if file_input.head_source else {}
        )
        self._texts: dict[str, str] = {
            path: raw.decode("utf-8", errors="replace") for path, raw in self.sources.items()
        }
        self._locals: dict[str, str] | None = None
        self._written_locals: dict[str, str] | None = None

    # --- resources -------------------------------------------------------

    def managed(self, *types: str) -> list[Resource]:
        """Every managed resource of the given types."""
        return [r for r in self.resources if r.kind is Kind.RESOURCE and r.type in types]

    def find(self, kind: Kind, resource_type: str, name: str) -> Resource | None:
        for resource in self.resources:
            if resource.kind is kind and resource.type == resource_type and resource.name == name:
                return resource
        return None

    # --- text --------------------------------------------------------------

    def attribute_text(self, resource: Resource, attribute: Attribute) -> str:
        """The `name = value` source text of an attribute, comments blanked."""
        raw = self.sources.get(resource.file, b"")
        start, end = attribute.range.start.byte, attribute.range.end.byte
        if raw and 0 <= start < end <= len(raw):
            return _without_comments(raw[start:end].decode("utf-8", errors="replace"))
        return f"{attribute.name} = {attribute.raw_value}"

    def value_text(self, resource: Resource, attribute: Attribute) -> str:
        """The source text of an attribute's value, without its name."""
        text = self.attribute_text(resource, attribute)
        _, separator, value = text.partition("=")
        return value.strip() if separator else text

    def block_text(self, resource: Resource, block: NestedBlock) -> str:
        raw = self.sources.get(resource.file, b"")
        start, end = block.range.start.byte, block.range.end.byte
        if raw and 0 <= start < end <= len(raw):
            return _without_comments(raw[start:end].decode("utf-8", errors="replace"))
        return ""

    def resource_text(self, resource: Resource) -> str:
        """The whole source text of a block, from its header to its closing brace."""
        text = _without_comments(self._texts.get(resource.file, ""))
        start = resource.def_range.start.byte
        if not (0 <= start < len(text)):
            return ""
        opening = text.find("{", start)
        if opening == -1:
            return ""
        closing = _matching_brace(text, opening)
        return text[start : closing + 1] if closing != -1 else text[start:]

    # --- locals -------------------------------------------------------------

    def local_definition(self, name: str) -> str:
        """The source text of the value a `locals` block assigns to `name`, or ""."""
        if self._locals is None:
            self._locals = {}
            for text in self._texts.values():
                cleaned = _without_comments(text)
                for match in _LOCALS_BLOCK_RE.finditer(cleaned):
                    opening = cleaned.find("{", match.start())
                    closing = _matching_brace(cleaned, opening)
                    if closing == -1:
                        continue
                    _read_local_assignments(cleaned[opening + 1 : closing], self._locals)
        return self._locals.get(name, "")

    def with_locals_written_out(self, text: str) -> str:
        """`text` with each `local.name` replaced by what the module assigns to it."""
        if self._written_locals is None:
            self._written_locals = written_locals(self.sources)
        return with_locals_written_out(text, self._written_locals)

    # --- references ---------------------------------------------------------

    def expanded_text(self, resource: Resource, text: str) -> str:
        """`text` followed by what its `each.value` references stand for: the matching fields
        of the local map the resource iterates over, or the resources it iterates over."""
        if ".value" not in text:
            return text
        iterated = self._iterated_text(resource)
        if not iterated:
            return text
        fields = set(_EACH_VALUE_FIELD_RE.findall(text))
        pieces = [text]
        for local_name in dict.fromkeys(_LOCAL_REFERENCE_RE.findall(iterated)):
            definition = self.local_definition(local_name)
            if not definition:
                continue
            if fields:
                for field_name in fields:
                    pieces.extend(_field_values(definition, field_name))
            else:
                pieces.append(definition)
        # `for_each = aws_sqs_queue.this` makes `each.value` an instance of that resource.
        pieces.extend(match.group(0) for match in _RESOURCE_REFERENCE_RE.finditer(iterated))
        return "\n".join(pieces)

    def _iterated_text(self, resource: Resource) -> str:
        """The `for_each` expressions of a resource and of its dynamic blocks."""
        pieces: list[str] = []
        for_each = resource.attributes.get("for_each")
        if for_each is not None:
            pieces.append(self.value_text(resource, for_each))
        for block in resource.blocks:
            for nested in block.walk():
                if nested.type == "dynamic" and "for_each" in nested.attributes:
                    pieces.append(self.value_text(resource, nested.attributes["for_each"]))
        return "\n".join(pieces)

    def references(self, resource: Resource, text: str) -> set[Reference]:
        """The managed resources `text`, written in `resource`, points at."""
        expanded = self.expanded_text(resource, text)
        found: set[Reference] = set()
        for match in _RESOURCE_REFERENCE_RE.finditer(expanded):
            prefix = expanded[max(0, match.start() - 5) : match.start()]
            if prefix.endswith("data."):
                continue
            found.add(Reference(match.group(1), match.group(2), match.group(3) or ""))
        return found

    def attribute_references(self, resource: Resource, name: str) -> set[Reference]:
        attribute = resource.attributes.get(name)
        if attribute is None:
            return set()
        return self.references(resource, self.value_text(resource, attribute))

    def block_attribute_references(
        self, resource: Resource, block_type: str, name: str
    ) -> set[Reference]:
        found: set[Reference] = set()
        for block in resource.blocks:
            for nested in block.walk():
                if nested.type == block_type and name in nested.attributes:
                    found |= self.references(
                        resource, self.value_text(resource, nested.attributes[name])
                    )
        return found

    # --- policies -----------------------------------------------------------

    def policy_text(self, resource: Resource, name: str = "policy") -> str | None:
        """The text of the policy a resource attaches: the referenced aws_iam_policy_document
        block, or the inline value. "" when the argument is absent; None when it comes from
        somewhere this module cannot read (a variable, a file)."""
        attribute = resource.attributes.get(name)
        if attribute is None:
            return ""
        value = self.with_locals_written_out(self.value_text(resource, attribute))
        documents = _POLICY_DOCUMENT_REFERENCE_RE.findall(value)
        if documents:
            texts = []
            for document_name in documents:
                document = self.find(Kind.DATA, "aws_iam_policy_document", document_name)
                if document is None:
                    return None
                texts.append(self.resource_text(document))
            return "\n".join(texts)
        if "jsonencode" in value or value.startswith(("<<", '"{', "'{")) or '"Statement"' in value:
            return value
        if attribute.is_literal:
            return attribute.raw_value
        return None

    def statements(self, resource: Resource) -> list[Statement]:
        """The statements of a policy written in this resource: the `statement` blocks of an
        aws_iam_policy_document, or a `jsonencode({...})` policy argument."""
        if resource.kind is Kind.DATA and resource.type == "aws_iam_policy_document":
            return [
                self._document_statement(resource, block)
                for block in resource.blocks
                if block.type == "statement"
            ]
        found: list[Statement] = []
        for attribute in resource.attributes.values():
            if attribute.name not in ("policy", "inline_policy", "assume_role_policy"):
                continue
            text = self.attribute_text(resource, attribute)
            written_out = self.with_locals_written_out(text)
            line = attribute.range.start.line or resource.def_range.start.line
            statements = _jsonencode_statements(written_out, resource, line)
            if written_out != text:
                # A line counted in the written-out text is not a line of the file.
                for statement in statements:
                    statement.line = line
            found.extend(statements)
        return found

    def _document_statement(self, resource: Resource, block: NestedBlock) -> Statement:
        statement = Statement(resource=resource, line=block.range.start.line)
        effect = block.attributes.get("effect")
        if effect is not None and effect.is_literal:
            statement.effect = effect.raw_value
        for name, target in (
            ("actions", statement.actions),
            ("not_actions", statement.not_actions),
            ("resources", statement.resources),
        ):
            attribute = block.attributes.get(name)
            if attribute is not None:
                target.extend(_items(self.attribute_text(resource, attribute)))
        for nested in block.blocks:
            if nested.type == "principals":
                statement.has_principal = True
                kind = nested.attributes.get("type")
                identifiers = nested.attributes.get("identifiers")
                values = _items(self.attribute_text(resource, identifiers)) if identifiers else []
                kind_value = kind.raw_value if kind is not None and kind.is_literal else ""
                statement.principals.extend((kind_value, value) for value in values)
            elif nested.type == "condition":
                variable = nested.attributes.get("variable")
                if variable is not None:
                    statement.condition_keys.add(
                        _unquote(self.value_text(resource, variable)).lower()
                    )
        return statement


@dataclass(slots=True)
class Statement:
    """One IAM policy statement, with each value as written: a literal string, or the source
    text of the expression that computes it."""

    resource: Resource
    line: int
    effect: str = "Allow"
    actions: list[str] = field(default_factory=list)
    not_actions: list[str] = field(default_factory=list)
    resources: list[str] = field(default_factory=list)
    #: (principal type, identifier) pairs: ("Service", "events.amazonaws.com").
    principals: list[tuple[str, str]] = field(default_factory=list)
    has_principal: bool = False
    #: Lowercased condition keys, such as "aws:sourcearn".
    condition_keys: set[str] = field(default_factory=set)

    @property
    def allows(self) -> bool:
        return self.effect == "Allow"

    def service_principals(self) -> list[str]:
        return [value for kind, value in self.principals if kind == "Service"]


def _matching_brace(text: str, opening: int) -> int:
    """The index of the brace closing the one at `opening`, skipping quoted strings."""
    depth = 0
    in_string = False
    index = opening
    while index < len(text):
        character = text[index]
        if in_string:
            if character == "\\":
                index += 2
                continue
            if character == '"':
                in_string = False
        elif character == '"':
            in_string = True
        elif character == "#" or text.startswith("//", index):
            newline = text.find("\n", index)
            index = len(text) if newline == -1 else newline
            continue
        elif character in "{[(":
            depth += 1
        elif character in "}])":
            depth -= 1
            if depth == 0:
                return index
        index += 1
    return -1


def _value_end(text: str, start: int) -> int:
    """Where a value starting at `start` ends: its closing bracket for a map, list or call,
    or the end of its line."""
    depth = 0
    in_string = False
    index = start
    while index < len(text):
        character = text[index]
        if in_string:
            if character == "\\":
                index += 2
                continue
            if character == '"':
                in_string = False
        elif character == '"':
            in_string = True
        elif character in "{[(":
            depth += 1
        elif character in "}])":
            if depth == 0:
                return index  # the end of the map or list this value sits in
            depth -= 1
        elif character in ",\n" and depth == 0:
            return index
        index += 1
    return len(text)


_ASSIGNMENT_RE = re.compile(r'(?m)^[ \t]*"?([A-Za-z_][A-Za-z0-9_-]*)"?[ \t]*=(?!=)[ \t]*')


def _read_local_assignments(body: str, into: dict[str, str]) -> None:
    """Record each top-level `name = value` of a locals block body."""
    index = 0
    while True:
        match = _ASSIGNMENT_RE.search(body, index)
        if match is None:
            return
        end = _value_end(body, match.end())
        into.setdefault(match.group(1), body[match.end() : end].strip())
        index = max(end, match.end() + 1)


def _field_values(definition: str, field_name: str) -> list[str]:
    """Every value assigned to `field_name` anywhere inside a local's definition."""
    pattern = re.compile(r'(?<![\w.-])"?' + re.escape(field_name) + r'"?\s*=(?!=)\s*')
    values = []
    for match in pattern.finditer(definition):
        end = _value_end(definition, match.end())
        values.append(definition[match.end() : end].strip().rstrip(","))
    return values


def field_values(graph: ModuleGraph, resource: Resource, text: str) -> list[str]:
    """For a value written `each.value.days` or `rule.value.days`, every value the field takes
    in the local maps the resource iterates over. Empty when the value is not such a field."""
    fields = _EACH_VALUE_FIELD_RE.findall(text)
    if not fields:
        return []
    iterated = graph._iterated_text(resource)
    values: list[str] = []
    for local_name in dict.fromkeys(_LOCAL_REFERENCE_RE.findall(iterated)):
        definition = graph.local_definition(local_name)
        for field_name in fields:
            values.extend(_field_values(definition, field_name))
    return values


def _unquote(text: str) -> str:
    text = text.strip()
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        return text[1:-1]
    return text


def _parse_expression(attribute_text: str) -> tuple[Expression, str] | None:
    """Parse a `name = value` text into its value expression and the text its ranges index."""
    body = attribute_text if "=" in attribute_text else f"value = {attribute_text}"
    file, diagnostics = hcl.parse_config(body.encode(), "expression.tf")
    if diagnostics.has_errors() or len(file.body.attributes) != 1:
        return None
    return next(iter(file.body.attributes.values())).expr, body


def _source(expression: Expression, body: str) -> str:
    raw = body.encode()
    return raw[expression.range.start.byte : expression.range.end.byte].decode(
        "utf-8", errors="replace"
    )


def _item_text(expression: Expression, body: str) -> str:
    """A literal string's value, or the source text of any other expression."""
    value, diagnostics = expression.value(None)
    if not diagnostics.has_errors() and value.is_wholly_known() and value.type == hcl.STRING:
        return value.as_string()
    return _unquote(_source(expression, body))


def _items(attribute_text: str) -> list[str]:
    """The elements of a list value, each as `_item_text`; a single value is one element."""
    parsed = _parse_expression(attribute_text)
    if parsed is None:
        return []
    expression, body = parsed
    while isinstance(expression, (ParenthesesExpr, TemplateWrapExpr)):
        expression = expression.wrapped
    if isinstance(expression, TupleConsExpr):
        return [_item_text(element, body) for element in expression.exprs]
    return [_item_text(expression, body)]


def _key_name(key: Expression) -> str:
    while isinstance(key, ObjectConsKeyExpr):
        key = key.wrapped
    if isinstance(key, ScopeTraversalExpr):
        return key.traversal.root_name
    value, diagnostics = key.value(None)
    if not diagnostics.has_errors() and value.is_wholly_known() and value.type == hcl.STRING:
        return value.as_string()
    return ""


def _object_items(expression: Expression) -> dict[str, Expression]:
    while isinstance(expression, ParenthesesExpr):
        expression = expression.wrapped
    if not isinstance(expression, ObjectConsExpr):
        return {}
    return {_key_name(item.key): item.value_expr for item in expression.items}


def _expression_items(expression: Expression, body: str) -> list[str]:
    while isinstance(expression, (ParenthesesExpr, TemplateWrapExpr)):
        expression = expression.wrapped
    if isinstance(expression, TupleConsExpr):
        return [_item_text(element, body) for element in expression.exprs]
    return [_item_text(expression, body)]


def _jsonencode_statements(
    attribute_text: str, resource: Resource, first_line: int
) -> list[Statement]:
    """The statements of a `policy = jsonencode({ Statement = [...] })` argument."""
    parsed = _parse_expression(attribute_text)
    if parsed is None:
        return []
    expression, body = parsed
    if not isinstance(expression, FunctionCallExpr) or expression.name != "jsonencode":
        return []
    if len(expression.args) != 1:
        return []
    document = _object_items(expression.args[0])
    raw_statements = document.get("Statement")
    if raw_statements is None:
        return []
    while isinstance(raw_statements, ParenthesesExpr):
        raw_statements = raw_statements.wrapped
    statement_expressions = (
        raw_statements.exprs if isinstance(raw_statements, TupleConsExpr) else [raw_statements]
    )
    statements: list[Statement] = []
    for statement_expression in statement_expressions:
        items = _object_items(statement_expression)
        if not items:
            continue
        # Lines inside the parsed text count from the attribute's own line.
        attribute_line = body[: statement_expression.range.start.byte].count("\n")
        statement = Statement(resource=resource, line=first_line + attribute_line)
        if "Effect" in items:
            statement.effect = _item_text(items["Effect"], body)
        for key, target in (
            ("Action", statement.actions),
            ("NotAction", statement.not_actions),
            ("Resource", statement.resources),
        ):
            if key in items:
                target.extend(_expression_items(items[key], body))
        if "Principal" in items:
            statement.has_principal = True
            principal = items["Principal"]
            principal_items = _object_items(principal)
            if principal_items:
                for kind, value in principal_items.items():
                    statement.principals.extend(
                        (kind, item) for item in _expression_items(value, body)
                    )
            else:
                statement.principals.append(("AWS", _item_text(principal, body)))
        if "Condition" in items:
            for operator_value in _object_items(items["Condition"]).values():
                statement.condition_keys.update(
                    key.lower() for key in _object_items(operator_value)
                )
        statements.append(statement)
    return statements


def resource_line(resource: Resource) -> int:
    return resource.def_range.start.line
