"""Convert raw Terraform source into normalized resources and attributes."""

from __future__ import annotations

import json
from typing import Any

from .. import hcl
from ..hcl import Block, EvalContext, HCLParseError, Value
from ..hcl.ast import Expression, ForExpr, FunctionCallExpr, ObjectConsExpr, TupleConsExpr
from ..hcl.pos import Range
from .model import VALUE_SET_ELSEWHERE, Attribute, Kind, NestedBlock, Resource
from .partial import certain_elements, literal_fragments
from .scope import Scope


def parse_file(filename: str, source: bytes) -> list[Resource]:
    """Parse a Terraform file and return its declared blocks."""
    return parse_file_with_context(filename, source, None)


def parse_file_with_context(
    filename: str, source: bytes, context: EvalContext | None
) -> list[Resource]:
    """Parse a Terraform file with an evaluation scope for references."""
    body = _parse_body(filename, source)

    resources: list[Resource] = []
    for block in body.blocks:
        if block.type == "resource" and len(block.labels) == 2:
            resources.append(
                _block_to_resource(
                    filename, block, Kind.RESOURCE, block.labels[0], block.labels[1], context
                )
            )
        elif block.type == "data" and len(block.labels) == 2:
            resources.append(
                _block_to_resource(
                    filename, block, Kind.DATA, block.labels[0], block.labels[1], context
                )
            )
        elif block.type == "module" and len(block.labels) == 1:
            # A module call has no type of its own; "module" stands in so
            # schema-driven rules, which look types up in a provider pack,
            # find nothing and skip it.
            resources.append(
                _block_to_resource(filename, block, Kind.MODULE, "module", block.labels[0], context)
            )
        elif block.type == "provider" and len(block.labels) == 1:
            # The type is the provider's local name; the name is its alias, empty
            # for the default configuration.
            alias = block.body.attributes.get("alias")
            resource = _block_to_resource(
                filename, block, Kind.PROVIDER, block.labels[0], "", context
            )
            if alias is not None and resource.attributes["alias"].is_literal:
                resource.name = resource.attributes["alias"].raw_value
            resources.append(resource)
    return resources


#: A block with more instances than this is judged for the first ones.
MAX_INSTANCES = 64


def parse_instances(filename: str, source: bytes, context: Scope) -> dict[str, dict[str, Resource]]:
    """Read each resource, data source and module call whose `for_each` or `count` is known and
    whose settings depend on it, once per instance: `cidr_blocks = [each.value]` has no value of
    its own, but it has one in every instance. Return the instances by address, then by key.
    """
    instances_by_address: dict[str, dict[str, Resource]] = {}
    for block in _parse_body(filename, source).blocks:
        if block.type == "module" and len(block.labels) == 1:
            kind, type_name, name = Kind.MODULE, "module", block.labels[0]
        elif block.type in ("resource", "data") and len(block.labels) == 2:
            kind = Kind.RESOURCE if block.type == "resource" else Kind.DATA
            type_name, name = block.labels
        else:
            continue
        instances = {
            key: _block_to_resource(filename, block, kind, type_name, name, instance_context)
            for key, instance_context in instance_scopes(block, context).items()
        }
        if instances:
            address = next(iter(instances.values())).address()
            instances_by_address[address] = instances
    return instances_by_address


def instance_scopes(block: Block, context: Scope) -> dict[str, Scope]:
    """The scope of each instance of a block, by key. Empty when the block has no `for_each` or
    `count`, when it is not known, or when nothing in the block depends on it."""
    scopes: dict[str, Scope] = {}
    for_each = block.body.attributes.get("for_each")
    if for_each is not None and _refers_to(block, "each"):
        value, diagnostics = for_each.expr.value(context)
        if diagnostics.has_errors() or not isinstance(value.raw, (tuple, dict)):
            return {}
        for key, element in _iterations(value)[:MAX_INSTANCES]:
            text = cty_value_to_string(key)
            scopes[text] = context.for_instance(
                {"each": hcl.object_val({"key": key, "value": element})},
                {"each.value": f'the "{text}" entry of for_each'},
            )
        return scopes
    count = block.body.attributes.get("count")
    if count is not None and _refers_to(block, "count"):
        value, diagnostics = count.expr.value(context)
        if diagnostics.has_errors() or value.type is not hcl.NUMBER or value.is_null():
            return {}
        for index in range(min(int(value.as_decimal()), MAX_INSTANCES)):
            index_value = hcl.object_val({"index": hcl.number_val(index)})
            scopes[str(index)] = context.for_instance({"count": index_value}, {})
    return scopes


def _repetition(block: Block, context: EvalContext | None) -> tuple[str, tuple[str, ...] | None]:
    """How a block is repeated, `count`, `for_each` or not at all, and its instance keys when
    they are known."""
    for_each = block.body.attributes.get("for_each")
    if for_each is not None:
        value, diagnostics = for_each.expr.value(context)
        if diagnostics.has_errors() or not isinstance(value.raw, (tuple, dict)):
            return "for_each", None
        return "for_each", tuple(cty_value_to_string(key) for key, _ in _iterations(value))
    count = block.body.attributes.get("count")
    if count is not None:
        value, diagnostics = count.expr.value(context)
        if diagnostics.has_errors() or value.type is not hcl.NUMBER or value.is_null():
            return "count", None
        return "count", tuple(str(index) for index in range(min(int(value.as_decimal()), 1000)))
    return "", None


def _refers_to(block: Block, root: str) -> bool:
    """Whether an argument of the block, other than its own meta-argument, reads `root`. The text
    is not searched: `for` expressions do not report what their results refer to."""
    return any(
        root in _roots_in(attribute.expr)
        for name, attribute in block.body.attributes.items()
        if name not in ("for_each", "count")
    ) or any(
        _refers_to(nested, root) or _meta_refers_to(nested, root) for nested in block.body.blocks
    )


def _meta_refers_to(block: Block, root: str) -> bool:
    """A `dynamic` block's own `for_each` often reads the resource's `each.value`."""
    for_each = block.body.attributes.get("for_each")
    return for_each is not None and root in _roots_in(for_each.expr)


def _roots_in(expression: Expression) -> set[str]:
    roots = {traversal.root_name for traversal in expression.variables()}
    if isinstance(expression, ForExpr):
        roots |= _roots_in(expression.value_expr)
        if expression.key_expr is not None:
            roots |= _roots_in(expression.key_expr)
    return roots


def _iterations(value: Value) -> list[tuple[Value, Value]]:
    """The (key, value) pairs `for_each` walks. In a set, the key is the element itself."""
    if value.type.is_set_type():
        return [(element, element) for _, element in value.element_iterator()]
    return list(value.element_iterator())


def _parse_body(filename: str, source: bytes) -> hcl.Body:
    file, diagnostics = hcl.parse_config(source, filename)
    if diagnostics.has_errors():
        raise HCLParseError(diagnostics)
    return file.body


def _block_to_resource(
    filename: str,
    block: Block,
    kind: Kind,
    type_name: str,
    name: str,
    context: EvalContext | None,
) -> Resource:
    resource = Resource(
        kind=kind, type=type_name, name=name, file=filename, def_range=block.def_range()
    )

    resource.repetition, resource.instance_keys = _repetition(block, context)

    for attr_name, attribute in block.body.attributes.items():
        resource.attributes[attr_name] = _attr_to_attribute(attr_name, attribute, context)

    provider_attribute = block.body.attributes.get("provider")
    if provider_attribute is not None and kind is not Kind.MODULE:
        resource.provider_reference = _provider_reference(
            provider_attribute, resource.attributes["provider"]
        )

    for nested in block.body.blocks:
        if nested.type == "lifecycle":
            resource.has_lifecycle_block = True
            resource.lifecycle_range = nested.def_range()
            prevent_destroy_attribute = nested.body.attributes.get("prevent_destroy")
            if prevent_destroy_attribute is not None:
                resource.has_prevent_destroy_attr = True
                resource.prevent_destroy_range = prevent_destroy_attribute.src_range
                value, diagnostics = prevent_destroy_attribute.expr.value(context)
                if not diagnostics.has_errors() and value.type is hcl.BOOL and not value.is_null():
                    resource.prevent_destroy_value = value.true()
            continue
        resource.blocks.extend(_nested_blocks(nested, context))

    return resource


def _provider_reference(attribute: hcl.Attribute, parsed_attribute: Attribute) -> str:
    """Return the provider local name a `provider` meta-argument points at.

    `provider = google-beta.west` is a reference, and its root is the local
    name. The quoted form, `provider = "google-beta.west"`, is what Terraform
    0.11 wrote and later versions still accept.
    """
    for traversal in attribute.expr.variables():
        if traversal.root_name:
            return traversal.root_name
    if parsed_attribute.is_literal:
        return parsed_attribute.raw_value.partition(".")[0]
    return ""


#: A `dynamic` block generating more blocks than this is judged for the first ones, and marked
#: partial. Inside another one the bound is lower, since the numbers multiply.
_MAX_GENERATED_BLOCKS = 64
_MAX_NESTED_GENERATED_BLOCKS = 4


def _nested_blocks(
    block: Block, context: EvalContext | None, inside_dynamic: bool = False
) -> list[NestedBlock]:
    """Convert a nested block, replacing a `dynamic` block by the blocks it generates.

    When `for_each` is not known, one block stands for all of them: its literal settings are what
    every generated block will carry. When it is known to be empty, or without a directory's scope
    to read it in, the `dynamic` block is kept as written.
    """
    if block.type != "dynamic" or len(block.labels) != 1 or not isinstance(context, Scope):
        return [_nested_block(block, context, inside_dynamic)]
    content = next((child for child in block.body.blocks if child.type == "content"), None)
    for_each = block.body.attributes.get("for_each")
    if content is None or for_each is None:
        return [_nested_block(block, context, inside_dynamic)]

    iterator = block.labels[0]
    iterator_attribute = block.body.attributes.get("iterator")
    if iterator_attribute is not None:
        named = iterator_attribute.expr.variables()
        iterator = named[0].root_name if named else iterator

    value, diagnostics = for_each.expr.value(context)
    iterations: list[Value]
    is_known = not diagnostics.has_errors() and isinstance(value.raw, (tuple, dict))
    if is_known:
        iterations = [
            hcl.object_val({"key": key, "value": element}) for key, element in _iterations(value)
        ]
        if not iterations:
            return [_nested_block(block, context, inside_dynamic)]
    else:
        # In scope, so that it is not taken for a resource's attribute, but unknown.
        iterations = [hcl.DYNAMIC_VAL]

    limit = _MAX_NESTED_GENERATED_BLOCKS if inside_dynamic else _MAX_GENERATED_BLOCKS
    generated: list[NestedBlock] = []
    for iteration in iterations[:limit]:
        nested = _nested_block(content, context.child({iterator: iteration}), True)
        nested.type = block.labels[0]
        nested.range = block.def_range()
        nested.partial = len(iterations) > limit
        nested.may_be_absent = not is_known
        generated.append(nested)
    return generated


def _nested_block(
    block: Block, context: EvalContext | None, inside_dynamic: bool = False
) -> NestedBlock:
    """Convert a nested block and, recursively, the blocks inside it."""
    nested_block = NestedBlock(type=block.type, labels=list(block.labels), range=block.def_range())
    for attr_name, attribute in block.body.attributes.items():
        nested_block.attributes[attr_name] = _attr_to_attribute(attr_name, attribute, context)
    nested_block.blocks = [
        nested
        for child in block.body.blocks
        for nested in _nested_blocks(child, context, inside_dynamic)
    ]
    return nested_block


def _attr_to_attribute(
    name: str, attribute: hcl.Attribute, context: EvalContext | None
) -> Attribute:
    return _expression_to_attribute(name, attribute.expr, attribute.src_range, context)


def _expression_to_attribute(
    name: str, expression: Expression, source_range: Range, context: EvalContext | None
) -> Attribute:
    parsed_attribute = Attribute(
        name=name, range=source_range, expression=expression, context=context
    )
    parsed_attribute.objects = _object_values(name, expression, context)

    # Try the expression on its own first. If that works, the value was written
    # inline and there is no indirection worth reporting.
    value, diagnostics = expression.value(None)
    if not diagnostics.has_errors():
        parsed_attribute.is_literal = True
        parsed_attribute.raw_value = cty_value_to_string(value)
        parsed_attribute.elements = _element_strings(value)
        return parsed_attribute

    parsed_attribute.reference_roots = tuple(
        traversal.root_name for traversal in expression.variables() if traversal.root_name
    )
    if context is not None:
        value, diagnostics = expression.value(context)
    if context is None or diagnostics.has_errors() or not value.is_wholly_known():
        # It refers to something only the plan knows. Leave raw_value empty: rules that need a
        # literal skip this attribute, and those that can judge a part of it read the parts.
        parsed_attribute.certain_elements = certain_elements(expression, context)
        parsed_attribute.fragments = literal_fragments(expression)
        return parsed_attribute
    parsed_attribute.is_literal = True
    parsed_attribute.raw_value = cty_value_to_string(value)
    parsed_attribute.elements = _element_strings(value)
    reference = first_traversal_name(expression)
    # A value set in a variable file or by a module caller lives away from both the attribute
    # and the declaration; naming that place is what lets a reader find the line to change.
    origin = getattr(context, "origins", {}).get(reference, "")
    parsed_attribute.resolved_from = (
        f"{reference}{VALUE_SET_ELSEWHERE}{origin}" if origin else reference
    )
    return parsed_attribute


#: Functions whose literal argument is still an object written in the file. Unwrapping them
#: lets the credential and schema rules see `container_definitions = jsonencode([...])`, the
#: canonical ECS/Lambda form, instead of treating the whole value as opaque.
_TRANSPARENT_ENCODERS = frozenset({"jsonencode", "yamlencode"})


def _unwrap_encoders(expression: Expression) -> Expression:
    """Peel `jsonencode(...)`, `yamlencode(...)` or `templatefile(path, vars)` off literal objects."""
    while isinstance(expression, FunctionCallExpr):
        if expression.name in _TRANSPARENT_ENCODERS and expression.args:
            expression = expression.args[0]
            continue
        if expression.name == "templatefile" and len(expression.args) >= 2:
            expression = expression.args[1]
            continue
        break
    return expression


def _json_value_to_block(name: str, obj: dict[object, Any], source_range: Range) -> NestedBlock:
    """Convert a statically parsed JSON object into a NestedBlock for credential/value rules."""
    block = NestedBlock(type=name, range=source_range, is_object=True)
    for key, val in obj.items():
        if not isinstance(key, str):
            continue
        attr = Attribute(name=key, range=source_range)
        if isinstance(val, dict):
            attr.objects = [_json_value_to_block(key, val, source_range)]
        elif isinstance(val, list):
            nested_objs = [
                _json_value_to_block(key, item, source_range)
                for item in val
                if isinstance(item, dict)
            ]
            if nested_objs:
                attr.objects = nested_objs
            elif all(isinstance(item, (str, int, float, bool)) for item in val):
                attr.is_literal = True
                attr.elements = tuple(
                    str(item).lower() if isinstance(item, bool) else str(item) for item in val
                )
                attr.raw_value = ",".join(attr.elements)
        elif isinstance(val, bool):
            attr.is_literal = True
            attr.raw_value = "true" if val else "false"
        elif isinstance(val, (str, int, float)):
            attr.is_literal = True
            attr.raw_value = str(val)
        block.attributes[key] = attr
    return block


def _object_values(
    name: str, expression: Expression, context: EvalContext | None
) -> list[NestedBlock]:
    """Read `name = { ... }`, `name = [{ ... }, ...]`, or transparent encoder calls as nested blocks.

    Static objects inside a mixed tuple are preserved (marked `partial=True`) rather than
    discarded alongside dynamic elements.
    """
    expression = _unwrap_encoders(expression)
    if (
        isinstance(expression, FunctionCallExpr)
        and expression.name == "jsondecode"
        and expression.args
    ):
        arg_val, diag = expression.args[0].value(context)
        if not diag.has_errors() and arg_val.type is hcl.STRING and not arg_val.is_null():
            try:
                decoded = json.loads(cty_value_to_string(arg_val))
            except ValueError:
                return []
            if isinstance(decoded, dict):
                return [_json_value_to_block(name, decoded, expression.range)]
            if isinstance(decoded, list):
                return [
                    _json_value_to_block(name, item, expression.range)
                    for item in decoded
                    if isinstance(item, dict)
                ]
        return []

    had_skipped_element = False
    if isinstance(expression, ObjectConsExpr):
        objects = [expression]
    elif isinstance(expression, FunctionCallExpr) and expression.name == "merge":
        # `merge(local.defaults, { DB_PASSWORD = "..." })`: the objects written in the call.
        objects = [argument for argument in expression.args if isinstance(argument, ObjectConsExpr)]
        had_skipped_element = len(objects) < len(expression.args)
    elif isinstance(expression, TupleConsExpr) and expression.exprs:
        objects = []
        for element in expression.exprs:
            unwrapped = _unwrap_encoders(element)
            if isinstance(unwrapped, ObjectConsExpr):
                objects.append(unwrapped)
            else:
                had_skipped_element = True
        if not objects:
            return []
    else:
        return []
    out: list[NestedBlock] = []
    for object_expression in objects:
        block = NestedBlock(
            type=name, range=object_expression.range, is_object=True, partial=had_skipped_element
        )
        for item in object_expression.items:
            key = _static_key(item.key)
            if key is None:
                # A key computed at plan time cannot be named. Keep the fields that can be
                # read: dropping the whole object let one computed key hide every literal
                # credential written beside it.
                block.partial = True
                continue
            item_range = Range(
                filename=item.key.range.filename,
                start=item.key.range.start,
                end=item.value_expr.range.end,
            )
            block.attributes[key] = _expression_to_attribute(
                key, item.value_expr, item_range, context
            )
        out.append(block)
    return out


def _static_key(key: Expression) -> str | None:
    """The name an object key gives in the file: a bare identifier or a literal string."""
    value, diagnostics = key.value(None)
    if diagnostics.has_errors() or value.type is not hcl.STRING or value.is_null():
        return None
    return cty_value_to_string(value)


def first_traversal_name(expr: Expression) -> str:
    """Return the input reference, such as var.db_password, for a finding's explanation."""
    for traversal in expr.variables():
        name = traversal.render(max_steps=2)
        if name:
            return name
    return ""


def _element_strings(value: Value) -> tuple[str, ...]:
    """The string form of each element of a list, tuple or set; empty for any other value."""
    if value.is_null() or value.is_unknown():
        return ()
    if value.type.is_list_type() or value.type.is_tuple_type() or value.type.is_set_type():
        return tuple(cty_value_to_string(element) for _, element in value.element_iterator())
    return ()


def cty_value_to_string(v: Value) -> str:
    """Render literal values for pattern checks and comparisons between revisions."""
    if v.is_null() or v.is_unknown():
        return ""
    if v.type is hcl.STRING:
        return v.as_string()
    if v.type is hcl.BOOL:
        return "true" if v.true() else "false"
    if v.type is hcl.NUMBER:
        return v.as_number_string()
    if v.type.is_list_type() or v.type.is_tuple_type() or v.type.is_set_type():
        return ",".join(
            cty_value_to_string(element_value) for _, element_value in v.element_iterator()
        )
    return ""
