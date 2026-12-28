"""Validate attributes and detect replacement risks using provider schemas."""

from __future__ import annotations

import re
from dataclasses import replace

from .. import cloudname, providerversion
from ..parser import Attribute, Kind, NestedBlock, Resource
from ..report.finding import Category, Finding, Severity
from ..ruledef.rules import CREDENTIAL_ATTRIBUTE_NAMES
from ..schema import ForceNewSpec, KnowledgeBase
from .base import FileInput

#: Arguments whose value never appears in a message.
_CREDENTIAL_NAME_RE = re.compile(CREDENTIAL_ATTRIBUTE_NAMES)


class UnknownAttributeRule:
    """Flag attributes absent from the known schema for their resource type."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        if knowledge_base is None:
            return []
        findings: list[Finding] = []

        for resource in file_input.head_resources:
            # Module inputs are someone else's variables and data sources are
            # read paths — neither has an entry in a provider resource pack, so
            # there is nothing to validate an argument name against.
            if resource.kind is not Kind.RESOURCE:
                continue
            res_schema = knowledge_base.resource_schema(
                resource.type,
                providerversion.schema_provider_of(resource.type, resource.provider_reference),
            )
            if res_schema is None:
                continue

            allowed_top = set(res_schema.top_level)
            for name in sorted(resource.attributes):
                if name in allowed_top:
                    continue
                findings.append(
                    Finding(
                        file=file_input.path,
                        line=resource.attributes[name].range.start.line,
                        category=Category.UNKNOWN_ATTRIBUTE,
                        rule_name="unknown_attribute",
                        severity=Severity.HIGH,
                        resource=resource.address(),
                        cloud_name=cloudname.of(resource),
                        message=(
                            f'attribute "{name}" is not a known argument of {resource.type} — '
                            "likely hallucinated or deprecated; verify against the provider docs"
                        ),
                    )
                )

            # Only validate paths explicitly listed in the schema; uncurated block
            # types (dynamic, provisioner, …) are skipped.
            findings.extend(
                _unknown_nested_arguments(
                    file_input.path,
                    resource,
                    _children(resource.blocks, resource.attributes),
                    "",
                    res_schema.nested_blocks,
                )
            )

        return findings


# --- ForceNew -------------------------------------------------------------


class ForceNewChangeRule:
    """Flag changes to ForceNew attributes on resources that existed in the base revision."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        if knowledge_base is None:
            return []
        findings: list[Finding] = []

        for resource in file_input.head_resources:
            # Only a managed resource is destroyed and recreated. A module call
            # has no ForceNew surface of its own, and a data source is never
            # replaced because it is never created.
            if resource.kind is not Kind.RESOURCE:
                continue
            base = file_input.base_resources.get(resource.address())
            if base is None:
                continue

            spec = knowledge_base.force_new(
                resource.type,
                providerversion.schema_provider_of(resource.type, resource.provider_reference),
            )
            if spec is None:
                continue

            severity = (
                Severity.CRITICAL if knowledge_base.is_critical(resource.type) else Severity.HIGH
            )

            findings.extend(_added_or_removed(file_input, resource, base, spec, knowledge_base))
            for attr_name in spec.top_level:
                f = _compare_attr(
                    file_input.path,
                    resource.address(),
                    resource.type,
                    cloudname.of(base),
                    attr_name,
                    "",
                    resource.attributes.get(attr_name),
                    base.attributes.get(attr_name),
                    severity,
                    file_input,
                )
                if f is not None:
                    findings.append(f)

            # Attributes inside nested blocks (root_block_device, …) and nested
            # objects (settings = { … }), at any depth, including repeated blocks paired
            # by name/id or index.
            for block_type, force_new_attrs in spec.nested_blocks.items():
                head_blks = _find_all_nested(resource.blocks, resource.attributes, block_type)
                base_blks = _find_all_nested(base.blocks, base.attributes, block_type)
                for head_blk, base_blk in _pair_nested_blocks(head_blks, base_blks):
                    for attr_name in force_new_attrs:
                        f = _compare_attr(
                            file_input.path,
                            resource.address(),
                            resource.type,
                            cloudname.of(base),
                            attr_name,
                            block_type,
                            head_blk.attributes.get(attr_name),
                            base_blk.attributes.get(attr_name),
                            severity,
                            file_input,
                        )
                        if f is not None:
                            findings.append(f)

        return findings


#: Values that say the same as writing nothing.
_SAME_AS_ABSENT = frozenset({"", "false", "0"})


def _added_or_removed(
    file_input: FileInput,
    resource: Resource,
    base: Resource,
    spec: ForceNewSpec,
    knowledge_base: KnowledgeBase,
) -> list[Finding]:
    """Report a ForceNew argument written in only one of the two revisions.

    Medium at most: the default the provider had applied can be the value now written, which only
    the plan tells. An argument the provider computes when absent is left out for that reason.
    """
    provider = providerversion.schema_provider_of(resource.type, resource.provider_reference)
    constraints = knowledge_base.constraints(resource.type, provider)
    if constraints is None:
        return []
    findings: list[Finding] = []
    for name in spec.top_level:
        head_attribute = resource.attributes.get(name)
        base_attribute = base.attributes.get(name)
        written = head_attribute or base_attribute
        if written is None or (head_attribute is not None and base_attribute is not None):
            continue
        if name in constraints.computed_when_absent or not written.is_literal:
            continue
        if written.raw_value in _SAME_AS_ABSENT:
            continue
        change = "is added" if head_attribute is not None else "is removed"
        findings.append(
            Finding(
                file=file_input.path,
                line=(
                    head_attribute.range.start.line
                    if head_attribute is not None
                    else resource.def_range.start.line
                ),
                category=Category.FORCE_NEW_CHANGE,
                rule_name="force_new_change",
                severity=Severity.MEDIUM,
                resource=resource.address(),
                cloud_name=cloudname.of(base),
                message=(
                    f'"{name}" {change} — this attribute is ForceNew on {resource.type}, so '
                    "unless its value is the one the provider already applied, the resource is "
                    "destroyed and recreated; check the plan"
                ),
            )
        )
    return findings


def _compare_attr(
    path: str,
    resource: str,
    res_type: str,
    cloud_name: str,
    attr_name: str,
    block_context: str,
    head: Attribute | None,
    base: Attribute | None,
    severity: Severity,
    file_input: FileInput,
) -> Finding | None:
    if head is None or base is None:
        return None

    location = f"{block_context}.{attr_name}" if block_context else attr_name

    # When both revisions have the attribute but one or both values reference a
    # variable/expression we can't resolve statically, emit a lower-severity
    # informational finding instead of silently skipping — the user should
    # verify the value won't change at plan time.
    if not head.is_literal or not base.is_literal:
        # An expression written identically in both revisions did not change. Reporting it
        # anyway produced one finding per ForceNew reference on every scanned resource, which
        # buried the changes that do replace something.
        if _written_identically(head, base, file_input):
            return None
        return Finding(
            file=path,
            line=head.range.start.line,
            category=Category.FORCE_NEW_CHANGE,
            rule_name="force_new_change",
            severity=Severity.LOW,
            resource=resource,
            message=(
                f'"{location}" is a ForceNew attribute on {res_type} and uses a non-literal '
                "expression — verify the resolved value won't change at plan time "
                "(would trigger destroy+recreate)"
            ),
        )
    if head.raw_value == base.raw_value:
        return None

    if _CREDENTIAL_NAME_RE.search(attr_name):
        change = "changed (the values are not shown)"
    else:
        change = f'changed from "{base.raw_value}" to "{head.raw_value}"'
    set_by = f", set by {head.resolved_from}" if head.resolved_from else ""
    return Finding(
        file=path,
        line=head.range.start.line,
        category=Category.FORCE_NEW_CHANGE,
        rule_name="force_new_change",
        severity=severity,
        resource=resource,
        # The base revision's name: it is the resource that exists today, and the one the
        # replacement destroys — including when the change is the name itself.
        cloud_name=cloud_name,
        message=(
            f'"{location}" {change}{set_by} — this '
            f"attribute is ForceNew on {res_type} and will destroy + recreate the resource "
            "on apply"
        ),
    )


def _written_identically(head: Attribute, base: Attribute, file_input: FileInput) -> bool:
    """Check whether an attribute's source text is the same in both revisions, ignoring
    whitespace. False when either revision's source is unavailable."""
    base_source = file_input.base_sources.get(base.range.filename, file_input.base_source)
    if not file_input.head_source or not base_source:
        return False
    head_text = head.range.slice(file_input.head_source)
    base_text = base.range.slice(base_source)
    if not head_text or not base_text:
        return False
    return head_text.split() == base_text.split()


def _find_block(blocks: list[NestedBlock], block_type: str) -> NestedBlock | None:
    for block in blocks:
        if block.type == block_type:
            return block
    return None


def _children(blocks: list[NestedBlock], attributes: dict[str, Attribute]) -> list[NestedBlock]:
    """The nested blocks of a resource or block, and the objects its attributes hold."""
    return [*blocks, *(obj for attribute in attributes.values() for obj in attribute.objects)]


def _generated(blocks: list[NestedBlock]) -> list[NestedBlock]:
    """The blocks, each `dynamic "rule" { content { ... } }` read as the `rule` it generates."""
    generated = []
    for block in blocks:
        if block.type != "dynamic":
            generated.append(block)
        elif block.labels:
            generated += [
                replace(content, type=block.labels[0])
                for content in block.blocks
                if content.type == "content"
            ]
    return generated


def _unknown_nested_arguments(
    file: str,
    resource: Resource,
    children: list[NestedBlock],
    parent_path: str,
    nested_blocks: dict[str, list[str]],
) -> list[Finding]:
    """Report arguments inside nested blocks and objects that the schema does not list
    at their path, and descend into the ones it does."""
    findings: list[Finding] = []
    for child in _generated(children):
        path = child.type if not parent_path else parent_path + "." + child.type
        allowed_attrs = nested_blocks.get(path)
        if allowed_attrs is None:
            continue
        allowed = set(allowed_attrs)
        unknown = [
            (name, attribute.range.start.line) for name, attribute in child.attributes.items()
        ]
        unknown += [(block.type, block.range.start.line) for block in _generated(child.blocks)]
        for name, line in sorted(unknown):
            if name in allowed:
                continue
            findings.append(
                Finding(
                    file=file,
                    line=line,
                    category=Category.UNKNOWN_ATTRIBUTE,
                    rule_name="unknown_attribute",
                    severity=Severity.HIGH,
                    resource=resource.address(),
                    cloud_name=cloudname.of(resource),
                    message=(
                        f'attribute "{name}" inside the {path} object is not a known '
                        "argument — likely hallucinated or deprecated; Terraform may drop an "
                        "unknown object key without an error, so `terraform validate` does not "
                        "catch it and the setting has no effect"
                        if child.is_object
                        else f'attribute "{name}" inside {path} block is not a known '
                        "argument — likely hallucinated or deprecated; verify against "
                        "the provider docs"
                    ),
                )
            )
        findings.extend(
            _unknown_nested_arguments(
                file, resource, _children(child.blocks, child.attributes), path, nested_blocks
            )
        )
    return findings


def _find_all_nested(
    blocks: list[NestedBlock], attributes: dict[str, Attribute], path: str
) -> list[NestedBlock]:
    """Return every block or object matching a dotted path (e.g. spec.template.spec.container)."""
    segments = path.split(".")
    current: list[tuple[list[NestedBlock], dict[str, Attribute]]] = [(blocks, attributes)]
    matched: list[NestedBlock] = []
    for index, segment in enumerate(segments):
        next_level: list[tuple[list[NestedBlock], dict[str, Attribute]]] = []
        matched = []
        for cur_blocks, cur_attrs in current:
            candidates = [block for block in cur_blocks if block.type == segment]
            attribute = cur_attrs.get(segment)
            if attribute is not None:
                candidates += attribute.objects
            matched.extend(candidates)
            if index < len(segments) - 1:
                next_level.extend((c.blocks, c.attributes) for c in candidates)
        if not matched:
            return []
        current = next_level
    return matched


def _block_identity(block: NestedBlock) -> str | None:
    """Return a stable literal identity (`name` or `id`) for pairing repeated nested blocks."""
    for field_name in ("name", "id"):
        attr = block.attributes.get(field_name)
        if attr is not None and attr.is_literal and attr.raw_value:
            return f"{field_name}={attr.raw_value}"
    return None


def _pair_nested_blocks(
    head_blocks: list[NestedBlock], base_blocks: list[NestedBlock]
) -> list[tuple[NestedBlock, NestedBlock]]:
    """Pair repeated nested blocks between head and base by identity (`name`/`id`) or index."""
    if not head_blocks or not base_blocks:
        return []
    if len(head_blocks) == 1 and len(base_blocks) == 1:
        return [(head_blocks[0], base_blocks[0])]

    head_ids = [_block_identity(b) for b in head_blocks]
    base_ids = [_block_identity(b) for b in base_blocks]
    if (
        all(i is not None for i in head_ids)
        and all(i is not None for i in base_ids)
        and len(set(head_ids)) == len(head_ids)
        and len(set(base_ids)) == len(base_ids)
    ):
        base_by_id = dict(zip(base_ids, base_blocks, strict=True))
        return [
            (head_blk, base_by_id[hid])
            for hid, head_blk in zip(head_ids, head_blocks, strict=True)
            if hid in base_by_id
        ]

    if len(head_blocks) == len(base_blocks):
        return list(zip(head_blocks, base_blocks, strict=True))
    return []
