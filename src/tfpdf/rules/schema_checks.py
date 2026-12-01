"""Validate attributes and detect replacement risks using provider schemas."""

from __future__ import annotations

from .. import cloudname, providerversion
from ..parser import Attribute, Kind, NestedBlock, Resource
from ..report.finding import Category, Finding, Severity
from ..schema import KnowledgeBase
from .base import FileInput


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
            # objects (settings = { … }), at any depth.
            for block_type, force_new_attrs in spec.nested_blocks.items():
                head_blk = _find_nested(resource.blocks, resource.attributes, block_type)
                base_blk = _find_nested(base.blocks, base.attributes, block_type)
                if head_blk is None or base_blk is None:
                    continue  # block absent in one revision; not a value change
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
            f'"{location}" changed from "{base.raw_value}" to "{head.raw_value}" — this '
            f"attribute is ForceNew on {res_type} and will destroy + recreate the resource "
            "on apply"
        ),
    )


def _written_identically(head: Attribute, base: Attribute, file_input: FileInput) -> bool:
    """Check whether an attribute's source text is the same in both revisions, ignoring
    whitespace. False when either revision's source is unavailable."""
    if not file_input.head_source or not file_input.base_source:
        return False
    head_text = head.range.slice(file_input.head_source)
    base_text = base.range.slice(file_input.base_source)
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
    for child in children:
        if child.type == "dynamic":
            # `dynamic "rule" { content { … } }`: the arguments sit in a generated block.
            continue
        path = child.type if not parent_path else parent_path + "." + child.type
        allowed_attrs = nested_blocks.get(path)
        if allowed_attrs is None:
            continue
        allowed = set(allowed_attrs)
        unknown = [
            (name, attribute.range.start.line) for name, attribute in child.attributes.items()
        ]
        unknown += [
            (block.type, block.range.start.line)
            for block in child.blocks
            if block.type != "dynamic"
        ]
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


def _find_nested(
    blocks: list[NestedBlock], attributes: dict[str, Attribute], path: str
) -> NestedBlock | None:
    """Find the block or object at a dotted path, such as spec.template.metadata.

    A first-level block keeps the first one of its type, as it always has. Below that,
    and for objects, the path must lead to exactly one block or object at every step:
    with two `container` blocks, which one changed is not known, and comparing the
    wrong pair would report a replacement that does not happen.
    """
    segments = path.split(".")
    if len(segments) == 1:
        block = _find_block(blocks, path)
        if block is not None:
            return block
    current_blocks, current_attributes = blocks, attributes
    found: NestedBlock | None = None
    for segment in segments:
        candidates = [block for block in current_blocks if block.type == segment]
        attribute = current_attributes.get(segment)
        if attribute is not None:
            candidates += attribute.objects
        if len(candidates) != 1:
            return None
        found = candidates[0]
        current_blocks, current_attributes = found.blocks, found.attributes
    return found
