"""Identify attributes actually changed by this pull request's Terraform diff."""

from __future__ import annotations

from ..parser import Attribute, NestedBlock, Resource

#: One attribute inside the PR's own diff, either top-level ("engine") or
#: inside a nested block ("root_block_device.volume_type").
ChangedAttrKey = str


def changed_attrs_for_resource(head: Resource | None, base: Resource | None) -> set[ChangedAttrKey]:
    """Return attributes whose literal values or presence differ between base and head."""
    changed: set[ChangedAttrKey] = set()
    if head is None or base is None:
        return changed

    _diff_attr_maps(head.attributes, base.attributes, "", changed)
    _diff_block_lists(head.blocks, base.blocks, "", changed)

    return changed


def _group_blocks_by_type(blocks: list[NestedBlock]) -> dict[str, list[NestedBlock]]:
    grouped: dict[str, list[NestedBlock]] = {}
    for block in blocks:
        grouped.setdefault(block.type, []).append(block)
    return grouped


def _diff_block_lists(
    head_blocks: list[NestedBlock],
    base_blocks: list[NestedBlock],
    prefix: str,
    out: set[ChangedAttrKey],
) -> None:
    """Compare repeated blocks of the same type by index and recurse to arbitrary depth."""
    head_by_type = _group_blocks_by_type(head_blocks)
    base_by_type = _group_blocks_by_type(base_blocks)
    for block_type, head_list in head_by_type.items():
        base_list = base_by_type.get(block_type)
        if not base_list:
            continue  # whole block type is new; not a per-attribute drift comparison
        nested_prefix = f"{prefix}{block_type}."
        for head_blk, base_blk in zip(head_list, base_list, strict=False):
            _diff_attr_maps(head_blk.attributes, base_blk.attributes, nested_prefix, out)
            _diff_block_lists(head_blk.blocks, base_blk.blocks, nested_prefix, out)


def _diff_attr_maps(
    head: dict[str, Attribute],
    base: dict[str, Attribute],
    prefix: str,
    out: set[ChangedAttrKey],
) -> None:
    for name, head_attr in head.items():
        base_attr = base.get(name)
        if base_attr is None:
            out.add(prefix + name)
            continue
        if (
            not head_attr.is_literal
            or not base_attr.is_literal
            or head_attr.raw_value != base_attr.raw_value
        ):
            out.add(prefix + name)
    for name in base:
        if name not in head:
            out.add(prefix + name)


def bare_resource_address(plan_addr: str) -> str:
    """Reduce a plan address to the type.name form used by the HCL parser."""
    addr = plan_addr
    index = addr.find("[")
    if index >= 0:
        # An instance key suffix only ever appears on the final segment, so it
        # is safe to strip before splitting on ".".
        close_idx = addr.rfind("]")
        addr = addr[:index] + addr[close_idx + 1 :] if close_idx > index else addr[:index]
    parts = addr.split(".")
    if len(parts) < 2:
        return addr
    return parts[-2] + "." + parts[-1]
