"""Report stateful resources a change destroys without editing an argument of theirs.

Terraform identifies a resource by its address. Deleting its block, renaming it, or replacing
`count` by `for_each` gives the state an address the configuration no longer has, and the next
apply destroys what lives there. Nothing in the block that remains says so, which is why these
need the two revisions of the whole directory side by side.

A `moved` block tells Terraform the resource only changed address, and a `removed` block states
that letting it go is intended. Either one settles the matter.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .. import cloudname, hcl
from ..parser import Kind, Resource
from ..report.finding import Category, Finding, Severity
from ..schema import KnowledgeBase
from .base import FileInput


@dataclass(slots=True)
class DirectoryRevision:
    """One module directory as one revision declares it."""

    resources: list[Resource] = field(default_factory=list)
    sources: dict[str, bytes] = field(default_factory=dict)

    def by_address(self) -> dict[str, Resource]:
        return {resource.address(): resource for resource in self.resources}


class StatefulResourceDestroyedRule:
    """Marks the rule as switched on. One file is not enough to decide, so the engine compares
    whole directories with destroyed_resources once every file is read."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        return []


def settled_addresses(sources: dict[str, bytes]) -> set[str]:
    """The addresses the `moved` and `removed` blocks of a directory account for, without an
    instance key: `moved { from = aws_db_instance.a["x"] }` gives `aws_db_instance.a`."""
    addresses: set[str] = set()
    for path, source in sources.items():
        if b"moved" not in source and b"removed" not in source:
            continue
        file, diagnostics = hcl.parse_config(source, path)
        if diagnostics.has_errors():
            continue
        for block in file.body.blocks:
            origin = block.body.attributes.get("from")
            if block.type in ("moved", "removed") and origin is not None:
                text = origin.expr.range.slice(source).decode("utf-8", errors="replace")
                addresses.add(text.strip().partition("[")[0])
    return addresses


def destroyed_resources(
    base: DirectoryRevision,
    head: DirectoryRevision,
    knowledge_base: KnowledgeBase | None,
    created_elsewhere: frozenset[str] = frozenset(),
) -> list[Finding]:
    """Compare the two revisions of a directory. `created_elsewhere` holds the addresses new in
    other directories: a directory that was renamed as a whole keeps its resources."""
    if knowledge_base is None:
        return []
    head_by_address = head.by_address()
    base_by_address = base.by_address()
    settled = settled_addresses(head.sources)
    added = [r for address, r in head_by_address.items() if address not in base_by_address]

    findings: list[Finding] = []
    for address, old in base_by_address.items():
        if old.kind is not Kind.RESOURCE or not knowledge_base.is_critical(old.type):
            continue
        if address in settled or old.instance_keys == ():
            continue
        new = head_by_address.get(address)
        if new is not None:
            message = lost_instances(old, new)
            if message:
                findings.append(
                    destruction_finding(new.file, new.def_range.start.line, old, message)
                )
            continue
        if address in created_elsewhere:
            continue
        findings.append(_removal(old, added, base, head))
    return findings


def _removal(
    old: Resource, added: list[Resource], base: DirectoryRevision, head: DirectoryRevision
) -> Finding:
    renamed = _renamed_to(old, added, base.sources, head.sources)
    if renamed is not None:
        finding = destruction_finding(
            renamed.file,
            renamed.def_range.start.line,
            old,
            f"{old.address()} looks renamed to {renamed.address()} without a moved block — "
            "Terraform sees a new address and will destroy the existing resource with its data, "
            "then create an empty one",
        )
        finding.suggestion = f"moved {{\n  from = {old.address()}\n  to   = {renamed.address()}\n}}"
        return finding

    # The block is gone, so the finding points at where it was, within the file that remains.
    remaining_lines = head.sources.get(old.file, b"").count(b"\n") + 1
    finding = destruction_finding(
        old.file,
        min(old.def_range.start.line, remaining_lines),
        old,
        f"{old.address()} is no longer in the configuration — the next apply destroys it with "
        "its data. If it should live on outside Terraform, or its removal is intended, say so "
        "with a removed block",
    )
    finding.suggestion = (
        f"removed {{\n  from = {old.address()}\n  lifecycle {{\n    destroy = false\n  }}\n}}"
    )
    return finding


def _renamed_to(
    old: Resource,
    added: list[Resource],
    base_sources: dict[str, bytes],
    head_sources: dict[str, bytes],
) -> Resource | None:
    """The added resource the old one became: the same type, and at least half of its arguments
    written the same way."""
    old_arguments = _written_arguments(old, base_sources)
    best: Resource | None = None
    best_shared = 0
    for candidate in added:
        if candidate.kind is not old.kind or candidate.type != old.type:
            continue
        shared = len(old_arguments & _written_arguments(candidate, head_sources))
        if shared > best_shared:
            best, best_shared = candidate, shared
    return best if best_shared * 2 >= len(old_arguments) else None


def _written_arguments(resource: Resource, sources: dict[str, bytes]) -> set[tuple[str, bytes]]:
    source = sources.get(resource.file, b"")
    return {
        (name, b" ".join(attribute.range.slice(source).split()))
        for name, attribute in resource.attributes.items()
    }


def lost_instances(old: Resource, new: Resource) -> str:
    """What the change in `count` or `for_each` destroys, or an empty string. Terraform itself
    moves a single resource to instance 0 and back when `count` comes or goes."""
    address = old.address()
    if "for_each" in (old.repetition, new.repetition) and old.repetition != new.repetition:
        described = {"": "a single resource", "count": "count", "for_each": "for_each"}
        return (
            f"{address} changes from {described[old.repetition]} to "
            f"{described[new.repetition]} without a moved block — every existing instance "
            "changes address and will be destroyed and recreated"
        )
    if old.instance_keys is None or new.instance_keys is None:
        return ""
    lost = [key for key in old.instance_keys if key not in new.instance_keys]
    if not lost or not old.repetition or not new.repetition:
        return ""
    template = '{}["{}"]' if old.repetition == "for_each" else "{}[{}]"
    shown = ", ".join(template.format(address, key) for key in lost[:5])
    if len(lost) > 5:
        shown += f" and {len(lost) - 5} more"
    return (
        f"{shown} no longer exists in {old.repetition} — the next apply destroys it with its data"
    )


def destruction_finding(file: str, line: int, resource: Resource, message: str) -> Finding:
    return Finding(
        file=file,
        line=line,
        category=Category.FORCE_NEW_CHANGE,
        rule_name="stateful_resource_destroyed",
        severity=Severity.HIGH,
        resource=resource.address(),
        cloud_name=cloudname.of(resource),
        message=message,
    )
