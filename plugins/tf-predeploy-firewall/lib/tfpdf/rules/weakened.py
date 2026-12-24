"""Report what a change takes away from resources that already exist: a protection against
deletion, or the region and account their provider looks for them in.

Neither shows in the resource as it is now. `deletion_protection = false` reads like a choice,
and only the previous revision says it was true.
"""

from __future__ import annotations

from .. import cloudname
from ..parser import Kind, Resource
from ..report.finding import Category, Finding, Severity
from ..schema import KnowledgeBase
from .base import FileInput
from .destroyed import DirectoryRevision

#: Arguments that make the cloud refuse a deletion.
_PROTECTIONS = (
    "deletion_protection",
    "deletion_protection_enabled",
    "enable_deletion_protection",
    "disable_api_termination",
    "termination_protection",
)
_PROTECTED_VALUES = frozenset({"true", "active", "enabled"})

#: Provider arguments that decide where resources are looked for.
_LOCATIONS = {
    "aws": ("region",),
    "azurerm": ("subscription_id",),
    "google": ("project",),
    "google-beta": ("project",),
}


class ProtectionRemovedRule:
    """Marks the rule as switched on; the engine calls removed_protections."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        return []


class ProviderLocationChangedRule:
    """Marks the rule as switched on; the engine calls changed_provider_locations."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        return []


def removed_protections(base: DirectoryRevision, head: DirectoryRevision) -> list[Finding]:
    """The resources and modules that lose a protection against deletion in this change."""
    base_by_address = base.by_address()
    findings: list[Finding] = []
    for address, new in head.by_address().items():
        old = base_by_address.get(address)
        if old is None or new.kind not in (Kind.RESOURCE, Kind.MODULE):
            continue
        # An unresolved prevent_destroy is still written: only a missing or false one is a loss.
        if old.prevent_destroy_value is True and (
            new.prevent_destroy_value is False or not new.has_prevent_destroy_attr
        ):
            findings.append(
                _protection_finding(
                    new,
                    new.prevent_destroy_range.start.line or new.def_range.start.line,
                    f"this change removes prevent_destroy from {address} — a later change that "
                    "replaces or deletes it will no longer be stopped",
                )
            )
        for name in _PROTECTIONS:
            if not _is_protected(old, name) or not _loses_protection(new, name):
                continue
            written = new.attributes.get(name)
            findings.append(
                _protection_finding(
                    new,
                    written.range.start.line if written else new.def_range.start.line,
                    f"this change turns {name} off on {address} — nothing then refuses its "
                    "deletion, which is usually the step before destroying it",
                )
            )
    return findings


def _is_protected(resource: Resource, name: str) -> bool:
    attribute = resource.attributes.get(name)
    return (
        attribute is not None
        and attribute.is_literal
        and attribute.raw_value.lower() in _PROTECTED_VALUES
    )


def _loses_protection(resource: Resource, name: str) -> bool:
    attribute = resource.attributes.get(name)
    if attribute is None:
        # Google's default is true, and the default of a module is not known here.
        return resource.kind is Kind.RESOURCE and not resource.type.startswith("google_")
    return attribute.is_literal and attribute.raw_value.lower() not in _PROTECTED_VALUES


def _protection_finding(resource: Resource, line: int, message: str) -> Finding:
    return Finding(
        file=resource.file,
        line=line,
        category=Category.MISSING_LIFECYCLE,
        rule_name="protection_removed",
        severity=Severity.HIGH,
        resource=resource.address(),
        cloud_name=cloudname.of(resource),
        message=message,
        suggestion="Keep the protection, and remove it only in the change that deletes the "
        "resource on purpose.",
    )


def changed_provider_locations(
    base: DirectoryRevision, head: DirectoryRevision, knowledge_base: KnowledgeBase
) -> list[Finding]:
    """The stateful resources whose provider looks in another region or account after this change,
    because the provider block changed or because the resource points at another one."""
    findings: list[Finding] = []
    base_by_address = base.by_address()
    moved_by_provider: dict[str, list[Resource]] = {}
    for address, new in head.by_address().items():
        old = base_by_address.get(address)
        if old is None or new.kind is not Kind.RESOURCE or not knowledge_base.is_critical(new.type):
            continue
        old_provider = _provider_of(old, base)
        new_provider = _provider_of(new, head)
        region = _changed_argument(old, new, "region") if new.type.startswith("aws_") else ""
        if region:
            findings.append(
                _location_finding(
                    new.file,
                    new.attributes["region"].range.start.line,
                    new.address(),
                    f"{new.address()} changes {region}",
                )
            )
            continue
        if old_provider is None or new_provider is None:
            continue
        change = _location_change(old_provider, new_provider)
        if not change:
            continue
        if old_provider.address() == new_provider.address():
            moved_by_provider.setdefault(new_provider.address(), []).append(new)
            continue
        written = new.attributes.get("provider")
        findings.append(
            _location_finding(
                new.file,
                written.range.start.line if written else new.def_range.start.line,
                new.address(),
                f"{new.address()} moves from {old_provider.address()} to "
                f"{new_provider.address()} ({change})",
            )
        )
    for provider_address, moved in moved_by_provider.items():
        provider = head.by_address()[provider_address]
        change = _location_change(base_by_address[provider_address], provider)
        names = ", ".join(resource.address() for resource in moved[:3])
        if len(moved) > 3:
            names += f" and {len(moved) - 3} more"
        findings.append(
            _location_finding(
                provider.file,
                provider.def_range.start.line,
                provider_address,
                f"{provider_address} changes {change}, for {names}",
            )
        )
    return findings


def _provider_of(resource: Resource, revision: DirectoryRevision) -> Resource | None:
    """The provider block a resource uses, when the directory declares it."""
    written = resource.attributes.get("provider")
    if written is None:
        address = f"provider.{resource.type.partition('_')[0]}"
    else:
        source = revision.sources.get(resource.file, b"")
        text = written.expression.range.slice(source) if written.expression is not None else b""
        address = "provider." + text.decode("utf-8", errors="replace").strip().strip('"')
    return revision.by_address().get(address)


def _location_change(old: Resource, new: Resource) -> str:
    """`region from "eu-west-3" to "us-east-1"`, or "" when nothing known differs."""
    for name in _LOCATIONS.get(new.type, ()):
        change = _changed_argument(old, new, name)
        if change:
            return change
    return ""


def _changed_argument(old: Resource, new: Resource, name: str) -> str:
    before, after = old.attributes.get(name), new.attributes.get(name)
    if (
        before is None
        or after is None
        or not before.is_literal
        or not after.is_literal
        or before.raw_value == after.raw_value
    ):
        return ""
    return f'{name} from "{before.raw_value}" to "{after.raw_value}"'


def _location_finding(file: str, line: int, address: str, change: str) -> Finding:
    return Finding(
        file=file,
        line=line,
        category=Category.FORCE_NEW_CHANGE,
        rule_name="provider_location_changed",
        severity=Severity.HIGH,
        resource=address,
        message=f"{change} — the existing resource is not there, so the next apply creates an "
        "empty one, and the one holding the data is destroyed or left unmanaged",
        suggestion="Add a second provider configuration with an alias for new resources, and "
        "keep the existing ones on theirs.",
    )
