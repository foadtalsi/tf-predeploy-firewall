"""The names data sources, provider blocks and registry modules accept and return.

Written by `tools/update_signatures.py`. The resource packs hold more about resources, and are
refreshed on their own; these files change with each release of the scanner.
"""

from __future__ import annotations

import gzip
import json
from dataclasses import dataclass
from functools import cache
from importlib import resources
from typing import Any, NamedTuple

from ..providerversion import allows, parse_constraint
from .arguments import Arguments, read

#: Argument names by the dotted path of the block holding them; "" is the block itself.
NamesByPath = dict[str, list[str]]


def _entries(directory: str, stem: str) -> dict[str, Any]:
    """Read a file, or the parts the Claude Code plugin splits it into, as one document."""
    merged: dict[str, Any] = {}
    for file in sorted(
        resources.files(__package__).joinpath(directory).iterdir(), key=lambda entry: entry.name
    ):
        name = file.name.removesuffix(".gz").removesuffix(".json")
        is_part = name.startswith(f"{stem}_") and name.removeprefix(f"{stem}_").isdigit()
        if name != stem and not is_part:
            continue
        content = file.read_bytes()
        document = json.loads(gzip.decompress(content) if file.name.endswith(".gz") else content)
        for title in ("resources", "arguments"):
            if title in document:
                document[title] = {**merged.get(title, {}), **document[title]}
        merged |= document
    return merged


@cache
def _provider(name: str) -> dict[str, Any]:
    return _entries("data_sources", name)


def data_sources(provider: str) -> dict[str, NamesByPath]:
    """Every data source of a provider, or nothing for a provider that is not listed."""
    found: dict[str, NamesByPath] = _provider(provider).get("resources", {})
    return found


def provider_version(provider: str) -> str:
    return str(_provider(provider).get("provider_version", ""))


@cache
def azure_identifiers() -> dict[str, str]:
    """What the `id` of each Azure resource type names: "microsoft.network/virtualnetworks"."""
    found: dict[str, str] = _entries("identifiers", "azurerm")
    return found


def azure_identifier(identifier: str) -> str:
    """`/subscriptions/x/resourceGroups/y/providers/Microsoft.Network/virtualNetworks/z` without the
    names: "microsoft.network/virtualnetworks"."""
    segments = identifier.lower().strip("/").split("/")
    # A name follows each word, and the namespace of the provider is itself what follows a word.
    words = [
        segments[at + 1] if word == "providers" and at + 1 < len(segments) else word
        for at, word in enumerate(segments)
        if at % 2 == 0
    ]
    kept = [word for word in words if word not in ("subscriptions", "resourcegroups")]
    return "/".join(kept) or words[-1]


class DocumentedNeed(NamedTuple):
    #: "needed", "only", "refused" or "apart": see `tools/update_documented_needs.py`.
    kind: str
    #: The blocks the argument is in.
    blocks: list[str]
    argument: str
    others: list[str]
    #: The values of the other argument, or none when setting it is enough.
    values: list[str]
    #: What the other argument is worth when it is not set, when the documentation says it.
    default: str = ""


@cache
def _documented_values() -> dict[str, dict[str, list[str]]]:
    found: dict[str, dict[str, list[str]]] = _entries("documented_values", "documented_values")[
        "resources"
    ]
    return found


def documented_values(type_: str) -> dict[str, list[str]]:
    """The values the documentation of a resource type lists, by the name of the argument."""
    return _documented_values().get(type_, {})


def documented_ranges(type_: str) -> dict[str, list[int]]:
    """The lowest and highest number the documentation gives, by path: `rule.priority`."""
    found: dict[str, dict[str, list[int]]] = _entries("documented_needs", "documented_needs")[
        "ranges"
    ]
    return found.get(type_, {})


@cache
def _documented_needs() -> dict[str, list[DocumentedNeed]]:
    listed = _entries("documented_needs", "documented_needs")["resources"]
    return {type_: [DocumentedNeed(*need) for need in needs] for type_, needs in listed.items()}


def documented_needs(type_: str) -> list[DocumentedNeed]:
    """What the documentation of a resource type says an argument needs, or is only for."""
    return _documented_needs().get(type_, [])


def provider_block(provider: str) -> NamesByPath:
    found: NamesByPath = _provider(provider).get("provider_block", {})
    return found


def resource_types(provider: str) -> frozenset[str]:
    """The name of every resource type of a provider, or nothing for one that is not listed."""
    return _resource_types(provider)


@cache
def _resource_types(provider: str) -> frozenset[str]:
    return frozenset(_provider(provider).get("resource_types", []))


@cache
def data_source_arguments(provider: str, data_type: str) -> Arguments | None:
    raw = _provider(provider).get("arguments", {}).get(data_type)
    return read(raw) if raw else None


@cache
def provider_arguments(provider: str) -> Arguments | None:
    raw = _provider(provider).get("provider_arguments")
    return read(raw) if raw else None


@dataclass(frozen=True, slots=True)
class ModuleSignature:
    """The inputs and outputs of the last known release of one major version of a module."""

    version: str
    inputs: frozenset[str]
    required: frozenset[str]
    outputs: frozenset[str]


@dataclass(frozen=True, slots=True)
class ModuleReleases:
    """What is known of the releases a version constraint accepts."""

    signatures: tuple[ModuleSignature, ...]
    #: False when the constraint also accepts releases later than the last one known, which may
    #: have inputs and outputs this list does not.
    is_complete: bool

    @property
    def last_version(self) -> str:
        return self.signatures[-1].version


@cache
def _modules() -> dict[str, dict[str, dict[str, Any]]]:
    found: dict[str, dict[str, dict[str, Any]]] = _entries("registry_modules", "modules")[
        "resources"
    ]
    return found


def registry_module(source: str, constraint: str) -> ModuleReleases | None:
    """The releases of a module the constraint accepts, or None when it is not listed, or when
    the constraint accepts none of the listed major versions."""
    address = source.removeprefix("registry.terraform.io/")
    majors = _modules().get(address)
    if majors is None:
        return None
    ordered = sorted(majors.items(), key=lambda item: int(item[0]))
    accepted = [
        ModuleSignature(
            version=known["version"],
            inputs=frozenset(known["inputs"]),
            required=frozenset(known["required"]),
            outputs=frozenset(known["outputs"]),
        )
        for major, known in ordered
        if _accepts_major(constraint, int(major), known["version"])
    ]
    if not accepted:
        return None
    first, second, third = (int(part) for part in ordered[-1][1]["version"].split("."))
    later = [f"{first}.{second}.{third + 1}", f"{first}.{second + 1}.0", f"{first + 1}.0.0"]
    is_complete = bool(parse_constraint(constraint)) and not any(
        allows(constraint, version) for version in later
    )
    return ModuleReleases(tuple(accepted), is_complete)


def _accepts_major(constraint: str, major: int, last_version: str) -> bool:
    """Whether a constraint accepts a release of this major version: the last one, or one that
    the constraint names itself."""
    named = [
        ".".join(map(str, (*term.version, 0, 0)[:3]))
        for term in parse_constraint(constraint)
        if term.version[0] == major
    ]
    return any(allows(constraint, version) for version in [last_version, *named])
