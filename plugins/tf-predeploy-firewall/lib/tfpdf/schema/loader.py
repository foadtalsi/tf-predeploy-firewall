"""Load valid attributes, ForceNew fields, and stateful-resource metadata without Terraform
execution or credentials.
"""

from __future__ import annotations

import gzip
import json
from dataclasses import dataclass, field
from functools import cache
from importlib import resources
from typing import IO, Any

from ..providerversion import provider_of
from .arguments import Arguments
from .arguments import read as read_arguments

#: The on-disk pack layout this build understands. A pack declaring a newer
#: version is rejected rather than half-read: a pack is security-relevant data,
#: and silently ignoring fields we don't recognise could turn a blocking
#: finding into a missed one.
PACK_FORMAT_VERSION = 1

#: Maps a provider's short name to its Terraform Registry namespace. Unlisted
#: providers fall back to hashicorp/<name>, which is right for the official
#: ones and produces a link that 404s rather than a wrong one for anything else.
REGISTRY_NAMESPACE = {
    "aws": "hashicorp",
    "azurerm": "hashicorp",
    "google": "hashicorp",
    "google-beta": "hashicorp",
    "kubernetes": "hashicorp",
    "helm": "hashicorp",
    "cloudflare": "cloudflare",
}


class PackError(ValueError):
    """An unreadable schema pack."""


@dataclass(slots=True)
class ForceNewSpec:
    """Top-level and nested attributes that trigger resource replacement."""

    top_level: list[str] = field(default_factory=list)
    #: Block path -> ForceNew argument names inside it.
    nested_blocks: dict[str, list[str]] = field(default_factory=dict)


@dataclass(slots=True)
class ResourceSchema:
    """Valid top-level and nested attributes for a resource type."""

    #: Valid top-level argument names, including nested block names and
    #: Terraform's own meta-arguments.
    top_level: list[str] = field(default_factory=list)
    #: Block path -> valid argument names inside it. Paths absent from this map
    #: are not validated, so an unrecognised block can never produce a finding.
    nested_blocks: dict[str, list[str]] = field(default_factory=dict)


@dataclass(slots=True)
class Constraints:
    """What a provider demands of a resource type's top-level arguments."""

    #: Arguments and blocks the resource is refused without.
    required: list[str] = field(default_factory=list)
    #: Attributes the provider computes and a configuration cannot set.
    read_only: list[str] = field(default_factory=list)
    #: Arguments the provider fills in when they are not written.
    computed_when_absent: list[str] = field(default_factory=list)
    #: Arguments that hold a number, and those that hold a bool.
    numbers: list[str] = field(default_factory=list)
    booleans: list[str] = field(default_factory=list)


@dataclass(slots=True)
class _PackResource:
    """A resource entry in the on-disk pack format."""

    top_level: list[str] = field(default_factory=list)
    nested_blocks: dict[str, list[str]] = field(default_factory=dict)
    force_new_top_level: list[str] = field(default_factory=list)
    force_new_nested: dict[str, list[str]] = field(default_factory=dict)
    critical: bool = False
    #: Optional deprecated top-level arguments/blocks -> replacement guidance.
    deprecated_top_level: dict[str, str] = field(default_factory=dict)
    #: Optional mutually exclusive top-level argument groups (ConflictsWith).
    conflicts_with: list[list[str]] = field(default_factory=list)
    #: None in a pack generated before these were recorded, which says nothing about the type.
    constraints: Constraints | None = None
    #: Paths written as arguments, `name = { ... }`, that Terraform refuses as blocks.
    object_arguments: list[str] = field(default_factory=list)
    #: The kind of every argument. None in a pack generated before it was recorded.
    arguments: Arguments | None = None


class LoadedPack:
    """Pack metadata and resource entries awaiting decoding."""

    __slots__ = (
        "_decoded",
        "data_sources",
        "force_new_unread",
        "format_version",
        "id",
        "provider",
        "provider_configuration",
        "provider_version",
        "resources",
    )

    def __init__(self, document: dict[str, Any]) -> None:
        self.format_version: int = int(document.get("format_version", 0) or 0)
        self.id: str = str(document.get("id", ""))
        self.provider: str = str(document.get("provider", ""))
        self.provider_version: str = str(document.get("provider_version", ""))
        self.resources: dict[str, Any] = document.get("resources") or {}
        #: Type -> block path, "" being the top -> the arguments the pack's generator could not
        #: tell about: they may recreate the resource. None in a pack that does not record it.
        self.force_new_unread: dict[str, dict[str, list[str]]] | None = document.get(
            "force_new_unread"
        )
        #: The data sources, and what a `provider` block accepts, written like resource entries.
        #: Only the upgrade check reads them. None in a pack that does not record them.
        self.data_sources: dict[str, Any] | None = document.get("data_sources")
        self.provider_configuration: dict[str, Any] | None = document.get("provider_configuration")
        self._decoded: dict[str, _PackResource | None] = {}

    def resource(self, r_type: str) -> _PackResource | None:
        if r_type in self._decoded:
            return self._decoded[r_type]
        raw = self.resources.get(r_type)
        if raw is None:
            return None
        try:
            resource = _decode_resource(raw)
        except (TypeError, ValueError, AttributeError):
            # A malformed entry means this type is simply unknown to us. It
            # must not take down a scan that has nothing to do with it.
            self._decoded[r_type] = None
            return None
        self._decoded[r_type] = resource
        return resource


def _decode_resource(raw: Any) -> _PackResource:
    if not isinstance(raw, dict):
        raise TypeError("resource entry is not an object")
    return _PackResource(
        top_level=list(raw.get("top_level") or []),
        nested_blocks={k: list(v) for k, v in (raw.get("nested_blocks") or {}).items()},
        force_new_top_level=list(raw.get("force_new_top_level") or []),
        force_new_nested={k: list(v) for k, v in (raw.get("force_new_nested") or {}).items()},
        critical=bool(raw.get("critical", False)),
        deprecated_top_level={
            str(k): str(v) for k, v in (raw.get("deprecated_top_level") or {}).items()
        },
        conflicts_with=[list(g) for g in (raw.get("conflicts_with") or [])],
        constraints=_decode_constraints(raw),
        object_arguments=list(raw.get("object_arguments") or []),
        arguments=read_arguments(raw["arguments"]) if raw.get("arguments") else None,
    )


_CONSTRAINT_FIELDS = ("required", "read_only", "computed_when_absent", "numbers", "booleans")


def _decode_constraints(raw: dict[str, Any]) -> Constraints | None:
    if not any(name in raw for name in _CONSTRAINT_FIELDS):
        return None
    return Constraints(**{name: list(raw.get(name) or []) for name in _CONSTRAINT_FIELDS})


@dataclass(slots=True, frozen=True)
class ProviderCoverage:
    """Coverage information for one provider."""

    name: str
    version: str


@dataclass(slots=True)
class Coverage:
    """Loaded schema coverage displayed in scan summaries and used to explain detection limits."""

    #: The loaded pack IDs, sorted.
    packs: list[str] = field(default_factory=list)
    #: Each covered provider with the release its outermost pack describes,
    #: sorted by name. Per provider, not global: the single provider_version
    #: field this replaces was silently overwritten by whichever pack loaded
    #: last, which was already wrong the moment a second provider's pack sat
    #: next to the first.
    providers: list[ProviderCoverage] = field(default_factory=list)
    #: The number of distinct types across all loaded packs.
    resource_types: int = 0
    #: Whether anything is overlaid on the embedded packs.
    extended: bool = False

    def version_of(self, provider: str) -> str:
        """Return the provider version described by loaded packs, or an empty string if absent."""
        for provider_coverage in self.providers:
            if provider_coverage.name == provider:
                return provider_coverage.version
        return ""


class KnowledgeBase:
    """Loaded schema packs for one or more providers."""

    __slots__ = ("_embedded", "_packs")

    def __init__(self, packs: list[LoadedPack] | None = None, embedded: int = 0) -> None:
        #: Consulted last-first, so a pack overlaid at scan time takes
        #: precedence over an embedded base pack for any type they share.
        self._packs: list[LoadedPack] = packs or []
        #: How many of those packs shipped inside the distribution, so
        #: `coverage` can tell "extended" apart from "free tier" without caring
        #: how many base packs the free tier happens to contain.
        self._embedded = embedded

    # --- lookups ----------------------------------------------------------

    def _lookup(self, r_type: str, provider: str = "") -> _PackResource | None:
        """Find a resource type in the packs of one provider, the type's prefix by
        default.

        Only that provider's packs are consulted. google and google-beta packs
        describe the same type names with different schemas, and a
        google-beta resource must never be judged against the google pack.
        """
        wanted = provider or provider_of(r_type)
        for pack in reversed(self._packs):
            if pack.provider != wanted:
                continue
            resource = pack.resource(r_type)
            if resource is not None:
                return resource
        return None

    def resource_schema(self, r_type: str, provider: str = "") -> ResourceSchema | None:
        """Return a resource type's valid attribute schema under a provider, the
        type's prefix by default."""
        resource = self._lookup(r_type, provider)
        if resource is None or not resource.top_level:
            return None
        return ResourceSchema(top_level=resource.top_level, nested_blocks=resource.nested_blocks)

    def force_new(self, r_type: str, provider: str = "") -> ForceNewSpec | None:
        """Return a resource type's ForceNew attributes under a provider, the type's
        prefix by default."""
        resource = self._lookup(r_type, provider)
        if resource is None or (not resource.force_new_top_level and not resource.force_new_nested):
            return None
        return ForceNewSpec(
            top_level=resource.force_new_top_level, nested_blocks=resource.force_new_nested
        )

    def constraints(self, r_type: str, provider: str = "") -> Constraints | None:
        """Return what the provider demands of a type's top-level arguments, or None when no
        loaded pack records it. A pack without them does not hide an earlier one that has them."""
        wanted = provider or provider_of(r_type)
        for pack in reversed(self._packs):
            resource = pack.resource(r_type) if pack.provider == wanted else None
            if resource is not None and resource.constraints is not None:
                return resource.constraints
        return None

    def object_arguments(self, r_type: str, provider: str = "") -> list[str]:
        """The paths of a type that take `name = { ... }` and refuse `name { ... }`."""
        entry = self._lookup(r_type, provider)
        return list(entry.object_arguments) if entry is not None else []

    def arguments(self, r_type: str, provider: str = "") -> Arguments | None:
        """What a type accepts for each argument, or None when no loaded pack records it. A pack
        without it does not hide an earlier one that has it."""
        wanted = provider or provider_of(r_type)
        for pack in reversed(self._packs):
            resource = pack.resource(r_type) if pack.provider == wanted else None
            if resource is not None and resource.arguments is not None:
                return resource.arguments
        return None

    def is_critical(self, r_type: str) -> bool:
        """Check whether the resource type is stateful and should have prevent_destroy protection.

        Unlike the schema lookups, this asks every loaded pack. Whether a type
        holds data does not depend on the provider release or variant serving
        it, and google-beta reads the google critical list, so a google-beta
        Cloud SQL instance still needs prevent_destroy in the free tier.
        """
        for pack in reversed(self._packs):
            resource = pack.resource(r_type)
            if resource is not None:
                return resource.critical
        # The embedded packs describe a subset of the types; the list of those holding data is
        # shipped whole.
        return r_type in _curated_critical_types()

    def coverage(self) -> Coverage:
        seen: set[str] = set()
        versions: dict[str, str] = {}

        c = Coverage(extended=len(self._packs) > self._embedded)
        for pack in self._packs:
            c.packs.append(pack.id)
            # Later packs overlay earlier ones, so the last version recorded
            # per provider is the one lookups actually resolve against.
            versions[pack.provider] = pack.provider_version
            seen.update(pack.resources)

        c.providers = sorted(
            (ProviderCoverage(name=n, version=v) for n, v in versions.items()),
            key=lambda provider: provider.name,
        )
        c.resource_types = len(seen)
        c.packs.sort()
        return c

    # --- documentation links ---------------------------------------------

    def _pack_for(self, r_type: str, provider: str = "") -> LoadedPack | None:
        """Find the pack supplying a resource type so documentation links use its actual provider
        version.
        """
        wanted = provider or provider_of(r_type)
        for pack in reversed(self._packs):
            if pack.provider == wanted and pack.resource(r_type) is not None:
                return pack
        return None

    def deprecated_attributes(self, r_type: str, provider: str = "") -> dict[str, str]:
        """Return deprecated top-level arguments/blocks -> guidance from the loaded pack."""
        entry = self._lookup(r_type, provider)
        return dict(entry.deprecated_top_level) if entry is not None else {}

    def conflicting_attributes(self, r_type: str, provider: str = "") -> list[list[str]]:
        """Return mutually exclusive (ConflictsWith) argument groups from the loaded pack."""
        entry = self._lookup(r_type, provider)
        return [list(g) for g in entry.conflicts_with] if entry is not None else []

    def doc_url(self, r_type: str, data_source: bool = False, provider: str = "") -> str:
        """Return the resource type's Terraform Registry page, or an empty string when uncovered."""
        pack = self._pack_for(r_type, provider)
        if pack is None and provider:
            # A google-beta resource scanned without the google-beta pack: the
            # google page documents the same type.
            pack = self._pack_for(r_type)
        if pack is None:
            return ""

        namespace = REGISTRY_NAMESPACE.get(pack.provider, "hashicorp")
        version = pack.provider_version or "latest"

        # Registry doc slugs drop the resource type prefix: aws_db_instance is
        # documented at .../docs/resources/db_instance. The prefix is the
        # type's, not the pack's: google-beta documents google_container_cluster
        # at .../google-beta/<version>/docs/resources/container_cluster.
        prefix = provider_of(r_type) + "_"
        slug = r_type[len(prefix) :] if r_type.startswith(prefix) else r_type
        section = "data-sources" if data_source else "resources"

        return (
            f"https://registry.terraform.io/providers/{namespace}/{pack.provider}/"
            f"{version}/docs/{section}/{slug}"
        )


@cache
def _curated_critical_types() -> frozenset[str]:
    """Every resource type listed as holding data, for all providers."""
    curated = resources.files(__package__).joinpath("curated")
    types: set[str] = set()
    for directory in [curated, *(entry for entry in curated.iterdir() if entry.is_dir())]:
        listing = directory.joinpath("critical_stateful_resources.json")
        types.update(json.loads(listing.read_text(encoding="utf-8"))["resource_types"])
    return frozenset(types)


def parse_pack(fp: IO[bytes] | bytes) -> LoadedPack:
    """Read a gzip-compressed schema pack."""
    raw = fp if isinstance(fp, bytes) else fp.read()
    try:
        decompressed = gzip.decompress(raw)
    except (OSError, EOFError) as exc:
        raise PackError(f"pack is not gzip: {exc}") from exc
    return _parse_document(decompressed)


def _parse_document(content: bytes) -> LoadedPack:
    try:
        document = json.loads(content)
    except json.JSONDecodeError as exc:
        raise PackError(f"decoding pack: {exc}") from exc
    if not isinstance(document, dict):
        raise PackError("pack is not an object")

    pack = LoadedPack(document)
    if pack.format_version != PACK_FORMAT_VERSION:
        raise PackError(
            f"pack {pack.id!r} has format version {pack.format_version}, this build "
            f"understands {PACK_FORMAT_VERSION} — upgrade the scanner"
        )
    return pack


def load() -> KnowledgeBase:
    """Load embedded schema coverage, also used when no extended pack is available."""
    packs: list[LoadedPack] = []
    data_dir = resources.files(__package__).joinpath("data")
    # The wheel ships gzipped packs. The Claude Code plugin ships the same packs as plain JSON, so
    # that everything it contains can be read; a large provider is split across several files,
    # each a pack of its own covering different resource types.
    names = sorted(
        pack.name for pack in data_dir.iterdir() if pack.name.endswith((".json.gz", ".json"))
    )
    for name in names:
        try:
            content = data_dir.joinpath(name).read_bytes()
            packs.append(parse_pack(content) if name.endswith(".gz") else _parse_document(content))
        except PackError as exc:
            # A shipped pack that doesn't parse is a broken build, not a
            # degraded one — it was checked in, so fail loudly at load rather
            # than quietly scanning with a provider missing.
            raise PackError(f"loading shipped pack {name}: {exc}") from exc
    if not packs:
        raise PackError("no shipped rule packs — broken build")
    return KnowledgeBase(packs=packs, embedded=len(packs))


def load_with(*extra: IO[bytes] | bytes) -> tuple[KnowledgeBase, list[Exception]]:
    """Overlay packs in order and return available coverage with any loading errors."""
    errs: list[Exception] = []
    knowledge_base = load()
    for resource in extra:
        try:
            knowledge_base._packs.append(parse_pack(resource))
        except PackError as exc:
            errs.append(exc)
    return knowledge_base, errs
