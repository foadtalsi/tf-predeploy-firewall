"""What moving a provider to another version breaks in a repository.

The answer comes from the schemas of the two versions: arguments and resource types that are
gone, arguments that became required, blocks that must be written as arguments, and arguments
whose change now recreates the resource. A schema says nothing about changed defaults or
behavior, so the report never claims that an upgrade is safe.
"""

from __future__ import annotations

import posixpath
from collections.abc import Collection, Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any

from . import hcl, providerversion
from .configfile import is_json_configuration
from .diff import ChangedFile
from .hcl.ast import Body
from .hcl.traversal import TraverseAttr, TraverseIndex
from .jsonconfig import as_hcl, json_line
from .parser import Attribute, Kind, NestedBlock, Resource, parse_file
from .providerversion import ProviderPin
from .rules.engine import ScopeCache
from .rules.validity import parse_body, references
from .schema import KnowledgeBase
from .schema.loader import LoadedPack

#: What an impact is about. All but RECREATES make Terraform refuse the configuration.
REMOVED_TYPE = "removed_type"
REMOVED_ARGUMENT = "removed_argument"
BLOCK_TO_ARGUMENT = "block_to_argument"
NEW_REQUIRED_ARGUMENT = "new_required_argument"
REMOVED_ATTRIBUTE = "removed_attribute"
RECREATES = "recreates"

#: Blocks every resource accepts, which are not in a provider's schema.
_TERRAFORM_BLOCKS = ("lifecycle", "provisioner", "connection")


@dataclass(frozen=True, slots=True)
class Impact:
    """One place of the repository the new version affects."""

    kind: str
    file: str
    line: int
    #: The resource, such as aws_instance.web.
    resource: str
    message: str

    @property
    def breaks(self) -> bool:
        return self.kind != RECREATES


@dataclass(slots=True)
class UpgradeReport:
    provider: str
    target_version: str
    #: The versions compared with, one per major version the repository uses.
    current_versions: list[str] = field(default_factory=list)
    impacts: list[Impact] = field(default_factory=list)
    #: Resources, data sources and `provider` blocks.
    resources_checked: int = 0
    #: Constraints that refuse the target version: (file, constraint).
    pins_to_change: list[tuple[str, str]] = field(default_factory=list)
    #: Files that could not be read, whose resources were not checked.
    unread_files: list[str] = field(default_factory=list)
    #: Module calls whose code is outside this repository: (address, source).
    external_modules: list[tuple[str, str]] = field(default_factory=list)
    #: What these two versions' schemas cannot tell.
    limits: list[str] = field(default_factory=list)

    @property
    def breaking(self) -> list[Impact]:
        return [impact for impact in self.impacts if impact.breaks]

    @property
    def recreating(self) -> list[Impact]:
        return [impact for impact in self.impacts if not impact.breaks]


class ProviderSchema:
    """The schema of one version of one provider."""

    def __init__(self, pack: LoadedPack) -> None:
        self.provider = pack.provider
        self.version = pack.provider_version
        self._knowledge_base = KnowledgeBase([pack])
        entries = [entry for entry in pack.resources.values() if isinstance(entry, dict)]
        #: Older packs do not record which arguments are required.
        self.records_constraints = any("required" in entry for entry in entries)
        self._unread = pack.force_new_unread
        self._data_sources = _beside_resources(pack, pack.data_sources)
        self._configuration = _beside_resources(
            pack,
            {pack.provider: pack.provider_configuration} if pack.provider_configuration else None,
        )

    def of(self, kind: Kind) -> ProviderSchema | None:
        """The schema of the resources, of the data sources or of the `provider` block. None when
        this pack does not record it."""
        if kind is Kind.DATA:
            return self._data_sources
        return self._configuration if kind is Kind.PROVIDER else self

    def arguments(self, resource_type: str) -> dict[str, set[str]] | None:
        """The names valid at each block path, "" being the top. None for an unknown type."""
        schema = self._knowledge_base.resource_schema(resource_type, self.provider)
        if schema is None:
            return None
        return {
            "": set(schema.top_level),
            **{path: set(names) for path, names in schema.nested_blocks.items()},
        }

    def required(self, resource_type: str) -> set[str]:
        constraints = self._knowledge_base.constraints(resource_type, self.provider)
        return set(constraints.required) if constraints is not None else set()

    def read_only(self, resource_type: str) -> set[str]:
        constraints = self._knowledge_base.constraints(resource_type, self.provider)
        return set(constraints.read_only) if constraints is not None else set()

    def object_arguments(self, resource_type: str) -> set[str]:
        """The paths that take `name = { ... }` and refuse `name { ... }`."""
        return set(self._knowledge_base.object_arguments(resource_type, self.provider))

    @property
    def records_updates_in_place(self) -> bool:
        """Whether "does not recreate the resource" can be told from "could not be read"."""
        return self._unread is not None

    def updates_in_place(self, resource_type: str, path: str, name: str) -> bool:
        if self._unread is None or (path, name) in self.recreating(resource_type):
            return False
        return name not in self._unread.get(resource_type, {}).get(path, [])

    def recreating(self, resource_type: str) -> set[tuple[str, str]]:
        """The arguments whose change recreates the resource, as (block path, name)."""
        spec = self._knowledge_base.force_new(resource_type, self.provider)
        if spec is None:
            return set()
        return {("", name) for name in spec.top_level} | {
            (path, name) for path, names in spec.nested_blocks.items() for name in names
        }


def _beside_resources(
    pack: LoadedPack, entries: dict[str, dict[str, Any]] | None
) -> ProviderSchema | None:
    if entries is None:
        return None
    return ProviderSchema(
        LoadedPack(
            {
                "provider": pack.provider,
                "provider_version": pack.provider_version,
                "resources": entries,
            }
        )
    )


@dataclass(frozen=True, slots=True)
class _Written:
    """An argument or block written in a resource."""

    path: str
    name: str
    line: int
    is_block: bool

    @property
    def full_name(self) -> str:
        return f"{self.path}.{self.name}" if self.path else self.name

    def is_inside(self, paths: set[str]) -> bool:
        return any(self.path == path or self.path.startswith(path + ".") for path in paths)


def _written_in(
    blocks: list[NestedBlock], attributes: Mapping[str, Attribute], path: str = ""
) -> Iterator[_Written]:
    for name, attribute in attributes.items():
        yield _Written(path, name, attribute.range.start.line, is_block=False)
        inner = f"{path}.{name}" if path else name
        for item in attribute.objects:
            yield from _written_in(item.blocks, item.attributes, inner)
    for block in blocks:
        contents = [block]
        name = block.type
        if block.type == "dynamic" and block.labels:
            # `dynamic "ingress" { content { ... } }` writes ingress blocks.
            name = block.labels[0]
            contents = [nested for nested in block.blocks if nested.type == "content"]
        yield _Written(path, name, block.range.start.line, is_block=True)
        inner = f"{path}.{name}" if path else name
        for content in contents:
            yield from _written_in(content.blocks, content.attributes, inner)


def compare_resource(
    resource: Resource, target: ProviderSchema, current: ProviderSchema | None
) -> list[Impact]:
    """What the target version changes for one resource, data source or `provider` block. `current` is None when the schema of the
    version in use is not known: what is wrong in the target is then reported all the same."""
    address = resource.address()

    def impact(kind: str, line: int, message: str) -> Impact:
        return Impact(kind, resource.file, line, address, message)

    line = resource.def_range.start.line
    target_arguments = target.arguments(resource.type)
    current_arguments = current.arguments(resource.type) if current is not None else None
    if target_arguments is None:
        subject = (
            f"the data source {resource.type}" if resource.kind is Kind.DATA else resource.type
        )
        return [
            impact(
                REMOVED_TYPE,
                line,
                f"{subject} no longer exists in {target.version}"
                if current_arguments is not None
                else f"{subject} does not exist in {target.version}",
            )
        ]

    impacts: list[Impact] = []
    written = list(_written_in(resource.blocks, resource.attributes))
    read_only = target.read_only(resource.type)
    object_arguments = target.object_arguments(resource.type)
    missing_paths: set[str] = set()
    rewritten_blocks: set[str] = set()
    for item in written:
        if item.is_inside(missing_paths):
            continue  # Its block is already reported.
        allowed = target_arguments.get(item.path)
        if allowed is None:
            continue
        existed = current_arguments is not None and item.name in current_arguments.get(
            item.path, set()
        )
        if item.name not in allowed:
            missing_paths.add(item.full_name)
            impacts.append(
                impact(
                    REMOVED_ARGUMENT,
                    item.line,
                    f'"{item.full_name}" no longer exists in {target.version}'
                    if existed
                    else f'"{item.full_name}" does not exist in {target.version}',
                )
            )
        elif not item.path and item.name in read_only:
            impacts.append(
                impact(
                    REMOVED_ARGUMENT,
                    item.line,
                    f'"{item.name}" cannot be set in {target.version}: the provider computes it',
                )
            )
        elif (
            item.is_block
            and item.full_name not in _TERRAFORM_BLOCKS
            # A schema gives the names valid inside each of its blocks. An argument that holds a
            # map or a plain value has none.
            and (item.full_name in object_arguments or item.full_name not in target_arguments)
            # Rewriting a block as an argument rewrites the blocks inside it.
            and not item.is_inside(rewritten_blocks)
            # JSON writes blocks and arguments the same way.
            and not is_json_configuration(resource.file)
        ):
            rewritten_blocks.add(item.full_name)
            impacts.append(
                impact(
                    BLOCK_TO_ARGUMENT,
                    item.line,
                    f'"{item.full_name}" is not a block in {target.version}: write it as an '
                    f"argument, {item.name} = ...",
                )
            )

    written_names = {item.name for item in written if not item.path}
    for name in sorted(target.required(resource.type) - written_names):
        impacts.append(
            impact(NEW_REQUIRED_ARGUMENT, line, f'"{name}" is required in {target.version}')
        )

    if current is not None and current_arguments is not None:
        impacts += _newly_recreating(resource, written, target, current)
    return impacts


def _newly_recreating(
    resource: Resource, written: list[_Written], target: ProviderSchema, current: ProviderSchema
) -> list[Impact]:
    current_arguments = current.arguments(resource.type) or {}
    recreating = target.recreating(resource.type)
    lines: dict[str, int] = {}
    for item in written:
        if (
            (item.path, item.name) in recreating
            and item.name in current_arguments.get(item.path, set())
            and current.updates_in_place(resource.type, item.path, item.name)
        ):
            lines.setdefault(item.full_name, item.line)
    return [
        Impact(
            RECREATES,
            resource.file,
            line,
            resource.address(),
            f'changing "{name}" recreates the resource from {target.version} on; it did not in '
            f"{current.version}",
        )
        for name, line in lines.items()
    ]


def _arguments_of(
    schema: ProviderSchema | None, kind: Kind, resource_type: str
) -> dict[str, set[str]] | None:
    of_kind = schema.of(kind) if schema is not None else None
    return of_kind.arguments(resource_type) if of_kind is not None else None


def compare_references(
    path: str,
    body: Body,
    providers_by_address: Mapping[str, str],
    target: ProviderSchema,
    current: ProviderSchema | None,
) -> list[Impact]:
    """The attributes read from a resource or a data source, such as aws_instance.web.public_ip,
    that the target version no longer has."""
    impacts: list[Impact] = []
    reported: set[str] = set()
    for owner, traversal in references(body):
        names = [traversal.root_name]
        for step in traversal[1:]:
            if isinstance(step, TraverseAttr):
                names.append(step.name)
            elif not isinstance(step, TraverseIndex):
                break
        kind = Kind.DATA if names[0] == "data" else Kind.RESOURCE
        # `data.aws_ami.web.id` has one name more than `aws_instance.web.id`.
        address_length = 3 if kind is Kind.DATA else 2
        if len(names) <= address_length:
            continue
        *address_names, attribute = names[: address_length + 1]
        address, resource_type = ".".join(address_names), address_names[-2]
        if providers_by_address.get(address) != target.provider:
            continue
        exported = _arguments_of(target, kind, resource_type)
        previously = _arguments_of(current, kind, resource_type)
        # Without the schema of the version in use, an attribute that never existed and one that
        # was removed look the same, and the first is not this upgrade's doing.
        if exported is None or previously is None:
            continue
        if attribute in exported[""] or attribute not in previously[""]:
            continue
        subject = f"{address}.{attribute}"
        if subject in reported:
            continue
        reported.add(subject)
        impacts.append(
            Impact(
                REMOVED_ATTRIBUTE,
                path,
                traversal.range.start.line,
                owner,
                f"{subject} is read here and no longer exists in {target.version}",
            )
        )
    return impacts


def version_in_use(
    pin: ProviderPin | None, available: Collection[str], target_version: str
) -> str | None:
    """The available version closest to the one a directory uses, among those older than the
    target's major version. None when it already uses that major version, or a version too old
    to compare with."""
    parse = providerversion.parse_version
    target_major = parse(target_version)[0]
    older = [version for version in available if parse(version)[0] < target_major]
    exact = [
        term.version
        for term in (providerversion.parse_constraint(pin.constraint) if pin else [])
        if term.operator == "="
    ]
    if exact:
        # The lock file, or a version written in full.
        older = [version for version in older if parse(version)[0] == exact[0][0]]
    elif pin is not None:
        older = [version for version in older if providerversion.allows(pin.constraint, version)]
    return max(older, key=parse, default=None)


def _nearest_pin(pins: ScopeCache, path: str, provider: str) -> ProviderPin | None:
    """The version constraint of this file's module. A module that writes none and that nothing
    calls is read with the one of the closest directory above it."""
    pin = pins.provider_pins_for(path).get(provider)
    while pin is None and posixpath.dirname(path):
        path = posixpath.dirname(path)
        pin = pins.provider_pins_for(path).get(provider)
    return pin


def check_upgrade(
    files: list[ChangedFile],
    repo_dir: str,
    target: ProviderSchema,
    schema_of: Mapping[str, ProviderSchema],
) -> UpgradeReport:
    """Compare every resource of the provider with the target version. `schema_of` holds the
    schemas of the older versions available, by version."""
    report = UpgradeReport(provider=target.provider, target_version=target.version)
    contents = {file.path: file.head_content for file in files}
    parsed: dict[str, tuple[Body, list[Resource]]] = {}
    for file in files:
        try:
            if file.read_error:
                raise ValueError(file.read_error)
            source = as_hcl(file.path, file.head_content)
            body = parse_body(file.path, source) if source.strip() else Body()
            if body is None:
                raise ValueError("not valid HCL")
            parsed[file.path] = (body, parse_file(file.path, source))
        except (ValueError, RecursionError, hcl.HCLParseError):
            report.unread_files.append(file.path)

    pins = ScopeCache(repo_dir, contents)
    providers_by_directory: dict[str, dict[str, str]] = {}
    for path, (_, resources) in parsed.items():
        providers = providers_by_directory.setdefault(posixpath.dirname(path), {})
        for resource in resources:
            if resource.kind is Kind.PROVIDER:
                providers[resource.address()] = resource.type
            elif resource.kind in (Kind.RESOURCE, Kind.DATA):
                providers[resource.address()] = providerversion.schema_provider_of(
                    resource.type, resource.provider_reference
                )

    versions: set[str] = set()
    for path, (body, resources) in sorted(parsed.items()):
        directory = posixpath.dirname(path)
        providers = providers_by_directory[directory]
        report.external_modules += _external_modules(body)
        if target.provider not in providers.values():
            continue
        pin = _nearest_pin(pins, path, target.provider)
        version = version_in_use(pin, schema_of, target.version)
        current = schema_of[version] if version is not None else None
        if version is not None:
            versions.add(version)
        for resource in resources:
            target_schema = target.of(resource.kind)
            if target_schema is None or providers.get(resource.address()) != target.provider:
                continue
            report.resources_checked += 1
            report.impacts += compare_resource(
                resource, target_schema, current.of(resource.kind) if current is not None else None
            )
        report.impacts += compare_references(path, body, providers, target, current)

    report.impacts = sorted(
        (_at_json_line(impact, contents, repo_dir) for impact in report.impacts),
        key=lambda impact: (not impact.breaks, impact.file, impact.line, impact.message),
    )
    report.current_versions = sorted(versions, key=providerversion.parse_version)
    report.pins_to_change = [
        (path, pin.constraint)
        for path in sorted(parsed)
        if (pin := providerversion.pins_in(path, as_hcl(path, contents[path])).get(target.provider))
        is not None
        and not providerversion.allows(pin.constraint, target.version)
    ]
    report.limits = _limits(target, [schema_of[version] for version in report.current_versions])
    return report


def _at_json_line(impact: Impact, contents: dict[str, bytes], repo_dir: str) -> Impact:
    """JSON files are compared after a translation to HCL: give the line of the JSON text."""
    if not is_json_configuration(impact.file):
        return impact
    line = json_line(impact.file, impact.line, contents, repo_dir)
    return Impact(impact.kind, impact.file, line, impact.resource, impact.message)


def _external_modules(body: Body) -> list[tuple[str, str]]:
    modules: list[tuple[str, str]] = []
    for block in body.blocks_of_type("module"):
        source_attribute = block.body.attributes.get("source")
        if source_attribute is None or not block.labels:
            continue
        value, diagnostics = source_attribute.expr.value(None)
        source, is_text = hcl.to_string(value) if not diagnostics.has_errors() else ("", False)
        if not is_text or not source.startswith(("./", "../")):
            modules.append((f"module.{block.labels[0]}", source or "a computed source"))
    return modules


def _limits(target: ProviderSchema, current: list[ProviderSchema]) -> list[str]:
    limits = [
        "Changed defaults and behavior are not in a provider's schema: read its upgrade guide.",
    ]
    if target.of(Kind.DATA) is None:
        limits.append("Data sources and provider configuration blocks are not compared.")
    if not current:
        limits.append(
            "No older version was compared: this repository already uses this major version, or "
            "the schema of its version is not available. What the new version refuses is listed, "
            "but not what it recreates or which attributes it stopped exporting."
        )
    elif not all(schema.records_updates_in_place for schema in current):
        limits.append(
            "Which arguments newly recreate a resource is not recorded for the versions compared."
        )
    if not target.records_constraints:
        limits.append(f"Which arguments {target.version} requires is not recorded.")
    return limits
