"""Run rules against parsed file changes and cache directory scopes."""

from __future__ import annotations

import os
import posixpath
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TYPE_CHECKING

from .. import hcl, ignore, providerversion
from ..configfile import is_configuration, is_json_configuration, without_replaced_files
from ..hcl import HCLParseError, Value
from ..hcl.ast import ObjectConsExpr, TupleConsExpr
from ..jsonconfig import (
    UnsupportedJSONError,
    as_hcl,
    json_line,
    restore_lines,
    translate_if_json,
)
from ..parser import (
    Kind,
    Resource,
    Scope,
    build_scope,
    instance_scopes,
    is_auto_tfvars,
    parse_file,
    parse_file_with_context,
    parse_instances,
    type_from_address,
)
from ..parser.partial import literal_fragments
from ..providerversion import ProviderPin
from ..report.finding import Finding, Severity
from ..schema import KnowledgeBase
from . import incomplete
from .base import FileInput, Rule, RunOptions
from .changedattrs import ChangedAttrKey, changed_attrs_for_resource
from .context import (
    adjust_for_resource_context,
    drop_network_acls_left_open,
    drop_web_ingress_of_public_load_balancers,
)
from .declarative import nested_blocks_with_enclosing
from .destroyed import (
    DirectoryRevision,
    StatefulResourceDestroyedRule,
    destroyed_resources,
)
from .destroyed_modules import destroyed_through_modules
from .fix import validate_fix
from .schema_checks import ForceNewChangeRule
from .unresolved import GUARD_CATEGORIES
from .validity import forget_called_modules
from .weakened import (
    ProtectionRemovedRule,
    ProviderLocationChangedRule,
    changed_provider_locations,
    removed_protections,
)

if TYPE_CHECKING:
    from ..diff import ChangedFile


@dataclass(slots=True)
class Result:
    """Static findings plus changed attribute keys grouped by resource address."""

    findings: list[Finding] = field(default_factory=list)
    #: resource address -> changed attribute keys
    changed_attrs: dict[str, set[ChangedAttrKey]] = field(default_factory=dict)
    # Non-finding scan warnings, including schema versions outside provider constraints. The
    # caller decides where to display them.
    notes: list[str] = field(default_factory=list)
    #: resource type -> how many resources of that type the scan saw without a schema to check
    #: them against. Reports turn it into an informational line so silence never reads as clean.
    unchecked_resources_by_type: dict[str, int] = field(default_factory=dict)
    #: (file, line) of the first unchecked resource, for report formats that need a location.
    first_unchecked_location: tuple[str, int] | None = None
    #: How many findings were removed by inline or global ignore rules.
    suppressed_count: int = 0


@dataclass(frozen=True, slots=True)
class ModuleCall:
    """A `module` block in this repository that calls a local module directory."""

    #: `module.db`, as the reader knows the call.
    label: str
    #: `envs/prod/main.tf:12`, where the block starts.
    location: str
    #: The file holding the block, to know whether the call itself is under review. When the
    #: calling directory is itself a module, the file of the outermost call, where the values
    #: come from.
    caller_path: str
    #: The values of the arguments the call passes, keyed by variable name.
    values: dict[str, Value]
    #: The arguments the call passes whose value is not known before plan.
    unknown: frozenset[str]
    #: Every file the call goes through, from the outermost caller to the block itself.
    through: tuple[str, ...] = ()


#: Modules calling modules are followed this deep.
_MAX_MODULE_DEPTH = 5

#: Arguments of a `module` block that Terraform reads itself rather than passing to the module.
_MODULE_META_ARGUMENTS = frozenset(
    {"source", "version", "count", "for_each", "providers", "depends_on"}
)

#: Bounds on the repository walk that finds module calls, so a monorepo costs a bounded read.
_MAX_TERRAFORM_FILES = 20_000
_MAX_TERRAFORM_FILE_BYTES = 4 * 1024 * 1024
#: A module called from more places than this is evaluated for the first ones, by path.
MAX_CALLS_PER_MODULE = 16
#: Upper bound on findings returned from a single scan so pathological repositories cannot
#: exhaust memory or produce multi-megabyte PR comments.
MAX_FINDINGS = 10_000


class ScopeCache:
    """Cache reference-resolution scopes per directory so files in one module share a single read."""

    __slots__ = (
        "_calls_by_directory",
        "_dir_resources_by_directory",
        "_files_on_disk",
        "_head_by_directory",
        "_head_by_path",
        "_module_scopes",
        "_pins_by_directory",
        "_removed_paths",
        "_revision_by_directory",
        "_scope_by_directory",
        "repo_dir",
        "truncated_modules",
    )

    def __init__(
        self,
        repo_dir: str,
        head_by_path: dict[str, bytes] | None = None,
        removed_paths: frozenset[str] = frozenset(),
    ) -> None:
        self.repo_dir = repo_dir
        #: Files on disk that this revision does not have.
        self._removed_paths = removed_paths
        self._revision_by_directory: dict[str, DirectoryRevision] = {}
        self._scope_by_directory: dict[str, Scope | None] = {}
        self._pins_by_directory: dict[str, dict[str, ProviderPin]] = {}
        self._dir_resources_by_directory: dict[str, tuple[list[Resource], dict[str, bytes]]] = {}
        self._calls_by_directory: dict[str, list[ModuleCall]] | None = None
        self._module_scopes: dict[tuple[str, str, str], Scope | None] = {}
        self.truncated_modules: dict[str, int] = {}
        # All scanned files, indexed by path, so constraints in sibling versions.tf files work
        # even without repo_dir.
        self._head_by_path = head_by_path or {}
        self._head_by_directory: dict[str, dict[str, bytes]] = {}
        for path, content in self._head_by_path.items():
            if _is_scope_file(path):
                in_directory = self._head_by_directory.setdefault(str(Path(path).parent), {})
                in_directory[path] = content
        self._files_on_disk: dict[str, dict[str, bytes]] = {}

    def provider_pins_for(self, path: str) -> dict[str, ProviderPin]:
        """The provider versions the module holding this file can run with, preferring scanned
        contents over disk.

        They come from the module's own files and lock file. A module called from this
        repository also runs with the versions of the root module that calls it, which is where
        the lock file is; when several call it, the first by path is read."""
        directory = str(Path(path).parent)
        cached = self._pins_by_directory.get(directory)
        if cached is not None:
            return cached
        pins = [self._pins_written_in(directory)]
        callers = {
            str(Path(call.caller_path).parent)
            for call in (self.module_calls_for(path) if self.repo_dir else [])
        }
        if callers:
            pins.append(self._pins_written_in(min(callers)))
        self._pins_by_directory[directory] = providerversion.merged_pins(pins)
        return self._pins_by_directory[directory]

    def provider_constraints_for(self, path: str) -> dict[str, str]:
        """provider_pins_for, as constraints only."""
        return {name: pin.constraint for name, pin in self.provider_pins_for(path).items()}

    def _pins_written_in(self, directory: str) -> dict[str, ProviderPin]:
        files = self._directory_files(directory, None, None)
        return providerversion.merged_pins(
            providerversion.pins_in(file_path, source)
            for file_path, source in sorted(files.items())
            if not is_auto_tfvars(file_path)
        )

    def for_file(self, path: str, head_content: bytes | None) -> Scope | None:
        """Build and cache a directory's scope as a root module, preferring supplied contents
        over disk. Return None without repo_dir.
        """
        if not self.repo_dir:
            return None

        directory = str(Path(path).parent)
        if directory in self._scope_by_directory:
            return self._scope_by_directory[directory]

        scope = build_scope(self._directory_files(directory, path, head_content))
        self._scope_by_directory[directory] = scope
        return scope

    def module_calls_for(self, path: str) -> list[ModuleCall]:
        """Return the local `module` blocks that call the directory holding this file."""
        if self._calls_by_directory is None:
            self._calls_by_directory = self._index_module_calls()
        return self._calls_by_directory.get(_normalized(str(Path(path).parent)), [])

    def called_directories_of(self, path: str) -> set[str]:
        """The local module directories that `module` blocks in this file call."""
        if self._calls_by_directory is None:
            self._calls_by_directory = self._index_module_calls()
        normalized = _normalized(path)
        return {
            directory
            for directory, calls in self._calls_by_directory.items()
            if any(normalized in map(_normalized, call.through) for call in calls)
        }

    def changed_directories(self) -> set[str]:
        """The directories holding a file whose content this revision was given."""
        return {str(Path(path).parent) for path in self._head_by_path}

    def all_module_calls(self) -> dict[str, list[ModuleCall]]:
        """Every local module directory of the repository, with the calls to it."""
        if self._calls_by_directory is None:
            self._calls_by_directory = self._index_module_calls()
        return self._calls_by_directory

    def module_calls_of_directory(self, directory: str) -> list[ModuleCall]:
        """The local `module` blocks that call this directory."""
        if self._calls_by_directory is None:
            self._calls_by_directory = self._index_module_calls()
        return self._calls_by_directory.get(_normalized(directory), [])

    def for_module_call(
        self, path: str, head_content: bytes | None, call: ModuleCall
    ) -> Scope | None:
        """Build the scope of the directory holding this file as `call` instantiates it."""
        directory = str(Path(path).parent)
        key = (directory, call.label, call.location)
        if key not in self._module_scopes:
            self._module_scopes[key] = build_scope(
                self._directory_files(directory, path, head_content),
                caller_values=call.values,
                caller_unknown=call.unknown,
                caller_origin=f"{call.label} in {call.location}",
            )
        return self._module_scopes[key]

    def module_files(self, directory: str) -> dict[str, bytes]:
        """Read a module directory's Terraform files, preferring scanned contents over disk."""
        files = {
            file_path: source
            for file_path, source in self._directory_files(directory, None, None).items()
            if is_configuration(file_path)
        }
        return dict(sorted(files.items()))

    def directory_revision(self, directory: str) -> DirectoryRevision:
        """A directory's resources, evaluated against its scope as a root module, and sources."""
        cached = self._revision_by_directory.get(directory)
        if cached is not None:
            return cached
        revision = DirectoryRevision(sources=self.module_files(directory))
        for path, source in revision.sources.items():
            try:
                revision.resources.extend(
                    parse_file_with_context(path, source, self.for_file(path, None))
                )
            except (HCLParseError, RecursionError):
                continue
        self._revision_by_directory[directory] = revision
        return revision

    def directory_resources(
        self, path: str, head_content: bytes | None
    ) -> tuple[list[Resource], dict[str, bytes]]:
        """Parse and cache all .tf resources in the same module directory for cross-resource rules."""
        directory = str(Path(path).parent)
        cached = self._dir_resources_by_directory.get(directory)
        if cached is not None:
            return cached

        files = self._directory_files(directory, path, head_content)
        tf_sources: dict[str, bytes] = {}
        all_resources: list[Resource] = []
        for file_path, source in sorted(files.items()):
            if not is_configuration(file_path):
                continue
            tf_sources[file_path] = source
            try:
                all_resources.extend(parse_file(file_path, source))
            except (HCLParseError, RecursionError):
                continue
        result = (all_resources, tf_sources)
        self._dir_resources_by_directory[directory] = result
        return result

    def _directory_files(
        self, directory: str, path: str | None, head_content: bytes | None
    ) -> dict[str, bytes]:
        """A directory's Terraform and auto-loaded variable files: disk first, then the scanned
        contents, then this file's head content, so the revision under review wins."""
        if directory not in self._files_on_disk:
            self._files_on_disk[directory] = self._read_dir(directory) if self.repo_dir else {}
        files = {**self._files_on_disk[directory], **self._head_by_directory.get(directory, {})}
        for removed in self._removed_paths:
            files.pop(removed, None)
        if path is not None and head_content is not None:
            files[path] = head_content
        return without_replaced_files(files)

    def _read_dir(self, directory: str) -> dict[str, bytes]:
        """Read only this directory's Terraform and auto-loaded variable files; variables and
        locals do not cross module directories.
        """
        sources_by_path: dict[str, bytes] = {}

        try:
            repository_root = Path(self.repo_dir).resolve()
            target_directory = (Path(self.repo_dir) / directory).resolve()
        except OSError:
            return sources_by_path

        # Refuse to read outside the repository. `directory` comes from a git
        # path so it should already be clean, but a scanner that reads
        # arbitrary files because of a crafted path in someone's PR is not a
        # trade worth taking.
        if target_directory != repository_root and repository_root not in target_directory.parents:
            return sources_by_path

        try:
            entries = sorted(target_directory.iterdir())
        except OSError:
            # A directory we can't read (deleted in this PR, permissions) just
            # means no scope for it, not a failed scan.
            return sources_by_path

        for entry in entries:
            if entry.is_dir() or not _is_scope_file(entry.name):
                continue
            # A sibling linked to a file outside the repository is not read: its content would
            # reach the report through any value or parse error quoting it.
            if not entry.resolve().is_relative_to(repository_root):
                continue
            try:
                if entry.stat().st_size > _MAX_TERRAFORM_FILE_BYTES:
                    continue
                sources_by_path[str(Path(directory) / entry.name)] = as_hcl(
                    entry.name, entry.read_bytes()
                )
            except OSError:
                continue
        return sources_by_path

    def _terraform_files(self) -> dict[str, bytes]:
        """Every Terraform file of the repository, within bounds, overlaid with scanned contents.

        Hidden directories are skipped (`.terraform` holds downloaded copies of modules, not
        code under review), links are not followed, and nothing outside the root is read.
        """
        files: dict[str, bytes] = {}
        if self.repo_dir:
            try:
                repository_root = Path(self.repo_dir).resolve()
            except OSError:
                repository_root = None
            if repository_root is not None:
                for current, directories, names in os.walk(repository_root, followlinks=False):
                    directories[:] = sorted(
                        name
                        for name in directories
                        if not name.startswith(".") and name != "node_modules"
                    )
                    for name in sorted(names):
                        if not is_configuration(name) or len(files) >= _MAX_TERRAFORM_FILES:
                            continue
                        full_path = Path(current) / name
                        try:
                            if full_path.is_symlink():
                                continue
                            if full_path.stat().st_size > _MAX_TERRAFORM_FILE_BYTES:
                                continue
                            source = as_hcl(name, full_path.read_bytes())
                        except OSError:
                            continue
                        files[full_path.relative_to(repository_root).as_posix()] = source
        for other, content in self._head_by_path.items():
            if is_configuration(other):
                files[_normalized(other)] = content
        for removed in self._removed_paths:
            files.pop(_normalized(removed), None)
        return without_replaced_files(files)

    def _index_module_calls(self) -> dict[str, list[ModuleCall]]:
        """Find every `module` block whose source is a local directory, by called directory.

        A module that calls another one is followed: the values its own callers pass reach the
        inner module too.
        """
        blocks: list[tuple[str, hcl.Block, str]] = []
        for caller_path, source in sorted(self._terraform_files().items()):
            if b"module" not in source:
                continue
            try:
                file, diagnostics = hcl.parse_config(source, caller_path)
            except RecursionError:
                continue
            if diagnostics.has_errors():
                continue
            for block in file.body.blocks:
                if block.type != "module" or len(block.labels) != 1:
                    continue
                target = _local_module_directory(caller_path, block)
                if target is not None:
                    blocks.append((caller_path, block, target))

        calls: dict[str, list[ModuleCall]] = {}
        level: list[tuple[str, ModuleCall]] = []
        for caller_path, block, target in blocks:
            scope = self.for_file(caller_path, self._head_by_path.get(caller_path))
            for call in _calls_of_block(caller_path, block, scope, None):
                calls.setdefault(target, []).append(call)
                level.append((target, call))

        blocks_by_directory: dict[str, list[tuple[str, hcl.Block, str]]] = {}
        for caller_path, block, target in blocks:
            directory = _normalized(str(Path(caller_path).parent))
            blocks_by_directory.setdefault(directory, []).append((caller_path, block, target))
        for _ in range(_MAX_MODULE_DEPTH - 1):
            next_level: list[tuple[str, ModuleCall]] = []
            for directory, outer in level:
                for caller_path, block, target in blocks_by_directory.get(directory, []):
                    if len(calls[target]) >= _MAX_INDEXED_CALLS_PER_MODULE:
                        continue
                    scope = self.for_module_call(
                        caller_path, self._head_by_path.get(caller_path), outer
                    )
                    for call in _calls_of_block(caller_path, block, scope, outer):
                        calls[target].append(call)
                        next_level.append((target, call))
            level = next_level
        reviewed_paths = {_normalized(path) for path in self._head_by_path}
        bounded: dict[str, list[ModuleCall]] = {}
        for directory, found in calls.items():
            # Always prioritise callers under review in this PR before applying the cap,
            # so a PR caller cannot be pushed past MAX_CALLS_PER_MODULE by folder naming.
            ordered = sorted(
                found,
                key=lambda call: (
                    reviewed_paths.isdisjoint(map(_normalized, call.through)),
                    call.caller_path,
                    call.location,
                ),
            )
            if len(ordered) > MAX_CALLS_PER_MODULE:
                self.truncated_modules[directory] = len(ordered)
            bounded[directory] = ordered[:MAX_CALLS_PER_MODULE]
        return bounded


#: While indexing, so that modules calling modules cannot multiply without end.
_MAX_INDEXED_CALLS_PER_MODULE = 256


def _calls_of_block(
    caller_path: str, block: hcl.Block, scope: Scope | None, outer: ModuleCall | None
) -> list[ModuleCall]:
    """The calls a `module` block makes in one scope: one, or one per instance when it has a
    known `for_each` its arguments read."""
    scopes: dict[str, Scope | None] = {"": scope}
    if scope is not None:
        instances = instance_scopes(block, scope)
        if instances:
            scopes = {f"[{key}]": instance for key, instance in instances.items()}

    calls: list[ModuleCall] = []
    for suffix, instance_scope in scopes.items():
        values: dict[str, Value] = {}
        unknown: set[str] = set()
        for name, attribute in block.body.attributes.items():
            if name in _MODULE_META_ARGUMENTS:
                continue
            try:
                value, value_diagnostics = attribute.expr.value(instance_scope)
            except RecursionError:
                unknown.add(name)
                continue
            if value_diagnostics.has_errors() or not value.is_wholly_known():
                unknown.add(name)
            else:
                values[name] = value
        label = f"module.{block.labels[0]}{suffix}"
        location = f"{caller_path}:{block.def_range().start.line}"
        calls.append(
            ModuleCall(
                label=label if outer is None else f"{outer.label}.{label}",
                location=location if outer is None else outer.location,
                caller_path=caller_path if outer is None else outer.caller_path,
                values=values,
                unknown=frozenset(unknown),
                through=(caller_path,) if outer is None else (*outer.through, caller_path),
            )
        )
    return calls


def _why_json_was_not_read(changed_file: ChangedFile) -> Finding | None:
    """A finding when a JSON file is still JSON, because it could not be rewritten as HCL."""
    if not is_json_configuration(changed_file.path):
        return None
    try:
        translate_if_json(changed_file.head_content)
    except UnsupportedJSONError as reason:
        return incomplete.unsupported_file_format(changed_file.path, reason)
    except ValueError as reason:
        return incomplete.unparsable_file(changed_file.path, reason, "JSON")
    except RecursionError:
        return incomplete.too_complex_file(changed_file.path)
    return None


def _is_scope_file(path: str) -> bool:
    return (
        is_configuration(path)
        or is_auto_tfvars(path)
        or Path(path).name == providerversion.LOCK_FILE_NAME
    )


def _normalized(directory: str) -> str:
    """A repository-relative directory in one spelling: `./a/../b` and `b` are the same."""
    normalized = posixpath.normpath(directory.replace("\\", "/"))
    return "." if normalized in ("", ".") else normalized


def _local_module_directory(caller_path: str, block: hcl.Block) -> str | None:
    """The repository-relative directory a module block calls, when its source is local.

    A registry, Git or archive source is not in the repository, and a local path that climbs out
    of it is not read either.
    """
    source_attribute = block.body.attributes.get("source")
    if source_attribute is None:
        return None
    value, diagnostics = source_attribute.expr.value(None)
    if diagnostics.has_errors() or not value.is_wholly_known():
        return None
    source, is_string = hcl.to_string(value)
    if not is_string or not source.startswith(("./", "../")):
        return None
    target = _normalized(posixpath.join(posixpath.dirname(_normalized(caller_path)), source))
    if target == ".." or target.startswith("../") or posixpath.isabs(target):
        return None
    return target


def run(
    files: list[ChangedFile],
    knowledge_base: KnowledgeBase | None,
    ruleset: list[Rule],
    options: RunOptions | None = None,
) -> Result:
    """Scan files, those in Terraform's JSON syntax rewritten as HCL first, and report findings
    at the lines of the files as written."""
    options = options or RunOptions()
    options = replace(options, companion_files=[_in_hcl(file) for file in options.companion_files])
    result = _run([_in_hcl(file) for file in files], knowledge_base, ruleset, options)
    restore_lines(
        result.findings, {file.path: file.head_content for file in files}, options.repo_dir
    )
    if result.first_unchecked_location is not None:
        path, line = result.first_unchecked_location
        contents = {file.path: file.head_content for file in files}
        result.first_unchecked_location = path, json_line(path, line, contents, options.repo_dir)
    return result


def _in_hcl(changed_file: ChangedFile) -> ChangedFile:
    if not is_json_configuration(changed_file.path):
        return changed_file
    base_content = changed_file.base_content
    return replace(
        changed_file,
        head_content=as_hcl(changed_file.path, changed_file.head_content),
        base_content=None if base_content is None else as_hcl(changed_file.path, base_content),
    )


def _run(
    files: list[ChangedFile],
    knowledge_base: KnowledgeBase | None,
    ruleset: list[Rule],
    options: RunOptions,
) -> Result:
    """Scan files and apply exclusions. Report HCL errors as findings while continuing with other
    files.
    """
    forget_called_modules()
    findings: list[Finding] = []
    inline_by_file: dict[str, dict[int, set[str]]] = {}
    changed_attrs: dict[str, set[ChangedAttrKey]] = {}
    #: (file, address) -> the provider whose schema judged the resource, for
    #: the resources whose `provider` argument picks a variant (google-beta).
    schema_provider_by_resource: dict[tuple[str, str], str] = {}
    #: Resources of a covered provider whose type the loaded pack has no schema for, counted
    #: by type. Their unknown-argument and ForceNew checks cannot run, and silence must not
    #: read as "clean".
    unchecked_resources_by_type: dict[str, int] = {}
    first_unchecked_location: tuple[str, int] | None = None
    #: (file, address) -> head resource, for the adjustments that read a finding's surroundings.
    resources_by_key: dict[tuple[str, str], Resource] = {}
    #: file -> the resources and sources of its whole module directory, for the adjustments
    #: that follow references across files.
    module_resources_by_file: dict[str, tuple[list[Resource], dict[str, bytes]]] = {}
    partial_objects: list[str] = []

    covered_providers = (
        {provider.name for provider in knowledge_base.coverage().providers}
        if knowledge_base is not None
        else set()
    )

    scopes, base_scopes, previous_scopes = _revisions(files, options)

    for changed_file in files:
        if changed_file.read_error:
            findings.append(incomplete.unreadable_file(changed_file.path, changed_file.read_error))
            continue
        unreadable_json = _why_json_was_not_read(changed_file)
        if unreadable_json is not None:
            findings.append(unreadable_json)
            continue

        # Collect inline ignore directives from the head revision source.
        inline_by_file[changed_file.path] = ignore.parse_comments(changed_file.head_content)

        # The scope is built from the file's own directory, with this file's
        # head content overriding whatever is on disk — on a PR scan the disk
        # holds the checked-out revision, which is what we want, but being
        # explicit keeps the two consistent.
        scope = scopes.for_file(changed_file.path, changed_file.head_content)

        try:
            head_resources = parse_file_with_context(
                changed_file.path, changed_file.head_content, scope
            )
        except HCLParseError as parse_error:
            findings.append(incomplete.unparsable_file(changed_file.path, parse_error))
            continue
        except RecursionError:
            findings.append(incomplete.too_complex_file(changed_file.path))
            continue

        base_resources_by_address: dict[str, Resource] = {}
        base_sources: dict[str, bytes] = {}
        if changed_file.base_content is not None:
            try:
                for resource in _parse_base(changed_file, scopes, base_scopes):
                    base_resources_by_address[resource.address()] = resource
            except HCLParseError as parse_error:
                findings.append(incomplete.unparsable_base_file(changed_file.path, parse_error))
            except RecursionError:
                findings.append(incomplete.too_complex_file(changed_file.path))
        if base_scopes is not None:
            # A block the change moved here from another file is the same resource.
            base_revision = base_scopes.directory_revision(str(Path(changed_file.path).parent))
            base_sources = base_revision.sources
            for resource in base_revision.resources:
                base_resources_by_address.setdefault(resource.address(), resource)

        module_resources, module_sources = scopes.directory_resources(
            changed_file.path, changed_file.head_content
        )
        module_resources_by_file[changed_file.path] = (
            module_resources or head_resources,
            module_sources or {changed_file.path: changed_file.head_content},
        )
        file_input = FileInput(
            path=changed_file.path,
            head_resources=head_resources,
            head_source=changed_file.head_content,
            base_resources=base_resources_by_address,
            base_source=changed_file.base_content or b"",
            base_sources=base_sources,
            module_resources=module_resources,
            module_sources=module_sources,
            repo_dir=scopes.repo_dir,
            scope=scope,
            provider_constraints=scopes.provider_constraints_for(changed_file.path),
            is_called_module=bool(scopes.module_calls_for(changed_file.path)),
        )
        file_findings: list[Finding] = []
        for rule in ruleset:
            file_findings.extend(rule.check(file_input, knowledge_base))
        file_findings = with_instance_findings(file_input, file_findings, knowledge_base, ruleset)
        through_calls = findings_through_module_calls(
            scopes,
            changed_file.path,
            changed_file.head_content,
            file_input,
            file_findings,
            knowledge_base,
            ruleset,
            calls=scopes.module_calls_for(changed_file.path),
        )
        findings.extend(drop_unresolved_the_calls_resolved(file_findings, through_calls))
        findings.extend(through_calls)
        findings.extend(
            _isolated_block_credentials(changed_file.path, changed_file.head_content, file_findings)
        )

        for head_resource in head_resources:
            resources_by_key[(changed_file.path, head_resource.address())] = head_resource
            for nested_block, _ in nested_blocks_with_enclosing(head_resource):
                if nested_block.partial:
                    partial_objects.append(
                        f"{changed_file.path}:{nested_block.range.start.line} "
                        f"({head_resource.address()}.{nested_block.type})"
                    )
            schema_provider = providerversion.schema_provider_of(
                head_resource.type, head_resource.provider_reference
            )
            if (
                knowledge_base is not None
                and head_resource.kind == Kind.RESOURCE
                and schema_provider in covered_providers
                and knowledge_base.resource_schema(head_resource.type, schema_provider) is None
            ):
                unchecked_resources_by_type[head_resource.type] = (
                    unchecked_resources_by_type.get(head_resource.type, 0) + 1
                )
                if first_unchecked_location is None:
                    first_unchecked_location = (
                        changed_file.path,
                        head_resource.def_range.start.line,
                    )
            if schema_provider != providerversion.provider_of(head_resource.type):
                schema_provider_by_resource[(changed_file.path, head_resource.address())] = (
                    schema_provider
                )

        for head_resource in head_resources:
            base_resource = base_resources_by_address.get(head_resource.address())
            if base_resource is not None:
                changed_attrs[head_resource.address()] = changed_attrs_for_resource(
                    head_resource, base_resource
                )

    findings.extend(
        findings_in_called_modules(scopes, files, knowledge_base, ruleset, inline_by_file)
    )

    if base_scopes is not None:
        already_reported = {_finding_key(finding) for finding in findings}
        for finding in [
            *replacements_through_values(scopes, base_scopes, files, knowledge_base, ruleset),
            *changes_to_existing_resources(scopes, base_scopes, files, knowledge_base, ruleset),
        ]:
            if _finding_key(finding) not in already_reported:
                already_reported.add(_finding_key(finding))
                findings.append(finding)

    if options.contextual_severity:
        findings = drop_network_acls_left_open(findings, resources_by_key)
        findings = drop_web_ingress_of_public_load_balancers(
            findings, resources_by_key, module_resources_by_file
        )
        adjust_for_resource_context(findings, resources_by_key)

    pins_by_file: dict[str, dict[str, ProviderPin]] = {}
    #: The providers of a file whose version the change under review sets or modifies.
    repinned_by_file: dict[str, frozenset[str]] = {}
    for path in {finding.file for finding in findings if is_configuration(finding.file)}:
        pins = scopes.provider_pins_for(path)
        previous_pins = previous_scopes.provider_pins_for(path)
        pins_by_file[path] = pins
        repinned_by_file[path] = frozenset(
            name for name, pin in pins.items() if previous_pins.get(name) != pin
        )

    notes = drop_findings_the_pinned_provider_contradicts(
        findings,
        pins_by_file,
        knowledge_base,
        schema_provider_by_resource,
        repinned_by_file=repinned_by_file,
        accepted=frozenset(options.accept_provider_version_mismatch),
    )
    findings = _without_arguments_reported_as_removed(findings)

    if unchecked_resources_by_type:
        notes.append(note_for_types_without_schema(unchecked_resources_by_type))

    if partial_objects:
        shown = ", ".join(partial_objects[:5]) + (
            f" and {len(partial_objects) - 5} more" if len(partial_objects) > 5 else ""
        )
        notes.append(
            f"{len(partial_objects)} object(s) contained dynamic keys or mixed elements and were "
            f"partially analysed ({shown}) — static fields inside them were still checked."
        )

    if scopes.truncated_modules:
        mods = ", ".join(
            f"{mod} ({total} callers)" for mod, total in sorted(scopes.truncated_modules.items())
        )
        notes.append(
            f"local module caller cap ({MAX_CALLS_PER_MODULE}) reached for {mods} — callers "
            "under review were prioritised, remaining callers were skipped."
        )

    retained_findings, suppressed_count = ignore.apply_with_count(
        _without_repeats(findings),
        inline_by_file,
        options.global_ignore,
        options.locked_categories,
    )

    # Validate every proposed Fix by applying it in memory and re-parsing HCL so we never
    # suggest a patch that produces broken syntax or duplicate attributes.
    head_by_path = {f.path: f.head_content for f in files}
    for finding in retained_findings:
        if finding.fix is not None:
            source = head_by_path.get(finding.file, b"")
            if source and not validate_fix(source, finding.fix, finding.file):
                finding.fix = None

    if len(retained_findings) > MAX_FINDINGS:
        severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        total_before_cap = len(retained_findings)
        retained_findings.sort(
            key=lambda f: (severity_rank.get(str(f.severity), 4), f.file, f.line)
        )
        retained_findings = retained_findings[:MAX_FINDINGS]
        notes.append(
            f"finding cap ({MAX_FINDINGS}) reached: showing the {MAX_FINDINGS} highest-severity "
            f"findings out of {total_before_cap}."
        )

    attach_doc_urls(retained_findings, knowledge_base, schema_provider_by_resource)

    return Result(
        findings=retained_findings,
        changed_attrs=changed_attrs,
        notes=notes,
        unchecked_resources_by_type=unchecked_resources_by_type,
        first_unchecked_location=first_unchecked_location,
        suppressed_count=suppressed_count,
    )


def _revisions(
    files: list[ChangedFile], options: RunOptions
) -> tuple[ScopeCache, ScopeCache | None, ScopeCache]:
    """The repository after the change and before it, twice.

    The first before is for the rules that compare the two: None when nothing differs, as in a
    full scan, or when the files come without their previous content. The second is always there:
    it tells whether a provider version was already pinned."""
    head: dict[str, bytes] = {}
    base: dict[str, bytes] = {}
    only_in_head: set[str] = set()
    only_in_base: set[str] = set()
    is_comparison = False
    for changed_file in [*files, *options.companion_files]:
        if changed_file.read_error:
            continue
        if changed_file.deleted:
            only_in_base.add(changed_file.path)
        else:
            head[changed_file.path] = changed_file.head_content
        if changed_file.base_content is None:
            only_in_head.add(changed_file.path)
        else:
            base[changed_file.path] = changed_file.base_content
            is_comparison = is_comparison or (
                changed_file.deleted or changed_file.base_content != changed_file.head_content
            )
    # A new variable file changes the values of a directory that existed before it.
    is_comparison = is_comparison or any(is_auto_tfvars(path) for path in only_in_head)
    scopes = ScopeCache(options.repo_dir, head, frozenset(only_in_base))
    if base == head and not only_in_head and not only_in_base:
        return scopes, None, scopes
    previous_scopes = ScopeCache(options.repo_dir, base, frozenset(only_in_head))
    return scopes, previous_scopes if is_comparison else None, previous_scopes


def _parse_base(
    changed_file: ChangedFile, scopes: ScopeCache, base_scopes: ScopeCache | None
) -> list[Resource]:
    """Read a file's previous revision with the values of the revision it is compared in.

    A root module is read with its own previous values, so a new default or a new line in
    terraform.tfvars shows as the change it is. A module that is called from this repository is
    read with the current ones: its callers decide its values, and what they pass is compared
    call by call in replacements_through_values.
    """
    assert changed_file.base_content is not None
    is_called = bool(scopes.module_calls_for(changed_file.path))
    if base_scopes is None or is_called:
        scope = scopes.for_file(changed_file.path, changed_file.head_content)
    else:
        scope = base_scopes.for_file(changed_file.path, changed_file.base_content)
    return parse_file_with_context(changed_file.path, changed_file.base_content, scope)


def _rules_that_read_values(ruleset: list[Rule]) -> list[Rule]:
    """The rules that can find something else when the same file is read with other values."""
    return [rule for rule in ruleset if not getattr(rule, "reads_only_the_text", False)]


def with_instance_findings(
    file_input: FileInput,
    already_found: list[Finding],
    knowledge_base: KnowledgeBase | None,
    ruleset: list[Rule],
) -> list[Finding]:
    """Add what the rules find in each instance of a block with a known `for_each` or `count`,
    and drop the values reported as unreadable that every instance made readable."""
    if not isinstance(file_input.scope, Scope):
        return already_found
    try:
        instances_by_address = parse_instances(
            file_input.path, file_input.head_source, file_input.scope
        )
    except (HCLParseError, RecursionError):
        return already_found
    if not instances_by_address:
        return already_found
    instance_input = replace(
        file_input,
        head_resources=[
            instance
            for instances in instances_by_address.values()
            for instance in instances.values()
        ],
        base_resources={},
    )
    instance_findings: list[Finding] = []
    for rule in _rules_that_read_values(ruleset):
        instance_findings.extend(rule.check(instance_input, knowledge_base))

    still_unreadable = {
        _finding_key(finding)
        for finding in instance_findings
        if str(finding.category) == "unresolved_value"
    }
    findings = [
        finding
        for finding in already_found
        if str(finding.category) != "unresolved_value"
        or finding.resource not in instances_by_address
        or _finding_key(finding) in still_unreadable
    ]
    seen = {_finding_key(finding) for finding in already_found}
    for finding in instance_findings:
        if finding.resource in instances_by_address and _finding_key(finding) not in seen:
            seen.add(_finding_key(finding))
            findings.append(finding)
    return findings


def replacements_through_values(
    scopes: ScopeCache,
    base_scopes: ScopeCache,
    files: list[ChangedFile],
    knowledge_base: KnowledgeBase | None,
    ruleset: list[Rule],
) -> list[Finding]:
    """Find the resources a change replaces without touching their block: through a variable
    file, a default, a local, an entry of `for_each`, or an argument of a module call."""
    if not any(isinstance(rule, ForceNewChangeRule) for rule in ruleset):
        return []
    reviewed = {changed_file.path for changed_file in files}
    changed_directories = {_normalized(directory) for directory in scopes.changed_directories()}
    changed_directories |= {
        _normalized(directory) for directory in base_scopes.changed_directories()
    }
    found: list[Finding] = []

    calls_by_directory = scopes.all_module_calls()
    base_calls_by_directory = base_scopes.all_module_calls()
    for directory in sorted(changed_directories - set(calls_by_directory)):
        for path, source in scopes.module_files(directory).items():
            found.extend(
                _replacements_in_file(
                    path,
                    source,
                    scopes.for_file(path, None),
                    base_scopes.for_file(path, None),
                    base_scopes.module_files(directory),
                    knowledge_base,
                    instances_only=path in reviewed,
                )
            )

    for directory, calls in sorted(calls_by_directory.items()):
        base_calls = {
            (call.label, call.caller_path): call
            for call in base_calls_by_directory.get(directory, [])
        }
        for call in calls:
            base_call = base_calls.get((call.label, call.caller_path))
            if base_call is None:
                continue
            if (
                directory not in changed_directories
                and call.unknown == base_call.unknown
                and call.values == base_call.values
            ):
                continue
            for path, source in scopes.module_files(directory).items():
                for finding in _replacements_in_file(
                    path,
                    source,
                    scopes.for_module_call(path, None, call),
                    base_scopes.for_module_call(path, None, base_call),
                    base_scopes.module_files(directory),
                    knowledge_base,
                ):
                    finding.value_set_in = call.caller_path
                    finding.message += f" (in {call.label}, called from {call.location})"
                    found.append(finding)
    return found


def _replacements_in_file(
    path: str,
    source: bytes,
    scope: Scope | None,
    base_scope: Scope | None,
    base_sources: dict[str, bytes],
    knowledge_base: KnowledgeBase | None,
    instances_only: bool = False,
) -> list[Finding]:
    """The ForceNew changes of one file between two scopes, instance by instance."""
    base_by_address: dict[str, Resource] = {}
    base_instances: dict[str, dict[str, Resource]] = {}
    try:
        for base_path, base_source in base_sources.items():
            for resource in parse_file_with_context(base_path, base_source, base_scope):
                base_by_address[resource.address()] = resource
            if base_scope is not None:
                base_instances.update(parse_instances(base_path, base_source, base_scope))
        resources = parse_file_with_context(path, source, scope)
        instances = parse_instances(path, source, scope) if scope is not None else {}
    except (HCLParseError, RecursionError):
        return []

    pairs: list[tuple[Resource, Resource]] = []
    for resource in resources:
        base_resource = base_by_address.get(resource.address())
        if base_resource is not None and not instances_only:
            pairs.append((resource, base_resource))
    for address, instances_by_key in instances.items():
        for key, instance in instances_by_key.items():
            base_instance = base_instances.get(address, {}).get(key)
            if base_instance is not None:
                pairs.append((instance, base_instance))

    rule = ForceNewChangeRule()
    findings: list[Finding] = []
    for resource, base_resource in pairs:
        pair_input = FileInput(
            path=path,
            head_resources=[resource],
            head_source=source,
            base_resources={resource.address(): base_resource},
            base_source=base_sources.get(path, b""),
            base_sources=base_sources,
            scope=scope,
        )
        findings.extend(rule.check(pair_input, knowledge_base))
    return findings


def changes_to_existing_resources(
    scopes: ScopeCache,
    base_scopes: ScopeCache,
    files: list[ChangedFile],
    knowledge_base: KnowledgeBase | None,
    ruleset: list[Rule],
) -> list[Finding]:
    """Compare each changed directory with its previous revision: the stateful resources that no
    longer have an address in it, the protections removed and the provider regions changed."""
    if knowledge_base is None:
        return []
    directories = sorted(scopes.changed_directories() | base_scopes.changed_directories())
    unreadable = {
        str(Path(changed_file.path).parent)
        for changed_file in files
        if changed_file.read_error or not _parses(changed_file.path, changed_file.head_content)
    }
    # A resource in a file that does not parse is not gone.
    readable = [directory for directory in directories if directory not in unreadable]
    findings: list[Finding] = []
    if any(isinstance(rule, StatefulResourceDestroyedRule) for rule in ruleset):
        findings.extend(
            _destroyed_resources(scopes, base_scopes, directories, readable, knowledge_base)
        )
    for directory in readable:
        base = base_scopes.directory_revision(directory)
        head = scopes.directory_revision(directory)
        if any(isinstance(rule, ProtectionRemovedRule) for rule in ruleset):
            findings.extend(removed_protections(base, head))
        if any(isinstance(rule, ProviderLocationChangedRule) for rule in ruleset):
            findings.extend(changed_provider_locations(base, head, knowledge_base))
    return findings


def _destroyed_resources(
    scopes: ScopeCache,
    base_scopes: ScopeCache,
    directories: list[str],
    readable: list[str],
    knowledge_base: KnowledgeBase,
) -> list[Finding]:
    created: dict[str, set[str]] = {
        directory: set(scopes.directory_revision(directory).by_address())
        - set(base_scopes.directory_revision(directory).by_address())
        for directory in directories
    }
    created_elsewhere = {
        directory: frozenset(
            address
            for other, addresses in created.items()
            if other != directory
            for address in addresses
        )
        for directory in readable
    }
    findings: list[Finding] = []
    reported_through_a_module: set[str] = set()
    for directory in readable:
        module_findings, module_directories = destroyed_through_modules(
            directory, base_scopes, scopes, knowledge_base, created_elsewhere[directory]
        )
        findings.extend(module_findings)
        reported_through_a_module |= module_directories
    for directory in readable:
        head = scopes.directory_revision(directory)
        if not head.sources and _normalized(directory) in reported_through_a_module:
            # The module was deleted together with the block that called it, reported above.
            continue
        findings.extend(
            destroyed_resources(
                base_scopes.directory_revision(directory),
                head,
                knowledge_base,
                created_elsewhere[directory],
            )
        )
    return findings


def _parses(path: str, source: bytes) -> bool:
    try:
        _, diagnostics = hcl.parse_config(source, path)
    except RecursionError:
        return False
    return not diagnostics.has_errors()


def _without_repeats(findings: list[Finding]) -> list[Finding]:
    """Drop a finding that says exactly what another one says: two blocks generated by the same
    `dynamic` block break a rule on the same line."""
    seen: set[tuple[object, ...]] = set()
    kept: list[Finding] = []
    for finding in findings:
        identity = (*_finding_key(finding), finding.message)
        if identity not in seen:
            seen.add(identity)
            kept.append(finding)
    return kept


def _without_arguments_reported_as_removed(findings: list[Finding]) -> list[Finding]:
    """Drop "unknown argument" where another finding already says that the provider removed the
    argument and what replaces it: `vpc = true` on an aws_eip."""
    removed = {
        (finding.file, finding.line, finding.resource)
        for finding in findings
        if finding.rule_name == "deprecated_attribute" and finding.severity is Severity.HIGH
    }
    return [
        finding
        for finding in findings
        if finding.rule_name != "unknown_attribute"
        or (finding.file, finding.line, finding.resource) not in removed
    ]


def _finding_key(finding: Finding) -> tuple[str, str, str, int, str]:
    return (finding.rule_name, str(finding.category), finding.file, finding.line, finding.resource)


def findings_through_module_calls(
    scopes: ScopeCache,
    path: str,
    head_content: bytes,
    file_input: FileInput,
    already_found: list[Finding],
    knowledge_base: KnowledgeBase | None,
    ruleset: list[Rule],
    calls: list[ModuleCall],
) -> list[Finding]:
    """Evaluate a module file once per local call, with the values each call passes.

    Return only what the file's own evaluation did not already find: a guard that holds with the
    module's defaults can fail with the value one caller passes. Each finding names that call.
    """
    seen = {_finding_key(finding) for finding in already_found}
    found: list[Finding] = []
    ruleset = _rules_that_read_values(ruleset)
    for call in calls:
        scope = scopes.for_module_call(path, head_content, call)
        try:
            resources = parse_file_with_context(path, head_content, scope)
        except (HCLParseError, RecursionError):
            # The file's own evaluation already reported why it cannot be read.
            return found
        call_input = FileInput(
            path=file_input.path,
            head_resources=resources,
            head_source=file_input.head_source,
            # No base revision: compared with the module's own defaults, every value the call
            # passes would read as a change. replacements_through_values compares the two
            # revisions of the call.
            module_resources=file_input.module_resources,
            module_sources=file_input.module_sources,
            repo_dir=file_input.repo_dir,
            scope=scope,
            provider_constraints=file_input.provider_constraints,
            is_called_module=True,
        )
        call_findings: list[Finding] = []
        for rule in ruleset:
            call_findings.extend(rule.check(call_input, knowledge_base))
        call_findings = with_instance_findings(call_input, call_findings, knowledge_base, ruleset)
        for finding in call_findings:
            # A call that passes a value computed by another resource leaves the setting
            # unevaluated; the module's own evaluation already says what it could not check.
            if str(finding.category) == "unresolved_value":
                continue
            key = _finding_key(finding)
            if key in seen:
                continue
            seen.add(key)
            finding.value_set_in = call.caller_path
            if call.location not in finding.message:
                finding.message = (
                    f"{finding.message} (with the values {call.label} passes in {call.location})"
                )
            found.append(finding)
    return found


def drop_unresolved_the_calls_resolved(
    own_findings: list[Finding], through_calls: list[Finding]
) -> list[Finding]:
    """Drop an `unresolved_value` finding on a line where a module call's values let a guard
    rule judge the setting: the setting was evaluated after all, and the guard's finding says
    what it found."""
    judged_lines = {
        (finding.file, finding.line)
        for finding in through_calls
        if str(finding.category) in GUARD_CATEGORIES
    }
    return [
        finding
        for finding in own_findings
        if not (
            str(finding.category) == "unresolved_value"
            and (finding.file, finding.line) in judged_lines
        )
    ]


def findings_in_called_modules(
    scopes: ScopeCache,
    files: list[ChangedFile],
    knowledge_base: KnowledgeBase | None,
    ruleset: list[Rule],
    inline_by_file: dict[str, dict[int, set[str]]],
) -> list[Finding]:
    """Check the local modules that a file under review calls, when they are not under review.

    A pull request that only changes `publicly_accessible = true` in a `module` block changes
    no resource itself, yet makes the module's database public. The module's files are
    evaluated with that call's values, and only the findings those values cause are kept:
    what the module's own defaults produce is not this change's doing.
    """
    reviewed = {changed_file.path for changed_file in files}
    reviewed_directories = {_normalized(str(Path(path).parent)) for path in reviewed}
    found: list[Finding] = []
    called_directories: set[str] = set()
    for path in sorted(reviewed):
        if not is_configuration(path):
            continue
        called_directories.update(scopes.called_directories_of(path))
    for directory in sorted(called_directories - reviewed_directories):
        calls = [
            call
            for call in scopes.module_calls_of_directory(directory)
            if not reviewed.isdisjoint(call.through)
        ]
        if not calls:
            continue
        for module_path, source in scopes.module_files(directory).items():
            module_scope = scopes.for_file(module_path, source)
            try:
                resources = parse_file_with_context(module_path, source, module_scope)
            except (HCLParseError, RecursionError):
                continue
            module_resources, module_sources = scopes.directory_resources(module_path, source)
            file_input = FileInput(
                path=module_path,
                head_resources=resources,
                head_source=source,
                module_resources=module_resources,
                module_sources=module_sources,
                repo_dir=scopes.repo_dir,
                scope=module_scope,
                provider_constraints=scopes.provider_constraints_for(module_path),
            )
            own_findings: list[Finding] = []
            for rule in ruleset:
                own_findings.extend(rule.check(file_input, knowledge_base))
            own_findings = with_instance_findings(file_input, own_findings, knowledge_base, ruleset)
            new_findings = findings_through_module_calls(
                scopes,
                module_path,
                source,
                file_input,
                own_findings,
                knowledge_base,
                ruleset,
                calls,
            )
            if new_findings:
                inline_by_file.setdefault(module_path, ignore.parse_comments(source))
                found.extend(new_findings)
    return found


def note_for_types_without_schema(unchecked_resources_by_type: dict[str, int]) -> str:
    """Explain which resource types the loaded schema packs do not describe."""
    listed = sorted(unchecked_resources_by_type)
    resource_count = sum(unchecked_resources_by_type.values())
    shown = ", ".join(listed[:10]) + (f" and {len(listed) - 10} more" if len(listed) > 10 else "")
    return (
        f"{resource_count} resource(s) of {len(listed)} type(s) are not in the loaded schema "
        f"packs ({shown}): every rule that does not need a schema ran on them (credentials, "
        "open CIDRs, security and wiring checks, your custom rules), but they were NOT checked "
        "for unknown arguments or ForceNew changes. A license key loads the full provider "
        "schema."
    )


# Only schema-derived checks depend on provider version. Value checks must still run with older
# provider pins.
SCHEMA_DERIVED_RULES = frozenset(
    {
        "unknown_attribute",
        "force_new_change",
        "missing_required_argument",
        "read_only_attribute_set",
        "unknown_block",
        "invalid_argument_type",
        "unknown_data_or_provider_argument",
        "attribute_misread",
        "block_written_twice",
        "combination_not_accepted",
        "unknown_resource_type",
        "value_not_accepted",
    }
)


def drop_findings_the_pinned_provider_contradicts(
    findings: list[Finding],
    pins_by_file: dict[str, dict[str, ProviderPin]],
    knowledge_base: KnowledgeBase | None,
    schema_provider_by_resource: dict[tuple[str, str], str] | None = None,
    accepted: frozenset[str] = frozenset(),
    repinned_by_file: dict[str, frozenset[str]] | None = None,
) -> list[str]:
    """Remove schema claims incompatible with pinned provider versions and return explanatory
    warnings.

    The constraint is read from the scanned files, which the pull request itself can change.
    So the removal is never silent: unless the configuration accepts the mismatch for that
    provider, each provider and constraint whose findings were removed gets an
    incomplete_analysis finding in the report, blocking when the change wrote the constraint.
    """
    if knowledge_base is None:
        return []
    versions_by_provider = {p.name: p.version for p in knowledge_base.coverage().providers}
    if not versions_by_provider:
        return []

    silenced: dict[tuple[str, ProviderPin, str], list[Finding]] = {}
    retained_findings: list[Finding] = []
    for finding in findings:
        provider = _provider_the_finding_judges(finding, schema_provider_by_resource or {})
        pin = pins_by_file.get(finding.file, {}).get(provider)
        schema_version = versions_by_provider.get(provider, "")
        if (
            finding.rule_name in SCHEMA_DERIVED_RULES
            and pin is not None
            and schema_version
            and not providerversion.allows(pin.constraint, schema_version)
        ):
            silenced.setdefault((provider, pin, schema_version), []).append(finding)
            continue
        retained_findings.append(finding)

    blocking: set[str] = set()
    for (provider, pin, version), dropped in silenced.items():
        if provider in accepted:
            continue
        under_review = any(
            provider in (repinned_by_file or {}).get(finding.file, frozenset())
            for finding in dropped
        )
        if under_review:
            blocking.add(provider)
        first = min(dropped, key=lambda finding: (finding.file, finding.line))
        retained_findings.append(
            incomplete.schema_version_mismatch(
                first.file, provider, pin, version, len(dropped), under_review=under_review
            )
        )

    if silenced:
        findings[:] = retained_findings

    return [
        f'{provider} is pinned to "{pin.constraint}" here, and the schema this scanner '
        f"carries is {version}. Attribute and ForceNew findings for {provider} were "
        "dropped rather than judged against a version you do not use — every other "
        "rule still ran."
        + (
            ""
            if provider not in blocking
            else " This is reported as a blocking finding: add the provider to "
            "accept_provider_version_mismatch in the configuration to accept it."
        )
        for provider, pin, version in silenced
    ]


def _provider_the_finding_judges(
    finding: Finding, schema_provider_by_resource: dict[tuple[str, str], str]
) -> str:
    """Resolve the finding's provider from its resource address, or return an empty string for
    findings without one. A resource whose `provider` argument picks a variant is judged by
    that variant: a google-beta resource is held to the google-beta version constraint.
    """
    variant = schema_provider_by_resource.get((finding.file, finding.resource))
    if variant:
        return variant
    if finding.resource.startswith("provider."):
        return finding.resource.split(".")[1]
    resource_type, _, recognised = type_from_address(finding.resource)
    if not recognised:
        return ""
    return providerversion.provider_of(resource_type)


def _written_texts(expression: hcl.Expression) -> list[str]:
    """Every text written in a value, those inside objects and lists included."""
    if isinstance(expression, ObjectConsExpr):
        return [text for item in expression.items for text in _written_texts(item.value_expr)]
    if isinstance(expression, TupleConsExpr):
        return [text for item in expression.exprs for text in _written_texts(item)]
    return list(literal_fragments(expression))


def _isolated_block_credentials(
    path: str, source: bytes, existing_findings: list[Finding]
) -> list[Finding]:
    """Flag literal credentials declared in `variable`, `locals`, `output` or `backend` blocks,
    even when never consumed by a resource attribute in this file."""
    import re

    from ..report.finding import Category, Severity
    from ..ruledef.rules import CREDENTIAL_ATTRIBUTE_NAMES, NOT_A_CREDENTIAL_DESPITE_NAME
    from .entropy import could_be_a_secret, is_no_key, looks_like_placeholder
    from .pack import recognized_credential_in_text

    if not source:
        return []
    try:
        file, diagnostics = hcl.parse_config(source, path)
    except RecursionError:
        return []
    if diagnostics.has_errors():
        return []

    cred_re = re.compile(CREDENTIAL_ATTRIBUTE_NAMES)
    skip_re = re.compile(NOT_A_CREDENTIAL_DESPITE_NAME)

    # Avoid duplicating a finding already reported on a resource that resolved `var.x` or `local.x`.
    already_reported_refs = " ".join(f.message for f in existing_findings)

    def _is_secret_literal(name: str, expr: hcl.Expression) -> str | None:
        if isinstance(expr, ObjectConsExpr):
            # default = { username = "app", password = "..." }
            for item in expr.items:
                key, key_diagnostics = item.key.value(None)
                if key_diagnostics.has_errors() or key.type is not hcl.STRING or key.is_null():
                    continue
                nested = _is_secret_literal(key.as_string(), item.value_expr)
                if nested:
                    return nested
            return None
        if not cred_re.search(name) or skip_re.search(name):
            return None
        val, diag = expr.value(None)
        if diag.has_errors() or val.type is not hcl.STRING or val.is_null():
            return None
        raw = val.as_string()
        # As for a resource argument, no credential fits in three characters.
        if len(raw) < 4 or raw in ("true", "false") or looks_like_placeholder(raw):
            return None
        if is_no_key(name, raw):
            return None
        _, ok = could_be_a_secret(raw)
        return raw if ok else None

    def _recognized_formats(address: str, attribute: hcl.Attribute) -> list[Finding]:
        """A key or a URL with a password, whatever the name it is kept under."""
        for text in _written_texts(attribute.expr):
            spec = recognized_credential_in_text(text)
            if spec is not None:
                return [
                    Finding(
                        file=path,
                        line=attribute.src_range.start.line,
                        category=Category(spec.category),
                        rule_name=spec.id,
                        severity=Severity(spec.severity),
                        resource=address,
                        message=(
                            f"{address} holds a value that matches pattern: {spec.label} — remove "
                            "from source and use a secret reference"
                        ),
                    )
                ]
        return []

    found: list[Finding] = []
    for block in file.body.blocks:
        if block.type == "variable" and len(block.labels) == 1:
            var_name = block.labels[0]
            if f"var.{var_name}" in already_reported_refs:
                continue
            default_attr = block.body.attributes.get("default")
            if default_attr is not None and _is_secret_literal(var_name, default_attr.expr):
                found.append(
                    Finding(
                        file=path,
                        line=default_attr.src_range.start.line,
                        category=Category.TUTORIAL_PATTERN,
                        rule_name="hardcoded_credential",
                        severity=Severity.CRITICAL,
                        resource=f"variable.{var_name}",
                        message=(
                            f'variable "{var_name}" sets a hardcoded credential literal as its '
                            "default — credentials must not be committed in plain text"
                        ),
                    )
                )
            elif default_attr is not None:
                found.extend(_recognized_formats(f"variable.{var_name}", default_attr))
        elif block.type == "locals":
            for local_name, attr in block.body.attributes.items():
                if f"local.{local_name}" in already_reported_refs:
                    continue
                if _is_secret_literal(local_name, attr.expr):
                    found.append(
                        Finding(
                            file=path,
                            line=attr.src_range.start.line,
                            category=Category.TUTORIAL_PATTERN,
                            rule_name="hardcoded_credential",
                            severity=Severity.CRITICAL,
                            resource=f"local.{local_name}",
                            message=(
                                f'local "{local_name}" resolves to a hardcoded credential literal '
                                "— credentials must not be committed in plain text"
                            ),
                        )
                    )
                else:
                    found.extend(_recognized_formats(f"local.{local_name}", attr))
        elif block.type == "terraform":
            for backend in block.body.blocks_of_type("backend"):
                for name, attr in backend.body.attributes.items():
                    if _is_secret_literal(name, attr.expr):
                        found.append(
                            Finding(
                                file=path,
                                line=attr.src_range.start.line,
                                category=Category.TUTORIAL_PATTERN,
                                rule_name="hardcoded_credential",
                                severity=Severity.CRITICAL,
                                resource="terraform.backend",
                                message=(
                                    f'the backend sets "{name}" to a hardcoded credential literal '
                                    "— give it through the environment, such as "
                                    "AWS_SECRET_ACCESS_KEY, ARM_CLIENT_SECRET or PG_CONN_STR"
                                ),
                            )
                        )
                    else:
                        found.extend(_recognized_formats("terraform.backend", attr))
        elif block.type == "output" and len(block.labels) == 1:
            out_name = block.labels[0]
            value_attr = block.body.attributes.get("value")
            if value_attr is not None and _is_secret_literal(out_name, value_attr.expr):
                found.append(
                    Finding(
                        file=path,
                        line=value_attr.src_range.start.line,
                        category=Category.TUTORIAL_PATTERN,
                        rule_name="hardcoded_credential",
                        severity=Severity.CRITICAL,
                        resource=f"output.{out_name}",
                        message=(
                            f'output "{out_name}" emits a hardcoded credential literal — '
                            "credentials must not be committed in plain text"
                        ),
                    )
                )
    return found


def attach_doc_urls(
    findings: list[Finding],
    knowledge_base: KnowledgeBase | None,
    schema_provider_by_resource: dict[tuple[str, str], str] | None = None,
) -> None:
    """Attach provider documentation URLs based on resource addresses."""
    if knowledge_base is None:
        return
    variants = schema_provider_by_resource or {}
    url_by_resource: dict[tuple[str, str], str] = {}
    for finding in findings:
        if finding.doc_url or not finding.resource:
            continue
        provider = variants.get((finding.file, finding.resource), "")
        cache_key = (finding.resource, provider)
        url = url_by_resource.get(cache_key)
        if url is None:
            url = ""
            resource_type, is_data_source, recognised = type_from_address(finding.resource)
            if recognised:
                url = knowledge_base.doc_url(resource_type, is_data_source, provider)
            url_by_resource[cache_key] = url
        finding.doc_url = url
