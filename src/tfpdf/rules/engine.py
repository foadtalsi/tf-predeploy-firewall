"""Run rules against parsed file changes and cache directory scopes."""

from __future__ import annotations

import os
import posixpath
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from .. import hcl, ignore, providerversion
from ..hcl import EvalContext, HCLParseError, Value
from ..parser import (
    Kind,
    Resource,
    build_scope,
    is_auto_tfvars,
    parse_file,
    parse_file_with_context,
    type_from_address,
)
from ..report.finding import Finding, Severity
from ..schema import KnowledgeBase
from . import incomplete
from .base import FileInput, Rule, RunOptions
from .changedattrs import ChangedAttrKey, changed_attrs_for_resource
from .context import adjust_for_resource_context
from .unresolved import GUARD_CATEGORIES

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


@dataclass(frozen=True, slots=True)
class ModuleCall:
    """A `module` block in this repository that calls a local module directory."""

    #: `module.db`, as the reader knows the call.
    label: str
    #: `envs/prod/main.tf:12`, where the block starts.
    location: str
    #: The file holding the block, to know whether the call itself is under review.
    caller_path: str
    #: The values of the arguments the call passes, keyed by variable name.
    values: dict[str, Value]
    #: The arguments the call passes whose value is not known before plan.
    unknown: frozenset[str]


#: Arguments of a `module` block that Terraform reads itself rather than passing to the module.
_MODULE_META_ARGUMENTS = frozenset(
    {"source", "version", "count", "for_each", "providers", "depends_on"}
)

#: Bounds on the repository walk that finds module calls, so a monorepo costs a bounded read.
_MAX_TERRAFORM_FILES = 20_000
_MAX_TERRAFORM_FILE_BYTES = 4 * 1024 * 1024
#: A module called from more places than this is evaluated for the first ones, by path.
MAX_CALLS_PER_MODULE = 16


class ScopeCache:
    """Cache reference-resolution scopes per directory so files in one module share a single read."""

    __slots__ = (
        "_calls_by_directory",
        "_constraints_by_directory",
        "_head_by_path",
        "_module_scopes",
        "_scope_by_directory",
        "repo_dir",
    )

    def __init__(self, repo_dir: str, head_by_path: dict[str, bytes] | None = None) -> None:
        self.repo_dir = repo_dir
        self._scope_by_directory: dict[str, EvalContext | None] = {}
        self._constraints_by_directory: dict[str, dict[str, str]] = {}
        self._calls_by_directory: dict[str, list[ModuleCall]] | None = None
        self._module_scopes: dict[tuple[str, str], EvalContext | None] = {}
        # All scanned files, indexed by path, so constraints in sibling versions.tf files work
        # even without repo_dir.
        self._head_by_path = head_by_path or {}

    def constraints_for(self, path: str, head_content: bytes | None) -> dict[str, str]:
        """Resolve directory-scoped provider constraints, preferring scanned contents over disk."""
        directory = str(Path(path).parent)
        if directory in self._constraints_by_directory:
            return self._constraints_by_directory[directory]

        files = self._directory_files(directory, path, head_content)
        found: dict[str, str] = {}
        for file_path, source in sorted(files.items()):
            if not file_path.endswith(".tf"):
                continue
            for name, constraint in providerversion.constraints_in(source).items():
                found.setdefault(name, constraint)
        self._constraints_by_directory[directory] = found
        return found

    def for_file(self, path: str, head_content: bytes | None) -> EvalContext | None:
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
            if any(_normalized(call.caller_path) == normalized for call in calls)
        }

    def module_calls_of_directory(self, directory: str) -> list[ModuleCall]:
        """The local `module` blocks that call this directory."""
        if self._calls_by_directory is None:
            self._calls_by_directory = self._index_module_calls()
        return self._calls_by_directory.get(_normalized(directory), [])

    def for_module_call(
        self, path: str, head_content: bytes | None, call: ModuleCall
    ) -> EvalContext | None:
        """Build the scope of the directory holding this file as `call` instantiates it."""
        directory = str(Path(path).parent)
        key = (directory, call.location)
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
            if file_path.endswith(".tf")
        }
        return dict(sorted(files.items()))

    def _directory_files(
        self, directory: str, path: str | None, head_content: bytes | None
    ) -> dict[str, bytes]:
        """A directory's Terraform and auto-loaded variable files: disk first, then the scanned
        contents, then this file's head content, so the revision under review wins."""
        files = self._read_dir(directory) if self.repo_dir else {}
        for other, content in self._head_by_path.items():
            if str(Path(other).parent) == directory and _is_scope_file(other):
                files[other] = content
        if path is not None and head_content is not None:
            files[path] = head_content
        return files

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
                sources_by_path[str(Path(directory) / entry.name)] = entry.read_bytes()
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
                        if not name.endswith(".tf") or len(files) >= _MAX_TERRAFORM_FILES:
                            continue
                        full_path = Path(current) / name
                        try:
                            if full_path.is_symlink():
                                continue
                            if full_path.stat().st_size > _MAX_TERRAFORM_FILE_BYTES:
                                continue
                            source = full_path.read_bytes()
                        except OSError:
                            continue
                        files[full_path.relative_to(repository_root).as_posix()] = source
        for other, content in self._head_by_path.items():
            if other.endswith(".tf"):
                files[_normalized(other)] = content
        return files

    def _index_module_calls(self) -> dict[str, list[ModuleCall]]:
        """Find every `module` block whose source is a local directory, by called directory."""
        calls: dict[str, list[ModuleCall]] = {}
        for caller_path, source in sorted(self._terraform_files().items()):
            if b"module" not in source:
                continue
            try:
                file, diagnostics = hcl.parse_config(source, caller_path)
            except RecursionError:
                continue
            if diagnostics.has_errors():
                continue
            caller_scope: EvalContext | None = None
            for block in file.body.blocks:
                if block.type != "module" or len(block.labels) != 1:
                    continue
                target = _local_module_directory(caller_path, block)
                if target is None:
                    continue
                if caller_scope is None:
                    caller_scope = self.for_file(caller_path, self._head_by_path.get(caller_path))
                values: dict[str, Value] = {}
                unknown: set[str] = set()
                for name, attribute in block.body.attributes.items():
                    if name in _MODULE_META_ARGUMENTS:
                        continue
                    try:
                        value, value_diagnostics = attribute.expr.value(caller_scope)
                    except RecursionError:
                        unknown.add(name)
                        continue
                    if value_diagnostics.has_errors() or not value.is_wholly_known():
                        unknown.add(name)
                    else:
                        values[name] = value
                calls.setdefault(target, []).append(
                    ModuleCall(
                        label=f"module.{block.labels[0]}",
                        location=f"{caller_path}:{block.def_range().start.line}",
                        caller_path=caller_path,
                        values=values,
                        unknown=frozenset(unknown),
                    )
                )
        return {directory: found[:MAX_CALLS_PER_MODULE] for directory, found in calls.items()}


def _is_scope_file(path: str) -> bool:
    return path.endswith(".tf") or is_auto_tfvars(path)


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
    """Scan files and apply exclusions. Report HCL errors as findings while continuing with other
    files.
    """
    options = options or RunOptions()

    findings: list[Finding] = []
    inline_by_file: dict[str, dict[int, set[str]]] = {}
    changed_attrs: dict[str, set[ChangedAttrKey]] = {}
    constraints_by_file: dict[str, dict[str, str]] = {}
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

    covered_providers = (
        {provider.name for provider in knowledge_base.coverage().providers}
        if knowledge_base is not None
        else set()
    )

    scopes = ScopeCache(
        options.repo_dir,
        {f.path: f.head_content for f in files},
    )

    for changed_file in files:
        if changed_file.read_error:
            findings.append(incomplete.unreadable_file(changed_file.path, changed_file.read_error))
            continue

        # Collect inline ignore directives from the head revision source.
        inline_by_file[changed_file.path] = ignore.parse_comments(changed_file.head_content)

        # The scope is built from the file's own directory, with this file's
        # head content overriding whatever is on disk — on a PR scan the disk
        # holds the checked-out revision, which is what we want, but being
        # explicit keeps the two consistent.
        scope = scopes.for_file(changed_file.path, changed_file.head_content)
        constraints_by_file[changed_file.path] = scopes.constraints_for(
            changed_file.path, changed_file.head_content
        )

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
        if changed_file.base_content is not None:
            # The base revision is parsed without a scope: it exists only to
            # answer "did this attribute's value change", and resolving it
            # against the *head* directory's locals would compare a before
            # value to an after scope.
            try:
                for resource in parse_file(changed_file.path, changed_file.base_content):
                    base_resources_by_address[resource.address()] = resource
            except HCLParseError as parse_error:
                findings.append(incomplete.unparsable_base_file(changed_file.path, parse_error))

        file_input = FileInput(
            path=changed_file.path,
            head_resources=head_resources,
            head_source=changed_file.head_content,
            base_resources=base_resources_by_address,
            base_source=changed_file.base_content or b"",
        )
        file_findings: list[Finding] = []
        for rule in ruleset:
            file_findings.extend(rule.check(file_input, knowledge_base))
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

        for head_resource in head_resources:
            resources_by_key[(changed_file.path, head_resource.address())] = head_resource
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

    if options.contextual_severity:
        adjust_for_resource_context(findings, resources_by_key)

    if options.cloud_reader is not None:
        adjust_severity_against_the_cloud(findings)

    notes = drop_findings_the_pinned_provider_contradicts(
        findings,
        constraints_by_file,
        knowledge_base,
        schema_provider_by_resource,
        accepted=frozenset(options.accept_provider_version_mismatch),
    )

    if unchecked_resources_by_type:
        notes.append(note_for_types_without_schema(unchecked_resources_by_type))

    retained_findings = ignore.apply(findings, inline_by_file, options.global_ignore)
    attach_doc_urls(retained_findings, knowledge_base, schema_provider_by_resource)

    return Result(
        findings=retained_findings,
        changed_attrs=changed_attrs,
        notes=notes,
        unchecked_resources_by_type=unchecked_resources_by_type,
        first_unchecked_location=first_unchecked_location,
    )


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
            base_resources=file_input.base_resources,
            base_source=file_input.base_source,
        )
        for rule in ruleset:
            for finding in rule.check(call_input, knowledge_base):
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
                        f"{finding.message} (with the values {call.label} passes in "
                        f"{call.location})"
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
        if not path.endswith(".tf"):
            continue
        called_directories.update(scopes.called_directories_of(path))
    for directory in sorted(called_directories - reviewed_directories):
        calls = [
            call
            for call in scopes.module_calls_of_directory(directory)
            if call.caller_path in reviewed
        ]
        if not calls:
            continue
        for module_path, source in scopes.module_files(directory).items():
            try:
                resources = parse_file_with_context(
                    module_path, source, scopes.for_file(module_path, source)
                )
            except (HCLParseError, RecursionError):
                continue
            file_input = FileInput(
                path=module_path,
                head_resources=resources,
                head_source=source,
                base_resources={resource.address(): resource for resource in resources},
                base_source=source,
            )
            own_findings: list[Finding] = []
            for rule in ruleset:
                own_findings.extend(rule.check(file_input, knowledge_base))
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
        f"packs ({shown}): they were checked for credentials, open CIDRs and your custom rules, "
        "but NOT for unknown arguments or ForceNew changes. A license key loads the full "
        "provider schema."
    )


# Only schema-derived checks depend on provider version. Value checks must still run with older
# provider pins.
SCHEMA_DERIVED_RULES = frozenset({"unknown_attribute", "force_new_change"})


def drop_findings_the_pinned_provider_contradicts(
    findings: list[Finding],
    constraints_by_file: dict[str, dict[str, str]],
    knowledge_base: KnowledgeBase | None,
    schema_provider_by_resource: dict[tuple[str, str], str] | None = None,
    accepted: frozenset[str] = frozenset(),
) -> list[str]:
    """Remove schema claims incompatible with pinned provider versions and return explanatory
    warnings.

    The constraint is read from the scanned files, which the pull request itself can change.
    So the removal is never silent: unless the configuration accepts the mismatch for that
    provider, each provider and constraint whose findings were removed gets a blocking
    incomplete_analysis finding in the report.
    """
    if knowledge_base is None:
        return []
    versions_by_provider = {p.name: p.version for p in knowledge_base.coverage().providers}
    if not versions_by_provider:
        return []

    silenced: dict[tuple[str, str, str], list[Finding]] = {}
    retained_findings: list[Finding] = []
    for finding in findings:
        provider = _provider_the_finding_judges(finding, schema_provider_by_resource or {})
        constraint = constraints_by_file.get(finding.file, {}).get(provider, "")
        schema_version = versions_by_provider.get(provider, "")
        if (
            finding.rule_name in SCHEMA_DERIVED_RULES
            and constraint
            and schema_version
            and not providerversion.allows(constraint, schema_version)
        ):
            silenced.setdefault((provider, constraint, schema_version), []).append(finding)
            continue
        retained_findings.append(finding)

    for (provider, constraint, version), dropped in silenced.items():
        if provider in accepted:
            continue
        first = min(dropped, key=lambda finding: (finding.file, finding.line))
        retained_findings.append(
            incomplete.schema_version_mismatch(
                first.file, provider, constraint, version, len(dropped)
            )
        )

    if silenced:
        findings[:] = retained_findings

    return [
        f'{provider} is pinned to "{constraint}" here, and the schema this scanner '
        f"carries is {version}. Attribute and ForceNew findings for {provider} were "
        "dropped rather than judged against a version you do not use — every other "
        "rule still ran."
        + (
            ""
            if provider in accepted
            else " This is reported as a blocking finding: add the provider to "
            "accept_provider_version_mismatch in the configuration to accept it."
        )
        for provider, constraint, version in silenced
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
    resource_type, _, recognised = type_from_address(finding.resource)
    if not recognised:
        return ""
    return providerversion.provider_of(resource_type)


# Rules whose severity depends on what the resource holds in the real account.
_CLOUD_ADJUSTED_RULES = frozenset(
    {"s3_force_destroy", "skip_final_snapshot", "force_new_change", "confirmed_replace"}
)


def adjust_severity_against_the_cloud(findings: list[Finding]) -> None:
    """Adjust eligible findings using optional read-only cloud observations."""
    adjustable = [
        finding
        for finding in findings
        if finding.rule_name in _CLOUD_ADJUSTED_RULES and finding.cloud_name
    ]
    if not adjustable:
        # Do not open a cloud session when no finding can use it.
        return

    # Import lazily so commands such as --version do not load boto3.
    from ..ruledef import severitycheck

    # Probe once before the loop; checks reuse AWS_OK rather than querying STS per finding.
    if not severitycheck.available_context():
        return

    for finding in adjustable:
        # The address is "type.name"; the type decides which AWS call applies.
        resource_type, _, _ = type_from_address(finding.resource)
        if finding.rule_name == "s3_force_destroy":
            severity = severitycheck.s3_force_destroy_severity_check(
                severity=finding.severity, bucket=finding.cloud_name
            )
        elif finding.rule_name == "skip_final_snapshot":
            severity = severitycheck.skip_final_snapshot_severity_check(
                severity=finding.severity,
                resource_type=resource_type,
                identifier=finding.cloud_name,
            )
        else:
            severity = severitycheck.destruction_severity_check(
                severity=finding.severity,
                resource_type=resource_type,
                name=finding.cloud_name,
            )
        # Convert returned strings to Severity to keep sorting and threshold comparisons
        # consistent.
        finding.severity = Severity(severity)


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
