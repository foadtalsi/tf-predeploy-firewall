"""Run rules against parsed file changes and cache directory scopes."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from .. import ignore, providerversion
from ..hcl import EvalContext, HCLParseError
from ..parser import (
    Kind,
    Resource,
    build_scope,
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


class ScopeCache:
    """Cache reference-resolution scopes per directory so files in one module share a single read."""

    __slots__ = (
        "_constraints_by_directory",
        "_head_by_path",
        "_scope_by_directory",
        "repo_dir",
    )

    def __init__(self, repo_dir: str, head_by_path: dict[str, bytes] | None = None) -> None:
        self.repo_dir = repo_dir
        self._scope_by_directory: dict[str, EvalContext | None] = {}
        self._constraints_by_directory: dict[str, dict[str, str]] = {}
        # All scanned files, indexed by path, so constraints in sibling versions.tf files work
        # even without repo_dir.
        self._head_by_path = head_by_path or {}

    def constraints_for(self, path: str, head_content: bytes | None) -> dict[str, str]:
        """Resolve directory-scoped provider constraints, preferring scanned contents over disk."""
        directory = str(Path(path).parent)
        if directory in self._constraints_by_directory:
            return self._constraints_by_directory[directory]

        files = self._read_dir(directory) if self.repo_dir else {}
        # Scanned contents override disk so constraints reflect the revision under review.
        for other, content in self._head_by_path.items():
            if str(Path(other).parent) == directory:
                files[other] = content
        if head_content is not None:
            files[path] = head_content

        found: dict[str, str] = {}
        for _, source in sorted(files.items()):
            for name, constraint in providerversion.constraints_in(source).items():
                found.setdefault(name, constraint)
        self._constraints_by_directory[directory] = found
        return found

    def for_file(self, path: str, head_content: bytes | None) -> EvalContext | None:
        """Build and cache a directory's scope, preferring supplied contents over disk. Return None
        without repo_dir.
        """
        if not self.repo_dir:
            return None

        directory = str(Path(path).parent)
        if directory in self._scope_by_directory:
            return self._scope_by_directory[directory]

        files = self._read_dir(directory)
        if head_content is not None:
            files[path] = head_content
        scope = build_scope(files)
        self._scope_by_directory[directory] = scope
        return scope

    def _read_dir(self, directory: str) -> dict[str, bytes]:
        """Read only this directory's Terraform files; variables and locals do not cross module
        directories.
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
            if entry.is_dir() or entry.suffix != ".tf":
                continue
            # A sibling linked to a file outside the repository is not read: its content would
            # reach the report through any value or parse error quoting it.
            if not entry.resolve().is_relative_to(repository_root):
                continue
            try:
                sources_by_path[str(Path(directory) / entry.name)] = entry.read_bytes()
            except OSError:
                continue
        return sources_by_path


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
        for rule in ruleset:
            findings.extend(rule.check(file_input, knowledge_base))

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
