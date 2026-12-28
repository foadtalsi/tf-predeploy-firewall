"""Types shared by all rules."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Protocol

from ..hcl import EvalContext
from ..parser import Resource
from ..report.finding import Category, Finding
from ..schema import KnowledgeBase

if TYPE_CHECKING:
    from ..diff import ChangedFile


@dataclass(slots=True)
class FileInput:
    """The contents and context each rule receives for a changed Terraform file."""

    path: str

    #: The resource blocks as they exist after the change.
    head_resources: list[Resource] = field(default_factory=list)

    #: The raw file content the head resources were parsed from. Rules use it
    #: to build `Fix` values, which have to reproduce existing lines byte for
    #: byte. Optional: with it empty, rules simply emit no one-click fixes,
    #: which is why unit tests that construct a FileInput by hand don't have to
    #: supply it.
    head_source: bytes = b""

    #: Maps "type.name" -> resource as it existed before the change, for files
    #: that existed at the base ref. Empty for new files.
    base_resources: dict[str, Resource] = field(default_factory=dict)

    #: The raw file content at the base ref, which the base resources were parsed from. Rules
    #: compare expression text with it: an expression written the same way in both revisions
    #: did not change, even when its value cannot be evaluated. Empty when unknown.
    base_source: bytes = b""

    #: The base revision of every file of the directory, by path. A base resource can come from
    #: another file than this one, when the change moved its block.
    base_sources: dict[str, bytes] = field(default_factory=dict)

    #: All resources parsed across sibling .tf files in the same Terraform module directory,
    #: plus raw source by path, for cross-resource graph checks. Empty when unavailable.
    module_resources: list[Resource] = field(default_factory=list)
    module_sources: dict[str, bytes] = field(default_factory=dict)

    #: Checkout root directory when scanning a repository, used to verify local module paths.
    repo_dir: str = ""

    #: The directory's evaluation context (variables, locals and the locals' expressions), or
    #: None when references are not resolved.
    scope: EvalContext | None = None

    #: The version constraint of each provider the module pins, such as {"aws": "~> 5.0"}.
    provider_constraints: dict[str, str] = field(default_factory=dict)

    #: Whether a `module` block of the repository calls the directory.
    is_called_module: bool = False


class Rule(Protocol):
    """A single risk detector.

    A rule that judges how the files are written, and reads neither the resources nor the scope of
    its input, says so with `reads_only_the_text = True`. It is not run again for each call of a
    module, where only the values differ.
    """

    def check(
        self, file_input: FileInput, knowledge_base: KnowledgeBase | None
    ) -> list[Finding]: ...


@dataclass(slots=True)
class RunOptions:
    """Optional scan-engine settings."""

    #: Categories to suppress across all files.
    global_ignore: list[Category | str] = field(default_factory=list)

    #: Categories the organization does not let a repository turn off: neither `global_ignore`
    #: nor an inline comment removes their findings.
    locked_categories: list[str] = field(default_factory=list)

    #: Providers whose required_providers constraint may exclude the loaded schema version.
    #: For them, unknown-argument and ForceNew findings judged against that schema are dropped
    #: with a note; for every other provider, the dropped findings are reported as a blocking
    #: incomplete_analysis finding, since the constraint is a file the pull request can change.
    accept_provider_version_mismatch: list[str] = field(default_factory=list)

    #: The checkout root. When set, each scanned file's whole directory is read
    #: to build a scope for resolving `var.x` and `local.y` — Terraform scopes
    #: those per directory, not per file, so a local declared in locals.tf has
    #: to be visible when scanning rds.tf.
    #:
    #: Leaving it empty disables reference resolution entirely; every rule then
    #: behaves exactly as it did before, skipping non-literal values.
    repo_dir: str = ""

    #: The files the change touches besides the scanned ones: the Terraform files it deletes, and
    #: the variable files and provider lock files it edits. They give the base revision its
    #: resources, values and provider versions.
    companion_files: list[ChangedFile] = field(default_factory=list)

    #: Adjust severities to the surrounding configuration: the ports an open firewall rule
    #: exposes, and deletion protection already set on a stateful resource. See
    #: `tfpdf.rules.context`.
    contextual_severity: bool = True


class Options:
    """Compatibility type for integrations calling default_rules(Options())."""


class RuleSet(list["Rule"]):
    """Run multiple rules through one detector interface, such as all credential rules in a pack."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for rule in self:
            findings.extend(rule.check(file_input, knowledge_base))
        return findings
