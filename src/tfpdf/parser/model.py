"""Normalized blocks consumed by the rule engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum

from ..hcl import EvalContext, Expression, Range


class Kind(StrEnum):
    """Supported top-level block kinds."""

    #: A `resource "aws_db_instance" "prod" { … }` block.
    RESOURCE = "resource"

    #: A `module "rds" { … }` call. Its arguments are inputs to someone else's
    #: module, so there is no schema to validate their names against — but a
    #: password passed to a module is just as hardcoded as one passed to a
    #: resource, and mature Terraform repos are mostly module calls, so
    #: ignoring them made the scanner blind exactly where it mattered most.
    MODULE = "module"

    #: A `data "aws_ami" "ubuntu" { … }` block. Data sources read rather than
    #: create, so lifecycle and ForceNew rules do not apply, but their
    #: arguments can still carry credentials.
    DATA = "data"

    #: A `provider "aws" { … }` configuration block. It configures how Terraform
    #: talks to an API rather than declaring anything, so only the rules that ask
    #: for it by kind look at it: the credential rules, because static keys
    #: written here (access_key, secret_key, client_secret) are the most common
    #: way a cloud credential ends up in a repository.
    PROVIDER = "provider"


#: Joins a reference to the place its value was set, in `Attribute.resolved_from`:
#: "var.public, set in terraform.tfvars". Its presence means the value is not on the attribute's
#: line nor in the variable's default.
VALUE_SET_ELSEWHERE = ", set in "


@dataclass(slots=True)
class Attribute:
    """A single name = value attribute inside a block."""

    name: str
    #: Range of the whole `name = value` span.
    range: Range = field(default_factory=Range)
    #: The literal string form of the expression when it evaluated statically
    #: (string/number/bool/list of these). Empty when the expression depends on
    #: something that cannot be resolved.
    raw_value: str = ""
    is_literal: bool = False
    #: The reference this value came from — "var.db_password", "local.admin_pw"
    #: — when the literal was reached by following a variable default or a
    #: local rather than being written inline.
    #:
    #: It exists so a finding can point at where the value actually lives. A
    #: report saying `password` is hardcoded, on a line that only reads
    #: `password = var.db_password`, otherwise looks like a false positive to
    #: the person reading it.
    resolved_from: str = ""
    #: Each element's string form when the value is a list, tuple or set. A statistic measured
    #: over `raw_value`, the elements joined by commas, would measure the list rather than any
    #: one value in it: fourteen IAM action names joined read as one high-entropy string.
    elements: tuple[str, ...] = ()
    #: For a list that did not evaluate as a whole, the elements it is sure to hold:
    #: `["0.0.0.0/0", aws_vpc.main.cidr_block]` holds "0.0.0.0/0" whatever the VPC's range is.
    certain_elements: tuple[str, ...] = ()
    #: For a text that did not evaluate as a whole, the pieces written in the file. A script with
    #: one interpolation still holds the access key written beside it.
    fragments: tuple[str, ...] = ()
    #: The first name of each reference in a value that did not evaluate: "var", "local",
    #: "each", "data", "module", or a resource type such as "aws_iam_role". Lets a rule tell a
    #: value someone can set (a variable) from one another resource computes at apply time.
    reference_roots: tuple[str, ...] = ()
    #: The objects an object value holds, written `settings = { ... }` or
    #: `rules = [{ ... }, { ... }]`, each read like a nested block of this
    #: attribute's name. Empty for any other value, and for an object with a key
    #: computed at plan time, whose fields cannot all be named.
    objects: list[NestedBlock] = field(default_factory=list)
    #: The parsed expression, for the analyses that follow a value the evaluator refused, such
    #: as the branches of a conditional. Not part of the attribute's identity.
    expression: Expression | None = field(default=None, repr=False, compare=False)
    #: The scope the expression was evaluated against, which inside a `dynamic` block also holds
    #: its iterator.
    context: EvalContext | None = field(default=None, repr=False, compare=False)


@dataclass(slots=True)
class NestedBlock:
    """A named nested block, such as ingress or root_block_device."""

    type: str
    labels: list[str] = field(default_factory=list)
    range: Range = field(default_factory=Range)
    attributes: dict[str, Attribute] = field(default_factory=dict)
    #: Blocks nested inside this one, such as `principals` inside a policy document's
    #: `statement`.
    blocks: list[NestedBlock] = field(default_factory=list)
    #: Whether this was written as an object value (`settings = { ... }`) rather than as a
    #: block (`settings { ... }`).
    is_object: bool = False
    #: True when at least one key could not be read statically, so the block holds only the
    #: fields that were readable. Dropping the whole block instead made one computed key hide
    #: every literal credential sitting next to it.
    partial: bool = False
    #: Whether a `dynamic` block whose `for_each` is not known stands here: it may give no block.
    may_be_absent: bool = False

    def walk(self) -> list[NestedBlock]:
        """Return this block and every block nested in it, outermost first."""
        out = [self]
        for child in self.blocks:
            out.extend(child.walk())
        return out


@dataclass(slots=True)
class Resource:
    """A normalized top-level block independent of the HCL AST."""

    #: What sort of block this came from. Rules that depend on the provider
    #: schema (unknown attributes, ForceNew, prevent_destroy) must check this
    #: and act only on RESOURCE.
    kind: Kind
    type: str
    name: str
    file: str

    #: Source range of the block header, the fallback location for findings.
    def_range: Range = field(default_factory=Range)

    attributes: dict[str, Attribute] = field(default_factory=dict)

    #: Non-lifecycle nested blocks, so rules can inspect attributes inside them
    #: (e.g. cidr_blocks in ingress).
    blocks: list[NestedBlock] = field(default_factory=list)

    has_lifecycle_block: bool = False
    #: True when a `prevent_destroy` attribute is written in lifecycle, even if unresolved.
    has_prevent_destroy_attr: bool = False
    #: None when prevent_destroy is absent or not a literal bool.
    prevent_destroy_value: bool | None = None
    prevent_destroy_range: Range = field(default_factory=Range)

    #: Header range of the `lifecycle {` block, when one exists. Only
    #: meaningful alongside has_lifecycle_block; it lets a rule point at the
    #: block it needs to add a setting to, rather than at the whole resource.
    lifecycle_range: Range = field(default_factory=Range)

    #: The provider local name the `provider` meta-argument points at:
    #: "google-beta" for `provider = google-beta.west`. Empty when the block
    #: has no `provider` argument and uses the default configuration of the
    #: provider its type prefix names.
    provider_reference: str = ""

    #: "count", "for_each", or empty for a single resource.
    repetition: str = ""
    #: The keys of its instances, or None when they are not known or it has no repetition.
    instance_keys: tuple[str, ...] | None = None

    def address(self) -> str:
        """Return the canonical Terraform address."""
        if self.kind is Kind.MODULE:
            return "module." + self.name
        if self.kind is Kind.DATA:
            return "data." + self.type + "." + self.name
        if self.kind is Kind.PROVIDER:
            # provider.aws, or provider.aws.west for an aliased configuration.
            return "provider." + self.type + ("." + self.name if self.name else "")
        return self.type + "." + self.name


def type_from_address(addr: str) -> tuple[str, bool, bool]:
    """Extract the provider resource type from a Terraform address."""
    parts = addr.split(".")

    # A plan address can be nested arbitrarily deep in modules
    # (module.a.module.b.aws_db_instance.this); peel them off.
    while len(parts) >= 3 and parts[0] == "module":
        parts = parts[2:]
    if len(parts) < 2:
        return "", False, False

    if parts[0] == "data":
        if len(parts) < 3:
            return "", False, False
        return parts[1], True, True
    if parts[0] == "module":
        return "", False, False
    return parts[0], False, True
