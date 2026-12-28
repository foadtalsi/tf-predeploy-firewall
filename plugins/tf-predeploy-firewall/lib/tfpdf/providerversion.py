"""Compare repository provider constraints with available schema versions."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import PurePosixPath

from .hcl import STRING, Value, parse_config
from .hcl.ast import Attribute, Body

#: Where `terraform init` records the provider versions it selected.
LOCK_FILE_NAME = ".terraform.lock.hcl"

# A missing comparison operator means equality, as in Terraform's "3.1.0" constraint.
_TERM = re.compile(r"^\s*(>=|<=|!=|~>|>|<|=)?\s*v?([0-9]+(?:\.[0-9]+)*)\s*$")


def parse_version(text: str) -> tuple[int, ...]:
    """Parse 6.59.0 into (6, 59, 0), retaining component count for pessimistic constraints (~>)."""
    return tuple(int(part) for part in text.split("."))


def _compare(left: tuple[int, ...], right: tuple[int, ...]) -> int:
    """Compare versions after zero-padding, treating 3 and 3.0.0 as equal."""
    width = max(len(left), len(right))
    a = left + (0,) * (width - len(left))
    b = right + (0,) * (width - len(right))
    return (a > b) - (a < b)


@dataclass(frozen=True, slots=True)
class Term:
    operator: str
    version: tuple[int, ...]

    def allows(self, candidate: tuple[int, ...]) -> bool:
        order = _compare(candidate, self.version)
        if self.operator == ">=":
            return order >= 0
        if self.operator == ">":
            return order > 0
        if self.operator == "<=":
            return order <= 0
        if self.operator == "<":
            return order < 0
        if self.operator == "!=":
            return order != 0
        if self.operator == "=":
            return order == 0
        if self.operator == "~>":
            # The written component count determines the upper bound: ~> 3.0 excludes 4.0, while
            # ~> 3.0.1 excludes 3.1.0.
            if order < 0:
                return False
            ceiling = self.version[:-1]
            if not ceiling:
                # With no earlier component to pin, ~> 3 permits 3 and later versions here.
                return True
            bumped = (*ceiling[:-1], ceiling[-1] + 1)
            return _compare(candidate, bumped) < 0
        return True


def parse_constraint(text: str) -> list[Term]:
    """Parse comma-separated constraint terms, all of which must hold. Ignore unrecognized terms
    rather than incorrectly suppressing findings.
    """
    terms: list[Term] = []
    for piece in text.split(","):
        found = _TERM.match(piece)
        if found is None:
            continue
        terms.append(Term(found.group(1) or "=", parse_version(found.group(2))))
    return terms


def allows(constraint: str, version: str) -> bool:
    """Check whether a version satisfies the constraint. Empty or unreadable constraints allow all
    versions.
    """
    terms = parse_constraint(constraint)
    if not terms:
        return True
    candidate = parse_version(version)
    return all(term.allows(candidate) for term in terms)


def allows_major_or_later(constraint: str, major: int) -> bool:
    """Whether a constraint accepts any version from `major`.0.0 on.

    The versions worth trying are those the constraint names, the first of that major version,
    and one later than every version named."""
    terms = parse_constraint(constraint)
    if not terms:
        return True
    named = [term.version for term in terms]
    latest = (max(version[0] for version in named) + 1, 0, 0)
    candidates = [*named, (major, 0, 0), (major, 9999, 0), max(latest, (major, 0, 0))]
    return any(
        _compare(candidate, (major,)) >= 0 and all(term.allows(candidate) for term in terms)
        for candidate in candidates
    )


@dataclass(frozen=True, slots=True)
class ProviderPin:
    """The versions of a provider a configuration accepts, and where that is written."""

    constraint: str
    origins: tuple[str, ...]


def merged_pins(pins: Iterable[dict[str, ProviderPin]]) -> dict[str, ProviderPin]:
    """Every pin of every source. Terraform applies them together, so they are joined."""
    merged: dict[str, ProviderPin] = {}
    for source_pins in pins:
        for name, pin in source_pins.items():
            known = merged.get(name)
            if known is None:
                merged[name] = pin
            elif pin.constraint not in known.constraint.split(", "):
                merged[name] = ProviderPin(
                    f"{known.constraint}, {pin.constraint}",
                    tuple(dict.fromkeys((*known.origins, *pin.origins))),
                )
    return merged


def pins_in(path: str, source: bytes) -> dict[str, ProviderPin]:
    """The provider versions one file asks for: its required_providers entries and the older
    `version` argument of its provider blocks, or, for a lock file, the versions selected."""
    if PurePosixPath(path).name == LOCK_FILE_NAME:
        return _pins(_locked_versions(source, path), LOCK_FILE_NAME)
    return merged_pins(
        [
            _pins(constraints_in(source, path), "required_providers"),
            _pins(_provider_block_versions(source, path), "a provider block"),
        ]
    )


def _pins(constraints: dict[str, str], origin: str) -> dict[str, ProviderPin]:
    return {name: ProviderPin(text, (origin,)) for name, text in constraints.items()}


def _parsed_body(source: bytes, path: str) -> Body | None:
    try:
        file, diagnostics = parse_config(source, path)
    except RecursionError:
        return None
    return None if diagnostics.has_errors() else file.body


def _literal_text(attribute: Attribute | None) -> str:
    if attribute is None:
        return ""
    value, diagnostics = attribute.expr.value(None)
    if diagnostics.has_errors() or value.is_null() or value.type is not STRING:
        return ""
    return value.as_string()


def _provider_block_versions(source: bytes, path: str) -> dict[str, str]:
    """`provider "aws" { version = "~> 3.0" }`, how versions were pinned before Terraform 0.13
    and still accepted."""
    body = _parsed_body(source, path)
    versions: dict[str, str] = {}
    for block in body.blocks_of_type("provider") if body is not None else []:
        version = _literal_text(block.body.attributes.get("version"))
        if block.labels and version:
            versions.setdefault(block.labels[0], version)
    return versions


def _locked_versions(source: bytes, path: str) -> dict[str, str]:
    """`provider "registry.terraform.io/hashicorp/aws" { version = "5.31.0" }`, by the last part
    of the address, which is the provider's name in nearly every configuration."""
    body = _parsed_body(source, path)
    versions: dict[str, str] = {}
    for block in body.blocks_of_type("provider") if body is not None else []:
        version = _literal_text(block.body.attributes.get("version"))
        if block.labels and version:
            versions.setdefault(block.labels[0].rpartition("/")[2], version)
    return versions


def constraints_in(source: bytes, path: str = "") -> dict[str, str]:
    """Return required_providers constraints keyed by local provider name.

    Read with the HCL parser, from `terraform { required_providers { ... } }` blocks only. A
    regular expression over the text also read comments, so a single commented line such as
    `# required_providers { aws = { version = "< 0.0.1" } }` made the pack look incompatible and
    switched the schema checks off. A file that does not parse gives no constraint.
    """
    try:
        file, diagnostics = parse_config(source, path)
    except RecursionError:
        return {}
    if diagnostics.has_errors():
        return {}
    found: dict[str, str] = {}
    for block in file.body.blocks:
        if block.type != "terraform":
            continue
        for required in block.body.blocks:
            if required.type != "required_providers":
                continue
            for name, attribute in required.body.attributes.items():
                value, value_diagnostics = attribute.expr.value(None)
                if value_diagnostics.has_errors() or value.is_null():
                    continue
                version = _version_of(value)
                if version:
                    found.setdefault(name, version)
    return found


def _version_of(value: Value) -> str:
    """The version constraint of a required_providers entry: `{ version = "..." }` or the older
    shorthand `aws = "~> 5.0"`."""
    if value.type is STRING:
        return value.as_string()
    if not (value.type.is_object_type() or value.type.is_map_type()):
        return ""
    version = value.as_value_map().get("version")
    if version is None or version.type is not STRING or version.is_null():
        return ""
    return version.as_string()


def provider_of(resource_type: str) -> str:
    """Return the prefix before the first underscore, such as aws for aws_eip, or the whole name for
    `external` and `http`, whose data source is named like the provider."""
    prefix, separator, _ = resource_type.partition("_")
    return prefix if separator or resource_type in ("external", "http") else ""


#: Providers that serve another provider's resource types under a schema of
#: their own. google-beta ships every google_* type, plus arguments and types
#: that only exist in beta: a google_container_cluster with
#: `provider = google-beta` can carry tpu_config, which the google schema does
#: not know. Judging it against the google pack would report valid Terraform
#: as hallucinated.
PROVIDER_VARIANTS: dict[str, str] = {"google-beta": "google"}


def schema_provider_of(resource_type: str, provider_reference: str = "") -> str:
    """Return the provider whose schema describes a resource.

    That is the resource type's prefix, unless the resource's `provider`
    meta-argument names a variant of that provider: `provider = google-beta`
    (or `google-beta.west`) on a google_* resource gives google-beta.
    A variant without a schema here, such as google-nightly, gives its own name too: the resource
    is then counted as not checked, instead of being judged against another provider.
    """
    prefix = provider_of(resource_type)
    if provider_reference.startswith(f"{prefix}-"):
        return provider_reference
    return prefix
