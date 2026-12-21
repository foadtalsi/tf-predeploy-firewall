"""Evaluate declarative rule definitions."""

from __future__ import annotations

import functools
import re
from dataclasses import dataclass

from .. import cloudname
from ..parser import VALUE_SET_ELSEWHERE, Attribute, Kind, NestedBlock, Resource
from ..report.finding import Category, Finding, Fix, Severity
from ..ruledef import Match, Rule
from ..schema import KnowledgeBase
from .base import FileInput
from .entropy import byte_len, is_public_by_shape, looks_like_placeholder
from .fix import credential_var_name, replace_attr_line, via_suffix
from .iam import document_statement_denied_to_other_callers
from .predicates import CONFIRM_PREDICATES, VALUE_PREDICATES
from .template import expand, expand_all, go_quote


@dataclass(slots=True, frozen=True)
class AttrLocation:
    """An attribute on a resource or within one of its nested blocks."""

    name: str
    attribute: Attribute
    #: None for a top-level attribute.
    block: NestedBlock | None = None
    #: The block holding the attribute and every block around it, innermost first. Empty for a
    #: top-level attribute.
    enclosing: tuple[NestedBlock, ...] = ()


class DeclarativeRule:
    """Evaluate rule definitions that inspect the same kind of attribute location."""

    __slots__ = ("scope", "specs")

    def __init__(self, specs: list[Rule], scope: str) -> None:
        self.specs = specs
        self.scope = scope

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for resource in file_input.head_resources:
            if self.scope == "resource_name":
                finding = self._check_resource_name(file_input, resource)
                if finding is not None:
                    findings.append(finding)
                continue
            for location in self._locations(resource):
                finding = self._check_location(file_input, resource, location)
                if finding is not None:
                    findings.append(finding)
        return findings

    def _locations(self, resource: Resource) -> list[AttrLocation]:
        """Yield candidate attributes within this rule's scope."""
        matcher = self.specs[0].match
        assert matcher is not None  # guaranteed: a declarative rule always has one
        locations: list[AttrLocation] = []

        if matcher.scope in ("attribute", "any_attribute"):
            locations.extend(
                AttrLocation(name=name, attribute=resource.attributes[name])
                for name in sorted(resource.attributes)
            )
        if matcher.scope in ("block_attribute", "any_attribute"):
            for block, enclosing in nested_blocks_with_enclosing(resource):
                if matcher.block_types and block.type not in matcher.block_types:
                    continue
                locations.extend(
                    AttrLocation(
                        name=name,
                        attribute=block.attributes[name],
                        block=block,
                        enclosing=enclosing,
                    )
                    for name in sorted(block.attributes)
                )
        return locations

    def _check_location(
        self, file_input: FileInput, resource: Resource, location: AttrLocation
    ) -> Finding | None:
        """Try ordered group alternatives against an attribute and return the first finding."""
        for spec in self.specs:
            matcher = spec.match
            if matcher is None or not matches_resource(matcher, resource):
                continue
            if skipped_by_enclosing_blocks(matcher, location.enclosing):
                continue
            if matcher.skip_when_denied_to_other_callers and any(
                block.type == "statement"
                and document_statement_denied_to_other_callers(
                    block, resource, file_input.head_source
                )
                for block in location.enclosing
            ):
                continue
            if matcher.only_when_block_attribute_matches and (
                location.block is None
                or not _literals_match(
                    matcher.only_when_block_attribute_matches, location.block.attributes
                )
            ):
                continue
            effective_name = location.name
            if (
                spec.id == "hardcoded_credential"
                and location.block is not None
                and location.name in ("value", "val", "secret_value")
                and resource.type != "helm_release"
            ):
                # Name/value credential pair (e.g. ECS `environment = [{ name = "DB_PASSWORD",
                # value = "..." }]` or Kubernetes `env { name = "API_TOKEN", value = "..." }`).
                for key_field in ("name", "key", "env_name"):
                    sibling = location.block.attributes.get(key_field)
                    if sibling is not None and sibling.is_literal and sibling.raw_value:
                        effective_name = sibling.raw_value
                        break
            bits, ok = matches_attr(matcher, effective_name, location.attribute)
            if not ok:
                continue
            return self._finding(file_input, spec, resource, location, bits)
        return None

    def _check_resource_name(self, file_input: FileInput, resource: Resource) -> Finding | None:
        for spec in self.specs:
            matcher = spec.match
            if matcher is None or not matches_resource(matcher, resource):
                continue
            if matcher.name_re is None or not matcher.name_re.search(resource.name):
                continue
            return Finding(
                file=file_input.path,
                line=resource.def_range.start.line,
                category=Category(spec.category),
                rule_name=spec.id,
                cloud_name=cloudname.of(resource),
                severity=Severity(spec.severity),
                resource=resource.address(),
                message=expand(spec.message, base_vars(resource)),
            )
        return None

    def _finding(
        self,
        file_input: FileInput,
        spec: Rule,
        resource: Resource,
        location: AttrLocation,
        bits: float,
    ) -> Finding:
        variables = base_vars(resource)
        variables["attr"] = location.name
        variables["attr_q"] = go_quote(location.name)
        variables["value"] = location.attribute.raw_value
        variables["value_q"] = go_quote(location.attribute.raw_value)
        variables["length"] = str(byte_len(location.attribute.raw_value))
        variables["label"] = spec.label
        variables["via"] = via_suffix(location.attribute)
        variables["bits"] = f"{bits:.1f}"

        block_type = ""
        if location.block is not None:
            block_type = location.block.type
            variables["block"] = block_type
            variables["location"] = f"(inside {block_type} block) "
        else:
            variables["location"] = ""
        variables["var"] = credential_var_name(resource, block_type, location.name)

        return Finding(
            file=file_input.path,
            line=location.attribute.range.start.line,
            category=Category(spec.category),
            rule_name=spec.id,
            cloud_name=cloudname.of(resource),
            severity=Severity(spec.severity),
            resource=resource.address(),
            message=_with_origin(expand(spec.message, variables), location.attribute),
            suggestion=expand(spec.suggestion, variables),
            fix=build_fix(spec, file_input.head_source, location, variables),
        )


def _with_origin(message: str, attribute: Attribute) -> str:
    """Name where the value was set, unless the message's own {via} already does."""
    suffix = set_elsewhere_suffix(attribute)
    if not suffix or suffix in message:
        return message
    return message + suffix


def set_elsewhere_suffix(attribute: Attribute) -> str:
    """Name the file that set the value when it is neither on this line nor in a default."""
    if VALUE_SET_ELSEWHERE not in attribute.resolved_from:
        return ""
    return f" (via {attribute.resolved_from})"


def build_fix(
    spec: Rule, source: bytes, loc: AttrLocation, variables: dict[str, str]
) -> Fix | None:
    """Build an exact declarative fix, or return None when unsafe to construct."""
    if spec.fix is None:
        return None
    # The literal was reached through a variable or a local, so the line under
    # this finding already reads `password = var.db_password` and is correct.
    # Rewriting it to point at a different variable would fix nothing while
    # looking like it had — the value lives in the declaration elsewhere.
    if spec.fix.skip_when_resolved and loc.attribute.resolved_from:
        return None
    # A value set in a variable file or by a module caller is changed there. Writing the literal
    # over the reference here would cut the variable off from every other caller.
    if VALUE_SET_ELSEWHERE in loc.attribute.resolved_from:
        return None

    lines = expand_all(spec.fix.lines, variables)
    edit = replace_attr_line(source, loc.attribute.range, loc.name, lines[0])
    if edit is None:
        return None
    return Fix(
        start_line=edit.start,
        end_line=edit.end,
        lines=edit.lines,
        note=expand(spec.fix.note, variables),
    )


def nested_blocks_with_enclosing(
    resource: Resource,
) -> list[tuple[NestedBlock, tuple[NestedBlock, ...]]]:
    """Return every nested block of a resource, outermost first, each with itself and the blocks
    around it, innermost first. Object values (`settings = { ... }`) count as blocks of their
    attribute's name, the way Plugin Framework providers such as Cloudflare are written."""
    out: list[tuple[NestedBlock, tuple[NestedBlock, ...]]] = []

    def visit(block: NestedBlock, around: tuple[NestedBlock, ...]) -> None:
        enclosing = (block, *around)
        out.append((block, enclosing))
        for child in _blocks_and_objects(block.blocks, block.attributes):
            visit(child, enclosing)

    for block in _blocks_and_objects(resource.blocks, resource.attributes):
        visit(block, ())
    return out


def _blocks_and_objects(
    blocks: list[NestedBlock], attributes: dict[str, Attribute]
) -> list[NestedBlock]:
    return [*blocks, *(obj for attribute in attributes.values() for obj in attribute.objects)]


def skipped_by_enclosing_blocks(m: Match, enclosing: tuple[NestedBlock, ...]) -> bool:
    """Whether a block around the attribute carries a value or a block the rule is told to skip."""
    for block in enclosing:
        for name, value in m.skip_when_block_attribute_equals.items():
            attribute = block.attributes.get(name)
            if attribute is not None and attribute.is_literal and attribute.raw_value == value:
                return True
        if any(child.type in m.skip_when_block_contains for child in block.blocks):
            return True
        if block.type in m.skip_when_inside_block_types:
            return True
    return False


def all_nested_blocks(resource: Resource) -> list[NestedBlock]:
    """Return every nested block of a resource at any depth, outermost first."""
    return [nested for block in resource.blocks for nested in block.walk()]


def base_vars(res: Resource) -> dict[str, str]:
    return {
        "resource": res.address(),
        "type": res.type,
        "name": res.name,
        "name_q": go_quote(res.name),
    }


def matches_resource(m: Match, res: Resource) -> bool:
    """Apply block-level filters. Empty filters impose no restrictions, except that a provider
    configuration block is only matched by a rule that lists the `provider` kind."""
    if m.kinds and str(res.kind) not in m.kinds:
        return False
    if res.kind is Kind.PROVIDER and "provider" not in m.kinds:
        return False
    if m.resource_types and res.type not in m.resource_types:
        return False
    if res.type in m.skip_resource_types:
        return False
    if any(block.type in m.skip_when_resource_contains for block in res.blocks):
        return False
    if not _literals_match(m.only_when_attribute_matches, res.attributes):
        return False
    for name, value in m.skip_when_attribute_equals.items():
        attribute = res.attributes.get(name)
        if attribute is not None and attribute.is_literal and attribute.raw_value == value:
            return False
    return True


def matches_attr(m: Match, name: str, attribute: Attribute) -> tuple[float, bool]:
    """Apply attribute conditions and return any predicate measurement used in the message."""
    if m.literal is not None and m.literal != attribute.is_literal:
        return 0.0, False
    if m.min_length > 0 and byte_len(attribute.raw_value) < m.min_length:
        return 0.0, False

    if m.attr_names and name not in m.attr_names:
        return 0.0, False
    if m.attr_name_re is not None and not m.attr_name_re.search(name):
        return 0.0, False
    if m.attr_name_not_re is not None and m.attr_name_not_re.search(name):
        return 0.0, False
    if m.attr_name_contains and m.attr_name_contains.lower() not in name.lower():
        return 0.0, False

    # Reject public whole values before an unanchored pattern selects a credential-shaped
    # substring.
    if m.value_not_public and is_public_by_shape(attribute.raw_value):
        return 0.0, False
    if m.value_not_placeholder and looks_like_placeholder(attribute.raw_value):
        return 0.0, False
    if m.value_not_one_of and attribute.raw_value in m.value_not_one_of:
        return 0.0, False
    if m.value_contains and m.value_contains not in attribute.raw_value:
        return 0.0, False
    if m.value_re is not None:
        found = m.value_re.search(attribute.raw_value)
        if found is None or not found.group(0):
            return 0.0, False
        # The confirmation judges the substring the regex found, not the whole
        # value: a secret inside a longer string must still be caught, and a
        # long benign string must not be rescued by its benign parts.
        if m.confirm and not CONFIRM_PREDICATES[m.confirm](found.group(0)):
            return 0.0, False
    if m.predicate:
        # A list is judged element by element: the statistic belongs to a value, and the
        # elements joined by commas are not one.
        candidates = attribute.elements or (attribute.raw_value,)
        measured = [VALUE_PREDICATES[m.predicate](candidate) for candidate in candidates]
        passing = [bits for bits, ok in measured if ok]
        if not passing:
            return 0.0, False
        return max(passing), True

    return 0.0, True


def _literals_match(conditions: dict[str, str], attributes: dict[str, Attribute]) -> bool:
    """Whether every named attribute has a literal value that its regular expression matches.
    A missing or computed value matches nothing: the rule cannot tell what it would be."""
    for name, pattern in conditions.items():
        attribute = attributes.get(name)
        if attribute is None or not attribute.is_literal:
            return False
        if not _compiled(pattern).search(attribute.raw_value):
            return False
    return True


@functools.lru_cache(maxsize=256)
def _compiled(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern)
