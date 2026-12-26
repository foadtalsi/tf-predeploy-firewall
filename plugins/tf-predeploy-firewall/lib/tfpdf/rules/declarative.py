"""Evaluate declarative rule definitions."""

from __future__ import annotations

import functools
import ipaddress
import re
from dataclasses import dataclass, replace

from .. import cloudname
from ..parser import VALUE_SET_ELSEWHERE, Attribute, Kind, NestedBlock, Resource
from ..report.finding import Category, Finding, Fix, Severity
from ..ruledef import Match, Rule
from ..ruledef.rules import IDENTIFIER_NAMES
from ..schema import KnowledgeBase
from .base import FileInput
from .entropy import (
    byte_len,
    is_no_key,
    is_public_by_shape,
    looks_like_placeholder,
    without_public_key_material,
)
from .fix import credential_var_name, replace_attr_line, via_suffix
from .iam import document_grants_nothing, document_statement_denied_to_other_callers
from .predicates import CONFIRM_PREDICATES, VALUE_PREDICATES, is_encoded_script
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
            specs = [
                spec
                for spec in self.specs
                if spec.match is not None and matches_resource(spec.match, resource)
            ]
            for location in self._locations(resource) if specs else []:
                finding = self._check_location(file_input, resource, location, specs)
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
        self,
        file_input: FileInput,
        resource: Resource,
        location: AttrLocation,
        specs: list[Rule],
    ) -> Finding | None:
        """Try the alternatives that apply to the resource, in order, against an attribute and
        return the first finding."""
        for spec in specs:
            matcher = spec.match
            assert matcher is not None
            if skipped_by_enclosing_blocks(matcher, location.enclosing):
                continue
            if matcher.skip_documents_that_grant_nothing and document_grants_nothing(
                file_input, resource
            ):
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
                spec.id in ("hardcoded_credential", "credential_in_environment")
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
            for attribute in judged_forms(matcher, location.attribute):
                if spec.id == "hardcoded_credential" and is_no_key(
                    effective_name, attribute.raw_value
                ):
                    continue
                if spec.id == "credential_value_hex" and _comes_from_an_identifier(attribute):
                    continue
                bits, ok = matches_attr(matcher, effective_name, attribute)
                if ok:
                    found = replace(location, attribute=attribute)
                    return self._finding(file_input, spec, resource, found, bits)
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


def _type_of(resource: Resource) -> str:
    """The type a rule names: "aws_kms_key", or "module:terraform-aws-modules/kms/aws"."""
    if resource.kind is not Kind.MODULE:
        return resource.type
    source = resource.attributes.get("source")
    if source is None or not source.is_literal:
        return ""
    return "module:" + source.raw_value.removeprefix("registry.terraform.io/")


def matches_resource(m: Match, res: Resource) -> bool:
    """Apply block-level filters. Empty filters impose no restrictions, except that a provider
    configuration block is only matched by a rule that lists the `provider` kind."""
    if m.kinds and str(res.kind) not in m.kinds:
        return False
    if res.kind is Kind.PROVIDER and "provider" not in m.kinds:
        return False
    if m.resource_types and _type_of(res) not in m.resource_types:
        return False
    if res.type in m.skip_resource_types:
        return False
    if any(block.type in m.skip_when_resource_contains for block in res.blocks):
        return False
    if not _literals_match(m.only_when_attribute_matches, res.attributes):
        return False
    if any(is_certainly_set(res.attributes.get(name)) for name in m.skip_when_attribute_set):
        return False
    for name, value in m.skip_when_attribute_equals.items():
        attribute = res.attributes.get(name)
        if attribute is not None and attribute.is_literal and attribute.raw_value == value:
            return False
    return True


def is_certainly_set(attribute: Attribute | None) -> bool:
    """Whether an argument has a value: one that is written, or one another resource or module
    gives. A variable, or anything computed from one, may be null."""
    if attribute is None:
        return False
    if attribute.is_literal:
        return attribute.raw_value != ""
    roots = set(attribute.reference_roots)
    return bool(roots) and not roots & {"var", "local", "each"}


def judged_forms(m: Match, attribute: Attribute) -> list[Attribute]:
    """The attribute itself, or, when its value is not known as a whole, the parts of it that are
    certain: a list's known elements, and the text written in a script."""
    if attribute.is_literal or m.literal is not True:
        return [attribute]
    parts: list[Attribute] = []
    if m.value_contains and attribute.certain_elements:
        elements = attribute.certain_elements
        parts.append(
            replace(attribute, is_literal=True, raw_value=",".join(elements), elements=elements)
        )
    if m.judge_written_text:
        parts.extend(
            replace(attribute, is_literal=True, raw_value=text) for text in attribute.fragments
        )
    return parts


#: The notations of "every address", which a list can also spell in halves.
_EVERY_ADDRESS = {
    "0.0.0.0/0": ipaddress.ip_network("0.0.0.0/0"),
    "::/0": ipaddress.ip_network("::/0"),
}


def contains_value(attribute: Attribute, wanted: str) -> bool:
    """Whether the value contains a text. For "0.0.0.0/0" and "::/0", ranges that add up to every
    address count: some providers refuse the /0 notation, and 0.0.0.0/1 with 128.0.0.0/1 is the
    usual way around it."""
    if wanted in attribute.raw_value:
        return True
    everything = _EVERY_ADDRESS.get(wanted)
    if everything is None or len(attribute.elements) < 2:
        return False
    v4: list[ipaddress.IPv4Network] = []
    v6: list[ipaddress.IPv6Network] = []
    for element in attribute.elements:
        try:
            network = ipaddress.ip_network(element, strict=False)
        except ValueError:
            continue
        if isinstance(network, ipaddress.IPv4Network):
            v4.append(network)
        else:
            v6.append(network)
    collapsed = [*ipaddress.collapse_addresses(v4), *ipaddress.collapse_addresses(v6)]
    return everything in collapsed


#: How much text after a match is read to tell whether it is a placeholder.
_PLACEHOLDER_WINDOW = 64


def _comes_from_an_identifier(attribute: Attribute) -> bool:
    """Whether the value is read from a variable or a local that holds an identifier:
    `text = var.account_id`."""
    source = attribute.resolved_from.partition(VALUE_SET_ELSEWHERE)[0]
    return _compiled(IDENTIFIER_NAMES).search(source.rpartition(".")[2]) is not None


def is_placeholder(m: Match, value: str) -> bool:
    """Whether the value was written to be replaced. In a text of several lines, only the matched
    line and what follows it closely are read: a script that says "example" in a comment can still
    hold a real key."""
    if m.value_re is not None and "\n" in value.strip():
        found = m.value_re.search(value)
        if found is not None:
            return looks_like_placeholder(
                value[found.start() : found.end() + _PLACEHOLDER_WINDOW].split("\n\n")[0]
            )
    return looks_like_placeholder(value)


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
    if m.value_not_encoded_text and is_encoded_script(attribute.raw_value):
        return 0.0, False
    if m.value_not_placeholder and is_placeholder(m, attribute.raw_value):
        return 0.0, False
    if m.value_not_one_of and attribute.raw_value in m.value_not_one_of:
        return 0.0, False
    if m.value_contains and not contains_value(attribute, m.value_contains):
        return 0.0, False
    if m.value_re is not None:
        searched = attribute.raw_value
        if m.value_not_public:
            searched = without_public_key_material(searched)
        candidates_found = [
            found.group(0) for found in m.value_re.finditer(searched) if found.group(0)
        ]
        # The confirmation judges the substrings the regex found, not the whole
        # value: a secret inside a longer string must still be caught, and a
        # long benign string must not be rescued by its benign parts.
        if m.confirm:
            is_confirmed = CONFIRM_PREDICATES[m.confirm]
            candidates_found = [text for text in candidates_found if is_confirmed(text)]
        if not candidates_found:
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
