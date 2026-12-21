"""Report guard attributes whose value the scanner could not evaluate.

A guard rule judges a value someone wrote: `publicly_accessible = true`, `storage_encrypted =
false`. When that value is an expression the scanner cannot resolve, such as a variable with no
default, the rule stays silent, which is right, because guessing produces false positives. But
silence there means "not checked", not "safe", and this detector says so.
"""

from __future__ import annotations

import re

from .. import cloudname
from ..hcl import to_string
from ..parser import Attribute, Resource
from ..report.finding import Category, Finding, Severity
from ..ruledef import Pack
from ..ruledef import Rule as RuleSpec
from ..schema import KnowledgeBase
from .base import FileInput
from .declarative import all_nested_blocks, matches_resource
from .outcomes import SETTABLE_REFERENCE_ROOTS, element_outcomes

#: The categories whose rules judge an explicitly written setting. Credential and tutorial rules
#: are left out on purpose: `password = var.db_password` is the correct way to write a password,
#: not a value that went unchecked.
GUARD_CATEGORIES = frozenset(
    {
        "public_exposure",
        "encryption_disabled",
        "audit_disabled",
        "permissive_iam",
        "missing_lifecycle",
    }
)


#: The values that admit everyone in a firewall rule's source, on every provider.
OPEN_SOURCES = frozenset({"0.0.0.0/0", "::/0", "*", "Internet", "Any"})

#: Long expressions are shortened in the message; the line number points at the full text.
_MAX_EXPRESSION_LENGTH = 60


#: Where a value decides who may reach a resource: resource type, block holding the argument
#: (empty at the top level), and arguments. Everywhere else a CIDR describes a network rather
#: than admits one.
_INGRESS_SOURCES: dict[tuple[str, str], tuple[str, ...]] = {
    ("aws_security_group", "ingress"): ("cidr_blocks", "ipv6_cidr_blocks"),
    ("aws_security_group_rule", ""): ("cidr_blocks", "ipv6_cidr_blocks"),
    ("aws_vpc_security_group_ingress_rule", ""): ("cidr_ipv4", "cidr_ipv6"),
    ("google_compute_firewall", ""): ("source_ranges",),
    ("azurerm_network_security_rule", ""): ("source_address_prefix", "source_address_prefixes"),
    ("azurerm_network_security_group", "security_rule"): (
        "source_address_prefix",
        "source_address_prefixes",
    ),
}


def ingress_sources(resource: Resource) -> list[tuple[Attribute, dict[str, Attribute]]]:
    """The arguments of a firewall rule that name who it admits, each with the arguments written
    beside it. Rules for outgoing traffic have none."""
    found: list[tuple[Attribute, dict[str, Attribute]]] = []
    for (resource_type, block_type), names in _INGRESS_SOURCES.items():
        if resource.type != resource_type:
            continue
        holders = (
            [block.attributes for block in resource.blocks if block.type == block_type]
            if block_type
            else [resource.attributes]
        )
        for attributes in holders:
            if _is_outgoing_or_closed(attributes):
                continue
            found.extend((attributes[name], attributes) for name in names if name in attributes)
    return found


def _is_outgoing_or_closed(attributes: dict[str, Attribute]) -> bool:
    def value(name: str) -> str:
        attribute = attributes.get(name)
        return attribute.raw_value.lower() if attribute and attribute.is_literal else ""

    return (
        value("type") == "egress"
        or value("direction") in ("egress", "outbound")
        or value("access") == "deny"
        or value("disabled") == "true"
    )


def guard_rules(pack: Pack) -> list[RuleSpec]:
    """Return the declarative rules that judge the written value of a named attribute."""
    return [
        spec
        for spec in pack.rules
        if not spec.disabled
        and spec.category in GUARD_CATEGORIES
        and spec.match is not None
        and spec.match.literal is True
        and spec.match.attr_names
        and spec.match.value_re is not None
    ]


def expression_text(source: bytes, attribute: Attribute) -> str:
    """Return the expression to the right of `name =`, on one line, shortened if long."""
    span = source[attribute.range.start.byte : attribute.range.end.byte].decode(
        "utf-8", errors="replace"
    )
    _, separator, expression = span.partition("=")
    if not separator:
        return "its value"
    expression = " ".join(expression.split())
    if len(expression) > _MAX_EXPRESSION_LENGTH:
        expression = expression[: _MAX_EXPRESSION_LENGTH - 1] + "…"
    return expression or "its value"


class UnresolvedGuardRule:
    """Report each guard attribute whose value is not statically known, once per attribute."""

    __slots__ = ("_guards_by_id", "guards", "severity")

    def __init__(self, spec: RuleSpec, guards: list[RuleSpec]) -> None:
        self.severity = Severity(spec.severity)
        self.guards = guards
        self._guards_by_id = {guard.id: guard for guard in guards}

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for resource in file_input.head_resources:
            for name, attribute, guard_ids in self._unresolved_guards(resource):
                if _is_computed_by_the_provider(file_input.head_source, attribute):
                    continue
                if self._every_outcome_is_safe(file_input, attribute, guard_ids):
                    continue
                if guard_ids == ["iam_document_wildcard_principal"] and (
                    _is_arn_template_list(file_input.head_source, attribute)
                    or _is_service_principal_template_list(file_input.head_source, attribute)
                ):
                    continue
                expression = expression_text(file_input.head_source, attribute)
                findings.append(
                    Finding(
                        file=file_input.path,
                        line=attribute.range.start.line,
                        category=Category.UNRESOLVED_VALUE,
                        rule_name="unresolved_guard_value",
                        cloud_name=cloudname.of(resource),
                        severity=self.severity,
                        resource=resource.address(),
                        message=(
                            f"{name} = {expression} could not be evaluated, so "
                            f"{', '.join(guard_ids)} did not check it — the setting is "
                            "unverified, not safe"
                        ),
                    )
                )
            findings.extend(self._unread_ingress_sources(file_input, resource))
        return findings

    def _unread_ingress_sources(self, file_input: FileInput, resource: Resource) -> list[Finding]:
        """Report who a firewall rule admits when that is not known, or can be everyone."""
        findings: list[Finding] = []
        local_expressions = getattr(file_input.scope, "local_expressions", {})
        for attribute, _ in ingress_sources(resource):
            if attribute.is_literal or attribute.expression is None:
                continue
            if any(element in OPEN_SOURCES for element in attribute.certain_elements):
                continue  # Reported as open.
            outcomes = element_outcomes(
                attribute.expression, attribute.context or file_input.scope, local_expressions
            )
            can_be_open = any(
                outcome.value is not None and to_string(outcome.value)[0] in OPEN_SOURCES
                for outcome in outcomes
            )
            if not can_be_open and not any(outcome.unreadable for outcome in outcomes):
                continue
            expression = expression_text(file_input.head_source, attribute)
            findings.append(
                Finding(
                    file=file_input.path,
                    line=attribute.range.start.line,
                    category=Category.UNRESOLVED_VALUE,
                    rule_name="unresolved_guard_value",
                    cloud_name=cloudname.of(resource),
                    severity=Severity.MEDIUM if can_be_open else self.severity,
                    resource=resource.address(),
                    message=(
                        f"{attribute.name} = {expression} admits the whole internet in one of "
                        "its cases — which case applies is only known at plan time"
                        if can_be_open
                        else f"{attribute.name} = {expression} could not be evaluated, so whether "
                        "this rule admits the whole internet was not checked — the setting is "
                        "unverified, not safe"
                    ),
                )
            )
        return findings

    def _every_outcome_is_safe(
        self, file_input: FileInput, attribute: Attribute, guard_ids: list[str]
    ) -> bool:
        """Tell whether every value the expression can take is readable and none of them is one
        a guard looks for: a conditional on a variable default, `try()` or `coalesce()` whose
        branches are literals, variable defaults or values the provider computes.
        """
        if attribute.expression is None:
            return False
        local_expressions = getattr(file_input.scope, "local_expressions", {})
        outcomes = element_outcomes(attribute.expression, file_input.scope, local_expressions)
        if not outcomes or any(outcome.unreadable for outcome in outcomes):
            return False
        for outcome in outcomes:
            if outcome.value is None:
                continue  # computed by the provider: never a literal a guard looks for
            text, ok = to_string(outcome.value)
            if not ok:
                return False
            for guard_id in guard_ids:
                match = self._guards_by_id[guard_id].match
                assert match is not None and match.value_re is not None
                if match.value_re.search(text):
                    return False
        return True

    def _unresolved_guards(self, resource: Resource) -> list[tuple[str, Attribute, list[str]]]:
        """Return each non-literal attribute a guard rule would have judged, with those rules."""
        # Keyed by attribute identity: two guards on the same attribute make one finding.
        found: dict[int, tuple[str, Attribute, list[str]]] = {}
        for guard in self.guards:
            match = guard.match
            assert match is not None  # guard_rules keeps declarative rules only
            if not matches_resource(match, resource):
                continue
            candidates: list[tuple[str, Attribute]] = []
            if match.scope in ("attribute", "any_attribute"):
                candidates.extend(resource.attributes.items())
            if match.scope in ("block_attribute", "any_attribute"):
                for block in all_nested_blocks(resource):
                    if match.block_types and block.type not in match.block_types:
                        continue
                    candidates.extend(block.attributes.items())
            for name, attribute in candidates:
                if name not in match.attr_names or attribute.is_literal:
                    continue
                entry = found.setdefault(id(attribute), (name, attribute, []))
                entry[2].append(guard.id)
        return sorted(found.values(), key=lambda entry: entry[1].range.start.byte)


#: Operators that derive a new value from the references, such as `param.value == "yes"`. A
#: derived value is a decision someone encoded, so it stays reported.
_DERIVING_OPERATORS = ("==", "!=", "?", "<", ">", "&&", "||", "!")


def _is_computed_by_the_provider(source: bytes, attribute: Attribute) -> bool:
    """Check whether an unevaluated value is only a reference to what another resource,
    data source or module computes, such as `data.aws_caller_identity.current.account_id`.

    Such a value is an identifier the provider fills in at apply time, never the literal a
    guard rule looks for, so reporting it as unverified was noise. A value that references a
    variable, a local, `each` or `count`, or that derives a result with an operator, stays
    reported. So does a value with no reference at all.
    """
    if not attribute.reference_roots:
        return False
    if any(root in SETTABLE_REFERENCE_ROOTS for root in attribute.reference_roots):
        return False
    # The whole expression, not the shortened one shown in messages: an operator may sit past
    # the cut.
    span = attribute.range.slice(source).decode("utf-8", errors="replace")
    _, _, expression = span.partition("=")
    without_arrows = expression.replace("=>", "")
    return not any(operator in without_arrows for operator in _DERIVING_OPERATORS)


def _is_arn_template_list(source: bytes, attribute: Attribute) -> bool:
    """Return True when an `identifiers` expression only constructs ARN strings (`"arn:..."`),
    which can never evaluate to the wildcard `"*"`.
    """
    span = attribute.range.slice(source).decode("utf-8", errors="replace")
    _, sep, expression = span.partition("=")
    if not sep:
        return False
    expr = " ".join(expression.split())
    # Must explicitly construct ARN string literals (e.g. `["arn:${...}:root"]` or
    # `[for x in ... : "arn:aws:iam::${x}:root"]`), and must not concat an arbitrary
    # raw principal list alongside it.
    if '"arn:' not in expr:
        return False
    return expr.startswith('["arn:') or expr.startswith("[for ")


#: One AWS service principal written as a string template, such as
#: `"logs.${local.region}.amazonaws.com"`: whatever the interpolation evaluates to, the result
#: still ends in `.amazonaws.com`, so it can never be the wildcard `"*"`.
_SERVICE_PRINCIPAL_TEMPLATE = r'"[a-z0-9.-]*(?:\$\{[^}"]+\}[a-z0-9.-]*)*\.amazonaws\.com(?:\.cn)?"'
_SERVICE_PRINCIPAL_TEMPLATE_LIST_RE = re.compile(
    r"\[\s*"
    + _SERVICE_PRINCIPAL_TEMPLATE
    + r"(?:\s*,\s*"
    + _SERVICE_PRINCIPAL_TEMPLATE
    + r")*\s*,?\s*\]"
)


def _is_service_principal_template_list(source: bytes, attribute: Attribute) -> bool:
    """Return True when an `identifiers` expression is a list of AWS service principals built
    from string templates, such as `["logs.${local.region}.amazonaws.com"]`."""
    span = attribute.range.slice(source).decode("utf-8", errors="replace")
    _, separator, expression = span.partition("=")
    if not separator:
        return False
    return _SERVICE_PRINCIPAL_TEMPLATE_LIST_RE.fullmatch(" ".join(expression.split())) is not None
