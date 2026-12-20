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


#: Long expressions are shortened in the message; the line number points at the full text.
_MAX_EXPRESSION_LENGTH = 60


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
