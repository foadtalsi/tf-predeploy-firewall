"""Detect overly broad permissions in IAM policy documents."""

from __future__ import annotations

import json
import re
from typing import Any

from .. import cloudname, hcl
from ..hcl import Value
from ..hcl.ast import FunctionCallExpr
from ..parser import Attribute, NestedBlock, Resource
from ..report.finding import Category, Finding, Severity
from ..schema import KnowledgeBase
from .base import FileInput
from .localtext import module_sources, with_locals_written_out, without_comments, written_locals
from .policyfile import read_policy_file

#: The attributes whose value is an IAM policy document.
#:
#: Matched by exact name rather than by suffix. "policy" as a substring appears
#: on plenty of attributes that hold a policy *name* or ARN — policy_arn,
#: iam_policy_name, ssl_policy — and reading one of those as a document would
#: produce a finding about text that is not a policy at all.
_POLICY_ATTR_NAMES = frozenset(
    {
        "policy",
        "assume_role_policy",
        "policy_document",
        "access_policy",
        "repository_policy",
        "bucket_policy",
    }
)

#: Resources whose policy limits what other policies grant and grants nothing itself: a VPC
#: endpoint policy, whose default allows everyone everything, a service control policy, a VPC
#: Lattice auth policy, which only decides who may call one service, and the data protection
#: policy of a topic, whose Principal says whose messages are inspected.
_LIMITING_POLICY_TYPES = frozenset(
    {
        "aws_vpc_endpoint",
        "aws_vpc_endpoint_policy",
        "aws_organizations_policy",
        "aws_vpclattice_auth_policy",
        "aws_sns_topic_data_protection_policy",
    }
)

#: Action = "*" / "Action": "*" / Action = ["*"], in HCL object syntax or JSON.
_WILDCARD_ACTION_RE = re.compile(r'"?\bAction"?\s*[:=]\s*(?:\[\s*)?"\*"', re.IGNORECASE)

#: NotAction and NotPrincipal keys. In an Allow statement, NotAction grants every action except
#: those listed and NotPrincipal grants every principal except those listed: wildcards written
#: the other way round.
_NOT_ACTION_RE = re.compile(r'"?\bNotAction"?\s*[:=]', re.IGNORECASE)
_NOT_PRINCIPAL_RE = re.compile(r'"?\bNotPrincipal"?\s*[:=]', re.IGNORECASE)
_DENY_RE = re.compile(r'"?\bEffect"?\s*[:=]\s*"Deny"', re.IGNORECASE)

#: Resource = "*", used only to decide whether a wildcard action is an
#: account-wide grant or merely a broad one.
_WILDCARD_RESOURCE_RE = re.compile(r'"?\bResource"?\s*[:=]\s*(?:\[\s*)?"\*"', re.IGNORECASE)

#: Principal = "*" and Principal = { AWS = "*" }, the two spellings of
#: "anyone". The optional middle group absorbs the AWS/Service wrapper without
#: allowing a nested brace, so it cannot run past the end of the principal
#: block and match an unrelated star further down.
_WILDCARD_PRINCIPAL_RE = re.compile(
    r'"?\bPrincipal"?\s*[:=]\s*(?:\{[^{}]*?"?AWS"?\s*[:=]\s*)?(?:\[\s*)?"\*"', re.IGNORECASE
)

#: Any Principal key at all: the policy is attached to a resource, not to an identity.
_PRINCIPAL_RE = re.compile(r'"?\bPrincipal"?\s*[:=]', re.IGNORECASE)

#: Any Condition key at all. Its presence suppresses the principal check.
_CONDITION_RE = re.compile(r'"?\bCondition"?\s*[:=]', re.IGNORECASE)


#: Condition operators that, in a Deny, refuse every caller the condition does not name. The
#: IfExists forms are left out on purpose: a request without the key passes them, and a request
#: from outside a VPC endpoint carries no aws:SourceVpce.
_CALLER_LIMIT_OPERATORS = frozenset(
    {
        "stringnotequals",
        "stringnotequalsignorecase",
        "stringnotlike",
        "arnnotequals",
        "arnnotlike",
        "notipaddress",
    }
)

#: Condition keys that say who or where the caller is.
_CALLER_KEYS = frozenset(
    {
        "aws:sourcevpce",
        "aws:sourcevpc",
        "aws:sourceip",
        "aws:vpcsourceip",
        "aws:principalorgid",
        "aws:principalorgpaths",
        "aws:principalaccount",
        "aws:principalarn",
        "aws:sourceaccount",
        "aws:sourcearn",
        "aws:sourceorgid",
        "aws:sourceorgpaths",
    }
)

_GUARD_CONDITION_TEXT_RE = re.compile(
    r'"?\b(?:ForAnyValue:|ForAllValues:)?(StringNotEquals|StringNotEqualsIgnoreCase|StringNotLike'
    r'|ArnNotEquals|ArnNotLike|NotIpAddress)"?\s*[:=]\s*\{[^{}]*?"?aws:(SourceVpce|SourceVpc'
    r"|SourceIp|VpcSourceIp|PrincipalOrgID|PrincipalOrgPaths|PrincipalAccount|PrincipalArn"
    r'|SourceAccount|SourceArn|SourceOrgID|SourceOrgPaths)"?\s*[:=]',
    re.IGNORECASE,
)
_ACTION_TEXT_RE = re.compile(r'"?\bAction"?\s*[:=]\s*(\[[^\]]*\]|"[^"]*")', re.IGNORECASE)
_RESOURCE_TEXT_RE = re.compile(r'"?\bResource"?\s*[:=]\s*(\[[^\]]*\]|"[^"]*")', re.IGNORECASE)
_EFFECT_TEXT_RE = re.compile(r'"?\bEffect"?\s*[:=]', re.IGNORECASE)
_QUOTED_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')


def _strip_operator_prefix(operator: str) -> str:
    return operator.split(":", 1)[-1].lower()


def limits_callers(condition: Any) -> bool:
    """Whether a Deny's Condition refuses every caller except the VPC endpoints, networks,
    accounts or organizations it names."""
    if not isinstance(condition, dict):
        return False
    for operator, keys in condition.items():
        if _strip_operator_prefix(str(operator)) not in _CALLER_LIMIT_OPERATORS:
            continue
        if isinstance(keys, dict) and any(str(key).lower() in _CALLER_KEYS for key in keys):
            return True
    return False


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(element) for element in value]
    return [str(value)]


def _covers(patterns: list[str], values: list[str]) -> bool:
    """Whether every value is matched by one of the IAM patterns (`*` and `?` wildcards)."""
    if not values or not patterns:
        return False
    compiled = [_iam_pattern(pattern) for pattern in patterns]
    return all(any(pattern.fullmatch(value) for pattern in compiled) for value in values)


def _iam_pattern(pattern: str) -> re.Pattern[str]:
    """An IAM wildcard as a regular expression: `*` and `?` are wildcards and nothing else is,
    so `rest_api[0]` in an interpolation matches itself."""
    parts = (
        ".*" if part == "*" else "." if part == "?" else re.escape(part)
        for part in re.split(r"([*?])", pattern)
    )
    return re.compile("".join(parts), re.IGNORECASE | re.DOTALL)


def denied_to_other_callers(statement: dict[str, Any], statements: list[dict[str, Any]]) -> bool:
    """Whether another statement of the same policy denies the same actions on the same
    resources to every caller outside a VPC endpoint, a network, an account or an organization.

    API Gateway's private APIs are written that way: a Deny to `*` unless aws:SourceVpce
    matches, then an Allow to `*`. The Allow alone reads as public; the two together admit only
    the endpoint."""
    actions = _as_list(statement.get("Action"))
    resources = _as_list(statement.get("Resource"))
    for other in statements:
        if other is statement or str(other.get("Effect", "")) != "Deny":
            continue
        if "NotAction" in other or "NotResource" in other:
            continue
        if not _is_wildcard_principal(other.get("Principal")):
            continue
        if not limits_callers(other.get("Condition")):
            continue
        if not _covers(_as_list(other.get("Action")), actions):
            continue
        if not _covers(_as_list(other.get("Resource")), resources):
            continue
        return True
    return False


def _quoted_values(text: str) -> list[str]:
    return [match.group(1) for match in _QUOTED_RE.finditer(text)]


def _text_values(pattern: re.Pattern[str], statement: str) -> list[str]:
    match = pattern.search(statement)
    return _quoted_values(match.group(1)) if match is not None else []


def _statement_texts(body: str) -> list[str]:
    """The text of each statement in a policy that cannot be evaluated: the objects holding an
    Effect key."""
    texts: list[str] = []
    for match in _EFFECT_TEXT_RE.finditer(body):
        text = _enclosing_object(body, match.start())
        if text not in texts:
            texts.append(text)
    return texts


def text_denied_to_other_callers(statement: str, body: str) -> bool:
    """denied_to_other_callers for a policy read as text: the statements are found by their
    braces and their actions and resources compared as written, interpolations included."""
    actions = _text_values(_ACTION_TEXT_RE, statement)
    resources = _text_values(_RESOURCE_TEXT_RE, statement)
    for other in _statement_texts(body):
        if other == statement or not _DENY_RE.search(other):
            continue
        if _NOT_ACTION_RE.search(other) or re.search(r'"?\bNotResource"?\s*[:=]', other):
            continue
        if not _WILDCARD_PRINCIPAL_RE.search(other):
            continue
        if not _GUARD_CONDITION_TEXT_RE.search(other):
            continue
        if not _covers(_text_values(_ACTION_TEXT_RE, other), actions):
            continue
        if not _covers(_text_values(_RESOURCE_TEXT_RE, other), resources):
            continue
        return True
    return False


def _block_values(block: NestedBlock, name: str, source: bytes | None) -> list[str]:
    """A policy-document argument's values: its literal elements, or its source text when it
    is an expression, so two statements naming the same resource reference still compare."""
    attribute = block.attributes.get(name)
    if attribute is None:
        return []
    if attribute.is_literal:
        return list(attribute.elements) or [attribute.raw_value]
    if source is None:
        return []
    text = attribute.range.slice(source).decode("utf-8", errors="replace")
    return [text.partition("=")[2].strip()]


def document_statement_denied_to_other_callers(
    statement: NestedBlock, resource: Resource, source: bytes | None
) -> bool:
    """denied_to_other_callers for the `statement` blocks of an aws_iam_policy_document."""
    actions = _block_values(statement, "actions", source)
    resources = _block_values(statement, "resources", source)
    for other in resource.blocks:
        if other is statement or other.type != "statement":
            continue
        effect = other.attributes.get("effect")
        if effect is None or not effect.is_literal or effect.raw_value != "Deny":
            continue
        if "not_actions" in other.attributes or "not_resources" in other.attributes:
            continue
        if not any(
            block.type == "principals"
            and "*" in _block_values(block, "identifiers", source)
            and _block_values(block, "type", source) in (["AWS"], ["*"])
            for block in other.blocks
        ):
            continue
        if not any(
            block.type == "condition"
            and _strip_operator_prefix("".join(_block_values(block, "test", source)))
            in _CALLER_LIMIT_OPERATORS
            and "".join(_block_values(block, "variable", source)).lower() in _CALLER_KEYS
            for block in other.blocks
        ):
            continue
        if not _covers(_block_values(other, "actions", source), actions):
            continue
        if not _covers(_block_values(other, "resources", source), resources):
            continue
        return True
    return False


def document_grants_nothing(file_input: FileInput, document: Resource) -> bool:
    """Whether an aws_iam_policy_document is used, and only by resources whose policy limits what
    other policies grant."""
    name = re.escape(document.name)
    reference = re.compile(rf"\bdata\.aws_iam_policy_document\.{name}(?![\w-])".encode())
    sources = module_sources(file_input)
    uses = sum(len(reference.findall(source)) for source in sources.values())
    limiting_uses = sum(
        len(reference.findall(attribute.range.slice(sources[resource.file])))
        for resource in file_input.module_resources
        if resource.type in _LIMITING_POLICY_TYPES and resource.file in sources
        for attribute in resource.attributes.values()
    )
    return 0 < uses == limiting_uses


class IAMWildcardRule:
    """Flag IAM policies granting all actions or access to all principals."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        if not file_input.head_source:
            # Without the raw source there is nothing to read: this rule's
            # whole input is the text the parser could not evaluate. Unit tests
            # that build a FileInput by hand simply get no findings, which is
            # the same contract the fix-emitting rules already have.
            return []

        from .declarative import nested_blocks_with_enclosing

        findings: list[Finding] = []
        locals_by_name = written_locals(module_sources(file_input))
        for resource in file_input.head_resources:
            if resource.type in _LIMITING_POLICY_TYPES:
                continue
            # Sorted, not raw dict order: findings are compared against a golden
            # file, and source order would make that file rewrite itself when
            # someone reorders two attributes.
            policy_attrs: list[Attribute] = [
                resource.attributes[name]
                for name in sorted(resource.attributes)
                if name in _POLICY_ATTR_NAMES
            ]
            # Also inspect policies inside nested blocks (e.g. aws_iam_role's
            # `inline_policy { policy = jsonencode(...) }`).
            for block, _ in nested_blocks_with_enclosing(resource):
                for name in sorted(block.attributes):
                    if name in _POLICY_ATTR_NAMES:
                        policy_attrs.append(block.attributes[name])
            for attribute in policy_attrs:
                body = attribute.range.slice(file_input.head_source).decode(
                    "utf-8", errors="replace"
                )
                if not body:
                    continue
                findings.extend(
                    _check_policy_with_locals(
                        file_input.path, resource, attribute, body, locals_by_name
                    )
                )
                policy_file = read_policy_file(file_input, attribute)
                if policy_file is not None:
                    findings.extend(
                        _check_policy_file(file_input.path, resource, attribute, *policy_file)
                    )
        return findings


def _check_policy_file(
    path: str, resource: Resource, attribute: Attribute, written_path: str, text: str
) -> list[Finding]:
    """Judge a policy kept in its own file. The findings point at the argument that loads it."""
    findings = _check_policy_text(path, resource, attribute, text)
    for finding in findings:
        finding.line = attribute.range.start.line
        finding.message += f" (in {written_path})"
    return findings


def _check_policy_with_locals(
    path: str,
    resource: Resource,
    attribute: Attribute,
    body: str,
    locals_by_name: dict[str, str],
) -> list[Finding]:
    """Judge a policy with its locals written out: `jsonencode(local.document)` grants what the
    document says. What is only visible through a local is reported on the argument that uses it.
    """
    as_written = _check_policy_body(path, resource, attribute, body)
    written_out = with_locals_written_out(body, locals_by_name)
    if written_out == body:
        return as_written
    line_by_message = {finding.message: finding.line for finding in as_written}
    findings = _check_policy_body(path, resource, attribute, written_out)
    for finding in findings:
        if finding.message in line_by_message:
            finding.line = line_by_message[finding.message]
        else:
            finding.line = attribute.range.start.line
            finding.message += " (through a local)"
    return findings


def _check_policy_body(
    path: str, resource: Resource, attribute: Attribute, body: str
) -> list[Finding]:
    """Judge a policy statement by statement when its value can be evaluated, and fall back to
    reading its text when it cannot."""
    statements = policy_statements(body)
    if statements is None:
        return _check_policy_text(path, resource, attribute, body)

    # The wildcard spellings found in the text, in order. The n-th statement carrying a
    # wildcard is the n-th match, which is how a finding points at its own statement.
    action_offsets = [match.start() for match in _WILDCARD_ACTION_RE.finditer(body)]
    principal_offsets = [match.start() for match in _WILDCARD_PRINCIPAL_RE.finditer(body)]

    action_finding: Finding | None = None
    principal_finding: Finding | None = None
    statements_with_wildcard_action = 0
    statements_with_wildcard_principal = 0
    for statement in statements:
        # A Deny grants nothing: denying every action or every principal is a guardrail.
        allows = str(statement.get("Effect", "Allow")) != "Deny"

        if allows and "NotAction" in statement and action_finding is None:
            action_finding = _wildcard_action_finding(
                path,
                resource,
                attribute,
                body,
                _first_offset(_NOT_ACTION_RE, body),
                account_wide=_names_wildcard(statement.get("Resource"))
                or "NotResource" in statement,
                not_action=True,
            )

        if _names_wildcard(statement.get("Action")):
            if allows and action_finding is None:
                action_finding = _wildcard_action_finding(
                    path,
                    resource,
                    attribute,
                    body,
                    _nth(action_offsets, statements_with_wildcard_action),
                    account_wide=_names_wildcard(statement.get("Resource"))
                    or "NotResource" in statement,
                    names_principal="Principal" in statement,
                )
            statements_with_wildcard_action += 1

        if (
            allows
            and "NotPrincipal" in statement
            and "Condition" not in statement
            and principal_finding is None
        ):
            principal_finding = _wildcard_principal_finding(
                path, resource, attribute, body, _first_offset(_NOT_PRINCIPAL_RE, body)
            )

        if _is_wildcard_principal(statement.get("Principal")):
            # A condition narrows who the wildcard is, for its own statement only, and so
            # does a Deny elsewhere in the policy that refuses everyone outside a VPC endpoint,
            # a network or an organization.
            if (
                allows
                and "Condition" not in statement
                and principal_finding is None
                and not denied_to_other_callers(statement, statements)
            ):
                principal_finding = _wildcard_principal_finding(
                    path,
                    resource,
                    attribute,
                    body,
                    _nth(principal_offsets, statements_with_wildcard_principal),
                )
            statements_with_wildcard_principal += 1

    return [finding for finding in (action_finding, principal_finding) if finding is not None]


def _check_policy_text(
    path: str, resource: Resource, attribute: Attribute, body: str
) -> list[Finding]:
    """Read a policy that cannot be evaluated, such as one built from variables, as text.

    Comments are stripped before scanning so `# Action = "*"` never causes a false positive.
    Each wildcard is judged within the statement holding it, found by its braces: a Deny or a
    Condition there clears it, and one in another statement does not."""
    body = without_comments(body)
    findings: list[Finding] = []

    for pattern, not_action in ((_WILDCARD_ACTION_RE, False), (_NOT_ACTION_RE, True)):
        for match in pattern.finditer(body):
            statement = _enclosing_object(body, match.start())
            if _DENY_RE.search(statement):
                continue
            findings.append(
                _wildcard_action_finding(
                    path,
                    resource,
                    attribute,
                    body,
                    match.start(),
                    account_wide=_WILDCARD_RESOURCE_RE.search(statement) is not None
                    or re.search(r'"?\bNotResource"?\s*[:=]', statement) is not None,
                    not_action=not_action,
                    names_principal=_PRINCIPAL_RE.search(statement) is not None,
                )
            )
            break
        if findings:
            break

    for pattern in (_WILDCARD_PRINCIPAL_RE, _NOT_PRINCIPAL_RE):
        principal_found = False
        for match in pattern.finditer(body):
            statement = _enclosing_object(body, match.start())
            if _DENY_RE.search(statement) or _CONDITION_RE.search(statement):
                continue
            if text_denied_to_other_callers(statement, body):
                continue
            findings.append(
                _wildcard_principal_finding(path, resource, attribute, body, match.start())
            )
            principal_found = True
            break
        if principal_found:
            break

    return findings


def _enclosing_object(body: str, offset: int) -> str:
    """The text of the innermost `{ ... }` holding offset: the policy statement a key belongs
    to. Braces inside quoted strings are skipped. The whole body when none encloses it."""
    start = -1
    depth = 0
    in_string = False
    index = offset - 1
    while index >= 0:
        character = body[index]
        if character == '"' and (index == 0 or body[index - 1] != "\\"):
            in_string = not in_string
        elif not in_string:
            if character == "}":
                depth += 1
            elif character == "{":
                if depth == 0:
                    start = index
                    break
                depth -= 1
        index -= 1
    if start < 0:
        return body
    depth = 0
    in_string = False
    for end in range(start, len(body)):
        character = body[end]
        if character == '"' and body[end - 1] != "\\":
            in_string = not in_string
        elif not in_string:
            if character == "{":
                depth += 1
            elif character == "}":
                depth -= 1
                if depth == 0:
                    return body[start : end + 1]
    return body[start:]


def _first_offset(pattern: re.Pattern[str], body: str) -> int:
    match = pattern.search(body)
    return match.start() if match is not None else -1


def policy_statements(body: str) -> list[dict[str, Any]] | None:
    """Return the statements of a policy attribute (`policy = ...`) when its value can be
    evaluated: a JSON string, or `jsonencode()` of literals. None when it depends on anything the
    scanner cannot resolve, or is not a policy document."""
    file, diagnostics = hcl.parse_config(body.encode(), "policy.tf")
    if diagnostics.has_errors() or len(file.body.attributes) != 1:
        return None
    expression = next(iter(file.body.attributes.values())).expr

    document: Any
    if isinstance(expression, FunctionCallExpr):
        if expression.name != "jsonencode" or len(expression.args) != 1:
            return None
        value, value_diagnostics = expression.args[0].value(None)
        if value_diagnostics.has_errors() or not value.is_wholly_known():
            return None
        document = _as_python(value)
    else:
        value, value_diagnostics = expression.value(None)
        if (
            value_diagnostics.has_errors()
            or not value.is_wholly_known()
            or value.is_null()
            or value.type != hcl.STRING
        ):
            return None
        try:
            document = json.loads(value.as_string())
        except ValueError:
            return None

    if not isinstance(document, dict):
        return None
    statements = document.get("Statement")
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list) or not all(isinstance(s, dict) for s in statements):
        return None
    return statements


def _as_python(value: Value) -> Any:
    """Convert an evaluated HCL value to the JSON-shaped Python data jsonencode would produce."""
    if value.is_null():
        return None
    value_type = value.type
    if value_type == hcl.STRING:
        return value.as_string()
    if value_type == hcl.BOOL:
        return value.true()
    if value_type == hcl.NUMBER:
        return value.as_number_string()
    if value_type.is_object_type() or value_type.is_map_type():
        return {key: _as_python(element) for key, element in value.as_value_map().items()}
    return [_as_python(element) for element in value.as_value_slice()]


def _names_wildcard(value: Any) -> bool:
    """Whether an Action or Resource value is, or contains, "*"."""
    if isinstance(value, list):
        return "*" in value
    return bool(value == "*")


def _is_wildcard_principal(principal: Any) -> bool:
    """Principal = "*" or Principal = { AWS = "*" }, the two spellings of anyone."""
    if isinstance(principal, dict):
        return _names_wildcard(principal.get("AWS"))
    return _names_wildcard(principal)


def _nth(offsets: list[int], index: int) -> int:
    """The offset of the index-th wildcard in the text, or the first one if the text and the
    evaluated statements disagree, or -1 (the attribute's own line) if there is none."""
    if index < len(offsets):
        return offsets[index]
    return offsets[0] if offsets else -1


def _wildcard_action_finding(
    path: str,
    resource: Resource,
    attribute: Attribute,
    body: str,
    offset: int,
    *,
    account_wide: bool,
    not_action: bool = False,
    names_principal: bool = False,
) -> Finding:
    if not_action:
        detail = (
            f"the IAM policy on {resource.address()} allows NotAction — every action except "
            "the few it lists, including the IAM calls that would let a holder grant itself "
            "anything else" + (", on every resource" if account_wide else "")
        )
    elif names_principal:
        # A policy that names who it applies to is attached to a resource, and covers that one.
        detail = (
            f'the policy on {resource.address()} grants Action "*" — every action on the '
            "resource it is attached to, including deleting it and changing this policy"
        )
    elif account_wide:
        detail = (
            f'the IAM policy on {resource.address()} grants Action "*" on Resource "*" — '
            "this is unrestricted administrator access to the account, which is almost "
            "never what a service needs"
        )
    else:
        detail = (
            f'the IAM policy on {resource.address()} grants Action "*" — every action in '
            "every AWS service, including the IAM calls that would let a holder grant "
            "itself anything else"
        )
    return Finding(
        file=path,
        line=_line_of_offset(body, offset, attribute.range.start.line),
        category=Category.PERMISSIVE_IAM,
        rule_name="iam_wildcard",
        severity=Severity.HIGH,
        resource=resource.address(),
        cloud_name=cloudname.of(resource),
        message=detail,
        suggestion=(
            "# Name the actions this actually needs, and the resources it needs "
            "them on:\n"
            'Action   = ["s3:GetObject", "s3:PutObject"]\n'
            'Resource = ["${aws_s3_bucket.data.arn}/*"]'
        ),
    )


def _wildcard_principal_finding(
    path: str, resource: Resource, attribute: Attribute, body: str, offset: int
) -> Finding:
    return Finding(
        file=path,
        line=_line_of_offset(body, offset, attribute.range.start.line),
        category=Category.PERMISSIVE_IAM,
        rule_name="iam_wildcard",
        severity=Severity.HIGH,
        resource=resource.address(),
        cloud_name=cloudname.of(resource),
        message=(
            f'the policy on {resource.address()} names Principal "*" with no '
            "Condition — this grants the listed actions to every AWS account "
            "on earth, not to every principal in yours"
        ),
        suggestion=(
            '# Name the accounts or roles, or keep "*" and narrow it:\n'
            "Condition = {\n"
            '  StringEquals = { "aws:PrincipalOrgID" = "o-example" }\n'
            "}"
        ),
    )


def _line_of_offset(body: str, offset: int, start_line: int) -> int:
    """Convert an attribute-relative text offset to a source line so nested wildcard findings point
    to their actual location.
    """
    if offset < 0 or offset > len(body):
        return start_line
    return start_line + body[:offset].count("\n")
