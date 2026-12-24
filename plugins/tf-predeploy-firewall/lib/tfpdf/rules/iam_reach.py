"""What an IAM policy lets its holder reach, when each action it names looks harmless.

Launching a machine is ordinary, and so is passing a role to it. Together, on every role, they
hand over the most powerful role of the account. Reading one secret is ordinary; reading all of
them is not. Both rules start `experimental`, so they report and never block.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from fnmatch import fnmatchcase

from ..parser import Attribute, Kind, NestedBlock, Resource
from ..report.finding import Category, Finding, Severity
from ..schema import KnowledgeBase
from .aws_graph import ModuleGraph
from .base import FileInput
from .iam import policy_statements
from .missing_protection import (
    allowed_statements,
    finding,
    json_statements,
    managed,
    template_statements,
    value,
    values,
)

#: Actions that take over another identity by themselves, and how.
_TAKES_OVER = {
    "iam:CreateAccessKey": "create an access key for any user and act as that user",
    "iam:CreateLoginProfile": "set a console password for any user and sign in as that user",
    "iam:UpdateLoginProfile": "change any user's console password and sign in as that user",
    "lambda:UpdateFunctionCode": "replace the code of any function and run it with its role",
    "glue:UpdateDevEndpoint": "add its own SSH key to a Glue endpoint and use the endpoint's role",
}
#: Actions that start code under a role chosen with iam:PassRole.
_STARTS_CODE = (
    "ec2:RunInstances",
    "lambda:CreateFunction",
    "ecs:RunTask",
    "glue:CreateDevEndpoint",
    "glue:CreateJob",
    "cloudformation:CreateStack",
    "datapipeline:CreatePipeline",
    "codebuild:CreateProject",
    "sagemaker:CreateNotebookInstance",
)
#: Actions that return stored data or credentials.
_READS_DATA = (
    "secretsmanager:GetSecretValue",
    "ssm:GetParameter",
    "ssm:GetParameters",
    "ssm:GetParametersByPath",
    "s3:GetObject",
)
#: A resource naming every user, role or endpoint of the account.
_EVERY_IDENTITY_RE = re.compile(r"^\*$|:(?:user|role|devEndpoint)/\*$|:function:\*$")


def _is_identity_policy(resource: Resource) -> bool:
    """Whether the resource writes an IAM policy, itself or through a registry module."""
    source = value(resource, "source") if resource.kind is Kind.MODULE else None
    return resource.type.startswith("aws_iam_") or "/iam/aws" in (source or "")


def _granted(patterns: list[str], actions: tuple[str, ...]) -> list[str]:
    """The listed actions these patterns allow. A pattern covering a whole service, or every
    action, is reported by iam_service_wildcard and iam_wildcard."""
    narrow = [pattern.lower() for pattern in patterns if not re.fullmatch(r"\*|\w+:\*", pattern)]
    return [
        action
        for action in actions
        if any(fnmatchcase(action.lower(), pattern) for pattern in narrow)
    ]


class IamPrivilegeEscalationPathRule:
    """A policy whose holder can act as a more powerful user or role."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for resource in file_input.head_resources:
            if not _is_identity_policy(resource):
                continue
            passes_any_role = 0
            starts_code: list[str] = []
            reason = ""
            reported_line = 0
            for line, actions, resources in allowed_statements(file_input, resource):
                starts_code += _granted(actions, _STARTS_CODE)
                if not any(_EVERY_IDENTITY_RE.search(name) for name in resources):
                    continue
                if _granted(actions, ("iam:PassRole",)):
                    passes_any_role = line
                for action in _granted(actions, tuple(_TAKES_OVER)):
                    if not reason:
                        reason = f"{action} on every resource: its holder can {_TAKES_OVER[action]}"
                        reported_line = line
            if not reason and passes_any_role and starts_code:
                reason = (
                    f"iam:PassRole on every role together with {starts_code[0]}: its holder can "
                    "start code under the most powerful role of the account"
                )
                reported_line = passes_any_role
            severity = Severity.HIGH
            if not reason and passes_any_role:
                reason = (
                    "iam:PassRole on every role: any service its holder may start can run under "
                    "the most powerful role of the account"
                )
                reported_line = passes_any_role
                severity = Severity.MEDIUM
            if not reason:
                continue
            findings.append(
                finding(
                    file_input,
                    resource,
                    reported_line,
                    "iam_privilege_escalation_path",
                    Category.PERMISSIVE_IAM,
                    severity,
                    f"{resource.address()} allows {reason} — name the users or roles this needs",
                )
            )
        return findings


class IamReadsAllDataRule:
    """A policy that reads every secret, parameter or object of the account."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for resource in file_input.head_resources:
            if not _is_identity_policy(resource):
                continue
            for line, actions, resources in allowed_statements(file_input, resource):
                read = _granted(actions, _READS_DATA)
                if not read or "*" not in resources:
                    continue
                findings.append(
                    finding(
                        file_input,
                        resource,
                        line,
                        "iam_reads_all_data",
                        Category.PERMISSIVE_IAM,
                        Severity.MEDIUM,
                        f'{resource.address()} allows {", ".join(read)} on Resource "*" — its '
                        "holder reads everything the account stores there, other applications' "
                        "credentials included; name the ARNs this needs",
                    )
                )
                break
        return findings


# --- conditions that keep nobody out --------------------------------------

#: Condition keys about the request, which every caller can satisfy.
_KEYS_ANYONE_SATISFIES = frozenset(
    {
        "aws:securetransport",
        "aws:currenttime",
        "aws:epochtime",
        "aws:requestedregion",
        "s3:tlsversion",
        "s3:prefix",
        "s3:delimiter",
        "s3:max-keys",
        "s3:x-amz-acl",
        "s3:x-amz-server-side-encryption",
    }
)
_POLICY_ARGUMENTS = ("policy", "repository_policy", "access_policy")


def names_everyone(principal: object) -> bool:
    if isinstance(principal, dict):
        principal = principal.get("AWS")
    return principal == "*" or (isinstance(principal, list) and "*" in principal)


def condition_keys(condition: object) -> set[str]:
    if not isinstance(condition, dict):
        return set()
    return {
        str(key).lower() for keys in condition.values() if isinstance(keys, dict) for key in keys
    }


class PublicPolicyConditionRule:
    """A policy open to everyone whose only condition is one that everyone satisfies."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for resource in file_input.head_resources:
            if not resource.type.startswith("aws_"):
                continue
            for line, keys in _public_statements(file_input, resource):
                if not keys or not keys <= _KEYS_ANYONE_SATISFIES:
                    continue
                findings.append(
                    finding(
                        file_input,
                        resource,
                        line,
                        "public_policy_condition_admits_everyone",
                        Category.PUBLIC_EXPOSURE,
                        Severity.HIGH,
                        f"{resource.address()} allows every principal, and its condition only "
                        f"checks {', '.join(sorted(keys))}, which any caller satisfies — name the "
                        "accounts that need access, or add a condition on aws:PrincipalOrgID",
                    )
                )
                break
        return findings


def _public_statements(file_input: FileInput, resource: Resource) -> list[tuple[int, set[str]]]:
    """The line and condition keys of each statement that allows every principal."""
    if resource.type == "aws_iam_policy_document":
        return [
            (
                block.range.start.line,
                {
                    (value(child, "variable") or "unknown").lower()
                    for child in block.blocks
                    if child.type == "condition"
                },
            )
            for block in resource.blocks
            if block.type == "statement"
            and value(block, "effect") != "Deny"
            and _document_names_everyone(block)
        ]
    found: list[tuple[int, set[str]]] = []
    for name in _POLICY_ARGUMENTS:
        attribute = resource.attributes.get(name)
        if attribute is None:
            continue
        for statement in policy_statements_of(file_input, attribute):
            if statement.get("Effect") == "Allow" and names_everyone(statement.get("Principal")):
                found.append(
                    (attribute.range.start.line, condition_keys(statement.get("Condition")))
                )
    return found


def _document_names_everyone(statement: NestedBlock) -> bool:
    return any(
        child.type == "principals"
        and value(child, "type") in ("AWS", "*")
        and "*" in values(child.attributes.get("identifiers"))
        for child in statement.blocks
    )


def policy_statements_of(file_input: FileInput, attribute: Attribute) -> list[dict[str, object]]:
    """The statements of a policy argument: a JSON text, with or without `${...}`, or an object
    given to jsonencode()."""
    text = attribute.range.slice(file_input.head_source).decode("utf-8", errors="replace")
    return (
        policy_statements(text)
        or json_statements(attribute.raw_value)
        or template_statements(text)
        or [
            _statement_object(statement)
            for document in attribute.objects
            if "Statement" in document.attributes
            for statement in document.attributes["Statement"].objects
        ]
    )


def _statement_object(statement: NestedBlock) -> dict[str, object]:
    """The parts of a statement that say who it admits, as the JSON policy would hold them."""
    parts: dict[str, object] = {"Effect": value(statement, "Effect")}
    principal = statement.attributes.get("Principal")
    if principal is not None:
        parts["Principal"] = principal.raw_value
        for kinds in principal.objects:
            parts["Principal"] = {kind: values(names) for kind, names in kinds.attributes.items()}
    condition = statement.attributes.get("Condition")
    if condition is not None:
        parts["Condition"] = {
            operator: dict.fromkeys(
                name.strip('"') for keys in tests.objects for name in keys.attributes
            )
            for operators in condition.objects
            for operator, tests in operators.attributes.items()
        }
    return parts


# --- rights spread over several policies ------------------------------------

#: Where an attachment, or an inline policy, names the identity that receives the policy.
_IDENTITY_ARGUMENTS = {
    "aws_iam_group": ("group", "groups"),
    "aws_iam_role": ("role", "roles"),
    "aws_iam_user": ("user", "users"),
}


class IamIdentityCanEscalateRule:
    """A user, group or role that receives iam:PassRole from one policy and the right to start
    code from another. Each policy looks harmless, and iam_privilege_escalation_path reads them
    one at a time."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        identities = list(managed(file_input, *_IDENTITY_ARGUMENTS))
        if not identities:
            return findings
        policies = {
            resource.address(): list(allowed_statements(file_input, resource))
            for resource in file_input.head_resources
            if resource.type.startswith("aws_iam_")
        }
        graph = ModuleGraph(file_input)
        for identity in identities:
            passes_any_role: set[str] = set()
            starts_code: dict[str, str] = {}
            for address in _policies_received(graph, file_input, identity):
                for _, actions, resources in policies.get(address, []):
                    if _granted(actions, ("iam:PassRole",)) and any(
                        _EVERY_IDENTITY_RE.search(name) for name in resources
                    ):
                        passes_any_role.add(address)
                    for action in _granted(actions, _STARTS_CODE):
                        starts_code[address] = action
            if not passes_any_role or not starts_code or passes_any_role & starts_code.keys():
                continue
            starting_policy, action = next(iter(starts_code.items()))
            findings.append(
                finding(
                    file_input,
                    identity,
                    identity.def_range.start.line,
                    "iam_identity_can_escalate",
                    Category.PERMISSIVE_IAM,
                    Severity.HIGH,
                    f"{identity.address()} receives iam:PassRole on every role from "
                    f"{min(passes_any_role)} and {action} from {starting_policy}: together they "
                    "start code under the most powerful role of the account — name the roles it "
                    "may pass",
                )
            )
        return findings


def _policies_received(
    graph: ModuleGraph, file_input: FileInput, identity: Resource
) -> Iterator[str]:
    """The addresses of the policies written for an identity or attached to it."""
    for resource in managed(
        file_input,
        f"{identity.type}_policy",
        f"{identity.type}_policy_attachment",
        "aws_iam_policy_attachment",
    ):
        receivers = {
            (reference.type, reference.name)
            for argument in _IDENTITY_ARGUMENTS[identity.type]
            for reference in graph.attribute_references(resource, argument)
        }
        if (identity.type, identity.name) not in receivers:
            continue
        yield from _policy_and_document(graph, resource)
        for reference in graph.attribute_references(resource, "policy_arn"):
            policy = graph.find(Kind.RESOURCE, reference.type, reference.name)
            if policy is not None:
                yield from _policy_and_document(graph, policy)


def _policy_and_document(graph: ModuleGraph, policy: Resource) -> Iterator[str]:
    """The address of a policy, and of the documents it takes its text from."""
    yield policy.address()
    written = policy.attributes.get("policy")
    if written is not None:
        yield from re.findall(
            r"\bdata\.aws_iam_policy_document\.[\w-]+", graph.attribute_text(policy, written)
        )


__all__ = [
    "IamIdentityCanEscalateRule",
    "IamPrivilegeEscalationPathRule",
    "IamReadsAllDataRule",
    "PublicPolicyConditionRule",
]
