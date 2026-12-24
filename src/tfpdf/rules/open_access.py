"""Access handed to more people than its author can name.

Each rule here reads a grant that works, applies without an error and answers strangers: a role any
GitHub repository can assume, a function any AWS account can invoke, a database firewall that lets
every address in. All of them start `experimental`, so they report and never block.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterator
from dataclasses import dataclass

from ..parser import Attribute, NestedBlock, Resource
from ..report.finding import Category, Finding, Severity
from ..schema import KnowledgeBase
from .aws_graph import ModuleGraph
from .base import FileInput
from .localtext import attribute_with_locals_written_out
from .missing_protection import (
    as_list,
    finding,
    json_statements,
    managed,
    registry_modules,
    value,
    values,
)
from .policyfile import read_policy_file

# --- GitHub Actions trust -------------------------------------------------

_GITHUB_ISSUER = "token.actions.githubusercontent.com:"
#: A subject whose owner is not spelled out: "*", "repo:*", "repo:*/infra:*", "repo:acme*/infra:*".
#: The last one admits any owner whose name starts with acme, and names are free to register.
_ANY_OWNER_RE = re.compile(r"^(?:\*|repo\*|repo:[^/]*\*)")


@dataclass(slots=True, frozen=True)
class _Condition:
    """One entry of a statement's condition. A name or value not known before plan is None."""

    operator: str
    key: str | None
    values: list[str]


class IamOidcAnyRepositoryRule:
    """A role that workflows of any GitHub repository can assume."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for resource in file_input.head_resources:
            if resource.type not in ("aws_iam_role", "aws_iam_policy_document"):
                continue
            for line, conditions in _trust_conditions(file_input, resource):
                reason = _open_to_any_repository(conditions)
                if not reason:
                    continue
                findings.append(
                    finding(
                        file_input,
                        resource,
                        line,
                        "iam_oidc_any_repository",
                        Category.PERMISSIVE_IAM,
                        Severity.HIGH,
                        f"{resource.address()} trusts GitHub Actions and {reason} — a workflow in "
                        "any GitHub repository, including a stranger's, can assume the role; name "
                        "the owner and repository",
                        'StringLike = { "token.actions.githubusercontent.com:sub" = '
                        '"repo:<owner>/<repository>:*" }',
                    )
                )
                break
        return findings


def _open_to_any_repository(conditions: list[_Condition] | None) -> str:
    """Why these conditions admit every repository, or "" when they do not or cannot be read."""
    names_the_audience = False
    open_subject = ""
    for condition in conditions or []:
        if condition.key is None:
            return ""
        key = condition.key.lower()
        if not key.startswith(_GITHUB_ISSUER):
            continue
        claim = key.removeprefix(_GITHUB_ISSUER)
        if claim == "aud":
            names_the_audience = True
            continue
        operator = condition.operator.removeprefix("ForAnyValue:").removesuffix("IfExists")
        admitted = [subject for subject in condition.values if _ANY_OWNER_RE.match(subject)]
        # Every condition has to hold, so one that names a repository closes the statement.
        if claim != "sub" or operator != "StringLike" or not admitted:
            return ""
        open_subject = admitted[0]
    if open_subject:
        return f'accepts the subject "{open_subject}"'
    return "checks only the audience, not the subject" if names_the_audience else ""


def _trust_conditions(
    file_input: FileInput, resource: Resource
) -> Iterator[tuple[int, list[_Condition] | None]]:
    """The line and conditions of each Allow statement; None for conditions that are not known."""
    if resource.type == "aws_iam_policy_document":
        for block in resource.blocks:
            if block.type != "statement" or value(block, "effect") == "Deny":
                continue
            if any(child.type == "dynamic" for child in block.blocks):
                continue
            yield (
                block.range.start.line,
                [
                    _Condition(
                        operator=value(child, "test") or "",
                        key=value(child, "variable"),
                        values=values(child.attributes.get("values")),
                    )
                    for child in block.blocks
                    if child.type == "condition"
                ],
            )
        return
    trust = resource.attributes.get("assume_role_policy")
    if trust is None:
        return
    written_out = attribute_with_locals_written_out(file_input, trust)
    for attribute in (trust, written_out):
        for document in attribute.objects if attribute is not None else []:
            statements = document.attributes.get("Statement")
            for statement in statements.objects if statements is not None else []:
                if value(statement, "Effect") != "Allow":
                    continue
                line = statement.range.start.line if attribute is trust else trust.range.start.line
                yield line, _object_conditions(statement)
    policy_file = read_policy_file(file_input, trust)
    written = policy_file[1] if policy_file is not None else trust.raw_value
    if trust.objects:
        return
    for json_statement in json_statements(written):
        if json_statement.get("Effect") == "Allow":
            yield trust.range.start.line, _json_conditions(json_statement.get("Condition"))


def _object_conditions(statement: NestedBlock) -> list[_Condition] | None:
    """The conditions of a statement written as an object, or None when a name is not known."""
    written = statement.attributes.get("Condition")
    if written is None:
        return []
    if not written.objects:
        return None
    conditions: list[_Condition] = []
    for operator, keys in written.objects[0].attributes.items():
        if not keys.objects:
            return None
        for key, attribute in keys.objects[0].attributes.items():
            conditions.append(_Condition(operator, key, values(attribute)))
    return conditions


def _json_conditions(written: object) -> list[_Condition] | None:
    if written is None:
        return []
    if not isinstance(written, dict):
        return None
    conditions: list[_Condition] = []
    for operator, keys in written.items():
        if not isinstance(keys, dict):
            return None
        for key, expected in keys.items():
            conditions.append(_Condition(str(operator), str(key), as_list(expected)))
    return conditions


# --- Lambda ---------------------------------------------------------------

#: Arguments that narrow who a permission given to "*" really admits.
_CALLER_ARGUMENTS = ("source_arn", "source_account", "principal_org_id", "event_source_token")


class LambdaPermissionForAnyoneRule:
    """A Lambda permission that lets every AWS account invoke the function."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for resource in managed(file_input, "aws_lambda_permission"):
            if value(resource, "principal") != "*":
                continue
            if any(name in resource.attributes for name in _CALLER_ARGUMENTS):
                continue
            if (
                value(resource, "function_url_auth_type") == "NONE"
                or value(resource, "invoked_via_function_url") == "true"
            ):
                # A public function URL needs this permission. lambda_url_unauthenticated judges
                # the URL itself.
                continue
            findings.append(
                finding(
                    file_input,
                    resource,
                    resource.attributes["principal"].range.start.line,
                    "lambda_permission_for_anyone",
                    Category.PUBLIC_EXPOSURE,
                    Severity.HIGH,
                    f'principal = "*" on {resource.address()} lets every AWS account invoke the '
                    "function — name the service or account, or add source_arn, source_account or "
                    "principal_org_id",
                )
            )
        return findings


# --- registry modules ------------------------------------------------------

#: The arguments that hold the policy of the resource a public AWS module creates.
_MODULE_POLICIES = {
    "ecr": ("repository_policy_statements",),
    "kms": ("key_statements",),
    "secrets-manager": ("policy_statements",),
    "sns": ("topic_policy_statements",),
    "sqs": ("queue_policy_statements", "dlq_queue_policy_statements"),
}


class ModulePolicyOpenToEveryoneRule:
    """A policy statement given to a public AWS module that admits every AWS account."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for name, arguments in _MODULE_POLICIES.items():
            for module in registry_modules(file_input, name):
                for argument in arguments:
                    for statement in _statements(module.attributes.get(argument)):
                        if not _admits_everyone(statement):
                            continue
                        findings.append(
                            finding(
                                file_input,
                                module,
                                statement.attributes["principals"].range.start.line,
                                "module_policy_open_to_everyone",
                                Category.PUBLIC_EXPOSURE,
                                Severity.HIGH,
                                f"{argument} of {module.address()} names every AWS account with "
                                "no condition — name the accounts or roles that need access, or "
                                "add a condition on aws:PrincipalOrgID",
                            )
                        )
        return findings


def _statements(attribute: Attribute | None) -> Iterator[NestedBlock]:
    """The statements of a policy written as a list, or as a map in the newer modules."""
    for written in attribute.objects if attribute is not None else []:
        if "principals" in written.attributes:
            yield written
        else:
            for named in written.attributes.values():
                yield from _statements(named)


def _admits_everyone(statement: NestedBlock) -> bool:
    if value(statement, "effect") == "Deny":
        return False
    if {"condition", "conditions"} & statement.attributes.keys():
        return False
    return any(
        value(principal, "type") in ("AWS", "*")
        and "*" in values(principal.attributes.get("identifiers"))
        for principal in statement.attributes["principals"].objects
    )


_ADMINISTRATION_PORTS = {22: "SSH", 3389: "RDP"}


class ModuleNetworkAclOpenRule:
    """A network ACL rule given to the public VPC module that lets the internet administer
    machines. The rules the module writes by default admit every port, and are not reported."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for module in registry_modules(file_input, "vpc"):
            for argument, attribute in module.attributes.items():
                if argument != "default_network_acl_ingress" and not argument.endswith(
                    "_inbound_acl_rules"
                ):
                    continue
                for rule in attribute.objects:
                    ports = _administration_ports_opened(rule)
                    if not ports:
                        continue
                    findings.append(
                        finding(
                            file_input,
                            module,
                            rule.range.start.line or attribute.range.start.line,
                            "module_network_acl_open",
                            Category.PUBLIC_EXPOSURE,
                            Severity.MEDIUM,
                            f"{argument} of {module.address()} lets every address reach "
                            f"{' and '.join(ports)} — a security group is then the only barrier; "
                            "name the ranges that administer the machines",
                        )
                    )
        return findings


def _administration_ports_opened(rule: NestedBlock) -> list[str]:
    written = {name.strip('"'): attribute.raw_value for name, attribute in rule.attributes.items()}
    if (
        "allow" not in (written.get("action"), written.get("rule_action"))
        or (written.get("cidr_block") != "0.0.0.0/0" and written.get("ipv6_cidr_block") != "::/0")
        or written.get("protocol") not in ("tcp", "6")
    ):
        return []
    first, last = written.get("from_port", ""), written.get("to_port", "")
    if not first.isdigit() or not last.isdigit():
        return []
    return [
        f"{name} (port {port})"
        for port, name in _ADMINISTRATION_PORTS.items()
        if int(first) <= port <= int(last)
    ]


# --- containers -----------------------------------------------------------

_PRIVILEGED_RE = re.compile(r'"?\bprivileged"?\s*[:=]\s*true\b')
_CONTAINER_ARGUMENTS = {
    "aws_ecs_task_definition": "container_definitions",
    "aws_batch_job_definition": "container_properties",
}


class EcsPrivilegedContainerRule:
    """An ECS or Batch container that runs with root's rights on its host."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        graph: ModuleGraph | None = None
        for resource in managed(file_input, *_CONTAINER_ARGUMENTS):
            attribute = resource.attributes.get(_CONTAINER_ARGUMENTS[resource.type])
            if attribute is None:
                continue
            graph = graph or ModuleGraph(file_input)
            definitions_file = read_policy_file(file_input, attribute)
            text = (
                definitions_file[1]
                if definitions_file is not None
                else graph.with_locals_written_out(graph.attribute_text(resource, attribute))
            )
            if not _PRIVILEGED_RE.search(text):
                continue
            findings.append(
                finding(
                    file_input,
                    resource,
                    attribute.range.start.line,
                    "ecs_privileged_container",
                    Category.PERMISSIVE_IAM,
                    Severity.HIGH,
                    f"{resource.address()} runs a privileged container — whoever takes over the "
                    "container has root on the host and reaches every other container there; add "
                    "only the Linux capabilities it needs",
                )
            )
        return findings


# --- Azure ----------------------------------------------------------------

_AZURE_FIREWALL_RULE_TYPES = (
    "azurerm_mssql_firewall_rule",
    "azurerm_sql_firewall_rule",
    "azurerm_postgresql_firewall_rule",
    "azurerm_postgresql_flexible_server_firewall_rule",
    "azurerm_mysql_firewall_rule",
    "azurerm_mysql_flexible_server_firewall_rule",
    "azurerm_mariadb_firewall_rule",
    "azurerm_synapse_firewall_rule",
    "azurerm_redis_firewall_rule",
)
#: Half of all IPv4 addresses. No organization owns a range this wide, and 0.0.0.1 to
#: 255.255.255.254 is as open as the full range.
_HALF_OF_THE_INTERNET = 2**31
#: A /8 network. Ranges this wide belong to whole providers, not to the people who need access.
_WIDE_RANGE = 2**24


class AzureDatabaseOpenToInternetRule:
    """An Azure database firewall rule that admits the internet, or a large part of it."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for resource in managed(file_input, *_AZURE_FIREWALL_RULE_TYPES):
            first = value(resource, "start_ip_address") or value(resource, "start_ip")
            last = value(resource, "end_ip_address") or value(resource, "end_ip")
            if first is None or last is None:
                continue
            try:
                first_address = ipaddress.IPv4Address(first)
                admitted = int(ipaddress.IPv4Address(last)) - int(first_address) + 1
            except ValueError:
                continue
            if admitted < _WIDE_RANGE or (first_address.is_private and int(first_address) >= 2**24):
                continue
            whole_internet = admitted >= _HALF_OF_THE_INTERNET
            extent = "the whole internet" if whole_internet else f"{admitted:,} addresses"
            written = resource.attributes.get("start_ip_address") or resource.attributes["start_ip"]
            findings.append(
                finding(
                    file_input,
                    resource,
                    written.range.start.line,
                    "azure_database_open_to_internet",
                    Category.PUBLIC_EXPOSURE,
                    Severity.HIGH if whole_internet else Severity.MEDIUM,
                    f"{resource.address()} admits {first} to {last}, {extent} — the "
                    "database password becomes the only barrier; name the ranges that need access",
                )
            )
        return findings


class K8sDefaultAccountIsAdminRule:
    """The account pods run as when they name none, made an administrator of the cluster."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for binding in managed(
            file_input, "kubernetes_cluster_role_binding", "kubernetes_cluster_role_binding_v1"
        ):
            is_admin = any(
                block.type == "role_ref" and value(block, "name") == "cluster-admin"
                for block in binding.blocks
            )
            for subject in binding.blocks:
                if (
                    is_admin
                    and subject.type == "subject"
                    and value(subject, "kind") == "ServiceAccount"
                    and value(subject, "name") == "default"
                ):
                    findings.append(
                        finding(
                            file_input,
                            binding,
                            subject.attributes["name"].range.start.line,
                            "k8s_default_account_is_admin",
                            Category.PERMISSIVE_IAM,
                            Severity.HIGH,
                            f"{binding.address()} makes the default account cluster-admin — every "
                            "pod of the namespace that names no account can then read every "
                            "secret and change every workload of the cluster",
                            'name = "operator" # an account that only the pod in question uses',
                        )
                    )
        return findings


#: Built-in roles that can grant any role, so their holder has every right in the scope.
_AZURE_OWNER_ROLES = frozenset(
    {"Owner", "User Access Administrator", "Role Based Access Control Administrator"}
)
#: The same roles by the identifier Azure gives them in every tenant.
_AZURE_OWNER_ROLE_IDS = {
    "8e3af657-a8ff-443c-a75c-2fe8c4bcb635": "Owner",
    "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9": "User Access Administrator",
    "f58310d9-a9f6-439a-9e8d-f62e7b41a168": "Role Based Access Control Administrator",
}
_AZURE_WIDE_SCOPE_RE = re.compile(
    r"^(?:data\.)?azurerm_(?:subscription|management_group)\.[\w-]+(?:\[[^\]]*\])?\.id$"
    r"|^/subscriptions/(?:\$\{[^}]*\}|[^/])+/?$"
    r"|^/providers/Microsoft\.Management/managementGroups/(?:\$\{[^}]*\}|[^/])+/?$"
)


class AzureOwnerRoleGrantedRule:
    """An Azure role that controls access, granted on a whole subscription or management group."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        graph: ModuleGraph | None = None
        for resource in managed(file_input, "azurerm_role_assignment"):
            role_argument = "role_definition_name"
            role = value(resource, role_argument)
            if role is None:
                role_argument = "role_definition_id"
                role_id = (value(resource, role_argument) or "").rpartition("/")[2].lower()
                role = _AZURE_OWNER_ROLE_IDS.get(role_id)
            scope = resource.attributes.get("scope")
            # A condition limits which roles the holder may hand out.
            if (
                role not in _AZURE_OWNER_ROLES
                or scope is None
                or "condition" in resource.attributes
            ):
                continue
            graph = graph or ModuleGraph(file_input)
            if not _AZURE_WIDE_SCOPE_RE.match(_scope_text(graph, resource, scope)):
                continue
            findings.append(
                finding(
                    file_input,
                    resource,
                    resource.attributes[role_argument].range.start.line,
                    "azure_owner_role_granted",
                    Category.PERMISSIVE_IAM,
                    Severity.HIGH,
                    f'{resource.address()} grants "{role}" on a whole subscription or management '
                    "group — its holder can give anyone, itself included, every right there; grant "
                    "the role the work needs, on the resource group it works in",
                )
            )
        return findings


def _scope_text(graph: ModuleGraph, resource: Resource, scope: Attribute) -> str:
    """The scope as written: a resource ID, or the reference that gives one."""
    if scope.is_literal:
        return scope.raw_value
    text = graph.with_locals_written_out(graph.value_text(resource, scope)).strip()
    if text.startswith('"') and text.endswith('"'):
        text = text[1:-1]
    whole_reference = re.fullmatch(r"\$\{([^{}]*)\}", text)
    return whole_reference.group(1).strip() if whole_reference is not None else text


__all__ = [
    "AzureDatabaseOpenToInternetRule",
    "AzureOwnerRoleGrantedRule",
    "EcsPrivilegedContainerRule",
    "IamOidcAnyRepositoryRule",
    "LambdaPermissionForAnyoneRule",
]
