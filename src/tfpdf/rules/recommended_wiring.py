"""Recommended settings that take more than one resource to judge.

A metric that no alarm watches, an address attached to nothing, a policy put on a person: each
resource is fine when read alone. Like every rule of `recommended_settings`, these are `low`,
never block, and share the category `recommended_setting`.
"""

from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass

from ..parser import Kind, NestedBlock, Resource
from ..report.finding import Category, Finding, Severity
from ..schema import KnowledgeBase
from .aws_graph import ModuleGraph
from .base import FileInput
from .cross_resource import _without_comments
from .iam import policy_statements
from .iam_reach import condition_keys, names_everyone
from .missing_protection import finding, json_statements, managed, value, values


@dataclass(frozen=True, slots=True)
class _Advice:
    resource: Resource
    line: int
    message: str
    suggestion: str = ""


_Advices = Iterator[_Advice]


def _first_line(resource: Resource) -> int:
    return resource.def_range.start.line


def _module_text(file_input: FileInput) -> str:
    """Every file of the directory, comments removed."""
    sources = file_input.module_sources or {file_input.path: file_input.head_source}
    return "\n".join(
        _without_comments(source.decode("utf-8", errors="replace")) for source in sources.values()
    )


def _module_resources(file_input: FileInput, *types: str) -> list[Resource]:
    return [
        resource
        for resource in file_input.module_resources or file_input.head_resources
        if resource.kind is Kind.RESOURCE and resource.type in types
    ]


def _blocks(resource: Resource, name: str) -> list[NestedBlock]:
    return [block for block in resource.blocks if block.type == name]


# --- metrics and alarms ------------------------------------------------------


def _metric_without_alarm(file_input: FileInput) -> _Advices:
    """A metric counted from the logs that no alarm watches, and an alarm on a metric that no
    filter counts."""
    filters = _module_resources(file_input, "aws_cloudwatch_log_metric_filter")
    alarms = _module_resources(file_input, "aws_cloudwatch_metric_alarm")
    if not filters:
        return
    graph = ModuleGraph(file_input)
    alarm_texts = [graph.resource_text(alarm) for alarm in alarms]
    for metric_filter in managed(file_input, "aws_cloudwatch_log_metric_filter"):
        transformations = _blocks(metric_filter, "metric_transformation")
        metric_names = [value(block, "name") for block in transformations]
        if None in metric_names or not metric_names:
            continue
        address = re.compile(rf"{re.escape(metric_filter.address())}(?![\w-])")
        if any(
            address.search(text) or any(f'"{name}"' in text for name in metric_names)
            for text in alarm_texts
        ):
            continue
        yield _Advice(
            metric_filter,
            _first_line(metric_filter),
            f"{metric_filter.address()} counts events and no aws_cloudwatch_metric_alarm of this "
            "module watches the metric, so nobody is told when they happen",
            'resource "aws_cloudwatch_metric_alarm" "this" {\n'
            f"  metric_name   = {metric_filter.address()}.metric_transformation[0].name\n"
            "  alarm_actions = [aws_sns_topic.operations.arn]\n}",
        )
    counted = {
        (value(block, "namespace"), value(block, "name"))
        for metric_filter in filters
        for block in _blocks(metric_filter, "metric_transformation")
    }
    namespaces = {namespace for namespace, _ in counted if namespace}
    if any(None in pair for pair in counted):
        return
    for alarm in managed(file_input, "aws_cloudwatch_metric_alarm"):
        namespace, name = value(alarm, "namespace"), value(alarm, "metric_name")
        if namespace not in namespaces or name is None or (namespace, name) in counted:
            continue
        yield _Advice(
            alarm,
            alarm.attributes["metric_name"].range.start.line,
            f'{alarm.address()} watches the metric "{name}", which no metric filter of this '
            f'module writes in the namespace "{namespace}", so it can stay silent forever',
            "metric_name = aws_cloudwatch_log_metric_filter.this.metric_transformation[0].name",
        )


def _logging_metric_without_alert(file_input: FileInput) -> _Advices:
    metrics = list(managed(file_input, "google_logging_metric"))
    if not metrics:
        return
    graph = ModuleGraph(file_input)
    policies = "\n".join(
        graph.resource_text(policy)
        for policy in _module_resources(file_input, "google_monitoring_alert_policy")
    )
    for metric in metrics:
        name = value(metric, "name")
        if name is None or f"user/{name}" in policies or f"{metric.address()}." in policies:
            continue
        yield _Advice(
            metric,
            _first_line(metric),
            f"{metric.address()} counts events and no google_monitoring_alert_policy of this "
            "module watches the metric, so nobody is told when they happen",
            'filter = "metric.type=\\"logging.googleapis.com/user/'
            f'${{{metric.address()}.name}}\\""',
        )


# --- resources attached to nothing -------------------------------------------


def _address_not_attached(file_input: FileInput) -> _Advices:
    """An Elastic IP that no resource of the module, and no output, refers to."""
    text = ""
    for address in managed(file_input, "aws_eip"):
        if {"instance", "network_interface"} & address.attributes.keys():
            continue
        text = text or _module_text(file_input)
        if re.search(rf"(?<![\w.]){re.escape(address.address())}(?![\w-])", text):
            continue
        yield _Advice(
            address,
            _first_line(address),
            f"{address.address()} is attached to nothing — AWS bills an address that is not in "
            "use, and nobody can tell what it is for",
            "instance = aws_instance.this.id",
        )


def _security_group_not_used(file_input: FileInput) -> _Advices:
    groups = list(managed(file_input, "aws_security_group"))
    if not groups:
        return
    graph = ModuleGraph(file_input)
    text = _module_text(file_input)
    for group in groups:
        # EC2-Classic arguments, and lookups in other modules, find a group by its name.
        name = value(group, "name")
        used = rf"(?<![\w.]){re.escape(group.address())}(?![\w-])"
        if name:
            used += f'|"{re.escape(name)}"'
        if len(re.findall(used, text)) > len(re.findall(used, graph.resource_text(group))):
            continue
        yield _Advice(
            group,
            _first_line(group),
            f"{group.address()} protects nothing: no resource and no output of this module refers "
            "to it, so its rules may be the ones somebody believes are in place",
            f"vpc_security_group_ids = [{group.address()}.id]",
        )


# --- identities --------------------------------------------------------------


def _policy_attached_to_user(file_input: FileInput) -> _Advices:
    for resource in managed(
        file_input,
        "aws_iam_user_policy",
        "aws_iam_user_policy_attachment",
        "aws_iam_policy_attachment",
    ):
        users = resource.attributes.get("users")
        if resource.type == "aws_iam_policy_attachment" and (
            users is None or (users.is_literal and not values(users))
        ):
            continue
        yield _Advice(
            resource,
            _first_line(resource),
            f"{resource.address()} gives rights to one user — they stay when the person changes "
            "team; the CIS benchmark asks for a group or a role",
            'resource "aws_iam_group_policy_attachment" "this" {\n'
            "  group      = aws_iam_group.team.name\n  policy_arn = aws_iam_policy.this.arn\n}",
        )


_WRITTEN_KEY_RE = re.compile(
    r"\bAWS_(?:ACCESS_KEY_ID|SECRET_ACCESS_KEY)\b\"?'?\s*[=:]\s*[\"']?(?!\$|%|<|\{)[^\s\"';]",
    re.IGNORECASE,
)


def _machine_with_access_key(file_input: FileInput) -> _Advices:
    """A machine whose start-up script or provisioner is given an access key."""
    graph = ModuleGraph(file_input)
    for resource in file_input.head_resources:
        source = value(resource, "source") if resource.kind is Kind.MODULE else None
        if resource.type not in (
            "aws_instance",
            "aws_launch_template",
            "aws_launch_configuration",
            "aws_spot_instance_request",
        ) and "/ec2-instance/aws" not in (source or ""):
            continue
        text = graph.with_locals_written_out(graph.resource_text(resource))
        for name in ("user_data", "user_data_base64"):
            written = value(resource, name) or ""
            text += f"\n{written}\n{_decoded(written)}"
        if _WRITTEN_KEY_RE.search(text) is None:
            continue
        yield _Advice(
            resource,
            _first_line(resource),
            f"{resource.address()} is given an AWS access key — it never expires, and everyone "
            "who can read the instance's user data or its disk can copy it; an instance profile "
            "gives the same rights with credentials that rotate",
            "iam_instance_profile = aws_iam_instance_profile.this.name",
        )


def _decoded(text: str) -> str:
    try:
        return base64.b64decode(text, validate=True).decode("utf-8", errors="replace")
    except (binascii.Error, ValueError):
        return ""


# --- resource policies -------------------------------------------------------

_POLICY_ARGUMENTS = ("policy", "access_policy", "repository_policy")


def _anonymous_access_under_condition(file_input: FileInput) -> _Advices:
    """A resource policy that admits callers without an identity, as long as a condition holds."""
    for resource in file_input.head_resources:
        for name in _POLICY_ARGUMENTS:
            policy = resource.attributes.get(name)
            if policy is None:
                continue
            text = policy.range.slice(file_input.head_source).decode("utf-8", errors="replace")
            for statement in policy_statements(text) or json_statements(policy.raw_value):
                keys = condition_keys(statement.get("Condition"))
                if (
                    statement.get("Effect") != "Allow"
                    or not names_everyone(statement.get("Principal"))
                    or not keys
                    or any(key.startswith("aws:principal") for key in keys)
                ):
                    continue
                yield _Advice(
                    resource,
                    policy.range.start.line,
                    f"{resource.address()} admits every principal when {', '.join(sorted(keys))} "
                    "matches — nothing says who called; name the accounts or the roles that need "
                    "access",
                    'Principal = { AWS = "arn:aws:iam::<account>:role/<role>" }',
                )
                break


# --- Azure diagnostics -------------------------------------------------------

_LOGGED_AZURE_TYPES = (
    "azurerm_kubernetes_cluster",
    "azurerm_databricks_workspace",
    "azurerm_key_vault",
    "azurerm_mssql_database",
    "azurerm_application_gateway",
    "azurerm_firewall",
    "azurerm_api_management",
    "azurerm_eventhub_namespace",
    "azurerm_servicebus_namespace",
    "azurerm_cosmosdb_account",
    "azurerm_logic_app_workflow",
    "azurerm_search_service",
)


def _diagnostics_not_sent(file_input: FileInput) -> _Advices:
    resources = list(managed(file_input, *_LOGGED_AZURE_TYPES))
    if not resources:
        return
    graph = ModuleGraph(file_input)
    settings = "\n".join(
        graph.with_locals_written_out(graph.resource_text(setting))
        for setting in _module_resources(file_input, "azurerm_monitor_diagnostic_setting")
    )
    if "each." in settings:
        return  # The targets come from a collection this rule does not follow.
    for resource in resources:
        if re.search(rf"(?<![\w.]){re.escape(resource.address())}(?![\w-])", settings):
            continue
        yield _Advice(
            resource,
            _first_line(resource),
            f"{resource.address()} sends its logs nowhere: no azurerm_monitor_diagnostic_setting "
            "of this module targets it",
            'resource "azurerm_monitor_diagnostic_setting" "this" {\n'
            f"  target_resource_id = {resource.address()}.id\n"
            '  enabled_log {\n    category_group = "allLogs"\n  }\n}',
        )


def _cluster_audit_log_not_sent(file_input: FileInput) -> _Advices:
    """An AKS cluster whose diagnostic settings leave the audit log out."""
    clusters = {cluster.address() for cluster in managed(file_input, "azurerm_kubernetes_cluster")}
    graph = ModuleGraph(file_input)
    for setting in managed(file_input, "azurerm_monitor_diagnostic_setting"):
        text = graph.resource_text(setting)
        if not any(re.search(rf"{re.escape(name)}(?![\w-])", text) for name in clusters):
            continue
        logs = _blocks(setting, "enabled_log") + [
            block for block in _blocks(setting, "log") if value(block, "enabled") != "false"
        ]
        if "dynamic" in {block.type for block in setting.blocks} or any(
            (value(block, "category") or "kube-audit").startswith("kube-audit")
            or "category_group" in block.attributes
            for block in logs
        ):
            continue
        yield _Advice(
            setting,
            _first_line(setting),
            f"{setting.address()} does not send the kube-audit log, the only record of who called "
            "the Kubernetes API",
            'enabled_log {\n  category = "kube-audit"\n}',
        )


# --- the default VPC ---------------------------------------------------------


def _default_vpc_used(file_input: FileInput) -> _Advices:
    for resource in managed(file_input, "aws_default_vpc"):
        yield _Advice(
            resource,
            _first_line(resource),
            f"{resource.address()} keeps the default VPC, where every machine gets a public "
            "address unless told otherwise; build on a VPC of your own",
            'resource "aws_vpc" "main" {\n  cidr_block = "10.0.0.0/16"\n}',
        )


#: What each rule reports.
RECOMMENDED_WIRING: dict[str, Callable[[FileInput], _Advices]] = {
    "log_metric_without_alarm": _metric_without_alarm,
    "logging_metric_without_alert": _logging_metric_without_alert,
    "elastic_ip_not_attached": _address_not_attached,
    "security_group_not_used": _security_group_not_used,
    "policy_attached_to_user": _policy_attached_to_user,
    "machine_given_access_key": _machine_with_access_key,
    "anonymous_access_under_condition": _anonymous_access_under_condition,
    "diagnostics_not_sent": _diagnostics_not_sent,
    "cluster_audit_log_not_sent": _cluster_audit_log_not_sent,
    "default_vpc_used": _default_vpc_used,
}


class RecommendedWiringRule:
    """Report what one function of the table finds."""

    def __init__(self, rule_name: str) -> None:
        self.rule_name = rule_name
        self.advices = RECOMMENDED_WIRING[rule_name]

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        return [
            finding(
                file_input,
                advice.resource,
                advice.line,
                self.rule_name,
                Category.RECOMMENDED_SETTING,
                Severity.LOW,
                advice.message,
                advice.suggestion,
            )
            for advice in self.advices(file_input)
        ]


__all__ = ["RECOMMENDED_WIRING", "RecommendedWiringRule"]
