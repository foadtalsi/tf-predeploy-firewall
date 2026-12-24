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
from fnmatch import fnmatchcase

from ..parser import Kind, NestedBlock, Resource
from ..report.finding import Category, Finding, Severity
from ..schema import KnowledgeBase
from .aws_graph import ModuleGraph
from .base import FileInput
from .cross_resource import _without_comments
from .iam_reach import condition_keys, names_everyone, policy_statements_of
from .missing_protection import finding, managed, value, values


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


def _blocks(resource: Resource | NestedBlock, name: str) -> list[NestedBlock]:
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
    # An alert can also read the log itself, without going through the metric.
    log_alerts = [
        _quoted_texts(graph, policy, matched_log)
        for policy in _module_resources(file_input, "google_monitoring_alert_policy")
        for condition in _blocks(policy, "conditions")
        for matched_log in condition.blocks
        if matched_log.type == "condition_matched_log"
    ]
    for metric in metrics:
        name = value(metric, "name")
        if name is None or f"user/{name}" in policies or f"{metric.address()}." in policies:
            continue
        events = _quoted_texts(graph, metric, metric)
        if events and any(events <= alert for alert in log_alerts):
            continue
        yield _Advice(
            metric,
            _first_line(metric),
            f"{metric.address()} counts events and no google_monitoring_alert_policy of this "
            "module watches the metric, so nobody is told when they happen",
            'filter = "metric.type=\\"logging.googleapis.com/user/'
            f'${{{metric.address()}.name}}\\""',
        )

    names = {
        value(metric, "name") for metric in _module_resources(file_input, "google_logging_metric")
    }
    if None in names:
        return
    for policy in managed(file_input, "google_monitoring_alert_policy"):
        watched = set(
            re.findall(r"logging\.googleapis\.com/user/([\w./-]+)", graph.resource_text(policy))
        )
        if watched and watched.isdisjoint(names):
            yield _Advice(
                policy,
                _first_line(policy),
                f'{policy.address()} watches the metric "{min(watched)}", which no '
                "google_logging_metric of this module writes, so it can stay silent forever",
            )


def _quoted_texts(
    graph: ModuleGraph, resource: Resource, holder: Resource | NestedBlock
) -> set[str]:
    """The values a log filter compares with, such as the names of the methods."""
    written = holder.attributes.get("filter")
    if written is None:
        return set()
    text = written.raw_value if written.is_literal else graph.attribute_text(resource, written)
    return set(re.findall(r'"([^"]+)"', text))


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


def _method_without_authorization(file_input: FileInput) -> _Advices:
    """An API method anyone can read. api_gateway_no_auth judges the methods that write."""
    for method in managed(file_input, "aws_api_gateway_method"):
        if value(method, "authorization") == "NONE" and value(method, "http_method") in (
            "GET",
            "HEAD",
        ):
            yield _Advice(
                method,
                method.attributes["authorization"].range.start.line,
                f"{method.address()} answers anyone, without a sign-in or a signature",
                'authorization = "AWS_IAM"',
            )


def _anonymous_access_under_condition(file_input: FileInput) -> _Advices:
    """A resource policy that admits callers without an identity, as long as a condition holds."""
    for permission in managed(file_input, "aws_lambda_permission"):
        # Without source_arn, lambda_permission_for_anyone reports it.
        if value(permission, "principal") == "*" and "source_arn" in permission.attributes:
            yield _Advice(
                permission,
                permission.attributes["principal"].range.start.line,
                f'principal = "*" on {permission.address()} admits every service and account when '
                "source_arn matches, so that condition is the only barrier; name the service",
                'principal = "events.amazonaws.com"',
            )
    for resource in file_input.head_resources:
        for name in _POLICY_ARGUMENTS:
            policy = resource.attributes.get(name)
            if policy is None:
                continue
            for statement in policy_statements_of(file_input, policy):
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
                    "matches, so that condition is the only barrier; name the service, the "
                    "accounts or the roles that need access",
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


def _person_signs_in_with_password(file_input: FileInput) -> _Advices:
    for resource in managed(file_input, "aws_iam_user_login_profile"):
        yield _Advice(
            resource,
            _first_line(resource),
            f"{resource.address()} gives one person a password for the AWS console, which stays "
            "valid after they leave the company; IAM Identity Center signs them in with the "
            "company account",
        )


# --- Google services ---------------------------------------------------------


def _cloud_asset_inventory_off(file_input: FileInput) -> _Advices:
    """A module that chooses the services of a project, and leaves out the one that records what
    the project contains. Services chosen elsewhere are not judged."""
    enabled = list(managed(file_input, "google_project_service"))
    if not enabled:
        return
    graph = ModuleGraph(file_input)
    text = "\n".join(
        graph.with_locals_written_out(graph.resource_text(service))
        for service in _module_resources(file_input, "google_project_service")
    )
    if "cloudasset.googleapis.com" in text or re.search(
        r"\b(?:service|for_each|count)\s*=[^\n]*\b(?:var|data|module|local)\.", text
    ):
        return
    yield _Advice(
        enabled[0],
        _first_line(enabled[0]),
        "this module enables services of the project and leaves out cloudasset.googleapis.com, "
        "which keeps the history of every resource and of every permission",
        'resource "google_project_service" "asset_inventory" {\n'
        '  service = "cloudasset.googleapis.com"\n}',
    )


def _google_account_key_created(file_input: FileInput) -> _Advices:
    for key in managed(file_input, "google_service_account_key"):
        yield _Advice(
            key,
            _first_line(key),
            f"{key.address()} creates a key that does not expire and that the Terraform state "
            "holds in clear; workload identity federation gives the same rights without one",
        )


# --- Kubernetes ---------------------------------------------------------------


def _network_policy_admits_everyone(file_input: FileInput) -> _Advices:
    """An empty ingress block, which allows every source, where no block at all allows none."""
    for policy in managed(file_input, "kubernetes_network_policy", "kubernetes_network_policy_v1"):
        for spec in _blocks(policy, "spec"):
            for ingress in _blocks(spec, "ingress"):
                if ingress.blocks or ingress.attributes:
                    continue
                yield _Advice(
                    policy,
                    ingress.range.start.line,
                    f"{policy.address()} has an empty ingress block, which lets every pod in; "
                    "name the pods in it, or remove it to let nobody in",
                    "ingress {\n  from {\n    pod_selector {\n"
                    '      match_labels = {\n        app = "web"\n      }\n    }\n  }\n}',
                )


# --- endpoints ---------------------------------------------------------------


def _gateway_endpoint_not_routed(file_input: FileInput) -> _Advices:
    """An S3 or DynamoDB endpoint that no route table sends traffic to."""
    graph = ModuleGraph(file_input)
    associations = "\n".join(
        graph.expanded_text(association, graph.resource_text(association))
        for association in _module_resources(file_input, "aws_vpc_endpoint_route_table_association")
    )
    for endpoint in managed(file_input, "aws_vpc_endpoint"):
        service = endpoint.attributes.get("service_name")
        if service is None or {"route_table_ids", "vpc_endpoint_type"} & endpoint.attributes.keys():
            continue
        if not re.search(r'\.(?:s3|dynamodb)"', graph.attribute_text(endpoint, service)):
            continue
        # An association that names no endpoint gets it from somewhere this rule cannot follow.
        if endpoint.address() in associations or (
            associations and "aws_vpc_endpoint." not in associations
        ):
            continue
        yield _Advice(
            endpoint,
            _first_line(endpoint),
            f"{endpoint.address()} is in no route table, so the traffic still leaves through the "
            "NAT gateway or the internet",
            "route_table_ids = [aws_route_table.private.id]",
        )


# --- settings read from a text, or by their absence ----------------------------


def _certificate_replaced_before_the_new_one(file_input: FileInput) -> _Advices:
    graph = ModuleGraph(file_input)
    for certificate in managed(file_input, "aws_acm_certificate"):
        if re.search(r"\bcreate_before_destroy\s*=\s*true", graph.resource_text(certificate)):
            continue
        yield _Advice(
            certificate,
            _first_line(certificate),
            f"{certificate.address()} is destroyed before its replacement exists, which AWS "
            "refuses while a load balancer uses it",
            "lifecycle {\n  create_before_destroy = true\n}",
        )


def _emr_encryption_disabled(file_input: FileInput) -> _Advices:
    graph = ModuleGraph(file_input)
    for configuration in managed(file_input, "aws_emr_security_configuration"):
        off = re.findall(
            r'"?(Enable(?:InTransit|AtRest)Encryption)\\?"?\s*[:=]\s*false',
            graph.resource_text(configuration),
        )
        if off:
            yield _Advice(
                configuration,
                _first_line(configuration),
                f"{configuration.address()} sets {' and '.join(sorted(set(off)))} to false, so "
                "the clusters that use it handle the data in clear",
                f"{off[0]} = true",
            )


def _beanstalk_updates_not_managed(file_input: FileInput) -> _Advices:
    for environment in managed(file_input, "aws_elastic_beanstalk_environment"):
        settings = _blocks(environment, "setting")
        if any(block.type == "dynamic" for block in environment.blocks) or any(
            value(block, "name") in (None, "ManagedActionsEnabled")
            and value(block, "value") != "false"
            for block in settings
        ):
            continue
        yield _Advice(
            environment,
            _first_line(environment),
            f"{environment.address()} installs no platform update by itself, so its machines keep "
            "the flaws of the day they were created",
            'setting {\n  namespace = "aws:elasticbeanstalk:managedactions"\n'
            '  name      = "ManagedActionsEnabled"\n  value     = "true"\n}',
        )


def _group_ignores_load_balancer_health(file_input: FileInput) -> _Advices:
    for group in managed(file_input, "aws_autoscaling_group"):
        if not {"target_group_arns", "load_balancers"} & group.attributes.keys():
            continue
        if "health_check_type" in group.attributes and value(group, "health_check_type") != "EC2":
            continue
        yield _Advice(
            group,
            _first_line(group),
            f"{group.address()} keeps a machine whose application has stopped answering, because "
            "it looks at the machine and not at the load balancer",
            'health_check_type = "ELB"',
        )


def _security_group_rule_without_description(file_input: FileInput) -> _Advices:
    """One advice per resource: a group with ten such rules has one thing to fix."""
    for resource in managed(
        file_input,
        "aws_security_group",
        "aws_security_group_rule",
        "aws_vpc_security_group_ingress_rule",
        "aws_vpc_security_group_egress_rule",
    ):
        holders: list[Resource | NestedBlock] = [resource]
        if resource.type == "aws_security_group":
            holders = [*_blocks(resource, "ingress"), *_blocks(resource, "egress")]
        for holder in holders:
            if "description" in holder.attributes:
                continue
            place = holder.def_range if isinstance(holder, Resource) else holder.range
            yield _Advice(
                resource,
                place.start.line,
                f"{resource.address()} has a rule without a description, so nobody dares to "
                "remove it later",
                'description = "HTTPS from the load balancer"',
            )
            break


def _web_acl_without_known_attacks(file_input: FileInput) -> _Advices:
    graph = ModuleGraph(file_input)
    for web_acl in managed(file_input, "aws_wafv2_web_acl"):
        text = graph.with_locals_written_out(graph.resource_text(web_acl))
        if "AWSManagedRulesKnownBadInputsRuleSet" in text or re.search(
            r"\bdynamic\b|\brule_group_reference_statement\b|\brule_json\b", text
        ):
            continue
        yield _Advice(
            web_acl,
            _first_line(web_acl),
            f"{web_acl.address()} does not use AWSManagedRulesKnownBadInputsRuleSet, which stops "
            "known attacks such as Log4Shell",
            "managed_rule_group_statement {\n"
            '  vendor_name = "AWS"\n  name        = "AWSManagedRulesKnownBadInputsRuleSet"\n}',
        )


def _bucket_logs_itself(file_input: FileInput) -> _Advices:
    graph = ModuleGraph(file_input)
    for bucket in managed(file_input, "google_storage_bucket"):
        name = bucket.attributes.get("name")
        for block in _blocks(bucket, "logging"):
            target = block.attributes.get("log_bucket")
            if name is None or target is None:
                continue
            itself = {graph.value_text(bucket, name), f"{bucket.address()}.name"}
            if graph.value_text(bucket, target) not in itself:
                continue
            yield _Advice(
                bucket,
                target.range.start.line,
                f"{bucket.address()} writes its access logs to itself, so whoever empties the "
                "bucket also erases the trace",
                "log_bucket = google_storage_bucket.access_logs.name",
            )


def _task_shares_its_start_role(file_input: FileInput) -> _Advices:
    graph = ModuleGraph(file_input)
    for task in managed(file_input, "aws_ecs_task_definition"):
        start_role = task.attributes.get("execution_role_arn")
        role = task.attributes.get("task_role_arn")
        if start_role is None or role is None:
            continue
        if graph.value_text(task, start_role) != graph.value_text(task, role):
            continue
        yield _Advice(
            task,
            role.range.start.line,
            f"{task.address()} gives its code the role ECS uses to start it, so the code can read "
            "every secret and image that role can",
            "task_role_arn = aws_iam_role.application.arn",
        )


def _unfinished_uploads_kept(file_input: FileInput) -> _Advices:
    for lifecycle in managed(file_input, "aws_s3_bucket_lifecycle_configuration"):
        rules = _blocks(lifecycle, "rule")
        if not rules or any(
            block.type in ("dynamic", "abort_incomplete_multipart_upload")
            for rule in rules
            for block in (*lifecycle.blocks, *rule.blocks)
        ):
            continue
        yield _Advice(
            lifecycle,
            _first_line(lifecycle),
            f"{lifecycle.address()} never removes the parts of interrupted uploads, which are "
            "billed and which no listing shows",
            "abort_incomplete_multipart_upload {\\n  days_after_initiation = 7\\n}",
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


# --- resources that need a companion -----------------------------------------


@dataclass(frozen=True, slots=True)
class _Companion:
    """A resource that only another resource can complete."""

    resource_type: str
    companion_type: str
    consequence: str
    suggestion: str
    #: Blocks or arguments of the resource that already settle the question.
    unless_sets: tuple[str, ...] = ()
    #: Names for which the companion makes no sense.
    unless_named: str = "(?!)"


_COMPANIONS = {
    "images_never_removed": _Companion(
        "aws_ecr_repository",
        "aws_ecr_lifecycle_policy",
        "every image ever pushed stays, is billed, and can still be deployed with its old flaws",
        'repository = {address}.name\npolicy     = file("${{path.module}}/lifecycle.json")',
    ),
    "secret_not_rotated": _Companion(
        "aws_secretsmanager_secret",
        "aws_secretsmanager_secret_rotation",
        "a secret that leaked stays valid until someone changes it by hand",
        "secret_id = {address}.id\nrotation_rules {{\n  automatically_after_days = 90\n}}",
    ),
    "web_acl_not_logged": _Companion(
        "aws_wafv2_web_acl",
        "aws_wafv2_web_acl_logging_configuration",
        "nothing shows which requests the firewall refused, or let through",
        "resource_arn            = {address}.arn\n"
        "log_destination_configs = [aws_cloudwatch_log_group.firewall.arn]",
    ),
    "dns_queries_not_logged": _Companion(
        "aws_route53_zone",
        "aws_route53_query_log",
        "nothing shows who looks the names of this zone up",
        "zone_id                  = {address}.zone_id\n"
        "cloudwatch_log_group_arn = aws_cloudwatch_log_group.dns.arn",
        unless_sets=("vpc",),
    ),
    "default_security_group_not_closed": _Companion(
        "aws_vpc",
        "aws_default_security_group",
        "a machine created without a security group accepts everything its neighbours send",
        "vpc_id = {address}.id",
    ),
    "subnet_without_security_group": _Companion(
        "azurerm_subnet",
        "azurerm_subnet_network_security_group_association",
        "nothing filters what reaches its machines",
        "subnet_id                 = {address}.id\n"
        "network_security_group_id = azurerm_network_security_group.main.id",
        unless_sets=("security_group", "delegation"),
        unless_named="GatewaySubnet|AzureFirewall.*|AzureBastionSubnet|RouteServerSubnet",
    ),
    "sql_server_not_audited": _Companion(
        "azurerm_mssql_server",
        "azurerm_mssql_server_extended_auditing_policy",
        "nothing records who reads or changes the data",
        "server_id              = {address}.id\nlog_monitoring_enabled = true",
        unless_sets=("extended_auditing_policy",),
    ),
    "storage_account_not_locked": _Companion(
        "azurerm_storage_account",
        "azurerm_management_lock",
        "one mistaken destroy, in Terraform or in the portal, removes every file",
        'name       = "keep"\nscope      = {address}.id\nlock_level = "CanNotDelete"',
    ),
    "sql_server_threats_not_reported": _Companion(
        "azurerm_mssql_server",
        "azurerm_mssql_server_security_alert_policy",
        "nobody is told of an injection attempt or an unusual sign-in",
        "server_name         = {address}.name\nresource_group_name = {address}.resource_group_name\n"
        'state               = "Enabled"',
    ),
    "k8s_namespace_without_network_policy": _Companion(
        "kubernetes_namespace",
        "kubernetes_network_policy",
        "every pod of the cluster can call every pod of this namespace",
        'metadata {{\n  name      = "default-deny"\n  namespace = {address}.metadata[0].name\n}}',
    ),
}


def _without_companion(companion: _Companion) -> Callable[[FileInput], _Advices]:
    def advices(file_input: FileInput) -> _Advices:
        types = (companion.resource_type, f"{companion.resource_type}_v1")
        resources = list(managed(file_input, *types))
        if not resources:
            return
        graph = ModuleGraph(file_input)
        texts = [
            graph.expanded_text(other, graph.resource_text(other))
            for other in _module_resources(
                file_input, companion.companion_type, f"{companion.companion_type}_v1"
            )
        ]
        # A companion that names none of them gets its target from somewhere this rule cannot
        # follow: a variable, a local, a collection.
        if any(f"{companion.resource_type}" not in text for text in texts):
            return
        for resource in resources:
            written = {*resource.attributes, *(block.type for block in resource.blocks)}
            if not written.isdisjoint(companion.unless_sets) or re.fullmatch(
                companion.unless_named, value(resource, "name") or ""
            ):
                continue
            named = re.compile(rf"(?<![\w.]){re.escape(resource.address())}(?![\w-])")
            if any(named.search(text) for text in texts):
                continue
            body = companion.suggestion.format(address=resource.address()).replace("\n", "\n  ")
            yield _Advice(
                resource,
                _first_line(resource),
                f"{resource.address()} has no {companion.companion_type} in this module — "
                f"{companion.consequence}",
                f'resource "{companion.companion_type}" "this" {{\n  {body}\n}}',
            )

    return advices


def _bucket_accepts_http(file_input: FileInput) -> _Advices:
    """A bucket of a module where no policy refuses requests made without TLS."""
    buckets = list(managed(file_input, "aws_s3_bucket"))
    if not buckets or "aws:SecureTransport" in _module_text(file_input):
        return
    graph = ModuleGraph(file_input)
    policies = _module_resources(file_input, "aws_s3_bucket_policy")
    if any(graph.policy_text(policy) is None for policy in policies):
        return
    for bucket in buckets:
        yield _Advice(
            bucket,
            _first_line(bucket),
            f"{bucket.address()} has no policy that refuses requests without TLS, so an object "
            "can cross the network in clear",
            'statement {\n  effect    = "Deny"\n  actions   = ["s3:*"]\n'
            f'  resources = [{bucket.address()}.arn, "${{{bucket.address()}.arn}}/*"]\n'
            '  principals {\n    type        = "*"\n    identifiers = ["*"]\n  }\n'
            '  condition {\n    test     = "Bool"\n    variable = "aws:SecureTransport"\n'
            '    values   = ["false"]\n  }\n}',
        )


# --- Kubernetes roles ---------------------------------------------------------

_KUBERNETES_ROLES = (
    "kubernetes_role",
    "kubernetes_role_v1",
    "kubernetes_cluster_role",
    "kubernetes_cluster_role_v1",
)
#: (verbs, resources, what they allow together)
_TAKES_OVER = (
    ({"get", "list", "watch"}, {"secrets"}, "read every secret in its reach"),
    ({"create"}, {"pods/exec", "pods/attach"}, "run commands in running pods"),
    ({"impersonate"}, {"users", "groups", "serviceaccounts"}, "act as another account"),
    (
        {"bind", "escalate"},
        {"roles", "clusterroles"},
        "give itself rights it does not have",
    ),
    ({"create"}, {"serviceaccounts/token"}, "create a token for another account"),
)


def _role_can_take_over(file_input: FileInput) -> _Advices:
    for role in managed(file_input, *_KUBERNETES_ROLES):
        for rule in _blocks(role, "rule"):
            verbs = set(values(rule.attributes.get("verbs")))
            granted = set(values(rule.attributes.get("resources")))
            if "resource_names" in rule.attributes:
                continue
            for risky_verbs, risky_resources, ability in _TAKES_OVER:
                if verbs & risky_verbs and granted & risky_resources:
                    yield _Advice(
                        role,
                        rule.range.start.line,
                        f"{role.address()} lets its holder {ability} — "
                        f"{', '.join(sorted(verbs & risky_verbs))} on "
                        f"{', '.join(sorted(granted & risky_resources))}; name the objects it "
                        "needs with resource_names, or drop the verb",
                    )
                    break


# --- the events the CIS benchmarks ask to watch -------------------------------


@dataclass(frozen=True, slots=True)
class _WatchedEvent:
    description: str
    #: What a filter on this event must mention, each as a regular expression.
    parts: tuple[str, ...] = ()
    #: The calls the benchmark lists. A filter on some of them must name them all.
    calls: tuple[str, ...] = ()
    #: The service all of them belong to: a filter on the whole service counts every call.
    service: str = ""


#: The quote before a value, which a pattern written inside a Terraform text escapes.
_QUOTE = r'(?:\\?")?'

_AWS_EVENTS = {
    "unauthorized_calls_not_watched": _WatchedEvent(
        "calls AWS refused", calls=("UnauthorizedOperation", "AccessDenied")
    ),
    "sign_in_without_mfa_not_watched": _WatchedEvent(
        "console sign-ins without a second factor",
        parts=(rf"eventName\s*=\s*{_QUOTE}ConsoleLogin", rf"MFAUsed\s*!=\s*{_QUOTE}Yes"),
    ),
    "root_use_not_watched": _WatchedEvent(
        "use of the root account", parts=(r"userIdentity\.type", "Root")
    ),
    "iam_changes_not_watched": _WatchedEvent(
        "changes to IAM policies",
        calls=(
            *(
                f"{verb}{holder}Policy"
                for verb in ("Put", "Delete", "Attach", "Detach")
                for holder in ("User", "Group", "Role")
            ),
            "CreatePolicy",
            "DeletePolicy",
            "CreatePolicyVersion",
            "DeletePolicyVersion",
        ),
        service="iam",
    ),
    "trail_changes_not_watched": _WatchedEvent(
        "changes to CloudTrail itself",
        calls=("CreateTrail", "UpdateTrail", "DeleteTrail", "StartLogging", "StopLogging"),
        service="cloudtrail",
    ),
    "failed_sign_ins_not_watched": _WatchedEvent(
        "failed console sign-ins",
        parts=(
            rf"eventName\s*=\s*{_QUOTE}ConsoleLogin",
            rf"errorMessage\s*=\s*{_QUOTE}Failed authentication",
        ),
    ),
    "key_deletion_not_watched": _WatchedEvent(
        "KMS keys disabled or scheduled for deletion",
        calls=("DisableKey", "ScheduleKeyDeletion"),
        service="kms",
    ),
    "bucket_policy_changes_not_watched": _WatchedEvent(
        "changes to S3 bucket policies",
        calls=(
            "PutBucketAcl",
            *(
                f"{verb}Bucket{setting}"
                for verb in ("Put", "Delete")
                for setting in ("Policy", "Cors", "Lifecycle", "Replication")
            ),
        ),
        service="s3",
    ),
    "config_changes_not_watched": _WatchedEvent(
        "changes to AWS Config",
        calls=(
            "StopConfigurationRecorder",
            "DeleteDeliveryChannel",
            "PutDeliveryChannel",
            "PutConfigurationRecorder",
        ),
        service="config",
    ),
    "security_group_changes_not_watched": _WatchedEvent(
        "changes to security groups",
        calls=(
            "AuthorizeSecurityGroupIngress",
            "AuthorizeSecurityGroupEgress",
            "RevokeSecurityGroupIngress",
            "RevokeSecurityGroupEgress",
            "CreateSecurityGroup",
            "DeleteSecurityGroup",
        ),
        service="ec2",
    ),
    "network_acl_changes_not_watched": _WatchedEvent(
        "changes to network ACLs",
        calls=(
            "CreateNetworkAcl",
            "CreateNetworkAclEntry",
            "DeleteNetworkAcl",
            "DeleteNetworkAclEntry",
            "ReplaceNetworkAclEntry",
            "ReplaceNetworkAclAssociation",
        ),
        service="ec2",
    ),
    "gateway_changes_not_watched": _WatchedEvent(
        "changes to network gateways",
        calls=(
            "CreateCustomerGateway",
            "DeleteCustomerGateway",
            "AttachInternetGateway",
            "CreateInternetGateway",
            "DeleteInternetGateway",
            "DetachInternetGateway",
        ),
        service="ec2",
    ),
    "route_changes_not_watched": _WatchedEvent(
        "changes to route tables",
        calls=(
            "CreateRoute",
            "CreateRouteTable",
            "ReplaceRoute",
            "ReplaceRouteTableAssociation",
            "DeleteRouteTable",
            "DeleteRoute",
            "DisassociateRouteTable",
        ),
        service="ec2",
    ),
    "vpc_changes_not_watched": _WatchedEvent(
        "changes to VPCs",
        calls=(
            "CreateVpc",
            "DeleteVpc",
            "ModifyVpcAttribute",
            "AcceptVpcPeeringConnection",
            "CreateVpcPeeringConnection",
            "DeleteVpcPeeringConnection",
            "RejectVpcPeeringConnection",
        ),
        service="ec2",
    ),
    "organization_changes_not_watched": _WatchedEvent(
        "changes to AWS Organizations", parts=(r"organizations\.amazonaws\.com",)
    ),
}
_GOOGLE_EVENTS = {
    "project_owner_changes_not_watched": _WatchedEvent(
        "changes of project owner",
        parts=(r"cloudresourcemanager\.googleapis\.com", "roles/owner"),
        calls=("ADD", "REMOVE"),
    ),
    "audit_settings_changes_not_watched": _WatchedEvent(
        "changes to the audit log settings", parts=("SetIamPolicy", "auditConfigDeltas")
    ),
    "custom_role_changes_not_watched": _WatchedEvent(
        "changes to custom roles",
        parts=("iam_role",),
        calls=("CreateRole", "UpdateRole", "DeleteRole", "UndeleteRole"),
    ),
    "firewall_changes_not_watched": _WatchedEvent(
        "changes to firewall rules", parts=("gce_firewall_rule",)
    ),
    "network_route_changes_not_watched": _WatchedEvent("changes to routes", parts=("gce_route",)),
    "network_changes_not_watched": _WatchedEvent("changes to networks", parts=("gce_network",)),
    "bucket_rights_changes_not_watched": _WatchedEvent(
        "changes to bucket permissions", parts=("gcs_bucket", r"storage\.setIamPermissions")
    ),
    "sql_changes_not_watched": _WatchedEvent(
        "changes to Cloud SQL instances", parts=(r"cloudsql\.instances\.update",)
    ),
}


def _calls_counted(event: _WatchedEvent, pattern: str) -> set[str]:
    """The calls of an event that a filter names, in full or with a `*`."""
    names = [name.rsplit(".", 1)[-1] for name in re.findall(r"[\w.*]+", pattern)]
    return {
        call
        for call in event.calls
        if any(name != "*" and fnmatchcase(call, name) for name in names)
    }


_ALERT_POLICY = "google_monitoring_alert_policy"


def _log_filters(
    file_input: FileInput, filter_type: str
) -> Iterator[tuple[Resource, Resource | NestedBlock]]:
    """The resources that count events of the log, and what holds their filter. A Google alert
    policy can read the log itself, without a metric."""
    for resource in _module_resources(file_input, filter_type):
        yield resource, resource
    if filter_type == "google_logging_metric":
        for policy in _module_resources(file_input, _ALERT_POLICY):
            for condition in _blocks(policy, "conditions"):
                for matched_log in condition.blocks:
                    if matched_log.type == "condition_matched_log":
                        yield policy, matched_log


def _event_not_watched(
    event: _WatchedEvent, filter_type: str, argument: str, audit_log: str
) -> Callable[[FileInput], _Advices]:
    """A module that watches its audit log, and leaves out one event of the CIS benchmark or some
    of its calls. A module that counts something else, such as application errors, is not
    concerned."""

    def advices(file_input: FileInput) -> _Advices:
        audited: list[tuple[Resource, str]] = []
        graph = ModuleGraph(file_input)
        for watched, holder in _log_filters(file_input, filter_type):
            pattern = holder.attributes.get(argument)
            if pattern is None or pattern.reference_roots:
                return  # The filter is decided elsewhere.
            text = graph.attribute_text(watched, pattern)
            if re.search(audit_log, text):
                audited.append((watched, text))
        about_the_event: list[Resource] = []
        counted: set[str] = set()
        for watched, text in audited:
            calls = _calls_counted(event, text)
            whole_service = event.service and f"{event.service}.amazonaws.com" in text
            if whole_service and "eventName" not in text:
                return
            if all(re.search(part, text) for part in event.parts) and (event.parts or calls):
                about_the_event.append(watched)
                counted |= calls
        left_out = [call for call in event.calls if call not in counted]
        if not audited or (about_the_event and (not left_out or not counted)):
            return
        if about_the_event:
            place = about_the_event[0]
            problem = (
                f"{place.address()} counts {event.description} and leaves out "
                f"{', '.join(left_out)}, which the CIS benchmark lists too"
            )
        else:
            place = audited[0][0]
            problem = (
                f"this module watches the audit log and no {filter_type} of it counts "
                f"{event.description}, which the CIS benchmark asks to be told about"
            )
        for resource in managed(file_input, filter_type, _ALERT_POLICY):
            if resource.address() == place.address():
                yield _Advice(resource, _first_line(resource), problem)

    return advices


# --- Kubernetes load balancers ------------------------------------------------

#: Annotations that keep a Kubernetes load balancer off the internet, and the value they need.
_INTERNAL_ANNOTATIONS = {
    "service.beta.kubernetes.io/aws-load-balancer-internal": r"true|0\.0\.0\.0/0",
    "service.beta.kubernetes.io/aws-load-balancer-scheme": "internal",
    "service.beta.kubernetes.io/azure-load-balancer-internal": "true",
    "networking.gke.io/load-balancer-type": "(?i:internal)",
    "cloud.google.com/load-balancer-type": "(?i:internal)",
}


def _public_load_balancer(file_input: FileInput) -> _Advices:
    for service in managed(file_input, "kubernetes_service", "kubernetes_service_v1"):
        annotations = [
            block.attributes["annotations"]
            for block in _blocks(service, "metadata")
            if "annotations" in block.attributes
        ]
        kept_inside = any(
            not attribute.is_literal  # Some annotations are not known before plan.
            or any(
                re.fullmatch(
                    _INTERNAL_ANNOTATIONS.get(name.strip('"'), "(?!)"), annotation.raw_value
                )
                for written in attribute.objects
                for name, annotation in written.attributes.items()
            )
            for attribute in annotations
        )
        for spec in _blocks(service, "spec"):
            if (
                value(spec, "type") != "LoadBalancer"
                or kept_inside
                or {"load_balancer_source_ranges", "load_balancer_class"} & spec.attributes.keys()
            ):
                continue
            yield _Advice(
                service,
                spec.attributes["type"].range.start.line,
                f'spec.type = "LoadBalancer" on {service.address()} — most clouds give it a '
                "public address unless an annotation asks for an internal one",
                "annotations = {\n"
                '  "service.beta.kubernetes.io/aws-load-balancer-scheme" = "internal"\n}',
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
    "bucket_logs_itself": _bucket_logs_itself,
    "task_shares_its_start_role": _task_shares_its_start_role,
    "unfinished_uploads_kept": _unfinished_uploads_kept,
    "certificate_replaced_before_the_new_one": _certificate_replaced_before_the_new_one,
    "emr_encryption_disabled": _emr_encryption_disabled,
    "beanstalk_updates_not_managed": _beanstalk_updates_not_managed,
    "group_ignores_load_balancer_health": _group_ignores_load_balancer_health,
    "security_group_rule_without_description": _security_group_rule_without_description,
    "web_acl_without_known_attacks": _web_acl_without_known_attacks,
    "person_signs_in_with_password": _person_signs_in_with_password,
    "cloud_asset_inventory_off": _cloud_asset_inventory_off,
    "google_account_key_created": _google_account_key_created,
    "k8s_network_policy_admits_everyone": _network_policy_admits_everyone,
    "gateway_endpoint_not_routed": _gateway_endpoint_not_routed,
    "bucket_accepts_http": _bucket_accepts_http,
    "api_method_without_authorization": _method_without_authorization,
    "k8s_public_load_balancer": _public_load_balancer,
    "k8s_role_can_take_over": _role_can_take_over,
    **{name: _without_companion(companion) for name, companion in _COMPANIONS.items()},
    **{
        name: _event_not_watched(
            event,
            "aws_cloudwatch_log_metric_filter",
            "pattern",
            r"\$\.event(?:Name|Source)|\$\.errorCode",
        )
        for name, event in _AWS_EVENTS.items()
    },
    **{
        name: _event_not_watched(event, "google_logging_metric", "filter", "protoPayload")
        for name, event in _GOOGLE_EVENTS.items()
    },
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
