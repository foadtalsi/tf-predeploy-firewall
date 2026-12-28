"""A role given to a service that its trust policy does not name."""

from __future__ import annotations

from collections.abc import Iterator

from ..parser import NestedBlock, Resource
from .apply_checks import Problem, line_of
from .apply_documents import encoded_documents
from .links import LinkCheck, Links
from .missing_protection import as_list, json_statements, value, values
from .refused_wiring import child_blocks

#: Resource type -> the blocks to go through, the argument, and the service that uses the role.
_ROLE_USERS: dict[str, tuple[tuple[tuple[str, ...], str, str], ...]] = {
    "aws_api_gateway_account": (((), "cloudwatch_role_arn", "apigateway.amazonaws.com"),),
    "aws_backup_selection": (((), "iam_role_arn", "backup.amazonaws.com"),),
    "aws_cloudtrail": (((), "cloud_watch_logs_role_arn", "cloudtrail.amazonaws.com"),),
    "aws_cloudwatch_event_target": (((), "role_arn", "events.amazonaws.com"),),
    "aws_codebuild_project": (((), "service_role", "codebuild.amazonaws.com"),),
    "aws_codepipeline": (((), "role_arn", "codepipeline.amazonaws.com"),),
    "aws_db_instance": (((), "monitoring_role_arn", "monitoring.rds.amazonaws.com"),),
    "aws_db_proxy": (((), "role_arn", "rds.amazonaws.com"),),
    "aws_ecs_task_definition": (
        ((), "execution_role_arn", "ecs-tasks.amazonaws.com"),
        ((), "task_role_arn", "ecs-tasks.amazonaws.com"),
    ),
    "aws_eks_cluster": (((), "role_arn", "eks.amazonaws.com"),),
    "aws_eks_fargate_profile": (((), "pod_execution_role_arn", "eks-fargate-pods.amazonaws.com"),),
    "aws_eks_node_group": (((), "node_role_arn", "ec2.amazonaws.com"),),
    "aws_flow_log": (((), "iam_role_arn", "vpc-flow-logs.amazonaws.com"),),
    "aws_glue_crawler": (((), "role", "glue.amazonaws.com"),),
    "aws_glue_job": (((), "role_arn", "glue.amazonaws.com"),),
    "aws_iam_instance_profile": (((), "role", "ec2.amazonaws.com"),),
    "aws_kinesis_firehose_delivery_stream": (
        (("extended_s3_configuration",), "role_arn", "firehose.amazonaws.com"),
    ),
    "aws_lambda_function": (((), "role", "lambda.amazonaws.com"),),
    "aws_rds_cluster_instance": (((), "monitoring_role_arn", "monitoring.rds.amazonaws.com"),),
    "aws_sagemaker_notebook_instance": (((), "role_arn", "sagemaker.amazonaws.com"),),
    "aws_scheduler_schedule": ((("target",), "role_arn", "scheduler.amazonaws.com"),),
    "aws_sfn_state_machine": (((), "role_arn", "states.amazonaws.com"),),
}


def _principals_of_document(document: Resource) -> list[str] | None:
    """The services a policy document names, or None when one is not known."""
    services: list[str] = []
    if any(argument.endswith("_documents") for argument in document.attributes):
        return None
    if any(block.type == "dynamic" for block in document.blocks):
        return None
    for statement in child_blocks(document, "statement"):
        if any(block.type == "dynamic" for block in statement.blocks):
            return None
        for principals in child_blocks(statement, "principals"):
            identifiers = principals.attributes.get("identifiers")
            if value(principals, "type") is None:
                return None
            if value(principals, "type") != "Service":
                continue
            if identifiers is None or not identifiers.is_literal:
                return None
            services += values(identifiers)
    return services


def _principals_of_json(policies: list[NestedBlock]) -> list[str] | None:
    services: list[str] = []
    for policy in policies:
        statements = policy.attributes.get("Statement")
        if statements is None or not statements.objects:
            return None
        for statement in statements.objects:
            principal = statement.attributes.get("Principal")
            if statement.partial or principal is None:
                return None
            if principal.is_literal and not principal.objects:
                return None  # "*" is everyone.
            for principals in principal.objects:
                service = principals.attributes.get("Service")
                if principals.partial or (service is not None and not service.is_literal):
                    return None
                services += values(service)
    return services


def _principals_of_text(text: str) -> list[str] | None:
    services: list[str] = []
    for statement in json_statements(text):
        principal = statement.get("Principal")
        if not isinstance(principal, dict):
            return None
        services += as_list(principal.get("Service"))
    return services


def _trusted_services(links: Links, role: Resource) -> list[str] | None:
    """The services that may use a role, or None when they are not all known."""
    document = links.target(
        role, role, "assume_role_policy", "aws_iam_policy_document", attribute="json"
    )
    if document is not None:
        return _principals_of_document(document)
    policies = encoded_documents(role, "assume_role_policy")
    if policies:
        return _principals_of_json(policies)
    return _principals_of_text(value(role, "assume_role_policy") or "")


def _role_of_another_service(links: Links, resource: Resource) -> Iterator[Problem]:
    if "deliver_cross_account_role" in resource.attributes:
        return  # A flow log to another account is written by another service.
    for blocks, argument, user in _ROLE_USERS[resource.type]:
        for holder in child_blocks(resource, *blocks) if blocks else [resource]:
            role = links.target(resource, holder, argument, "aws_iam_role")
            services = _trusted_services(links, role) if role is not None else None
            if role is None or not services:
                continue
            # A service has regional names too: states.eu-west-1.amazonaws.com.
            if any(service.partition(".")[0] == user.partition(".")[0] for service in services):
                continue
            yield (
                line_of(holder, argument),
                f"only {', '.join(sorted(set(services)))} may use {role.address()}; "
                f"its assume_role_policy must name {user}",
            )


ROLE_LINKS: dict[str, tuple[LinkCheck, ...]] = dict.fromkeys(
    _ROLE_USERS, (_role_of_another_service,)
)
