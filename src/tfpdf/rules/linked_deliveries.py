"""Logs and events that AWS sends somewhere: the role, the key and the name it needs."""

from __future__ import annotations

from collections.abc import Iterator

from ..parser import Resource
from .apply_checks import Problem, has, line_of
from .links import LinkCheck, Links
from .missing_protection import value

# --- logs -----------------------------------------------------------------


def _logs_sent_without_role(links: Links, subscription: Resource) -> Iterator[Problem]:
    stream = links.target(
        subscription,
        subscription,
        "destination_arn",
        "aws_kinesis_stream",
        "aws_kinesis_firehose_delivery_stream",
    )
    if stream is not None and "role_arn" not in subscription.attributes:
        yield (
            line_of(subscription, "destination_arn"),
            f"writing to {stream.address()} needs a role_arn",
        )


def _flow_log(links: Links, flow_log: Resource) -> Iterator[Problem]:
    """https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateFlowLogs.html"""
    kind = value(flow_log, "log_destination_type")
    if "log_destination_type" not in flow_log.attributes:
        kind = "cloud-watch-logs"
    if kind != "cloud-watch-logs":
        return
    for argument, type_, wanted in (
        ("log_destination", "aws_s3_bucket", "s3"),
        ("log_destination", "aws_kinesis_firehose_delivery_stream", "kinesis-data-firehose"),
    ):
        if links.target(flow_log, flow_log, argument, type_) is not None:
            yield line_of(flow_log, argument), f'log_destination_type must be "{wanted}"'
            return
    group = links.target(flow_log, flow_log, "log_destination", "aws_cloudwatch_log_group")
    if group is not None and "iam_role_arn" not in flow_log.attributes:
        yield (
            line_of(flow_log, "log_destination"),
            f"writing to {group.address()} needs an iam_role_arn",
        )


def _key_closed_to_logs(links: Links, group: Resource) -> Iterator[Problem]:
    """https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/encrypt-log-data-kms.html"""
    key = links.target(group, group, "kms_key_id", "aws_kms_key")
    if key is None or links.is_given_to_a_module(key):
        return
    policies = [links.graph.policy_text(key)]
    policies += [
        links.graph.policy_text(policy)
        for policy in links.settings_of(key, "key_id", "aws_kms_key_policy")
    ]
    written = [policy for policy in policies if policy is not None]
    if len(written) == len(policies) and not any("logs." in policy for policy in written):
        yield (
            line_of(group, "kms_key_id"),
            f"the policy of {key.address()} must let logs.<region>.amazonaws.com use it",
        )


_FIREWALL_PREFIX = "aws-waf-logs-"


def _firewall_logs(links: Links, logging: Resource) -> Iterator[Problem]:
    for type_, name in (
        ("aws_cloudwatch_log_group", "name"),
        ("aws_kinesis_firehose_delivery_stream", "name"),
        ("aws_s3_bucket", "bucket"),
    ):
        for told in links.targets(logging, logging, "log_destination_configs", type_) or []:
            written = value(told, name)
            if written and not written.startswith(_FIREWALL_PREFIX):
                yield (
                    line_of(logging, "log_destination_configs"),
                    f"the {name} of {told.address()} must start with {_FIREWALL_PREFIX}",
                )


# --- events ---------------------------------------------------------------

#: https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-use-identity-based.html
_REACHED_WITH_A_ROLE = (
    "aws_batch_job_queue",
    "aws_ecs_cluster",
    "aws_kinesis_firehose_delivery_stream",
    "aws_kinesis_stream",
    "aws_sfn_state_machine",
)


def _event_target(links: Links, target: Resource) -> Iterator[Problem]:
    reached = links.target(target, target, "arn", *_REACHED_WITH_A_ROLE)
    if reached is not None and "role_arn" not in target.attributes:
        yield line_of(target, "arn"), f"reaching {reached.address()} needs a role_arn"
    queue = links.target(target, target, "arn", "aws_sqs_queue")
    if queue is not None and value(queue, "fifo_queue") == "true" and not has(target, "sqs_target"):
        yield (
            line_of(target, "arn"),
            f"{queue.address()} is a FIFO queue: give a message_group_id in an sqs_target block",
        )
    rule = links.target(target, target, "rule", "aws_cloudwatch_event_rule")
    bus = "event_bus_name"
    if rule is not None and bus not in target.attributes and "aws_" in links.text(rule, rule, bus):
        yield (
            line_of(target, "rule"),
            f"{rule.address()} is on another bus: give the same event_bus_name",
        )


DELIVERY_LINKS: dict[str, tuple[LinkCheck, ...]] = {
    "aws_cloudwatch_event_target": (_event_target,),
    "aws_cloudwatch_log_group": (_key_closed_to_logs,),
    "aws_cloudwatch_log_subscription_filter": (_logs_sent_without_role,),
    "aws_flow_log": (_flow_log,),
    "aws_wafv2_web_acl_logging_configuration": (_firewall_logs,),
}
