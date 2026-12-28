"""What AWS wants to find beside a resource: a policy, a permission, a listener.

Each is a resource of its own, so `terraform validate` says nothing when it is forgotten, or when
nothing makes the first one wait for it.
"""

from __future__ import annotations

from collections.abc import Iterator

from ..parser import Resource
from .apply_checks import Problem, first_line, has, line_of
from .links import LinkCheck, Links
from .missing_protection import value, values
from .refused_wiring import child_blocks

# --- buckets that receive logs --------------------------------------------


def _bucket_policy_missing(links: Links, bucket: Resource) -> bool:
    return not (
        "policy" in bucket.attributes
        or links.is_given_to_a_module(bucket)
        or links.settings_of(bucket, "bucket", "aws_s3_bucket_policy")
    )


def _trail_bucket(links: Links, trail: Resource) -> Iterator[Problem]:
    bucket = links.target(trail, trail, "s3_bucket_name", "aws_s3_bucket")
    if bucket is not None and _bucket_policy_missing(links, bucket):
        yield (
            line_of(trail, "s3_bucket_name"),
            f"{bucket.address()} has no aws_s3_bucket_policy that lets cloudtrail.amazonaws.com "
            "write to it",
        )


def _balancer_logs_bucket(links: Links, balancer: Resource) -> Iterator[Problem]:
    for logs in child_blocks(balancer, "access_logs"):
        bucket = links.target(balancer, logs, "bucket", "aws_s3_bucket")
        if bucket is None or value(logs, "enabled") != "true":
            continue
        if _bucket_policy_missing(links, bucket):
            yield (
                line_of(logs, "bucket"),
                f"{bucket.address()} has no aws_s3_bucket_policy that lets the balancer write to it",
            )


def _distribution_logs_bucket(links: Links, distribution: Resource) -> Iterator[Problem]:
    """https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/standard-logging-legacy-s3.html"""
    for logs in child_blocks(distribution, "logging_config"):
        bucket = links.target(distribution, logs, "bucket", "aws_s3_bucket")
        if bucket is None or links.is_given_to_a_module(bucket):
            continue
        if not links.settings_of(bucket, "bucket", "aws_s3_bucket_ownership_controls"):
            yield (
                line_of(logs, "bucket"),
                f"CloudFront writes its logs with an ACL, which {bucket.address()} refuses without "
                "an aws_s3_bucket_ownership_controls of BucketOwnerPreferred",
            )


# --- functions called by a service ----------------------------------------


def _permissions(links: Links, function: Resource, service: str) -> list[Resource]:
    """The permissions that let a service call a function, or that may."""
    return [
        permission
        for permission in links.settings_of(function, "function_name", "aws_lambda_permission")
        if service in (value(permission, "principal") or service)
    ]


def _rotation_function(links: Links, rotation: Resource) -> Iterator[Problem]:
    function = links.target(rotation, rotation, "rotation_lambda_arn", "aws_lambda_function")
    service = "secretsmanager.amazonaws.com"
    if function is None or links.is_given_to_a_module(function):
        return
    if not _permissions(links, function, service):
        yield (
            line_of(rotation, "rotation_lambda_arn"),
            f"no aws_lambda_permission lets {service} call {function.address()}",
        )


#: The block of a notification -> its argument, what it names, and what lets S3 write there.
_NOTIFIED = {
    "lambda_function": ("lambda_function_arn", "aws_lambda_function", "aws_lambda_permission"),
    "queue": ("queue_arn", "aws_sqs_queue", "aws_sqs_queue_policy"),
    "topic": ("topic_arn", "aws_sns_topic", "aws_sns_topic_policy"),
}


def _notification_too_early(links: Links, notification: Resource) -> Iterator[Problem]:
    for block_type, (argument, type_, permission_type) in _NOTIFIED.items():
        if links.waits_for(notification, permission_type):
            continue
        for block in child_blocks(notification, block_type):
            told = links.target(notification, block, argument, type_)
            names = {"aws_lambda_function": "function_name", "aws_sqs_queue": "queue_url"}
            allowing = (
                [
                    permission
                    for permission in links.managed(permission_type)
                    if f"{type_}.{told.name}."
                    in links.text(permission, permission, names.get(type_, "arn"))
                ]
                if told is not None
                else []
            )
            if allowing:
                yield (
                    line_of(block, argument),
                    f"S3 checks at once that it may write there: name {allowing[0].address()} in "
                    "depends_on",
                )
                return


# --- resources that must come first ---------------------------------------


def _service_without_listener(links: Links, service: Resource) -> Iterator[Problem]:
    for block in child_blocks(service, "load_balancer"):
        group = links.target(service, block, "target_group_arn", "aws_lb_target_group")
        if group is None or links.is_given_to_a_module(group) or links.is_an_output(group):
            continue
        listeners = links.managed(
            "aws_alb_listener", "aws_alb_listener_rule", "aws_lb_listener", "aws_lb_listener_rule"
        )
        texts = [links.graph.resource_text(listener) for listener in listeners]
        # A listener that does not say which group it sends to may send to this one.
        if all("aws_lb_target_group." in text for text in texts) and not any(
            f"{group.address()}." in text or f"{group.address()}[" in text for text in texts
        ):
            yield (
                line_of(block, "target_group_arn"),
                f"no listener sends to {group.address()}, and ECS wants its group to have a "
                "load balancer",
            )


def _recorder_without_channel(links: Links, status: Resource) -> Iterator[Problem]:
    if value(status, "is_enabled") != "true":
        return
    if not links.waits_for(status, "aws_config_delivery_channel"):
        channels = links.managed("aws_config_delivery_channel")
        advice = f"name {channels[0].address()} in depends_on" if channels else "add one"
        yield (
            line_of(status, "is_enabled"),
            f"a recorder starts once there is an aws_config_delivery_channel: {advice}",
        )


def _rule_before_recorder(links: Links, rule: Resource) -> Iterator[Problem]:
    recorders = links.managed("aws_config_configuration_recorder")
    if recorders and not links.waits_for(rule, r"aws_config_\w+"):
        yield (
            first_line(rule),
            f"AWS Config wants its recorder first: name {recorders[0].address()} in depends_on",
        )


def _response_before_integration(links: Links, response: Resource) -> Iterator[Problem]:
    integrations = links.managed("aws_api_gateway_integration")
    if integrations and not links.waits_for(response, "aws_api_gateway_integration"):
        yield (
            first_line(response),
            "API Gateway wants the integration first: name the aws_api_gateway_integration in "
            "depends_on",
        )


def _sign_in_provider(links: Links, client: Resource) -> Iterator[Problem]:
    pool = links.target(client, client, "user_pool_id", "aws_cognito_user_pool")
    if pool is None or links.is_given_to_a_module(pool):
        return
    providers = links.settings_of(pool, "user_pool_id", "aws_cognito_identity_provider")
    known = {value(provider, "provider_name") for provider in providers}
    for name in values(client.attributes.get("supported_identity_providers")):
        if name in ("", "COGNITO") or None in known:
            continue
        if name not in known:
            yield (
                line_of(client, "supported_identity_providers"),
                f'{pool.address()} has no aws_cognito_identity_provider named "{name}"',
            )
        elif not links.waits_for(client, "aws_cognito_identity_provider"):
            yield (
                line_of(client, "supported_identity_providers"),
                f'the provider "{name}" must exist first: use its provider_name, or depends_on',
            )


# --- Azure ----------------------------------------------------------------


def _vault_nobody_may_write(links: Links, content: Resource) -> Iterator[Problem]:
    vault = links.target(content, content, "key_vault_id", "azurerm_key_vault")
    if vault is None or has(vault, "access_policy") or links.is_given_to_a_module(vault):
        return
    for argument in ("enable_rbac_authorization", "rbac_authorization_enabled"):
        if argument in vault.attributes and value(vault, argument) != "false":
            return
    policies = links.settings_of(vault, "key_vault_id", "azurerm_key_vault_access_policy")
    if not policies:
        yield (
            line_of(content, "key_vault_id"),
            f"{vault.address()} has no access policy, so nobody may write to it, not even who "
            "creates it",
        )
    elif not links.waits_for(content, "azurerm_key_vault_access_policy"):
        yield (
            line_of(content, "key_vault_id"),
            f"nobody may write to {vault.address()} before its access policy: name "
            f"{policies[0].address()} in depends_on",
        )


NEEDED_BESIDE: dict[str, tuple[LinkCheck, ...]] = {
    "aws_api_gateway_integration_response": (_response_before_integration,),
    "aws_cloudfront_distribution": (_distribution_logs_bucket,),
    "aws_cloudtrail": (_trail_bucket,),
    "aws_cognito_user_pool_client": (_sign_in_provider,),
    "aws_config_config_rule": (_rule_before_recorder,),
    "aws_config_configuration_recorder_status": (_recorder_without_channel,),
    "aws_ecs_service": (_service_without_listener,),
    "aws_lb": (_balancer_logs_bucket,),
    "aws_s3_bucket_notification": (_notification_too_early,),
    "aws_secretsmanager_secret_rotation": (_rotation_function,),
    **dict.fromkeys(
        ("azurerm_key_vault_certificate", "azurerm_key_vault_key", "azurerm_key_vault_secret"),
        (_vault_nobody_may_write,),
    ),
}
