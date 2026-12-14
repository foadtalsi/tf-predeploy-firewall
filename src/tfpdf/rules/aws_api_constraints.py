"""Configurations `terraform validate` accepts and the AWS API rejects at apply time.

Each rule here encodes one documented AWS API constraint that the provider schema does not
express: the plan looks fine, and the apply stops halfway with an API error. They match values
that are written down (a literal, or a field of a local map the resource iterates over), never
an absent argument.
"""

from __future__ import annotations

import re

from ..parser import Kind, NestedBlock, Resource
from ..report.finding import Category, Finding, Severity
from ..schema import KnowledgeBase
from .aws_graph import ModuleGraph, field_values
from .base import FileInput


def _finding(
    file_input: FileInput,
    resource: Resource,
    line: int,
    rule_name: str,
    message: str,
    suggestion: str,
    severity: Severity = Severity.HIGH,
    category: Category = Category.TUTORIAL_PATTERN,
) -> Finding:
    return Finding(
        file=file_input.path,
        line=line or resource.def_range.start.line,
        category=category,
        rule_name=rule_name,
        severity=severity,
        resource=resource.address(),
        message=message,
        suggestion=suggestion,
    )


def _literal(block: NestedBlock | Resource, name: str) -> str | None:
    attribute = block.attributes.get(name)
    if attribute is None or not attribute.is_literal:
        return None
    return attribute.raw_value


def _possible_strings(graph: ModuleGraph, resource: Resource, name: str) -> list[str]:
    """The string values an argument can take: its literal, the quoted strings of a
    conditional (`local.is_prod ? "ON" : "OFF"`), or the values of the local-map field it
    reads (`each.value.schedule`)."""
    attribute = resource.attributes.get(name)
    if attribute is None:
        return []
    if attribute.is_literal:
        return [attribute.raw_value]
    text = graph.value_text(resource, attribute)
    values = [value.strip().strip('"') for value in field_values(graph, resource, text)]
    if values:
        return values
    if "?" in text:
        return re.findall(r'"([^"$]*)"', text)
    return []


# --- rds_static_parameter_applied_immediately --------------------------------

#: Engine parameters RDS only applies at reboot. Setting one without
#: `apply_method = "pending-reboot"` fails with InvalidParameterCombination, because the
#: provider sends "immediate" by default. The names are specific to one engine family, so a
#: parameter of the same name in another engine cannot be confused with them.
_STATIC_POSTGRES_PARAMETERS = frozenset(
    {
        "shared_preload_libraries",
        "rds.logical_replication",
        "max_worker_processes",
        "max_wal_senders",
        "max_replication_slots",
        "wal_buffers",
        "shared_buffers",
        "track_activity_query_size",
        "huge_pages",
        "max_locks_per_transaction",
        "max_prepared_transactions",
        "autovacuum_max_workers",
    }
)
_STATIC_MYSQL_PARAMETERS = frozenset(
    {
        "performance_schema",
        "innodb_log_file_size",
        "innodb_buffer_pool_instances",
        "innodb_read_io_threads",
        "innodb_write_io_threads",
        "innodb_open_files",
        "lower_case_table_names",
    }
)


class RdsStaticParameterAppliedImmediatelyRule:
    """Detect a static RDS engine parameter set without `apply_method = "pending-reboot"`."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for resource in file_input.head_resources:
            if resource.kind is not Kind.RESOURCE or resource.type not in (
                "aws_db_parameter_group",
                "aws_rds_cluster_parameter_group",
            ):
                continue
            for block in resource.blocks:
                parameters = [b for b in block.walk() if b.type == "parameter"]
                for parameter in parameters:
                    name = _literal(parameter, "name")
                    if name is None:
                        continue
                    if (
                        name not in _STATIC_POSTGRES_PARAMETERS
                        and name not in _STATIC_MYSQL_PARAMETERS
                    ):
                        continue
                    apply_method = parameter.attributes.get("apply_method")
                    if apply_method is not None and (
                        not apply_method.is_literal or apply_method.raw_value == "pending-reboot"
                    ):
                        continue
                    findings.append(
                        _finding(
                            file_input,
                            resource,
                            parameter.range.start.line,
                            "rds_static_parameter_applied_immediately",
                            f'{resource.address()} sets the static parameter "{name}" with the '
                            'default apply_method "immediate" — RDS rejects it with '
                            "InvalidParameterCombination, so the apply fails",
                            'Add `apply_method = "pending-reboot"` to this parameter block; the '
                            "value takes effect at the next reboot of the instance.",
                        )
                    )
        return findings


# --- s3_infrequent_access_transition_too_early -------------------------------

#: S3 refuses a lifecycle transition to these classes before an object is 30 days old.
_INFREQUENT_ACCESS_CLASSES = frozenset({"STANDARD_IA", "ONEZONE_IA"})
_MINIMUM_INFREQUENT_ACCESS_DAYS = 30


class S3InfrequentAccessTransitionTooEarlyRule:
    """Detect lifecycle transitions to STANDARD_IA or ONEZONE_IA before day 30."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        graph = ModuleGraph(file_input)
        findings: list[Finding] = []
        for resource in file_input.head_resources:
            if resource.kind is not Kind.RESOURCE or resource.type not in (
                "aws_s3_bucket_lifecycle_configuration",
                "aws_s3_bucket",
            ):
                continue
            for top in resource.blocks:
                for block in top.walk():
                    if block.type not in ("transition", "noncurrent_version_transition"):
                        continue
                    storage_class = _literal(block, "storage_class")
                    if storage_class not in _INFREQUENT_ACCESS_CLASSES:
                        continue
                    days_name = "days" if block.type == "transition" else "noncurrent_days"
                    days = block.attributes.get(days_name)
                    if days is None:
                        continue
                    if days.is_literal:
                        candidates = [days.raw_value]
                    else:
                        candidates = field_values(graph, resource, graph.value_text(resource, days))
                    too_early = sorted(
                        {int(value) for value in candidates if value.strip().isdigit()}
                    )
                    too_early = [
                        value for value in too_early if value < _MINIMUM_INFREQUENT_ACCESS_DAYS
                    ]
                    if not too_early:
                        continue
                    shown = ", ".join(str(value) for value in too_early)
                    findings.append(
                        _finding(
                            file_input,
                            resource,
                            days.range.start.line,
                            "s3_infrequent_access_transition_too_early",
                            f"{resource.address()} moves objects to {storage_class} after "
                            f"{shown} day(s) — S3 requires at least "
                            f"{_MINIMUM_INFREQUENT_ACCESS_DAYS} days before a transition to "
                            f"{storage_class}, so the apply fails with InvalidArgument",
                            f"Use {_MINIMUM_INFREQUENT_ACCESS_DAYS} days or more, or expire the "
                            "objects without a transition.",
                        )
                    )
        return findings


# --- cloudfront_cache_key_with_caching_disabled ------------------------------


class CloudfrontCacheKeyWithCachingDisabledRule:
    """Detect a CloudFront cache policy that disables caching (max_ttl = 0) but still puts
    headers, cookies or query strings in the cache key, which CloudFront rejects."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for resource in file_input.head_resources:
            if resource.kind is not Kind.RESOURCE or resource.type != "aws_cloudfront_cache_policy":
                continue
            if _literal(resource, "max_ttl") != "0":
                continue
            offending: list[str] = []
            for top in resource.blocks:
                for block in top.walk():
                    for behavior_name in (
                        "header_behavior",
                        "cookie_behavior",
                        "query_string_behavior",
                    ):
                        behavior = _literal(block, behavior_name)
                        if behavior is not None and behavior != "none":
                            offending.append(f'{behavior_name} = "{behavior}"')
                    for encoding in (
                        "enable_accept_encoding_gzip",
                        "enable_accept_encoding_brotli",
                    ):
                        if _literal(block, encoding) == "true":
                            offending.append(f"{encoding} = true")
            if not offending:
                continue
            findings.append(
                _finding(
                    file_input,
                    resource,
                    resource.attributes["max_ttl"].range.start.line,
                    "cloudfront_cache_key_with_caching_disabled",
                    f"{resource.address()} disables caching (max_ttl = 0) but sets "
                    f"{', '.join(offending)} — CloudFront rejects a cache key on a policy that "
                    "does not cache, so the apply fails with InvalidArgument",
                    'Set every behavior to "none" and drop the accept-encoding flags, or use the '
                    'managed "CachingDisabled" policy; forward the values to the origin with an '
                    "origin request policy instead.",
                )
            )
        return findings


# --- cloudfront_origin_request_policy_authorization --------------------------


class CloudfrontOriginRequestPolicyAuthorizationRule:
    """Detect `Authorization` in the headers of a CloudFront origin request policy."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for resource in file_input.head_resources:
            if (
                resource.kind is not Kind.RESOURCE
                or resource.type != "aws_cloudfront_origin_request_policy"
            ):
                continue
            for top in resource.blocks:
                for block in top.walk():
                    if block.type != "headers":
                        continue
                    items = block.attributes.get("items")
                    if items is None or not items.is_literal:
                        continue
                    if not any(element.lower() == "authorization" for element in items.elements):
                        continue
                    findings.append(
                        _finding(
                            file_input,
                            resource,
                            items.range.start.line,
                            "cloudfront_origin_request_policy_authorization",
                            f"{resource.address()} lists the Authorization header — CloudFront "
                            "does not allow it in an origin request policy, so the apply fails "
                            "with InvalidArgument",
                            "Remove Authorization here and add it to the cache policy's "
                            "headers_config, the only way CloudFront forwards it; or use the "
                            'managed "AllViewer" origin request policy.',
                        )
                    )
        return findings


# --- eventbridge_schedule_on_custom_bus ---------------------------------------

_SCHEDULE_RE = re.compile(r"^\s*(?:cron|rate)\(")


class EventbridgeScheduleOnCustomBusRule:
    """Detect an EventBridge rule with a schedule expression on a bus other than the default."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        graph = ModuleGraph(file_input)
        findings: list[Finding] = []
        for resource in file_input.head_resources:
            if resource.kind is not Kind.RESOURCE or resource.type != "aws_cloudwatch_event_rule":
                continue
            bus = resource.attributes.get("event_bus_name")
            if bus is None:
                continue
            if bus.is_literal:
                if bus.raw_value in ("", "default"):
                    continue
            elif "aws_cloudwatch_event_bus." not in graph.value_text(resource, bus):
                continue  # a variable may well name the default bus
            schedules = [
                value
                for value in _possible_strings(graph, resource, "schedule_expression")
                if _SCHEDULE_RE.match(value)
            ]
            if not schedules:
                continue
            findings.append(
                _finding(
                    file_input,
                    resource,
                    resource.attributes["schedule_expression"].range.start.line,
                    "eventbridge_schedule_on_custom_bus",
                    f"{resource.address()} sets schedule_expression ({schedules[0]}) on a custom "
                    "event bus — EventBridge only runs scheduled rules on the default bus, so "
                    "the apply fails with ValidationException",
                    "Put scheduled rules on the default bus (omit event_bus_name), or use "
                    "aws_scheduler_schedule.",
                )
            )
        return findings


# --- sns_raw_delivery_unsupported_protocol ------------------------------------

#: Protocols SNS accepts RawMessageDelivery for.
_RAW_DELIVERY_PROTOCOLS = frozenset({"sqs", "http", "https", "firehose"})


class SnsRawDeliveryUnsupportedProtocolRule:
    """Detect `raw_message_delivery = true` on a subscription whose protocol does not support
    it, such as lambda or email."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for resource in file_input.head_resources:
            if resource.kind is not Kind.RESOURCE or resource.type != "aws_sns_topic_subscription":
                continue
            if _literal(resource, "raw_message_delivery") != "true":
                continue
            protocol = _literal(resource, "protocol")
            if protocol is None or protocol in _RAW_DELIVERY_PROTOCOLS:
                continue
            findings.append(
                _finding(
                    file_input,
                    resource,
                    resource.attributes["raw_message_delivery"].range.start.line,
                    "sns_raw_delivery_unsupported_protocol",
                    f'{resource.address()} enables raw message delivery on protocol "{protocol}" '
                    "— SNS only supports it for sqs, http, https and firehose, so the apply "
                    "fails with InvalidParameter",
                    "Remove raw_message_delivery; the function receives the SNS envelope and "
                    "reads the message from Records[0].Sns.Message.",
                )
            )
        return findings


# --- apigatewayv2_http_stage_execution_logging --------------------------------


class Apigatewayv2HttpStageExecutionLoggingRule:
    """Detect `logging_level` or `data_trace_enabled` on a stage of an HTTP API, which only
    WebSocket APIs support."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        graph = ModuleGraph(file_input)
        http_apis = {
            api.name
            for api in graph.managed("aws_apigatewayv2_api")
            if _literal(api, "protocol_type") == "HTTP"
        }
        findings: list[Finding] = []
        for resource in file_input.head_resources:
            if resource.kind is not Kind.RESOURCE or resource.type != "aws_apigatewayv2_stage":
                continue
            apis = {
                reference.name
                for reference in graph.attribute_references(resource, "api_id")
                if reference.type == "aws_apigatewayv2_api"
            }
            if not apis & http_apis:
                continue
            offending: list[tuple[int, str, str]] = []
            for block in resource.blocks:
                if block.type not in ("default_route_settings", "route_settings"):
                    continue
                for name in ("logging_level", "data_trace_enabled"):
                    attribute = block.attributes.get(name)
                    if attribute is None or not attribute.is_literal:
                        continue
                    if attribute.raw_value in ("OFF", "false"):
                        continue
                    offending.append(
                        (
                            attribute.range.start.line or resource.def_range.start.line,
                            block.type,
                            name,
                        )
                    )
            if not offending:
                continue
            offending.sort()
            shown = " and ".join(f"`{name}` in {block_type}" for _, block_type, name in offending)
            remedy = " and ".join(dict.fromkeys(name for _, _, name in offending))
            findings.append(
                _finding(
                    file_input,
                    resource,
                    offending[0][0],
                    "apigatewayv2_http_stage_execution_logging",
                    f"{resource.address()} sets {shown} of an HTTP API — "
                    "execution logging exists only for WebSocket APIs, so the apply fails "
                    "with BadRequestException",
                    f"Remove {remedy}; HTTP APIs log through access_log_settings.",
                )
            )
        return findings


# --- cloudtrail_prefix_outside_bucket_policy ----------------------------------


class CloudtrailPrefixOutsideBucketPolicyRule:
    """Detect a CloudTrail `s3_key_prefix` that the bucket policy's PutObject resource does not
    cover, which makes CloudTrail refuse the bucket."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        graph = ModuleGraph(file_input)
        findings: list[Finding] = []
        for trail in file_input.head_resources:
            if trail.kind is not Kind.RESOURCE or trail.type != "aws_cloudtrail":
                continue
            prefix = _literal(trail, "s3_key_prefix")
            if not prefix:
                continue
            bucket_attribute = trail.attributes.get("s3_bucket_name")
            if bucket_attribute is None:
                continue
            bucket_text = graph.value_text(trail, bucket_attribute)
            bucket_reference = re.match(r'(aws_s3_bucket\.[\w-]+(?:\["[^"]*"\])?)', bucket_text)
            if bucket_reference is None:
                continue
            bucket = bucket_reference.group(1)
            put_resources: list[str] = []
            policy_found = False
            for policy in graph.managed("aws_s3_bucket_policy"):
                policy_bucket = policy.attributes.get("bucket")
                if policy_bucket is None or not re.search(
                    re.escape(bucket) + r"(?![\w-])", graph.value_text(policy, policy_bucket)
                ):
                    continue
                document = policy.attributes.get("policy")
                if document is None:
                    continue
                document_text = graph.value_text(policy, document)
                sources = [policy]
                for name in re.findall(r"data\.aws_iam_policy_document\.([\w-]+)", document_text):
                    found = graph.find(Kind.DATA, "aws_iam_policy_document", name)
                    if found is None:
                        put_resources = []
                        policy_found = False
                        break
                    sources.append(found)
                else:
                    for source in sources:
                        for statement in graph.statements(source):
                            if not statement.allows:
                                continue
                            if not any(
                                identifier == "cloudtrail.amazonaws.com"
                                for identifier in statement.service_principals()
                            ):
                                continue
                            if not any(
                                action in ("s3:PutObject", "s3:*", "*")
                                for action in statement.actions
                            ):
                                continue
                            policy_found = True
                            put_resources.extend(statement.resources)
            if not policy_found or not put_resources:
                continue
            if any(_covers_prefix(resource_text, prefix) for resource_text in put_resources):
                continue
            findings.append(
                _finding(
                    file_input,
                    trail,
                    trail.attributes["s3_key_prefix"].range.start.line,
                    "cloudtrail_prefix_outside_bucket_policy",
                    f'{trail.address()} writes under the prefix "{prefix}/", but the bucket '
                    "policy only lets CloudTrail write to "
                    f"{', '.join(sorted(set(put_resources)))} — CloudTrail checks the policy "
                    "when the trail is created and fails with "
                    "InsufficientS3BucketPolicyException",
                    f'Write the PutObject resource as "<bucket arn>/{prefix}/AWSLogs/<account id>/*", '
                    "or remove s3_key_prefix.",
                )
            )
        return findings


def _covers_prefix(resource_text: str, prefix: str) -> bool:
    """Whether a PutObject resource covers objects under `<prefix>/AWSLogs/`."""
    if re.fullmatch(r'aws_s3_bucket\.[\w-]+(?:\["[^"]*"\])?\.arn', resource_text.strip()):
        return False  # the bucket itself, not its objects
    if "}/" in resource_text:
        path = resource_text.split("}/", 1)[1]  # the bucket is an interpolation
    elif ":::" in resource_text:
        path = resource_text.split(":::", 1)[1].partition("/")[2]
    else:
        return True  # not an S3 ARN this rule can read
    if not path:
        return False  # the bucket itself, not its objects
    first_segment = path.split("/", 1)[0]
    if "*" in first_segment or "${" in first_segment:
        return True  # a wildcard, or a prefix this rule cannot read
    return path.startswith(prefix.strip("/") + "/")


# --- cognito_mfa_without_factor --------------------------------------------------


class CognitoMfaWithoutFactorRule:
    """Detect a Cognito user pool with MFA ON or OPTIONAL and no MFA factor configured."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        graph = ModuleGraph(file_input)
        findings: list[Finding] = []
        for pool in file_input.head_resources:
            if pool.kind is not Kind.RESOURCE or pool.type != "aws_cognito_user_pool":
                continue
            values = [
                value
                for value in _possible_strings(graph, pool, "mfa_configuration")
                if value in ("ON", "OPTIONAL")
            ]
            if not values:
                continue
            block_types = {block.type for block in pool.blocks}
            has_totp = any(
                block.type == "software_token_mfa_configuration"
                and _literal(block, "enabled") != "false"
                for block in pool.blocks
            )
            if (
                has_totp
                or "sms_configuration" in block_types
                or "email_mfa_configuration" in block_types
            ):
                continue
            findings.append(
                _finding(
                    file_input,
                    pool,
                    pool.attributes["mfa_configuration"].range.start.line,
                    "cognito_mfa_without_factor",
                    f'{pool.address()} can set mfa_configuration to "{values[0]}" but configures no '
                    "MFA factor — Cognito requires TOTP, SMS or email MFA to enable MFA, so the "
                    "apply fails with InvalidParameterException",
                    "Add `software_token_mfa_configuration { enabled = true }` (or an "
                    "sms_configuration).",
                )
            )
        return findings
