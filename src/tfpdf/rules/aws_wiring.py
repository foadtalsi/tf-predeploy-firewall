"""Wiring between AWS resources that applies cleanly and then does not work.

An EventBridge rule can target a queue whose policy does not let EventBridge write to it; an
alarm can publish to a topic encrypted with a key CloudWatch may not use. AWS accepts both, and
every event is then dropped without an error anywhere a team looks. These rules follow the
references between the resources of a module to find such gaps. They report only what they can
read: a policy that comes from a variable or a file counts as granting everything.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ..parser import Kind, NestedBlock, Resource
from ..report.finding import Category, Finding, Severity
from ..schema import KnowledgeBase
from .aws_graph import ModuleGraph, Reference
from .base import FileInput


@dataclass(frozen=True, slots=True)
class Delivery:
    """A resource that makes an AWS service send something to a target."""

    publisher: Resource
    #: The service principal that sends: "events.amazonaws.com".
    service: str
    target: Reference


def _literal(block: NestedBlock | Resource, name: str) -> str | None:
    attribute = block.attributes.get(name)
    if attribute is None or not attribute.is_literal:
        return None
    return attribute.raw_value


def deliveries(graph: ModuleGraph) -> list[Delivery]:
    """Every service delivery the module configures, to SNS topics, SQS queues and Lambda
    functions."""
    found: list[Delivery] = []

    def add(publisher: Resource, service: str, references: set[Reference], *types: str) -> None:
        for reference in sorted(references, key=Reference.address):
            if reference.type in types:
                found.append(Delivery(publisher, service, reference))

    for alarm in graph.managed("aws_cloudwatch_metric_alarm", "aws_cloudwatch_composite_alarm"):
        for name in ("alarm_actions", "ok_actions", "insufficient_data_actions"):
            add(
                alarm,
                "cloudwatch.amazonaws.com",
                graph.attribute_references(alarm, name),
                "aws_sns_topic",
            )
    for subscription in graph.managed("aws_db_event_subscription"):
        add(
            subscription,
            "events.rds.amazonaws.com",
            graph.attribute_references(subscription, "sns_topic"),
            "aws_sns_topic",
        )
    for target in graph.managed("aws_cloudwatch_event_target"):
        add(
            target,
            "events.amazonaws.com",
            graph.attribute_references(target, "arn"),
            "aws_sns_topic",
            "aws_sqs_queue",
            "aws_lambda_function",
        )
    for notification in graph.managed("aws_s3_bucket_notification"):
        add(
            notification,
            "s3.amazonaws.com",
            graph.block_attribute_references(notification, "topic", "topic_arn"),
            "aws_sns_topic",
        )
        add(
            notification,
            "s3.amazonaws.com",
            graph.block_attribute_references(notification, "queue", "queue_arn"),
            "aws_sqs_queue",
        )
        add(
            notification,
            "s3.amazonaws.com",
            graph.block_attribute_references(
                notification, "lambda_function", "lambda_function_arn"
            ),
            "aws_lambda_function",
        )
    for subscription in graph.managed("aws_sns_topic_subscription"):
        protocol = _literal(subscription, "protocol")
        if protocol == "sqs":
            add(
                subscription,
                "sns.amazonaws.com",
                graph.attribute_references(subscription, "endpoint"),
                "aws_sqs_queue",
            )
        elif protocol == "lambda":
            add(
                subscription,
                "sns.amazonaws.com",
                graph.attribute_references(subscription, "endpoint"),
                "aws_lambda_function",
            )
    for log_filter in graph.managed("aws_cloudwatch_log_subscription_filter"):
        add(
            log_filter,
            "logs.amazonaws.com",
            graph.attribute_references(log_filter, "destination_arn"),
            "aws_lambda_function",
        )
    return found


def _service_pattern(service: str) -> re.Pattern[str]:
    """Match a service principal as written, with or without a region in it:
    logs.amazonaws.com, logs.eu-west-3.amazonaws.com, logs.${local.region}.amazonaws.com, or with
    the suffix of the partition: logs.${data.aws_partition.current.dns_suffix}."""
    short = service.removesuffix(".amazonaws.com")
    return re.compile(
        r"(?<![\w.-])"
        + re.escape(short)
        + r"(?:\.[a-z0-9-]+|\.\$\{[^}]+\})?\.(?:amazonaws\.com(?:\.cn)?\b|\$\{[^}]*dns_suffix\})"
    )


_WILDCARD_PRINCIPAL_RE = re.compile(
    r'identifiers\s*=\s*\[\s*"\*"\s*\]|Principal"?\s*[=:]\s*"\*"|"?AWS"?\s*[=:]\s*"\*"'
)


def _grants(policy_text: str, service: str) -> bool:
    """Whether a policy names the service principal, or anyone."""
    if _WILDCARD_PRINCIPAL_RE.search(policy_text):
        return True
    return _service_pattern(service).search(policy_text) is not None


def _same_resource(reference: Reference, resource: Resource) -> bool:
    return reference.type == resource.type and reference.name == resource.name


def _join(addresses: list[str]) -> str:
    unique = list(dict.fromkeys(addresses))
    if len(unique) > 3:
        return ", ".join(unique[:3]) + f" and {len(unique) - 3} more"
    return ", ".join(unique)


# --- kms_key_policy_missing_service_principal ---------------------------------

#: AWS managed keys whose policy no other service can be added to.
_AWS_MANAGED_KEY_RE = re.compile(r"alias/aws/(sns|sqs)\b")


class KmsKeyPolicyMissingServicePrincipalRule:
    """Detect an SNS topic or SQS queue encrypted with a KMS key that a service delivering to
    it may not use: the service then drops every message."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        graph = ModuleGraph(file_input)
        by_target: dict[tuple[str, str], list[Delivery]] = {}
        for delivery in deliveries(graph):
            if delivery.target.type in ("aws_sns_topic", "aws_sqs_queue"):
                by_target.setdefault((delivery.target.type, delivery.target.name), []).append(
                    delivery
                )
        findings: list[Finding] = self._cloudfront_buckets(file_input, graph)
        for target in file_input.head_resources:
            if target.kind is not Kind.RESOURCE:
                continue
            target_deliveries = by_target.get((target.type, target.name))
            if not target_deliveries:
                continue
            key_attribute = target.attributes.get("kms_master_key_id")
            if key_attribute is None:
                continue
            key_text = graph.value_text(target, key_attribute)
            managed = _AWS_MANAGED_KEY_RE.search(key_text)
            if managed is not None:
                missing = target_deliveries
                key_name = f"the AWS managed key alias/aws/{managed.group(1)}"
                reason = "its policy cannot grant another service"
            else:
                keys = [
                    reference
                    for reference in graph.references(target, key_text)
                    if reference.type == "aws_kms_key"
                ]
                if len(keys) != 1:
                    continue
                key = graph.find(Kind.RESOURCE, "aws_kms_key", keys[0].name)
                if key is None:
                    continue
                policy_text = self._key_policy(graph, key)
                if policy_text is None:
                    continue
                missing = [d for d in target_deliveries if not _grants(policy_text, d.service)]
                key_name = key.address()
                reason = "its key policy does not name that service"
            if not missing:
                continue
            services = sorted({delivery.service for delivery in missing})
            publishers = _join([delivery.publisher.address() for delivery in missing])
            findings.append(
                Finding(
                    file=file_input.path,
                    line=key_attribute.range.start.line or target.def_range.start.line,
                    category=Category.TUTORIAL_PATTERN,
                    rule_name="kms_key_policy_missing_service_principal",
                    severity=Severity.HIGH,
                    resource=target.address(),
                    message=(
                        f"{target.address()} is encrypted with {key_name}, and {publishers} "
                        f"deliver to it through {', '.join(services)} — {reason}, so the service "
                        "cannot encrypt the messages and drops every one of them without an error"
                    ),
                    suggestion=(
                        "Add a key policy statement allowing "
                        + ", ".join(services)
                        + " kms:GenerateDataKey* and kms:Decrypt (with an aws:SourceAccount "
                        "condition), or encrypt with a customer managed key that does."
                    ),
                )
            )
        return findings

    def _cloudfront_buckets(self, file_input: FileInput, graph: ModuleGraph) -> list[Finding]:
        """CloudFront reading, through origin access control, a bucket whose default
        encryption uses a key CloudFront may not decrypt with: every object returns 403."""
        readers: dict[tuple[str, str], list[tuple[Resource, Reference]]] = {}
        for distribution in graph.managed("aws_cloudfront_distribution"):
            for origin in distribution.blocks:
                if origin.type != "origin" or "origin_access_control_id" not in origin.attributes:
                    continue
                domain = origin.attributes.get("domain_name")
                if domain is None:
                    continue
                for reference in graph.references(
                    distribution, graph.value_text(distribution, domain)
                ):
                    if reference.type == "aws_s3_bucket":
                        readers.setdefault((reference.type, reference.name), []).append(
                            (distribution, reference)
                        )
        findings: list[Finding] = []
        for encryption in file_input.head_resources:
            if (
                encryption.kind is not Kind.RESOURCE
                or encryption.type != "aws_s3_bucket_server_side_encryption_configuration"
            ):
                continue
            buckets = [
                reference
                for reference in graph.attribute_references(encryption, "bucket")
                if reference.type == "aws_s3_bucket"
            ]
            distributions = [
                reader
                for bucket in buckets
                for reader in readers.get((bucket.type, bucket.name), [])
            ]
            if not distributions:
                continue
            keys = {
                reference.name
                for reference in graph.block_attribute_references(
                    encryption, "apply_server_side_encryption_by_default", "kms_master_key_id"
                )
                if reference.type == "aws_kms_key"
            }
            if len(keys) != 1:
                continue
            key = graph.find(Kind.RESOURCE, "aws_kms_key", next(iter(keys)))
            if key is None:
                continue
            policy_text = self._key_policy(graph, key)
            if policy_text is None or _grants(policy_text, "cloudfront.amazonaws.com"):
                continue
            readers_text = _join([distribution.address() for distribution, _ in distributions])
            bucket_text = _join([reference.address() for _, reference in distributions])
            findings.append(
                Finding(
                    file=file_input.path,
                    line=encryption.def_range.start.line,
                    category=Category.TUTORIAL_PATTERN,
                    rule_name="kms_key_policy_missing_service_principal",
                    severity=Severity.HIGH,
                    resource=encryption.address(),
                    message=(
                        f"{readers_text} read {bucket_text} through origin access "
                        f"control, but its objects are encrypted with {key.address()}, whose key "
                        "policy does not name cloudfront.amazonaws.com — CloudFront cannot "
                        "decrypt them and answers 403 for every object"
                    ),
                    suggestion=(
                        "Allow cloudfront.amazonaws.com kms:Decrypt in the key policy with an "
                        "aws:SourceArn condition on the distribution, or encrypt the bucket with "
                        "SSE-S3."
                    ),
                )
            )
        return findings

    @staticmethod
    def _key_policy(graph: ModuleGraph, key: Resource) -> str | None:
        texts: list[str] = []
        for key_policy in graph.managed("aws_kms_key_policy"):
            if any(
                _same_resource(reference, key)
                for reference in graph.attribute_references(key_policy, "key_id")
            ):
                text = graph.policy_text(key_policy)
                if text is None:
                    return None
                texts.append(text)
        if texts:
            return "\n".join(texts)
        return graph.policy_text(key)


# --- queue_or_topic_policy_missing_publisher --------------------------------------

#: The services whose delivery the target's own resource policy has to allow. CloudWatch
#: alarms and RDS events publish to a topic of the same account through its default policy.
_POLICY_REQUIRED = {
    "aws_sqs_queue": ("events.amazonaws.com", "s3.amazonaws.com", "sns.amazonaws.com"),
    "aws_sns_topic": ("events.amazonaws.com", "s3.amazonaws.com"),
}
_POLICY_RESOURCES = {
    "aws_sqs_queue": ("aws_sqs_queue_policy", "queue_url"),
    "aws_sns_topic": ("aws_sns_topic_policy", "arn"),
}


class QueueOrTopicPolicyMissingPublisherRule:
    """Detect an SQS queue or SNS topic that a service delivers to while its resource policy
    does not allow that service: every delivery is refused."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        graph = ModuleGraph(file_input)
        findings: list[Finding] = []
        all_deliveries = deliveries(graph)
        for target in file_input.head_resources:
            if target.kind is not Kind.RESOURCE or target.type not in _POLICY_REQUIRED:
                continue
            target_deliveries = [
                delivery
                for delivery in all_deliveries
                if _same_resource(delivery.target, target)
                and delivery.service in _POLICY_REQUIRED[target.type]
            ]
            if not target_deliveries:
                continue
            policy_texts = self._policies(graph, target)
            if policy_texts is None:
                continue
            combined = "\n".join(policy_texts)
            missing = [d for d in target_deliveries if not _grants(combined, d.service)]
            if not missing:
                continue
            services = sorted({delivery.service for delivery in missing})
            policy_type = _POLICY_RESOURCES[target.type][0]
            state = (
                f"its {policy_type} does not allow {', '.join(services)}"
                if policy_texts
                else f"it has no {policy_type}, so only its own account may write to it"
            )
            findings.append(
                Finding(
                    file=file_input.path,
                    line=target.def_range.start.line,
                    category=Category.TUTORIAL_PATTERN,
                    rule_name="queue_or_topic_policy_missing_publisher",
                    severity=Severity.HIGH,
                    resource=target.address(),
                    message=(
                        f"{_join([d.publisher.address() for d in missing])} deliver to "
                        f"{target.address()} through {', '.join(services)}, but {state} — "
                        "every delivery is refused and the events are lost without an error"
                    ),
                    suggestion=(
                        f"Add a statement to the {policy_type} allowing "
                        + ", ".join(services)
                        + (" sqs:SendMessage" if target.type == "aws_sqs_queue" else " sns:Publish")
                        + ", with an aws:SourceArn condition naming the sender."
                    ),
                )
            )
        return findings

    @staticmethod
    def _policies(graph: ModuleGraph, target: Resource) -> list[str] | None:
        """The texts of every policy attached to the target, or None if one is unreadable."""
        texts: list[str] = []
        inline = graph.policy_text(target)
        if inline is None:
            return None
        if inline:
            texts.append(inline)
        policy_type, argument = _POLICY_RESOURCES[target.type]
        for policy in graph.managed(policy_type):
            if not any(
                _same_resource(reference, target)
                for reference in graph.attribute_references(policy, argument)
            ):
                continue
            text = graph.policy_text(policy)
            if text is None:
                return None
            texts.append(text)
        return texts


# --- lambda_missing_invoke_permission -----------------------------------------


class LambdaMissingInvokePermissionRule:
    """Detect a service wired to invoke a Lambda function with no aws_lambda_permission letting
    that service invoke it."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        graph = ModuleGraph(file_input)
        permissions: list[tuple[set[Reference], str | None]] = []
        for permission in graph.managed("aws_lambda_permission"):
            principal = permission.attributes.get("principal")
            principal_text = (
                None
                if principal is None
                else (
                    principal.raw_value
                    if principal.is_literal
                    else graph.expanded_text(permission, graph.value_text(permission, principal))
                )
            )
            if (
                principal is not None
                and not principal.is_literal
                and "amazonaws.com" not in (principal_text or "")
            ):
                principal_text = None  # a variable: it may name any service
            permissions.append(
                (graph.attribute_references(permission, "function_name"), principal_text)
            )
        findings: list[Finding] = []
        reported: set[tuple[str, str, str]] = set()
        for delivery in deliveries(graph):
            if delivery.target.type != "aws_lambda_function":
                continue
            if delivery.publisher.file != file_input.path:
                continue
            if delivery.publisher not in file_input.head_resources:
                continue
            if self._permitted(delivery, permissions):
                continue
            key = (delivery.publisher.address(), delivery.service, delivery.target.address())
            if key in reported:
                continue
            reported.add(key)
            apply_fails = delivery.publisher.type in (
                "aws_s3_bucket_notification",
                "aws_cloudwatch_log_subscription_filter",
            )
            outcome = (
                "the apply fails because AWS validates the destination"
                if apply_fails
                else "every invocation is refused and the events are lost without an error"
            )
            findings.append(
                Finding(
                    file=file_input.path,
                    line=delivery.publisher.def_range.start.line,
                    category=Category.TUTORIAL_PATTERN,
                    rule_name="lambda_missing_invoke_permission",
                    severity=Severity.HIGH,
                    resource=delivery.publisher.address(),
                    message=(
                        f"{delivery.publisher.address()} makes {delivery.service} invoke "
                        f"{delivery.target.address()}, but no aws_lambda_permission lets "
                        f"{delivery.service} invoke that function — {outcome}"
                    ),
                    suggestion=(
                        f'Add an aws_lambda_permission with principal = "{delivery.service}", '
                        'action = "lambda:InvokeFunction" and source_arn set to the sender.'
                    ),
                )
            )
        return findings

    @staticmethod
    def _permitted(
        delivery: Delivery, permissions: list[tuple[set[Reference], str | None]]
    ) -> bool:
        target = delivery.target
        for functions, principal in permissions:
            if not any(
                function.type == target.type
                and function.name == target.name
                and (not function.key or not target.key or function.key == target.key)
                for function in functions
            ):
                continue
            if principal is None or _service_pattern(delivery.service).search(principal):
                return True
        return False


# --- cloudfront_spa_error_page_masks_api -----------------------------------------


class CloudfrontSpaErrorPageMasksApiRule:
    """Detect a distribution that rewrites 403/404 errors to a 200 page while also serving an
    API: the rewrite applies to every path, so API errors reach clients as 200 HTML."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for distribution in file_input.head_resources:
            if (
                distribution.kind is not Kind.RESOURCE
                or distribution.type != "aws_cloudfront_distribution"
            ):
                continue
            rewrites = [
                block
                for block in distribution.blocks
                if block.type == "custom_error_response"
                and _literal(block, "error_code") in ("403", "404")
                and _literal(block, "response_code") == "200"
            ]
            if not rewrites:
                continue
            custom_origins = {
                _literal(block, "origin_id")
                for block in distribution.blocks
                if block.type == "origin"
                and any(child.type == "custom_origin_config" for child in block.blocks)
            }
            api_paths = [
                _literal(block, "path_pattern") or ""
                for block in distribution.blocks
                if block.type == "ordered_cache_behavior"
                and (
                    "api" in (_literal(block, "path_pattern") or "").lower()
                    or _literal(block, "target_origin_id") in custom_origins - {None}
                )
            ]
            if not api_paths:
                continue
            codes = ", ".join(sorted({_literal(block, "error_code") or "" for block in rewrites}))
            findings.append(
                Finding(
                    file=file_input.path,
                    line=rewrites[0].range.start.line,
                    category=Category.TUTORIAL_PATTERN,
                    rule_name="cloudfront_spa_error_page_masks_api",
                    severity=Severity.MEDIUM,
                    resource=distribution.address(),
                    message=(
                        f"{distribution.address()} turns {codes} errors into a 200 response for "
                        f"the whole distribution, including {', '.join(api_paths)} — an API "
                        "call refused or not found returns 200 with the HTML page, which clients "
                        "read as success"
                    ),
                    suggestion=(
                        "Serve the single-page app's fallback with a CloudFront Function on the "
                        "default behavior instead of custom_error_response, or move the API to "
                        "its own distribution."
                    ),
                )
            )
        return findings


# --- security_group_inline_and_standalone_rules -----------------------------------

_STANDALONE_RULE_DIRECTIONS = {
    "aws_vpc_security_group_ingress_rule": "ingress",
    "aws_vpc_security_group_egress_rule": "egress",
}


class SecurityGroupInlineAndStandaloneRulesRule:
    """Detect a security group managing a direction with inline blocks while standalone rule
    resources also add rules in that direction."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        graph = ModuleGraph(file_input)
        standalone: list[tuple[Resource, str]] = []
        for rule in graph.managed("aws_security_group_rule", *_STANDALONE_RULE_DIRECTIONS):
            direction = _STANDALONE_RULE_DIRECTIONS.get(rule.type) or _literal(rule, "type")
            if direction in ("ingress", "egress"):
                standalone.append((rule, direction))
        findings: list[Finding] = []
        for group in file_input.head_resources:
            if group.kind is not Kind.RESOURCE or group.type != "aws_security_group":
                continue
            # `ingress = []` is inline too: it says that the group has no rule at all.
            inline_directions = {"ingress", "egress"} & {
                *group.attributes,
                *(block.type for block in group.blocks),
            } | {
                block.labels[0]
                for block in group.blocks
                if block.type == "dynamic"
                and block.labels
                and block.labels[0] in ("ingress", "egress")
            }
            if not inline_directions:
                continue
            conflicting = [
                rule.address()
                for rule, direction in standalone
                if direction in inline_directions
                and any(
                    _same_resource(reference, group)
                    for reference in graph.attribute_references(rule, "security_group_id")
                )
            ]
            if not conflicting:
                continue
            findings.append(
                Finding(
                    file=file_input.path,
                    line=group.def_range.start.line,
                    category=Category.TUTORIAL_PATTERN,
                    rule_name="security_group_inline_and_standalone_rules",
                    severity=Severity.HIGH,
                    resource=group.address(),
                    message=(
                        f"{group.address()} declares inline {' and '.join(sorted(inline_directions))} "
                        f"rules while {_join(conflicting)} add rules to it — the inline blocks own "
                        "the whole rule set, so every apply deletes the standalone rules and the "
                        "next one adds them back, cutting traffic in between"
                    ),
                    suggestion=(
                        "Move the inline ingress/egress blocks into standalone rule resources, "
                        "or fold the standalone rules into the inline blocks; never both."
                    ),
                )
            )
        return findings
