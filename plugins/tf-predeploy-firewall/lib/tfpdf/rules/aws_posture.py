"""AWS settings that plan and apply cleanly and then expose data, lose evidence or break under
production load.

Generated Terraform that was asked to be "production-ready" gets the obvious switches right
(encryption on, public access blocked) and misses the second row: the CORS origin left at "*",
the Cognito pool still sending mail through Cognito's 50-a-day allowance, the SQS consumer that
replays a whole batch when one message fails. Each rule here reads one such setting.

Several of these rules report an absent setting, which the guard categories avoid on principle.
They are kept to settings whose absence is a decision AWS cannot make for the reader (access
logs, a WAF, a customer managed key), they start `experimental`, so they never block a merge,
and they are severity low unless the absence breaks something.
"""

from __future__ import annotations

import re

from .. import cloudname
from ..parser import Attribute, Kind, NestedBlock, Resource
from ..report.finding import Category, Finding, Severity
from ..schema import KnowledgeBase
from .aws_graph import ModuleGraph
from .base import FileInput


def _literal(holder: Resource | NestedBlock, name: str) -> str | None:
    """Return an argument's statically known value, including one read from a variable default."""
    attribute = holder.attributes.get(name)
    if attribute is None or not attribute.is_literal:
        return None
    return attribute.raw_value


def _elements(attribute: Attribute | None) -> list[str]:
    """Return the known elements of a list argument, or [] when it is not statically known."""
    if attribute is None or not attribute.is_literal:
        return []
    if attribute.elements:
        return list(attribute.elements)
    return [attribute.raw_value] if attribute.raw_value else []


def _blocks(resource: Resource, block_type: str) -> list[NestedBlock]:
    return [block for block in resource.blocks if block.type == block_type]


def _line(resource: Resource, attribute: Attribute | None = None) -> int:
    if attribute is not None and attribute.range.start.line:
        return attribute.range.start.line
    return resource.def_range.start.line


def _finding(
    file_input: FileInput,
    resource: Resource,
    line: int,
    rule_name: str,
    category: Category,
    severity: Severity,
    message: str,
    suggestion: str,
) -> Finding:
    return Finding(
        file=file_input.path,
        line=line,
        category=category,
        rule_name=rule_name,
        severity=severity,
        resource=resource.address(),
        cloud_name=cloudname.of(resource),
        message=message,
        suggestion=suggestion,
    )


def _managed(file_input: FileInput, *types: str) -> list[Resource]:
    return [
        resource
        for resource in file_input.head_resources
        if resource.kind is Kind.RESOURCE and resource.type in types
    ]


def _referenced_names(graph: ModuleGraph, resource_type: str, *types: str) -> set[str]:
    """Names of `resource_type` resources that any resource of `types` references anywhere."""
    names: set[str] = set()
    for resource in graph.managed(*types):
        for reference in graph.references(resource, graph.resource_text(resource)):
            if reference.type == resource_type:
                names.add(reference.name)
    return names


# --- s3_cors_wildcard_origin_write --------------------------------------------------------------

_WRITE_METHODS = ("PUT", "POST", "DELETE")


class S3CorsWildcardOriginWriteRule:
    """Detect an S3 CORS rule that lets any origin write: allowed_origins "*" with PUT, POST or
    DELETE. The origins are read through variable defaults."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for resource in _managed(file_input, "aws_s3_bucket_cors_configuration", "aws_s3_bucket"):
            for block in _blocks(resource, "cors_rule"):
                origins_attribute = block.attributes.get("allowed_origins")
                if "*" not in _elements(origins_attribute):
                    continue
                methods = [m.upper() for m in _elements(block.attributes.get("allowed_methods"))]
                written = [m for m in _WRITE_METHODS if m in methods]
                if not written:
                    continue
                via = (
                    f", from {origins_attribute.resolved_from}"
                    if origins_attribute is not None and origins_attribute.resolved_from
                    else ""
                )
                findings.append(
                    _finding(
                        file_input,
                        resource,
                        _line(resource, origins_attribute),
                        "s3_cors_wildcard_origin_write",
                        Category.PUBLIC_EXPOSURE,
                        Severity.MEDIUM,
                        f'{resource.address()} allows every origin ("*"{via}) to send '
                        f"{', '.join(written)} requests — any web page a user visits can then use "
                        "their presigned URLs or credentials to write to the bucket from the "
                        "browser",
                        "List the application's own origins in allowed_origins, e.g. "
                        '["https://app.example.com"], and keep "*" only for read-only GET/HEAD.',
                    )
                )
        return findings


# --- ecs_exec_enabled ------------------------------------------------------------------------------


class EcsExecEnabledRule:
    """Detect an ECS service with ECS Exec (`enable_execute_command = true`)."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for service in _managed(file_input, "aws_ecs_service"):
            if _literal(service, "enable_execute_command") != "true":
                continue
            findings.append(
                _finding(
                    file_input,
                    service,
                    _line(service, service.attributes.get("enable_execute_command")),
                    "ecs_exec_enabled",
                    Category.HARDENING_MISSING,
                    Severity.LOW,
                    f"{service.address()} sets enable_execute_command = true — anyone allowed "
                    "ecs:ExecuteCommand gets an interactive shell in production containers, with "
                    "the task role's credentials and the secrets in its environment",
                    "Leave ECS Exec off in production and enable it per incident, or restrict "
                    "ecs:ExecuteCommand to a break-glass role and turn on its session logging "
                    "(execute_command_configuration on the cluster).",
                )
            )
        return findings


# --- db_password_in_state ------------------------------------------------------------------------

_PASSWORD_ARGUMENTS = {
    "aws_db_instance": "password",
    "aws_rds_cluster": "master_password",
    "aws_docdb_cluster": "master_password",
    "aws_redshift_cluster": "master_password",
}
#: Types where the service can generate and rotate the password in Secrets Manager itself.
_MANAGED_PASSWORD_TYPES = frozenset({"aws_db_instance", "aws_rds_cluster", "aws_redshift_cluster"})


class DbPasswordInStateRule:
    """Detect a database master password passed as an argument, which Terraform keeps in clear
    text in its state. A literal password is left to hardcoded_credential."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for database in _managed(file_input, *_PASSWORD_ARGUMENTS):
            argument = _PASSWORD_ARGUMENTS[database.type]
            password = database.attributes.get(argument)
            # A literal, written inline or as a variable default, is hardcoded_credential's.
            if password is None or password.is_literal:
                continue
            if _literal(database, "manage_master_user_password") == "true":
                continue
            generated = "random_password" in password.reference_roots
            source = (
                "a random_password result, which is itself stored in the state"
                if generated
                else "an argument"
            )
            if database.type in _MANAGED_PASSWORD_TYPES:
                suggestion = (
                    "Set manage_master_user_password = true and remove the password argument: "
                    "the service then generates the password, keeps it in Secrets Manager and "
                    "rotates it, and Terraform never sees it. With Terraform 1.11 or later, a "
                    f"write-only {argument}_wo argument is the other way to keep it out of state."
                )
            else:
                suggestion = (
                    f"Use the write-only {argument}_wo argument (Terraform 1.11 or later) so the "
                    "value is never written to the state."
                )
            findings.append(
                _finding(
                    file_input,
                    database,
                    _line(database, password),
                    "db_password_in_state",
                    Category.TUTORIAL_PATTERN,
                    Severity.MEDIUM,
                    f"{database.address()} receives its master password as {source} — "
                    "Terraform writes it in clear text to the state, so everyone who can read "
                    "the state bucket can log in to the database",
                    suggestion,
                )
            )
        return findings


# --- sns_topic_not_encrypted / sns_aws_managed_key_unusable_by_publisher -------------------------

#: Resources whose AWS service publishes to a topic and cannot use the AWS managed key
#: alias/aws/sns, whose key policy only trusts principals of the same account. The publish is
#: refused and nothing reports it.
_PUBLISHERS_REFUSED_BY_AWS_MANAGED_KEY = {
    "aws_cloudwatch_metric_alarm": ("alarm_actions", "ok_actions", "insufficient_data_actions"),
    "aws_cloudwatch_composite_alarm": ("alarm_actions", "ok_actions", "insufficient_data_actions"),
    "aws_db_event_subscription": ("sns_topic",),
}


class SnsTopicEncryptionRule:
    """Detect an SNS topic with no encryption, and a topic encrypted with the AWS managed key that
    a CloudWatch alarm or an RDS event subscription publishes to."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        topics = _managed(file_input, "aws_sns_topic")
        if not topics:
            return []
        graph = ModuleGraph(file_input)
        publishers_by_topic: dict[str, list[str]] = {}
        for resource_type, arguments in _PUBLISHERS_REFUSED_BY_AWS_MANAGED_KEY.items():
            for publisher in graph.managed(resource_type):
                for argument in arguments:
                    for reference in graph.attribute_references(publisher, argument):
                        if reference.type == "aws_sns_topic":
                            publishers_by_topic.setdefault(reference.name, []).append(
                                publisher.address()
                            )

        findings: list[Finding] = []
        for topic in topics:
            key = topic.attributes.get("kms_master_key_id")
            publishers = sorted(set(publishers_by_topic.get(topic.name, [])))
            if key is None or (key.is_literal and not key.raw_value):
                findings.append(
                    _finding(
                        file_input,
                        topic,
                        _line(topic),
                        "sns_topic_not_encrypted",
                        Category.ENCRYPTION_DISABLED,
                        Severity.LOW,
                        f"{topic.address()} has no kms_master_key_id, so its messages are stored "
                        "unencrypted",
                        "Set kms_master_key_id to a customer managed key whose key policy lets "
                        "the publishing services (cloudwatch.amazonaws.com, events.amazonaws.com, "
                        "...) use it. The AWS managed alias/aws/sns does not work for CloudWatch "
                        "alarms or RDS events.",
                    )
                )
                continue
            if key.is_literal and key.raw_value == "alias/aws/sns" and publishers:
                shown = ", ".join(publishers[:3]) + (
                    f" and {len(publishers) - 3} more" if len(publishers) > 3 else ""
                )
                findings.append(
                    _finding(
                        file_input,
                        topic,
                        _line(topic, key),
                        "sns_aws_managed_key_unusable_by_publisher",
                        Category.TUTORIAL_PATTERN,
                        Severity.MEDIUM,
                        f'{topic.address()} is encrypted with the AWS managed key "alias/aws/sns", '
                        f"but {shown} publish to it — their services cannot use that key, so "
                        "every notification is dropped without an error",
                        "Encrypt the topic with a customer managed aws_kms_key whose policy "
                        "allows kms:Decrypt and kms:GenerateDataKey* to cloudwatch.amazonaws.com "
                        "(and events.rds.amazonaws.com for RDS events).",
                    )
                )
        return findings


# --- access_logging_missing ----------------------------------------------------------------------


def _is_application_load_balancer(balancer: Resource) -> bool:
    kind = balancer.attributes.get("load_balancer_type")
    return kind is None or (kind.is_literal and kind.raw_value == "application")


def _is_internet_facing(balancer: Resource) -> bool:
    internal = balancer.attributes.get("internal")
    return internal is None or (internal.is_literal and internal.raw_value == "false")


class AccessLoggingMissingRule:
    """Detect an S3 bucket, an application load balancer or a CloudFront distribution that keeps
    no access log."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        candidates = _managed(
            file_input, "aws_s3_bucket", "aws_lb", "aws_alb", "aws_cloudfront_distribution"
        )
        if not candidates:
            return []
        graph = ModuleGraph(file_input)
        buckets_with_logging = _referenced_names(graph, "aws_s3_bucket", "aws_s3_bucket_logging")
        # A bucket that receives logs is the end of the chain: logging its own access would
        # log the log writes.
        log_buckets: set[str] = set()
        for logging in graph.managed("aws_s3_bucket_logging"):
            log_buckets |= {
                r.name
                for r in graph.attribute_references(logging, "target_bucket")
                if r.type == "aws_s3_bucket"
            }
        for resource in graph.managed("aws_lb", "aws_alb", "aws_cloudfront_distribution"):
            for block_type in ("access_logs", "logging_config"):
                log_buckets |= {
                    r.name
                    for r in graph.block_attribute_references(resource, block_type, "bucket")
                    if r.type == "aws_s3_bucket"
                }
        distributions_with_v2_logging = _referenced_names(
            graph, "aws_cloudfront_distribution", "aws_cloudwatch_log_delivery_source"
        )

        findings: list[Finding] = []
        for resource in candidates:
            message = ""
            suggestion = ""
            if resource.type == "aws_s3_bucket":
                if (
                    resource.name in buckets_with_logging
                    or resource.name in log_buckets
                    or _blocks(resource, "logging")
                ):
                    continue
                message = (
                    f"{resource.address()} has no server access logging "
                    "(no aws_s3_bucket_logging refers to it), so reads and writes of its objects "
                    "leave no record to investigate"
                )
                suggestion = (
                    "Add an aws_s3_bucket_logging resource sending its access logs to a "
                    "dedicated log bucket, or record data events in CloudTrail."
                )
            elif resource.type in ("aws_lb", "aws_alb"):
                if not _is_application_load_balancer(resource):
                    continue
                if any(_literal(b, "enabled") != "false" for b in _blocks(resource, "access_logs")):
                    continue
                message = (
                    f"{resource.address()} has no access_logs block, so the requests it served "
                    "(client IP, path, status, latency) are not recorded anywhere"
                )
                suggestion = "access_logs {\n  bucket  = aws_s3_bucket.logs.id\n  enabled = true\n}"
            else:
                if _blocks(resource, "logging_config") or (
                    resource.name in distributions_with_v2_logging
                ):
                    continue
                message = (
                    f"{resource.address()} has no logging_config, so the requests it served are "
                    "not recorded anywhere"
                )
                suggestion = (
                    "Add a logging_config block (or CloudFront standard logging v2 with an "
                    "aws_cloudwatch_log_delivery_source) sending access logs to a log bucket."
                )
            findings.append(
                _finding(
                    file_input,
                    resource,
                    _line(resource),
                    "access_logging_missing",
                    Category.AUDIT_DISABLED,
                    Severity.LOW,
                    message,
                    suggestion,
                )
            )
        return findings


# --- waf_missing ---------------------------------------------------------------------------------


class WafMissingRule:
    """Detect an internet-facing application load balancer or a CloudFront distribution with no
    web ACL in front of it."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        candidates = _managed(file_input, "aws_lb", "aws_alb", "aws_cloudfront_distribution")
        if not candidates:
            return []
        graph = ModuleGraph(file_input)
        protected: set[tuple[str, str]] = set()
        for association in graph.managed(
            "aws_wafv2_web_acl_association", "aws_wafregional_web_acl_association"
        ):
            for argument in ("resource_arn",):
                for reference in graph.attribute_references(association, argument):
                    protected.add((reference.type, reference.name))

        findings: list[Finding] = []
        for resource in candidates:
            if resource.type == "aws_cloudfront_distribution":
                if "web_acl_id" in resource.attributes:
                    continue
                message = (
                    f"{resource.address()} has no web_acl_id, so no AWS WAF rule set filters "
                    "the requests it forwards (injection, bad bots, request floods)"
                )
                suggestion = (
                    'Create an aws_wafv2_web_acl with scope = "CLOUDFRONT" (in us-east-1) and '
                    "set web_acl_id to its arn; the AWS managed rule groups are a sound start."
                )
            else:
                if not (_is_application_load_balancer(resource) and _is_internet_facing(resource)):
                    continue
                if (resource.type, resource.name) in protected:
                    continue
                message = (
                    f"{resource.address()} is an internet-facing application load balancer with "
                    "no aws_wafv2_web_acl_association, so no AWS WAF rule set filters the "
                    "requests it forwards"
                )
                suggestion = (
                    'Create an aws_wafv2_web_acl with scope = "REGIONAL" and an '
                    "aws_wafv2_web_acl_association whose resource_arn is this load balancer."
                )
            findings.append(
                _finding(
                    file_input,
                    resource,
                    _line(resource),
                    "waf_missing",
                    Category.PUBLIC_EXPOSURE,
                    Severity.LOW,
                    message,
                    suggestion,
                )
            )
        return findings


# --- subnet_public_ip_on_launch ------------------------------------------------------------------


class SubnetPublicIpOnLaunchRule:
    """Detect a subnet that gives every instance launched in it a public IP address."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for subnet in _managed(file_input, "aws_subnet", "aws_default_subnet"):
            if _literal(subnet, "map_public_ip_on_launch") != "true":
                continue
            findings.append(
                _finding(
                    file_input,
                    subnet,
                    _line(subnet, subnet.attributes.get("map_public_ip_on_launch")),
                    "subnet_public_ip_on_launch",
                    Category.PUBLIC_EXPOSURE,
                    Severity.LOW,
                    f"{subnet.address()} sets map_public_ip_on_launch = true — every instance, "
                    "task or interface launched in it gets a public IP address unless it opts "
                    "out, so a later workload placed here is on the internet by default",
                    "Leave map_public_ip_on_launch false: load balancers and NAT gateways get "
                    "their public addresses on their own, and an instance that really needs one "
                    "can ask for it (associate_public_ip_address).",
                )
            )
        return findings


# --- ecs_container_not_hardened -------------------------------------------------------------------

_READONLY_ROOT_RE = re.compile(r'"?readonlyRootFilesystem"?\s*[:=]\s*true\b')
_USER_RE = re.compile(r'"?\buser"?\s*[:=]\s*"([^"]*)"')
_ROOT_USERS = frozenset({"", "root", "0", "0:0", "root:root"})
_IMAGE_RE = re.compile(r'"?\bimage"?\s*[:=]')


class EcsContainerNotHardenedRule:
    """Detect ECS container definitions, written inline, that run as root or with a writable root
    file system."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        task_definitions = _managed(file_input, "aws_ecs_task_definition")
        if not task_definitions:
            return []
        graph = ModuleGraph(file_input)
        findings: list[Finding] = []
        for task in task_definitions:
            definitions = task.attributes.get("container_definitions")
            if definitions is None:
                continue
            text = graph.attribute_text(task, definitions)
            # Definitions read from a file or a variable are not in the source to judge.
            if not _IMAGE_RE.search(text):
                continue
            missing: list[str] = []
            if not _READONLY_ROOT_RE.search(text):
                missing.append("readonlyRootFilesystem = true")
            users = _USER_RE.findall(text)
            if not users or any(user.strip() in _ROOT_USERS for user in users):
                missing.append('a non-root user (user = "1000:1000")')
            if not missing:
                continue
            findings.append(
                _finding(
                    file_input,
                    task,
                    _line(task, definitions),
                    "ecs_container_not_hardened",
                    Category.HARDENING_MISSING,
                    Severity.LOW,
                    f"{task.address()} defines containers without {' and without '.join(missing)} "
                    "— code that gets into the container runs as root and can rewrite the "
                    "application's own files",
                    "In each container definition set readonlyRootFilesystem = true (mount a "
                    'volume or tmpfs for the paths it writes) and user = "<uid>:<gid>" of an '
                    "unprivileged user built into the image.",
                )
            )
        return findings


# --- cognito_default_email_sender ----------------------------------------------------------------


class CognitoDefaultEmailSenderRule:
    """Detect a Cognito user pool that sends its email through Cognito's own sender, limited to
    about 50 messages a day per account."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for pool in _managed(file_input, "aws_cognito_user_pool"):
            configurations = _blocks(pool, "email_configuration")
            sending_account = (
                _literal(configurations[0], "email_sending_account") if configurations else None
            )
            if configurations and "email_sending_account" in configurations[0].attributes:
                if sending_account != "COGNITO_DEFAULT":
                    continue
                attribute = configurations[0].attributes["email_sending_account"]
                how = 'email_sending_account = "COGNITO_DEFAULT"'
            else:
                # Without the setting Cognito uses its own sender. Report it only when the pool
                # sends mail: verification codes or sign-in by email address.
                sends_mail = "email" in _elements(pool.attributes.get("auto_verified_attributes"))
                sends_mail = sends_mail or "email" in _elements(
                    pool.attributes.get("username_attributes")
                )
                if not sends_mail:
                    continue
                attribute = None
                how = "no email_sending_account, which defaults to COGNITO_DEFAULT,"
            findings.append(
                _finding(
                    file_input,
                    pool,
                    _line(pool, attribute),
                    "cognito_default_email_sender",
                    Category.TUTORIAL_PATTERN,
                    Severity.MEDIUM,
                    f"{pool.address()} uses {how} while it sends verification and password reset "
                    "emails — Cognito's own sender is limited to about 50 emails a day per "
                    "account, so sign-ups and password resets start failing once real users "
                    "arrive",
                    'email_configuration {\n  email_sending_account = "DEVELOPER"\n'
                    "  source_arn            = aws_sesv2_email_identity.this.arn\n"
                    '  from_email_address    = "no-reply@example.com"\n}',
                )
            )
        return findings


# --- cognito_deletion_protection_off -------------------------------------------------------------


class CognitoDeletionProtectionOffRule:
    """Detect a Cognito user pool that can be deleted with all its users."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for pool in _managed(file_input, "aws_cognito_user_pool"):
            protection = pool.attributes.get("deletion_protection")
            if protection is not None and not protection.is_literal:
                continue  # decided per environment by an expression
            if _literal(pool, "deletion_protection") == "ACTIVE":
                continue
            if pool.prevent_destroy_value is True:
                continue
            findings.append(
                _finding(
                    file_input,
                    pool,
                    _line(pool, protection),
                    "cognito_deletion_protection_off",
                    Category.MISSING_LIFECYCLE,
                    Severity.LOW,
                    f'{pool.address()} does not set deletion_protection = "ACTIVE" — a destroy '
                    "or a replacement deletes every user account and password in it, and they "
                    "cannot be restored",
                    'deletion_protection = "ACTIVE"',
                )
            )
        return findings


# --- lambda_sqs_missing_partial_batch_response ---------------------------------------------------


class LambdaSqsMissingPartialBatchResponseRule:
    """Detect a Lambda SQS trigger that returns whole batches to the queue when one message
    fails."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        mappings = _managed(file_input, "aws_lambda_event_source_mapping")
        if not mappings:
            return []
        graph = ModuleGraph(file_input)
        findings: list[Finding] = []
        for mapping in mappings:
            source = mapping.attributes.get("event_source_arn")
            if source is None:
                continue
            source_text = graph.value_text(mapping, source)
            if "aws_sqs_queue." not in source_text and ":sqs:" not in source_text:
                continue
            batch_size = _literal(mapping, "batch_size")
            if batch_size == "1":
                continue
            if "ReportBatchItemFailures" in _elements(
                mapping.attributes.get("function_response_types")
            ):
                continue
            findings.append(
                _finding(
                    file_input,
                    mapping,
                    _line(mapping),
                    "lambda_sqs_missing_partial_batch_response",
                    Category.TUTORIAL_PATTERN,
                    Severity.LOW,
                    f"{mapping.address()} reads SQS in batches of {batch_size or '10 (default)'} "
                    'without function_response_types = ["ReportBatchItemFailures"] — one failing '
                    "message makes the whole batch return to the queue, so messages that "
                    "succeeded are processed again and can reach the dead-letter queue",
                    'function_response_types = ["ReportBatchItemFailures"]\n'
                    '# and return {"batchItemFailures": [{"itemIdentifier": id}, ...]} from '
                    "the handler",
                )
            )
        return findings


# --- cloudfront_default_certificate --------------------------------------------------------------


class CloudfrontDefaultCertificateRule:
    """Detect a CloudFront distribution served with the default *.cloudfront.net certificate."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for distribution in _managed(file_input, "aws_cloudfront_distribution"):
            for certificate in _blocks(distribution, "viewer_certificate"):
                if _literal(certificate, "cloudfront_default_certificate") != "true":
                    continue
                findings.append(
                    _finding(
                        file_input,
                        distribution,
                        _line(
                            distribution,
                            certificate.attributes.get("cloudfront_default_certificate"),
                        ),
                        "cloudfront_default_certificate",
                        Category.ENCRYPTION_DISABLED,
                        Severity.LOW,
                        f"{distribution.address()} uses the default *.cloudfront.net certificate "
                        "— its minimum_protocol_version cannot be set, so viewers can still "
                        "connect with TLS 1.0 and 1.1",
                        "viewer_certificate {\n  acm_certificate_arn      = "
                        "aws_acm_certificate.cdn.arn  # in us-east-1\n"
                        '  ssl_support_method       = "sni-only"\n'
                        '  minimum_protocol_version = "TLSv1.2_2021"\n}',
                    )
                )
        return findings


# --- rds_iam_auth_disabled -----------------------------------------------------------------------

#: MariaDB accepts IAM sign-in since 10.6.
_MARIADB_WITHOUT_IAM_RE = re.compile(r"10\.[0-5](?:\D|$)")
#: Engines with IAM database authentication: MySQL, MariaDB and PostgreSQL, and their Aurora forms.
_IAM_AUTH_ENGINE_RE = re.compile(
    r"^(aurora|aurora-mysql|aurora-postgresql|mysql|mariadb|postgres)$"
)


class RdsIamAuthDisabledRule:
    """Detect a MySQL, MariaDB or PostgreSQL database that accepts only passwords."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for database in _managed(file_input, "aws_db_instance", "aws_rds_cluster"):
            # A cluster member inherits the setting from its cluster.
            if database.type == "aws_db_instance" and "cluster_identifier" in database.attributes:
                continue
            engine = _literal(database, "engine")
            if engine is not None and not _IAM_AUTH_ENGINE_RE.match(engine):
                continue
            version = _literal(database, "engine_version") or ""
            if engine == "mariadb" and _MARIADB_WITHOUT_IAM_RE.match(version):
                continue
            setting = database.attributes.get("iam_database_authentication_enabled")
            if setting is not None and not (setting.is_literal and setting.raw_value == "false"):
                continue
            findings.append(
                _finding(
                    file_input,
                    database,
                    _line(database, setting),
                    "rds_iam_auth_disabled",
                    Category.HARDENING_MISSING,
                    Severity.LOW,
                    f"{database.address()} does not enable IAM database authentication, so every "
                    "client logs in with a long-lived password instead of a 15-minute token tied "
                    "to its IAM role",
                    "iam_database_authentication_enabled = true\n"
                    "# then grant rds-db:connect to the application's role",
                )
            )
        return findings
