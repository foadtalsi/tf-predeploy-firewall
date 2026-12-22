"""Check destruction protections on stateful resources."""

from __future__ import annotations

import re

from .. import cloudname
from ..parser import Attribute, Kind, Resource
from ..report.finding import Category, Finding, Fix, Severity
from ..ruledef.rules import REPLICA_ARGUMENTS
from ..schema import KnowledgeBase
from .base import FileInput
from .declarative import is_certainly_set
from .fix import as_fix, insert_into_block, replace_attr_line


class MissingLifecycleRule:
    """Flag critical stateful resources missing lifecycle { prevent_destroy = true }."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        if knowledge_base is None:
            return []
        findings: list[Finding] = []

        for resource in file_input.head_resources:
            # prevent_destroy guards a managed resource. Modules and data
            # sources have nothing for it to protect.
            if resource.kind is not Kind.RESOURCE:
                continue
            if not knowledge_base.is_critical(resource.type):
                continue
            if recoverable_without_prevent_destroy(resource, file_input):
                continue
            if resource.prevent_destroy_value is True:
                continue  # properly protected
            if resource.has_prevent_destroy_attr and resource.prevent_destroy_value is None:
                # prevent_destroy is written (e.g. `prevent_destroy = var.protect`) but could
                # not be resolved statically. Do not claim it is missing or emit an autofix
                # that would insert a duplicate attribute and produce invalid HCL.
                continue

            line = resource.def_range.start.line
            fix: Fix | None = None

            if resource.has_lifecycle_block and resource.prevent_destroy_value is False:
                # lifecycle block exists but prevent_destroy is explicitly false
                line = resource.prevent_destroy_range.start.line
                detail = (
                    f"{resource.type} explicitly sets prevent_destroy = false — remove this or "
                    "set it to true to protect against accidental deletion"
                )
                suggestion = "  prevent_destroy = true"
                # Flipping one literal in place: the narrowest fix there is.
                fix = as_fix(
                    replace_attr_line(
                        file_input.head_source,
                        resource.prevent_destroy_range,
                        "prevent_destroy",
                        "prevent_destroy = true",
                    )
                )
            elif resource.has_lifecycle_block and resource.prevent_destroy_value is None:
                # lifecycle block exists but prevent_destroy is absent from it
                detail = (
                    f"{resource.type} has a lifecycle block but is missing prevent_destroy = true "
                    "— add it to guard against accidental deletion"
                )
                suggestion = "  prevent_destroy = true"
                fix = as_fix(
                    insert_into_block(
                        file_input.head_source, resource.lifecycle_range, "prevent_destroy = true"
                    )
                )
            else:
                # no lifecycle block at all
                detail = (
                    f"{resource.type} is a stateful/critical resource with no "
                    "lifecycle { prevent_destroy = true } guard"
                )
                suggestion = "lifecycle {\n  prevent_destroy = true\n}"
                # The block goes just inside the resource header. Anywhere in
                # the body would be equally valid HCL, but the header is the
                # one line guaranteed to exist and to be unambiguous.
                fix = as_fix(
                    insert_into_block(
                        file_input.head_source,
                        resource.def_range,
                        "lifecycle {",
                        "  prevent_destroy = true",
                        "}",
                    )
                )

            findings.append(
                Finding(
                    file=file_input.path,
                    line=line,
                    category=Category.MISSING_LIFECYCLE,
                    rule_name="missing_lifecycle",
                    severity=Severity.MEDIUM,
                    resource=resource.address(),
                    cloud_name=cloudname.of(resource),
                    message=detail,
                    suggestion=suggestion,
                    fix=fix,
                )
            )

        return findings


#: Types whose content does not outlive a destroy-and-apply in a way prevent_destroy should
#: guard: a queue keeps messages for 14 days at most and is recreated empty, and a log group is
#: a stream of events whose retention already decides how long they matter.
_TRANSIENT_TYPES = frozenset({"aws_sqs_queue", "aws_cloudwatch_log_group"})

#: Database types that take a final snapshot on destroy unless skip_final_snapshot = true.
_FINAL_SNAPSHOT_TYPES = frozenset(
    {
        "aws_db_instance",
        "aws_rds_cluster",
        "aws_docdb_cluster",
        "aws_neptune_cluster",
        "aws_redshift_cluster",
    }
)

_DELETION_PROTECTION_ARGUMENTS = ("deletion_protection", "deletion_protection_enabled")
_BUCKET_REFERENCE_RE = re.compile(r"\baws_s3_bucket\.([a-zA-Z0-9_-]+)\b")


def _literal(attribute: Attribute | None) -> str | None:
    """Return an attribute's statically known value, including one read from a variable default."""
    if attribute is None or not attribute.is_literal:
        return None
    return attribute.raw_value


def recoverable_without_prevent_destroy(resource: Resource, file_input: FileInput) -> bool:
    """Tell whether the provider or AWS already makes a destroy of this resource recoverable or
    refused, so that asking for prevent_destroy would be noise.
    """
    if resource.type in _TRANSIENT_TYPES:
        return True
    if resource.type == "aws_cognito_user_pool":
        # Judged by cognito_deletion_protection_off, which accepts the provider's own
        # deletion_protection as well as prevent_destroy.
        return True
    if resource.type == "aws_ecr_repository":
        # ECR refuses to delete a repository that still holds images unless force_delete is set.
        return _literal(resource.attributes.get("force_delete")) != "true"
    if resource.type == "aws_secretsmanager_secret":
        # A deleted secret stays recoverable for its recovery window (30 days by default);
        # only a window of 0 deletes it at once.
        return _literal(resource.attributes.get("recovery_window_in_days")) != "0"
    if resource.type == "aws_kms_key":
        # AWS schedules a key's deletion 7 to 30 days ahead and it can be cancelled until then.
        # A written deletion_window_in_days shows that window was chosen.
        return "deletion_window_in_days" in resource.attributes
    if any(is_certainly_set(resource.attributes.get(name)) for name in REPLICA_ARGUMENTS):
        # A read replica holds a copy. The data is in the database it follows.
        return True
    if resource.type in _FINAL_SNAPSHOT_TYPES:
        protected = any(
            _literal(resource.attributes.get(name)) == "true"
            for name in _DELETION_PROTECTION_ARGUMENTS
        )
        skips_snapshot = _literal(resource.attributes.get("skip_final_snapshot")) == "true"
        return protected and not skips_snapshot
    if resource.type == "aws_s3_bucket":
        # Terraform cannot delete a bucket that still holds objects unless force_destroy is
        # set, and versioning keeps every overwritten or deleted object recoverable.
        if _literal(resource.attributes.get("force_destroy")) == "true":
            return False
        return _bucket_versioning_enabled(resource, file_input)
    return False


def _bucket_versioning_enabled(bucket: Resource, file_input: FileInput) -> bool:
    for block in bucket.blocks:
        if block.type == "versioning" and _literal(block.attributes.get("enabled")) == "true":
            return True
    resources = file_input.module_resources or file_input.head_resources
    sources = file_input.module_sources or {file_input.path: file_input.head_source}
    for resource in resources:
        if resource.kind is not Kind.RESOURCE or resource.type != "aws_s3_bucket_versioning":
            continue
        bucket_attribute = resource.attributes.get("bucket")
        if bucket_attribute is None:
            continue
        raw = sources.get(resource.file, b"")
        start, end = bucket_attribute.range.start.byte, bucket_attribute.range.end.byte
        text = raw[start:end].decode("utf-8", errors="replace") if raw else ""
        if bucket.name not in _BUCKET_REFERENCE_RE.findall(text):
            continue
        for block in resource.blocks:
            if (
                block.type == "versioning_configuration"
                and _literal(block.attributes.get("status")) == "Enabled"
            ):
                return True
    return False
