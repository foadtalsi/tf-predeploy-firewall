"""Schema-level constraint detectors: deprecated/removed arguments and ConflictsWith pairs.

Combines optional metadata from loaded provider schema packs (`deprecated_top_level` and
`conflicts_with`) with a curated built-in table of high-impact provider constraints that
AI coding agents frequently violate because of outdated training examples.
"""

from __future__ import annotations

from ..parser import Kind, Resource
from ..report.finding import Category, Finding, Severity
from ..schema import KnowledgeBase
from .base import FileInput

#: Resource type -> {argument_or_block_name: replacement_guidance}
_BUILTIN_DEPRECATED: dict[str, dict[str, str]] = {
    "aws_iam_role": {
        "inline_policy": (
            "deprecated in AWS provider v5 and removed in v6 — use standalone "
            "`aws_iam_role_policy` resources instead"
        ),
        "managed_policy_arns": (
            "deprecated in AWS provider v5 and removed in v6 — use standalone "
            "`aws_iam_role_policy_attachment` resources instead"
        ),
    },
    "aws_s3_bucket": {
        "acl": "deprecated/removed in AWS provider v4+ — use `aws_s3_bucket_acl` instead",
        "versioning": (
            "deprecated/removed in AWS provider v4+ — use `aws_s3_bucket_versioning` instead"
        ),
        "server_side_encryption_configuration": (
            "deprecated/removed in AWS provider v4+ — use "
            "`aws_s3_bucket_server_side_encryption_configuration` instead"
        ),
        "logging": "deprecated/removed in AWS provider v4+ — use `aws_s3_bucket_logging` instead",
        "lifecycle_rule": (
            "deprecated/removed in AWS provider v4+ — use "
            "`aws_s3_bucket_lifecycle_configuration` instead"
        ),
        "cors_rule": (
            "deprecated/removed in AWS provider v4+ — use `aws_s3_bucket_cors_configuration` instead"
        ),
        "website": (
            "deprecated/removed in AWS provider v4+ — use "
            "`aws_s3_bucket_website_configuration` instead"
        ),
        "policy": "deprecated/removed in AWS provider v4+ — use `aws_s3_bucket_policy` instead",
    },
    "aws_eip": {
        "vpc": 'deprecated in AWS provider v5 and removed in v6 — use `domain = "vpc"` instead',
    },
    "aws_db_instance": {
        "name": "deprecated/removed in AWS provider v5 — use `db_name` instead",
    },
    "aws_s3_bucket_object": {
        "bucket": "resource `aws_s3_bucket_object` is deprecated — use `aws_s3_object` instead",
    },
}

#: Resource type -> list of mutually exclusive argument groups (setting 2+ in one group fails validate).
_BUILTIN_CONFLICTS: dict[str, tuple[tuple[str, ...], ...]] = {
    "aws_db_instance": (
        ("manage_master_user_password", "password"),
        ("identifier", "identifier_prefix"),
        ("final_snapshot_identifier", "skip_final_snapshot"),
    ),
    "aws_rds_cluster": (
        ("manage_master_user_password", "master_password"),
        ("cluster_identifier", "cluster_identifier_prefix"),
    ),
    "aws_s3_bucket": (("bucket", "bucket_prefix"),),
    "aws_iam_role": (("name", "name_prefix"),),
    "aws_iam_policy": (("name", "name_prefix"),),
    "aws_security_group": (("name", "name_prefix"),),
    "aws_lb_target_group": (("name", "name_prefix"),),
    "aws_launch_template": (("name", "name_prefix"),),
    "aws_secretsmanager_secret": (("name", "name_prefix"),),
    "aws_ecs_service": (("launch_type", "capacity_provider_strategy"),),
    "aws_autoscaling_group": (("availability_zones", "vpc_zone_identifier"),),
    "aws_security_group_rule": (("cidr_blocks", "source_security_group_id", "self"),),
    "aws_route": (
        (
            "gateway_id",
            "nat_gateway_id",
            "network_interface_id",
            "vpc_peering_connection_id",
            "transit_gateway_id",
        ),
    ),
    "aws_instance": (("subnet_id", "network_interface"),),
}


def _present_names(res: Resource) -> dict[str, int]:
    """Return {attr_or_block_name: 1-based line} for all top-level arguments and blocks."""
    present: dict[str, int] = {}
    for name, attr in res.attributes.items():
        present[name] = attr.range.start.line or res.def_range.start.line
    for block in res.blocks:
        present.setdefault(block.type, block.range.start.line or res.def_range.start.line)
    return present


class DeprecatedAttributeRule:
    """Detect deprecated or removed provider arguments and nested blocks."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for res in file_input.head_resources:
            if res.kind != Kind.RESOURCE:
                continue
            deprecated_map = dict(_BUILTIN_DEPRECATED.get(res.type, {}))
            if knowledge_base is not None:
                pack_dep = knowledge_base.deprecated_attributes(res.type, res.provider_reference)
                if pack_dep:
                    deprecated_map.update(pack_dep)
            if not deprecated_map:
                continue
            present = _present_names(res)
            addr = res.address()
            for name, line in present.items():
                guidance = deprecated_map.get(name)
                if guidance is None:
                    continue
                findings.append(
                    Finding(
                        file=file_input.path,
                        line=line,
                        category=Category.TUTORIAL_PATTERN,
                        rule_name="deprecated_attribute",
                        severity=Severity.HIGH,
                        resource=addr,
                        message=f"{addr}.{name} is {guidance}",
                        suggestion=f"Migrate `{name}`: {guidance}.",
                    )
                )
        return findings


class ConflictingArgumentsRule:
    """Detect mutually exclusive (`ConflictsWith`) provider arguments set on the same resource."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for res in file_input.head_resources:
            if res.kind != Kind.RESOURCE:
                continue
            groups: list[tuple[str, ...]] = list(_BUILTIN_CONFLICTS.get(res.type, ()))
            if knowledge_base is not None:
                pack_conflicts = knowledge_base.conflicting_attributes(
                    res.type, res.provider_reference
                )
                for pack_group in pack_conflicts:
                    t = tuple(pack_group)
                    if t not in groups:
                        groups.append(t)
            if not groups:
                continue
            present = _present_names(res)
            addr = res.address()
            for group in groups:
                hit = [name for name in group if name in present]
                if len(hit) < 2:
                    continue
                # Special case: `skip_final_snapshot = false` with `final_snapshot_identifier` is valid!
                if set(hit) == {"final_snapshot_identifier", "skip_final_snapshot"}:
                    skip_attr = res.attributes.get("skip_final_snapshot")
                    if skip_attr is not None and skip_attr.raw_value == "false":
                        continue
                # Special case: `self = false` does not conflict with `cidr_blocks`.
                if "self" in hit:
                    self_attr = res.attributes.get("self")
                    if self_attr is not None and self_attr.raw_value == "false":
                        hit = [n for n in hit if n != "self"]
                        if len(hit) < 2:
                            continue
                first_line = min(present[n] for n in hit)
                joined = " and ".join(f"`{n}`" for n in hit)
                findings.append(
                    Finding(
                        file=file_input.path,
                        line=first_line,
                        category=Category.TUTORIAL_PATTERN,
                        rule_name="conflicting_arguments",
                        severity=Severity.HIGH,
                        resource=addr,
                        message=(
                            f"{addr} sets mutually exclusive arguments {joined} (ConflictsWith in "
                            "the provider schema) — terraform validate / apply will reject this "
                            "configuration"
                        ),
                        suggestion=f"Remove one of {joined} so only a single conflicting argument is set.",
                    )
                )
        return findings
