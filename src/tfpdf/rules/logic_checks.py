"""Logical bug detectors for AWS networking, S3 lifecycle, Aurora, and AWS Backup.

These catch configurations that are syntactically valid HCL yet fail at apply time or
silently misbehave at runtime (duplicate default routes, unassociated private subnets,
overlapping VPC peering CIDRs, invalid S3 Glacier transitions, unsupported Aurora instance
classes, and hourly schedules misnamed as daily).
"""

from __future__ import annotations

import ipaddress
import re

from ..parser import Kind, NestedBlock
from ..report.finding import Category, Finding, Severity
from ..schema import KnowledgeBase
from .base import FileInput
from .cross_resource import _attr_text, _module_context

# --- 1. route_table_duplicate_default_route -------------------------------


class RouteTableDuplicateDefaultRouteRule:
    """Detect multiple `0.0.0.0/0` (or `::/0`) routes targeting the same `aws_route_table`."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        resources, sources = _module_context(file_input)
        findings: list[Finding] = []
        reported_lines: set[int] = set()

        # Track single-instance routes by (route_table_expr, destination_cidr) across module.
        routes_by_rt: dict[tuple[str, str], list[tuple[str, str, int]]] = {}
        for res in resources:
            if res.kind != Kind.RESOURCE or res.type != "aws_route":
                continue
            rt_attr = res.attributes.get("route_table_id")
            dest_attr = res.attributes.get("destination_cidr_block") or res.attributes.get(
                "destination_ipv6_cidr_block"
            )
            if rt_attr is None or dest_attr is None:
                continue
            dest = dest_attr.raw_value
            if dest not in ("0.0.0.0/0", "::/0"):
                continue
            rt_text = _attr_text(sources, res, rt_attr).strip()
            routes_by_rt.setdefault((rt_text, dest), []).append(
                (res.file, res.address(), res.def_range.start.line)
            )

        for res in file_input.head_resources:
            if res.kind != Kind.RESOURCE or res.type != "aws_route":
                continue
            rt_attr = res.attributes.get("route_table_id")
            dest_attr = res.attributes.get("destination_cidr_block") or res.attributes.get(
                "destination_ipv6_cidr_block"
            )
            if rt_attr is None or dest_attr is None:
                continue
            dest = dest_attr.raw_value
            if dest not in ("0.0.0.0/0", "::/0"):
                continue
            rt_text = _attr_text(sources, res, rt_attr).strip()
            count_attr = res.attributes.get("count")
            addr = res.address()

            # Case A: `count > 1` (or `length(...)`) writing default routes into a single RT (no [count.index]).
            if count_attr is not None:
                count_text = _attr_text(sources, res, count_attr).strip()
                is_multi = (
                    count_attr.is_literal
                    and count_attr.raw_value.isdigit()
                    and int(count_attr.raw_value) > 1
                ) or "length(" in count_text
                if is_multi and "[" not in rt_text:
                    reported_lines.add(res.def_range.start.line)
                    findings.append(
                        Finding(
                            file=file_input.path,
                            line=res.def_range.start.line,
                            category=Category.TUTORIAL_PATTERN,
                            rule_name="route_table_duplicate_default_route",
                            severity=Severity.HIGH,
                            resource=addr,
                            message=(
                                f'{addr} creates multiple "{dest}" routes in the same route table '
                                f"({rt_text}) — AWS allows only one default route per route table "
                                "and fails with RouteAlreadyExists"
                            ),
                            suggestion=(
                                "Create one `aws_route_table` per AZ/NAT gateway and index "
                                "`route_table_id = aws_route_table.<name>[count.index].id`."
                            ),
                        )
                    )
                    continue

            # Case B: 2+ distinct aws_route resources targeting the same RT and same default CIDR.
            siblings = routes_by_rt.get((rt_text, dest), [])
            if len(siblings) > 1 and res.def_range.start.line not in reported_lines:
                first_file, first_addr, first_line = siblings[0]
                if (file_input.path, addr, res.def_range.start.line) != (
                    first_file,
                    first_addr,
                    first_line,
                ):
                    reported_lines.add(res.def_range.start.line)
                    findings.append(
                        Finding(
                            file=file_input.path,
                            line=res.def_range.start.line,
                            category=Category.TUTORIAL_PATTERN,
                            rule_name="route_table_duplicate_default_route",
                            severity=Severity.HIGH,
                            resource=addr,
                            message=(
                                f'{addr} adds a duplicate "{dest}" route to {rt_text} '
                                f"(already defined by {first_addr} at {first_file}:{first_line})"
                            ),
                            suggestion="Keep a single default route per route table.",
                        )
                    )
        return findings


# --- 2. subnet_missing_route_table_association ----------------------------

_PRIVATE_SUBNET_HINT_RE = re.compile(
    r"(?:^|[^a-z0-9])(private|data|db|database|app|internal)(?:$|[^a-z0-9])",
    re.IGNORECASE,
)
_SUBNET_REF_RE = re.compile(r"\baws_subnet\.([a-zA-Z0-9_-]+)\b")


class SubnetMissingRouteTableAssociationRule:
    """Detect private/data `aws_subnet` resources missing an `aws_route_table_association`."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        resources, sources = _module_context(file_input)
        # Only run when the module manages route tables explicitly.
        has_non_public_rt = any(
            res.kind == Kind.RESOURCE
            and res.type == "aws_route_table"
            and "public" not in res.name.lower()
            for res in resources
        )
        if not has_non_public_rt:
            return []

        associated_subnets: set[str] = set()
        for res in resources:
            if res.kind != Kind.RESOURCE or res.type != "aws_route_table_association":
                continue
            for attr_name in ("subnet_id", "for_each", "count"):
                attr = res.attributes.get(attr_name)
                if attr is None:
                    continue
                for m in _SUBNET_REF_RE.finditer(_attr_text(sources, res, attr)):
                    associated_subnets.add(m.group(1))

        findings: list[Finding] = []
        for res in file_input.head_resources:
            if res.kind != Kind.RESOURCE or res.type != "aws_subnet":
                continue
            if not _PRIVATE_SUBNET_HINT_RE.search(res.name):
                continue
            if res.name in associated_subnets:
                continue
            addr = res.address()
            findings.append(
                Finding(
                    file=file_input.path,
                    line=res.def_range.start.line,
                    category=Category.TUTORIAL_PATTERN,
                    rule_name="subnet_missing_route_table_association",
                    severity=Severity.MEDIUM,
                    resource=addr,
                    message=(
                        f"{addr} has no `aws_route_table_association` in this module — it will "
                        "silently use the VPC main route table instead of the private/data route table"
                    ),
                    suggestion=f"Add an `aws_route_table_association` linking `{addr}` to its route table.",
                )
            )
        return findings


# --- 3. vpc_peering_overlapping_cidr --------------------------------------

_PEER_CIDR_ATTRS = ("partner_cidr", "peer_cidr", "peering_cidr", "peer_vpc_cidr", "remote_cidr")


class VpcPeeringOverlappingCidrRule:
    """Detect overlapping `vpc_cidr` and `partner_cidr`/`peer_cidr` values in module calls."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for res in file_input.head_resources:
            if res.kind not in (Kind.MODULE, Kind.RESOURCE):
                continue
            vpc_attr = res.attributes.get("vpc_cidr") or res.attributes.get("cidr_block")
            if vpc_attr is None or not vpc_attr.is_literal:
                continue
            peer_attr = None
            peer_name = ""
            for candidate in _PEER_CIDR_ATTRS:
                if candidate in res.attributes and res.attributes[candidate].is_literal:
                    peer_attr = res.attributes[candidate]
                    peer_name = candidate
                    break
            if peer_attr is None:
                continue
            try:
                vpc_net = ipaddress.ip_network(vpc_attr.raw_value, strict=False)
                peer_net = ipaddress.ip_network(peer_attr.raw_value, strict=False)
            except ValueError:
                continue
            if vpc_net.version != peer_net.version or not vpc_net.overlaps(peer_net):
                continue
            addr = res.address()
            findings.append(
                Finding(
                    file=file_input.path,
                    line=peer_attr.range.start.line or res.def_range.start.line,
                    category=Category.TUTORIAL_PATTERN,
                    rule_name="vpc_peering_overlapping_cidr",
                    severity=Severity.HIGH,
                    resource=addr,
                    message=(
                        f'{addr} sets {peer_name} = "{peer_attr.raw_value}", which overlaps with '
                        f'"{vpc_attr.raw_value}" — AWS rejects VPC peering between overlapping CIDRs'
                    ),
                    suggestion="Use non-overlapping CIDR blocks for peered VPCs.",
                )
            )
        return findings


# --- 4. s3_invalid_glacier_transition -------------------------------------

#: S3 storage class waterfall depth — transitions must move monotonically to equal/deeper tiers.
_S3_TIER_RANK: dict[str, int] = {
    "STANDARD_IA": 1,
    "INTELLIGENT_TIERING": 1,
    "ONEZONE_IA": 2,
    "GLACIER_IR": 2,
    "GLACIER": 3,
    "DEEP_ARCHIVE": 4,
}


def _extract_transitions(blocks: list[NestedBlock]) -> list[tuple[int, str, int]]:
    out: list[tuple[int, str, int]] = []
    for b in blocks:
        if b.type != "transition":
            continue
        days_attr = b.attributes.get("days")
        cls_attr = b.attributes.get("storage_class")
        if days_attr is None or cls_attr is None:
            continue
        if not days_attr.is_literal or not cls_attr.is_literal:
            continue
        try:
            days = int(days_attr.raw_value)
        except ValueError:
            continue
        out.append((days, cls_attr.raw_value.upper(), b.range.start.line))
    return out


class S3InvalidGlacierTransitionRule:
    """Detect invalid S3 lifecycle storage class transitions (e.g. `GLACIER` → `GLACIER_IR`)."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for res in file_input.head_resources:
            if res.kind != Kind.RESOURCE or res.type not in (
                "aws_s3_bucket",
                "aws_s3_bucket_lifecycle_configuration",
            ):
                continue
            rule_blocks = [b for b in res.blocks if b.type in ("lifecycle_rule", "rule")]
            addr = res.address()
            for rule_block in rule_blocks:
                transitions = _extract_transitions(rule_block.blocks)
                if len(transitions) < 2:
                    continue
                transitions.sort(key=lambda t: t[0])
                for idx in range(1, len(transitions)):
                    prev_days, prev_cls, _ = transitions[idx - 1]
                    cur_days, cur_cls, cur_line = transitions[idx]
                    prev_rank = _S3_TIER_RANK.get(prev_cls)
                    cur_rank = _S3_TIER_RANK.get(cur_cls)
                    if prev_rank is not None and cur_rank is not None and cur_rank < prev_rank:
                        findings.append(
                            Finding(
                                file=file_input.path,
                                line=cur_line or res.def_range.start.line,
                                category=Category.TUTORIAL_PATTERN,
                                rule_name="s3_invalid_glacier_transition",
                                severity=Severity.HIGH,
                                resource=addr,
                                message=(
                                    f"{addr} transitions from {prev_cls} (day {prev_days}) to "
                                    f"{cur_cls} (day {cur_days}) — AWS S3 forbids transitioning "
                                    "from a colder Glacier/Archive tier back to a warmer tier"
                                ),
                                suggestion=(
                                    f"Order transitions from warmer to colder (e.g. {cur_cls} "
                                    f"before {prev_cls}, then DEEP_ARCHIVE)."
                                ),
                            )
                        )
        return findings


# --- 5. aurora_unsupported_instance_class ---------------------------------

_UNSUPPORTED_AURORA_CLASS_RE = re.compile(r"^db\.(?:t2\.\w+|t3\.(?:micro|small))$", re.IGNORECASE)
_AURORA_CLASS_MODULE_ATTRS = (
    "aurora_instance_class",
    "cluster_instance_class",
    "postgres_instance_class",
)


class AuroraUnsupportedInstanceClassRule:
    """Detect `db.t2.*`, `db.t3.micro`, or `db.t3.small` on Aurora RDS cluster instances."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for res in file_input.head_resources:
            if res.kind == Kind.RESOURCE and res.type == "aws_rds_cluster_instance":
                cls_attr = res.attributes.get("instance_class")
                if cls_attr is None or not cls_attr.is_literal:
                    continue
                if not _UNSUPPORTED_AURORA_CLASS_RE.match(cls_attr.raw_value):
                    continue
                addr = res.address()
                findings.append(
                    Finding(
                        file=file_input.path,
                        line=cls_attr.range.start.line or res.def_range.start.line,
                        category=Category.TUTORIAL_PATTERN,
                        rule_name="aurora_unsupported_instance_class",
                        severity=Severity.HIGH,
                        resource=addr,
                        message=(
                            f'{addr} uses instance_class = "{cls_attr.raw_value}", which is not '
                            "supported on Amazon Aurora — apply will fail with InvalidDBInstanceClass"
                        ),
                        suggestion="Use `db.t3.medium`, `db.t4g.medium`, or a `db.r6g.*` / `db.r5.*` class.",
                    )
                )
            elif res.kind == Kind.MODULE:
                for attr_name in _AURORA_CLASS_MODULE_ATTRS:
                    cls_attr = res.attributes.get(attr_name)
                    if cls_attr is None or not cls_attr.is_literal:
                        continue
                    if not _UNSUPPORTED_AURORA_CLASS_RE.match(cls_attr.raw_value):
                        continue
                    addr = res.address()
                    findings.append(
                        Finding(
                            file=file_input.path,
                            line=cls_attr.range.start.line or res.def_range.start.line,
                            category=Category.TUTORIAL_PATTERN,
                            rule_name="aurora_unsupported_instance_class",
                            severity=Severity.HIGH,
                            resource=addr,
                            message=(
                                f'{addr} passes {attr_name} = "{cls_attr.raw_value}", which is '
                                "not supported on Amazon Aurora PostgreSQL/MySQL"
                            ),
                            suggestion="Use `db.t3.medium`, `db.t4g.medium`, or a `db.r6g.*` class.",
                        )
                    )
        return findings


# --- 6. backup_schedule_name_mismatch -------------------------------------

_DAILY_NAME_RE = re.compile(
    r"(?:^|[^a-z0-9])(daily|weekly|monthly|nightly)(?:$|[^a-z0-9])", re.IGNORECASE
)
_HOURLY_CRON_RE = re.compile(
    r"cron\(\s*\d+\s+\*\s+\*\s+\*\s+\?\s+\*\s*\)|rate\(\s*1\s+hour\s*\)", re.IGNORECASE
)


class BackupScheduleNameMismatchRule:
    """Detect `aws_backup_plan` rules named daily/weekly/monthly whose cron actually runs hourly."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        _, sources = _module_context(file_input)
        findings: list[Finding] = []
        for res in file_input.head_resources:
            if res.kind != Kind.RESOURCE or res.type != "aws_backup_plan":
                continue
            addr = res.address()
            for rule_block in res.blocks:
                if rule_block.type != "rule":
                    continue
                name_attr = rule_block.attributes.get("rule_name")
                sched_attr = rule_block.attributes.get("schedule")
                if name_attr is None or sched_attr is None:
                    continue
                name_val = name_attr.raw_value if name_attr.is_literal else ""
                sched_val = (
                    sched_attr.raw_value
                    if sched_attr.is_literal
                    else _attr_text(sources, res, sched_attr)
                )
                if not _DAILY_NAME_RE.search(name_val):
                    continue
                if not _HOURLY_CRON_RE.search(sched_val):
                    continue
                findings.append(
                    Finding(
                        file=file_input.path,
                        line=sched_attr.range.start.line or rule_block.range.start.line,
                        category=Category.TUTORIAL_PATTERN,
                        rule_name="backup_schedule_name_mismatch",
                        severity=Severity.MEDIUM,
                        resource=addr,
                        message=(
                            f'{addr} rule "{name_val}" uses schedule "{sched_val}", which runs '
                            "every hour (24x per day) instead of once per day/week/month"
                        ),
                        suggestion="For a daily backup at 03:00 UTC, use `cron(0 3 * * ? *)`.",
                    )
                )
        return findings


# --- 7. static_name_with_create_before_destroy ----------------------------

_NAME_PREFIX_SUPPORTED_TYPES = frozenset(
    {
        "aws_autoscaling_group",
        "aws_lb_target_group",
        "aws_launch_template",
        "aws_security_group",
        "aws_db_parameter_group",
        "aws_rds_cluster_parameter_group",
        "aws_elasticache_parameter_group",
        "aws_redshift_parameter_group",
    }
)


class StaticNameCreateBeforeDestroyRule:
    """Detect static `name` paired with `lifecycle { create_before_destroy = true }`."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        from .cross_resource import _resource_text

        _, sources = _module_context(file_input)
        findings: list[Finding] = []
        for res in file_input.head_resources:
            if res.kind != Kind.RESOURCE or res.type not in _NAME_PREFIX_SUPPORTED_TYPES:
                continue
            if "name" not in res.attributes or "name_prefix" in res.attributes:
                continue
            text = _resource_text(sources, res)
            if not re.search(r"\bcreate_before_destroy\s*=\s*true\b", text):
                continue
            name_attr = res.attributes["name"]
            addr = res.address()
            findings.append(
                Finding(
                    file=file_input.path,
                    line=name_attr.range.start.line or res.def_range.start.line,
                    category=Category.TUTORIAL_PATTERN,
                    rule_name="static_name_with_create_before_destroy",
                    severity=Severity.HIGH,
                    resource=addr,
                    message=(
                        f"{addr} sets a static `name` with `lifecycle {{ create_before_destroy = true }}` — "
                        "any ForceNew replacement will fail with AlreadyExists / DuplicateName because "
                        "Terraform tries to create the replacement before destroying the existing resource"
                    ),
                    suggestion="Replace `name` with `name_prefix` so replacements get a unique name.",
                )
            )
        return findings


# --- 8. vpc_endpoint_service_missing_type ---------------------------------


class VpcEndpointServiceMissingTypeRule:
    """Detect `data.aws_vpc_endpoint_service` querying `service` without `service_type`."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for res in file_input.head_resources:
            if res.kind != Kind.DATA or res.type != "aws_vpc_endpoint_service":
                continue
            if "service" not in res.attributes or "service_type" in res.attributes:
                continue
            has_type_filter = any(
                block.type == "filter"
                and (name_attr := block.attributes.get("name")) is not None
                and name_attr.raw_value == "service-type"
                for block in res.blocks
            )
            if has_type_filter:
                continue
            addr = res.address()
            findings.append(
                Finding(
                    file=file_input.path,
                    line=res.def_range.start.line,
                    category=Category.TUTORIAL_PATTERN,
                    rule_name="vpc_endpoint_service_missing_type",
                    severity=Severity.HIGH,
                    resource=addr,
                    message=(
                        f"{addr} queries `service` without `service_type` — AWS exposes both "
                        "Gateway and Interface VPC Endpoint Services for services like `s3`, "
                        "causing `multiple VPC Endpoint Services matched` failures at apply time"
                    ),
                    suggestion='Add `service_type = "Gateway"` or `service_type = "Interface"`.',
                )
            )
        return findings
