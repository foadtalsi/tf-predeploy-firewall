"""Logical bug detectors for AWS networking, S3 lifecycle, Aurora, and AWS Backup.

These catch configurations that are syntactically valid HCL yet fail at apply time or
silently misbehave at runtime (duplicate default routes, unassociated private subnets,
overlapping VPC peering CIDRs, invalid S3 Glacier transitions, unsupported Aurora instance
classes, and hourly schedules misnamed as daily).
"""

from __future__ import annotations

import ipaddress
import re

from ..parser import Attribute, Kind, NestedBlock, Resource
from ..report.finding import Category, Finding, Severity
from ..schema import KnowledgeBase
from .aws_graph import ModuleGraph
from .base import FileInput
from .cross_resource import _attr_text, _module_context

# --- 1. route_table_duplicate_default_route -------------------------------


class RouteTableDuplicateDefaultRouteRule:
    """Detect multiple `0.0.0.0/0` (or `::/0`) routes targeting the same `aws_route_table`.

    Standalone `aws_route` resources and inline `route {}` blocks inside
    `aws_route_table` share one route set per table, so duplicates from either
    form collide the same way.
    """

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        resources, sources = _module_context(file_input)
        findings: list[Finding] = []
        reported_lines: set[int] = set()

        # Every default route in the module: (route_table_key, destination) ->
        # [(file, address, line, inline, count)]. Inline and standalone entries share
        # one key per table thanks to normalization.
        routes_by_rt: dict[tuple[str, str], list[tuple[str, str, int, bool, str]]] = {}
        for res in resources:
            if res.kind != Kind.RESOURCE:
                continue
            if res.type == "aws_route_table":
                table_key = res.address()
                for block in res.blocks:
                    if block.type != "route":
                        continue
                    dest = _inline_route_destination(block)
                    if dest is None:
                        continue
                    routes_by_rt.setdefault((table_key, dest), []).append(
                        (res.file, res.address(), block.range.start.line, True, "")
                    )
            elif res.type == "aws_route":
                rt_attr = res.attributes.get("route_table_id")
                dest_attr = res.attributes.get("destination_cidr_block") or res.attributes.get(
                    "destination_ipv6_cidr_block"
                )
                if rt_attr is None or dest_attr is None:
                    continue
                dest = dest_attr.raw_value
                if dest not in ("0.0.0.0/0", "::/0"):
                    continue
                rt_text = _normalize_table_key(_attr_text(sources, res, rt_attr).strip())
                if "each." in rt_text and (tables := res.attributes.get("for_each")) is not None:
                    # `each.value.id` names a table of the collection this resource goes through.
                    rt_text = f"{rt_text} of {_attr_text(sources, res, tables)}"
                count = res.attributes.get("count")
                count_text = _attr_text(sources, res, count) if count is not None else ""
                routes_by_rt.setdefault((rt_text, dest), []).append(
                    (res.file, res.address(), res.def_range.start.line, False, count_text)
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
            rt_text = _normalize_table_key(_attr_text(sources, res, rt_attr).strip())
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

        # Case B: 2+ default routes (inline blocks or standalone resources)
        # targeting the same table and destination. Each entry past the first
        # is reported where it is written.
        for (table_key, dest), siblings in routes_by_rt.items():
            for position, (file, addr, line, inline, count_text) in enumerate(siblings):
                if file != file_input.path or line in reported_lines:
                    continue
                # Two routes created under different conditions may never exist together.
                together = [
                    earlier
                    for earlier in siblings[:position]
                    if not count_text or not earlier[4] or earlier[4] == count_text
                ]
                if not together:
                    continue
                first_file, first_addr, first_line, first_inline, _ = together[0]
                first_origin = "inline route block" if first_inline else "standalone route"
                reported_lines.add(line)
                if inline == first_inline:
                    detail = f"(already defined by {first_addr} at {first_file}:{first_line})"
                else:
                    origin = "inline route block" if inline else "standalone route"
                    detail = (
                        f"({origin}, already defined by {first_addr} at "
                        f"{first_file}:{first_line} as {first_origin})"
                    )
                findings.append(
                    Finding(
                        file=file_input.path,
                        line=line,
                        category=Category.TUTORIAL_PATTERN,
                        rule_name="route_table_duplicate_default_route",
                        severity=Severity.HIGH,
                        resource=addr,
                        message=(
                            f'{addr} adds a duplicate "{dest}" route to {table_key} '
                            f"{detail} — AWS allows only one default route per route "
                            "table and fails with RouteAlreadyExists"
                        ),
                        suggestion="Keep a single default route per route table.",
                    )
                )
        return findings


def _normalize_table_key(rt_text: str) -> str:
    """Normalize a route-table reference so inline and standalone routes group together."""
    text = rt_text.strip().strip('"')
    _, separator, value = text.partition("=")
    text = (value.strip() if separator else text).strip('"')
    if text.endswith(".id"):
        text = text[: -len(".id")]
    return text


def _inline_route_destination(block: NestedBlock) -> str | None:
    """The default-route destination of an inline `route {}` block, or None.

    Inline blocks spell the destination `cidr_block`, while standalone
    `aws_route` resources spell it `destination_cidr_block`.
    """
    dest_attr = (
        block.attributes.get("destination_cidr_block")
        or block.attributes.get("destination_ipv6_cidr_block")
        or block.attributes.get("cidr_block")
        or block.attributes.get("ipv6_cidr_block")
    )
    if dest_attr is None or not dest_attr.is_literal:
        return None
    if dest_attr.raw_value not in ("0.0.0.0/0", "::/0"):
        return None
    return dest_attr.raw_value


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
    """Detect overlapping VPC CIDRs in peering: module calls and linked `aws_vpc` pairs."""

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

        # Two `aws_vpc` resources linked by an `aws_vpc_peering_connection`
        # whose CIDR blocks overlap: the classic AI copy-paste of one CIDR block.
        findings.extend(_overlapping_peered_vpcs(file_input))
        return findings


_VPC_REF_RE = re.compile(r"\baws_vpc\.([a-zA-Z0-9_-]+)\b")


def _overlapping_peered_vpcs(file_input: FileInput) -> list[Finding]:
    """Overlapping CIDRs between VPCs joined by a peering connection in this module."""
    resources, sources = _module_context(file_input)
    cidrs: dict[str, str] = {}
    for res in resources:
        if res.kind != Kind.RESOURCE or res.type != "aws_vpc":
            continue
        cidr_attr = res.attributes.get("cidr_block")
        if cidr_attr is not None and cidr_attr.is_literal:
            cidrs[res.name] = cidr_attr.raw_value
    if len(cidrs) < 2:
        return []
    findings: list[Finding] = []
    for res in file_input.head_resources:
        if res.kind != Kind.RESOURCE or res.type != "aws_vpc_peering_connection":
            continue
        sides: list[str] = []
        for attr_name in ("vpc_id", "peer_vpc_id"):
            attr = res.attributes.get(attr_name)
            if attr is None:
                break
            refs = _VPC_REF_RE.findall(_attr_text(sources, res, attr))
            if len(refs) != 1 or refs[0] not in cidrs:
                break
            sides.append(cidrs[refs[0]])
        if len(sides) != 2:
            continue
        try:
            first = ipaddress.ip_network(sides[0], strict=False)
            second = ipaddress.ip_network(sides[1], strict=False)
        except ValueError:
            continue
        if first.version != second.version or not first.overlaps(second):
            continue
        addr = res.address()
        findings.append(
            Finding(
                file=file_input.path,
                line=res.def_range.start.line,
                category=Category.TUTORIAL_PATTERN,
                rule_name="vpc_peering_overlapping_cidr",
                severity=Severity.HIGH,
                resource=addr,
                message=(
                    f"{addr} peers VPCs with overlapping CIDR blocks "
                    f'("{sides[0]}" and "{sides[1]}") — AWS rejects peering between '
                    "overlapping CIDRs and the apply fails"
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


# --- 4b. s3_versioning_not_enabled ------------------------------------------

_BUCKET_REF_RE = re.compile(r"\baws_s3_bucket\.([a-zA-Z0-9_-]+)\b")


class S3VersioningNotEnabledRule:
    """Detect `aws_s3_bucket` resources with no versioning configuration enabling
    versioning (experimental: reports, never blocks).

    Unlike `s3_versioning_suspended`, which flags a written decision, this flags
    an omission — the AWS default is off, and an AI-generated bucket without
    versioning loses overwritten and deleted objects permanently. Buckets that
    only hold derived artifacts (logs, state) may still want it off, which is
    why this stays experimental.
    """

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        resources, sources = _module_context(file_input)
        covered: set[str] = set()
        literal_buckets: set[str] = set()
        for res in resources:
            if res.kind != Kind.RESOURCE or res.type != "aws_s3_bucket_versioning":
                continue
            enabled = any(
                block.type == "versioning_configuration"
                and (status := block.attributes.get("status")) is not None
                and status.is_literal
                and status.raw_value == "Enabled"
                for block in res.blocks
            )
            if not enabled:
                continue
            bucket_attr = res.attributes.get("bucket")
            if bucket_attr is None:
                continue
            attr_text = _attr_text(sources, res, bucket_attr)
            for match in _BUCKET_REF_RE.finditer(attr_text):
                covered.add(match.group(1))
            if bucket_attr.is_literal and bucket_attr.raw_value:
                literal_buckets.add(bucket_attr.raw_value)
        findings: list[Finding] = []
        for res in file_input.head_resources:
            if res.kind != Kind.RESOURCE or res.type != "aws_s3_bucket":
                continue
            if res.name in covered:
                continue
            # The form older providers wanted, which current ones still apply.
            if any(
                block.type == "versioning"
                and (enabled_attribute := block.attributes.get("enabled")) is not None
                and enabled_attribute.raw_value != "false"
                for block in res.blocks
            ):
                continue
            name_attr = res.attributes.get("bucket")
            if (
                name_attr is not None
                and name_attr.is_literal
                and name_attr.raw_value in literal_buckets
            ):
                continue
            # A bucket whose name says it holds append-only logs or throwaway
            # objects is more likely a deliberate no-versioning choice (versioning
            # would double the storage bill) than an AI omission.
            bucket_name = (
                name_attr.raw_value if name_attr is not None and name_attr.is_literal else ""
            )
            if re.search(r"(logs?|tmp|temp)", f"{res.name} {bucket_name}", re.IGNORECASE):
                continue
            addr = res.address()
            findings.append(
                Finding(
                    file=file_input.path,
                    line=res.def_range.start.line,
                    category=Category.MISSING_LIFECYCLE,
                    rule_name="s3_versioning_not_enabled",
                    severity=Severity.MEDIUM,
                    resource=addr,
                    message=(
                        f"{addr} has no versioning configuration — overwritten and deleted "
                        "objects are gone for good, including after a mistaken sync or a "
                        "compromised key"
                    ),
                    suggestion=(
                        "Add an `aws_s3_bucket_versioning` resource with "
                        '`status = "Enabled"` for this bucket.'
                    ),
                )
            )
        return findings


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


_NEW_ON_EACH_RUN_RE = re.compile(r"\b(?:uuid|timestamp)\(\)")
_RANDOM_REFERENCE_RE = re.compile(r"(?<![\w.])(random_\w+)\.([\w-]+)")


def _name_is_drawn_again(graph: ModuleGraph, resource: Resource, name: Attribute) -> bool:
    """Whether the name holds a part that is new on each run, or a random part drawn again when its
    `keepers` change, which is how a replacement gets another name."""
    text = graph.with_locals_written_out(graph.value_text(resource, name))
    if _NEW_ON_EACH_RUN_RE.search(text):
        return True
    for random_type, random_name in _RANDOM_REFERENCE_RE.findall(text):
        random_part = graph.find(Kind.RESOURCE, random_type, random_name)
        if random_part is not None and "keepers" in random_part.attributes:
            return True
    return False


class StaticNameCreateBeforeDestroyRule:
    """Detect static `name` paired with `lifecycle { create_before_destroy = true }`."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        from .cross_resource import _resource_text

        _, sources = _module_context(file_input)
        graph = ModuleGraph(file_input)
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
            if _name_is_drawn_again(graph, res, name_attr):
                continue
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
