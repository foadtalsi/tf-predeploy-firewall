"""Values AWS refuses when they are applied.

`terraform validate` accepts most of these, and so may the plan: the apply then stops half way, with
part of the change made. Each rule starts `experimental`.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

from ..parser import Kind, NestedBlock, Resource
from ..report.finding import Category, Finding, Severity
from ..schema import KnowledgeBase
from .aws_graph import ModuleGraph
from .base import FileInput
from .missing_protection import finding, managed, value

# --- DynamoDB -------------------------------------------------------------

_INDEX_BLOCKS = ("global_secondary_index", "local_secondary_index")


class DynamodbKeyAttributeMismatchRule:
    """A DynamoDB table whose keys and `attribute` blocks do not name the same attributes."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for table in managed(file_input, "aws_dynamodb_table"):
            # A restored table takes its attributes from the backup.
            if any(name.startswith("restore_") for name in table.attributes):
                continue
            names = _dynamodb_names(table)
            if names is None:
                continue
            keys, declared = names
            undeclared = [key for key in keys if key not in declared]
            unused = [name for name in declared if name not in keys]
            if undeclared:
                line = keys[undeclared[0]]
                problem = f'uses "{undeclared[0]}" as a key without an attribute block for it'
            elif unused:
                line = declared[unused[0]]
                problem = (
                    f'declares the attribute "{unused[0]}", which is the key of no table or index'
                )
            else:
                continue
            findings.append(
                finding(
                    file_input,
                    table,
                    line,
                    "dynamodb_key_attribute_mismatch",
                    Category.TUTORIAL_PATTERN,
                    Severity.HIGH,
                    f"{table.address()} {problem} — DynamoDB wants one attribute block for each "
                    "key, and none for the other attributes",
                )
            )
        return findings


def _dynamodb_names(table: Resource) -> tuple[dict[str, int], dict[str, int]] | None:
    """The key names and the declared attributes with their lines, or None when one of them is not
    known before the plan."""
    keys: dict[str, int] = {}
    declared: dict[str, int] = {}

    def add(names: dict[str, int], holder: Resource | NestedBlock, argument: str) -> bool:
        attribute = holder.attributes.get(argument)
        if attribute is None:
            return True
        if not attribute.is_literal:
            return False
        if attribute.raw_value:
            names.setdefault(attribute.raw_value, attribute.range.start.line)
        return True

    if "hash_key" not in table.attributes:
        return None
    known = add(keys, table, "hash_key") and add(keys, table, "range_key")
    for block in table.blocks:
        if block.type == "dynamic" or block.partial:
            return None
        if block.type == "attribute":
            known = known and "name" in block.attributes and add(declared, block, "name")
        elif block.type in _INDEX_BLOCKS:
            known = known and add(keys, block, "hash_key") and add(keys, block, "range_key")
            for nested in block.blocks:
                if nested.type == "dynamic":
                    return None
                if nested.type == "key_schema":
                    known = known and add(keys, nested, "attribute_name")
    return (keys, declared) if known else None


# --- subnets --------------------------------------------------------------

_VPC_ID_RE = re.compile(r"^aws_vpc\.([\w-]+)(?:\[0\])?\.id$")
_Network = ipaddress.IPv4Network


@dataclass(slots=True)
class _Subnet:
    resource: Resource
    vpc: str
    network: _Network


class SubnetRangeConflictRule:
    """A subnet outside its VPC's address range, or overlapping another subnet of the VPC."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        if not managed_any(file_input, "aws_subnet"):
            return []
        graph = ModuleGraph(file_input)
        subnets = [subnet for r in graph.managed("aws_subnet") if (subnet := _subnet(graph, r))]
        findings: list[Finding] = []
        for position, subnet in enumerate(subnets):
            if subnet.resource.file != file_input.path:
                continue
            problem = _outside(graph, subnet) or _overlap(subnet, subnets[:position])
            if problem:
                findings.append(
                    finding(
                        file_input,
                        subnet.resource,
                        subnet.resource.attributes["cidr_block"].range.start.line,
                        "subnet_range_conflict",
                        Category.TUTORIAL_PATTERN,
                        Severity.HIGH,
                        f"{subnet.resource.address()} takes {subnet.network}, {problem} — AWS "
                        "refuses the subnet when it is created",
                    )
                )
        return findings


def managed_any(file_input: FileInput, resource_type: str) -> bool:
    return next(managed(file_input, resource_type), None) is not None


def _network(resource: Resource) -> _Network | None:
    written = value(resource, "cidr_block")
    try:
        return ipaddress.IPv4Network(written) if written else None
    except ValueError:
        return None


def _vpc_name(graph: ModuleGraph, resource: Resource) -> str:
    attribute = resource.attributes.get("vpc_id")
    if attribute is None:
        return ""
    found = _VPC_ID_RE.match(graph.with_locals_written_out(graph.value_text(resource, attribute)))
    return found.group(1) if found is not None else ""


def _subnet(graph: ModuleGraph, resource: Resource) -> _Subnet | None:
    network = _network(resource)
    vpc = _vpc_name(graph, resource)
    if network is None or not vpc or "for_each" in resource.attributes:
        return None
    return _Subnet(resource, vpc, network)


def _outside(graph: ModuleGraph, subnet: _Subnet) -> str:
    """Why a subnet does not fit its VPC, or "" when it does or the VPC's ranges are not known."""
    vpc = graph.find(Kind.RESOURCE, "aws_vpc", subnet.vpc)
    main = _network(vpc) if vpc is not None else None
    if main is None:
        return ""
    ranges = [main]
    for association in graph.managed("aws_vpc_ipv4_cidr_block_association"):
        added = _network(association)
        if added is None or not _vpc_name(graph, association):
            return ""  # A range this VPC may have.
        if _vpc_name(graph, association) == subnet.vpc:
            ranges.append(added)
    if any(subnet.network.subnet_of(range_) for range_ in ranges):
        return ""
    shown = " and ".join(str(range_) for range_ in ranges)
    return f"outside the range of aws_vpc.{subnet.vpc} ({shown})"


def _overlap(subnet: _Subnet, earlier: list[_Subnet]) -> str:
    for other in earlier:
        if other.vpc != subnet.vpc or not other.network.overlaps(subnet.network):
            continue
        # Two subnets created under opposite conditions never exist together.
        if "count" in other.resource.attributes or "count" in subnet.resource.attributes:
            continue
        return f"which overlaps {other.network} of {other.resource.address()} in the same VPC"
    return ""


# --- limits ---------------------------------------------------------------

#: The smallest and largest value AWS accepts, and what the number counts.
_LIMITS: dict[tuple[str, str], tuple[int, int, str]] = {
    ("aws_lambda_function", "timeout"): (1, 900, "seconds"),
    ("aws_sqs_queue", "visibility_timeout_seconds"): (0, 43200, "seconds"),
    ("aws_sqs_queue", "message_retention_seconds"): (60, 1209600, "seconds"),
    ("aws_db_instance", "backup_retention_period"): (0, 35, "days"),
    ("aws_rds_cluster", "backup_retention_period"): (1, 35, "days"),
}


class AwsLimitExceededRule:
    """A number outside the limits of the AWS service it configures."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for (resource_type, argument), (smallest, largest, unit) in _LIMITS.items():
            for resource in managed(file_input, resource_type):
                written = value(resource, argument)
                if written is None or not re.fullmatch(r"-?\d+", written):
                    continue
                if smallest <= int(written) <= largest:
                    continue
                findings.append(
                    finding(
                        file_input,
                        resource,
                        resource.attributes[argument].range.start.line,
                        "aws_limit_exceeded",
                        Category.TUTORIAL_PATTERN,
                        Severity.HIGH,
                        f"{argument} = {written} on {resource.address()} is outside what AWS "
                        f"accepts, {smallest} to {largest} {unit}",
                    )
                )
        return findings


__all__ = [
    "AwsLimitExceededRule",
    "DynamodbKeyAttributeMismatchRule",
    "SubnetRangeConflictRule",
]
