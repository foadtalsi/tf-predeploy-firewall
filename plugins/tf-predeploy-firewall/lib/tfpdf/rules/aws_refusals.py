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
from .missing_protection import finding, managed, registry_modules, value, values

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


# --- network values -------------------------------------------------------

_ADDRESS_RE = re.compile(r"[\d.]+(?:/\d+)?|[0-9A-Fa-f:]*:[0-9A-Fa-f:]*(?:/\d+)?")
_RANGE_ARGUMENTS = (
    "addresses",
    "cidr_block",
    "cidr_blocks",
    "ipv6_cidr_blocks",
    "cidr_ipv4",
    "cidr_ipv6",
    "destination_cidr_block",
    "destination_ipv6_cidr_block",
)
_PORT_RULES = (
    "aws_security_group",
    "aws_security_group_rule",
    "aws_vpc_security_group_ingress_rule",
    "aws_vpc_security_group_egress_rule",
    "aws_network_acl",
    "aws_network_acl_rule",
)
#: For other protocols the two arguments are not ports: ICMP writes its type and code there.
_PROTOCOLS_WITH_PORTS = ("tcp", "udp", "6", "17")


class InvalidNetworkValueRule:
    """An address range or a port range that does not exist."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for resource in file_input.head_resources:
            if resource.kind is not Kind.RESOURCE or not resource.type.startswith("aws_"):
                continue
            for holder in _holders(resource):
                problem = _invalid_range(holder)
                if problem is None and resource.type in _PORT_RULES:
                    problem = _invalid_ports(holder)
                if problem is None:
                    continue
                line, explanation = problem
                findings.append(
                    finding(
                        file_input,
                        resource,
                        line,
                        "invalid_network_value",
                        Category.TUTORIAL_PATTERN,
                        Severity.HIGH,
                        f"{explanation} on {resource.address()} — AWS refuses it",
                    )
                )
        return findings


def _holders(holder: Resource | NestedBlock) -> list[Resource | NestedBlock]:
    """The resource and everything nested in it, written as blocks or as objects."""
    holders = [holder]
    nested = [*holder.blocks, *(o for a in holder.attributes.values() for o in a.objects)]
    for block in nested:
        holders.extend(_holders(block))
    return holders


def _invalid_range(holder: Resource | NestedBlock) -> tuple[int, str] | None:
    for name in _RANGE_ARGUMENTS:
        attribute = holder.attributes.get(name)
        if attribute is None:
            continue
        for written in values(attribute):
            if not _ADDRESS_RE.fullmatch(written):
                continue
            line = attribute.range.start.line
            if "/" not in written:
                return line, f'{name} holds "{written}", an address without its /size'
            try:
                ipaddress.ip_network(written, strict=False)
            except ValueError:
                return line, f'{name} holds "{written}", which is not an address range'
    return None


def _invalid_ports(holder: Resource | NestedBlock) -> tuple[int, str] | None:
    protocol = value(holder, "protocol") or value(holder, "ip_protocol") or ""
    first, last = value(holder, "from_port") or "", value(holder, "to_port") or ""
    if protocol.lower() not in _PROTOCOLS_WITH_PORTS or not (first.isdigit() and last.isdigit()):
        return None
    line = holder.attributes["from_port"].range.start.line
    if int(first) > int(last):
        return line, f"from_port = {first} is above to_port = {last}"
    if int(last) > 65535:
        return line, f"to_port = {last} is above 65535, the last port"
    return None


# --- Lambda runtimes ------------------------------------------------------

#: From https://docs.aws.amazon.com/lambda/latest/dg/runtime-support-policy.html, read on
#: 2026-12-23. AWS no longer creates functions on these.
_REFUSED_RUNTIMES = frozenset(
    {
        "dotnetcore1.0",
        "dotnetcore2.0",
        "dotnetcore2.1",
        "dotnetcore3.1",
        "go1.x",
        "java8",
        "nodejs",
        "nodejs4.3",
        "nodejs4.3-edge",
        "nodejs6.10",
        "nodejs8.10",
        "nodejs10.x",
        "nodejs12.x",
        "nodejs14.x",
        "provided",
        "python2.7",
        "python3.6",
        "python3.7",
        "ruby2.5",
        "ruby2.7",
    }
)
#: Same page. Still accepted, but without security updates since the given date.
_UNPATCHED_RUNTIMES = {
    "dotnet6": "December 2024",
    "dotnet8": "November 2026",
    "nodejs16.x": "June 2024",
    "nodejs18.x": "September 2025",
    "nodejs20.x": "April 2026",
    "provided.al2": "July 2026",
    "python3.8": "October 2024",
    "python3.9": "December 2025",
    "python3.10": "October 2026",
    "ruby3.2": "March 2026",
}


class LambdaRuntimeRetiredRule:
    """A Lambda function on a runtime AWS has stopped maintaining."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for function in (
            *managed(file_input, "aws_lambda_function"),
            *registry_modules(file_input, "lambda"),
        ):
            runtime = value(function, "runtime") or ""
            if runtime in _REFUSED_RUNTIMES:
                severity = Severity.HIGH
                consequence = "AWS retired it and refuses to create functions on it"
            elif runtime in _UNPATCHED_RUNTIMES:
                severity = Severity.LOW
                consequence = (
                    f"AWS ended its support in {_UNPATCHED_RUNTIMES[runtime]}, and new security "
                    "flaws may stay open"
                )
            else:
                continue
            findings.append(
                finding(
                    file_input,
                    function,
                    function.attributes["runtime"].range.start.line,
                    "lambda_runtime_retired",
                    Category.TUTORIAL_PATTERN,
                    severity,
                    f'runtime = "{runtime}" on {function.address()} — {consequence}; move to a '
                    "supported version",
                )
            )
        return findings


__all__ = [
    "AwsLimitExceededRule",
    "DynamodbKeyAttributeMismatchRule",
    "InvalidNetworkValueRule",
    "LambdaRuntimeRetiredRule",
    "SubnetRangeConflictRule",
]
