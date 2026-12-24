"""Settings and resources that are each valid, and that do not work together.

A volume type that takes no IOPS and is given some, a queue that hides its messages for less time
than its function needs, a NAT gateway placed in the subnet that uses it. A setting is judged only
when it is known. Each rule starts `experimental`.
"""

from __future__ import annotations

import re
from collections.abc import Callable

from ..parser import Attribute, NestedBlock, Resource
from ..report.finding import Category, Finding, Severity
from ..schema import KnowledgeBase
from .aws_graph import ModuleGraph
from .base import FileInput
from .missing_protection import finding, managed, value
from .refused_wiring import child_blocks, known_map, referenced_resource

#: The line to report, and why the settings are refused.
_Problem = tuple[int, str]


def _line(holder: Resource | NestedBlock, argument: str) -> int:
    return holder.attributes[argument].range.start.line


def _may_have_block(resource: Resource, name: str) -> bool:
    """Whether the resource has this block, written out or `dynamic`."""
    return name in resource.attributes or any(
        block.type == name or name in block.labels for block in resource.blocks
    )


def _value_or_default(resource: Resource, argument: str, default: str) -> str | None:
    """The value of an argument, its default when it is absent, None when it is not known."""
    return value(resource, argument) if argument in resource.attributes else default


# --- settings of one resource ---------------------------------------------


def _volume_iops(graph: ModuleGraph, volume: Resource) -> _Problem | None:
    """https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_CreateVolume.html"""
    volume_type = _value_or_default(volume, "type", "gp2")
    if volume_type in ("io1", "io2") and "iops" not in volume.attributes:
        return _line(volume, "type"), f"an {volume_type} volume must say how many iops it has"
    if volume_type in ("gp2", "st1", "sc1", "standard") and value(volume, "iops") not in (
        *(None, "0", "null"),
    ):
        return _line(volume, "iops"), (
            f"a {volume_type} volume takes no iops; use gp3, which does, or remove the argument"
        )
    return None


def _ports_of_every_protocol(graph: ModuleGraph, group: Resource) -> _Problem | None:
    for block in group.blocks:
        if block.type not in ("ingress", "egress") or value(block, "protocol") not in ("-1", "all"):
            continue
        for argument in ("from_port", "to_port"):
            port = value(block, argument)
            if port is not None and port.isdigit() and port != "0":
                return _line(block, argument), (
                    f'with protocol = "-1" both ports must be 0, and {argument} is {port}; name '
                    'the protocol, as in "tcp", to limit the ports'
                )
    return None


def _listener_without_certificate(graph: ModuleGraph, listener: Resource) -> _Problem | None:
    protocol = value(listener, "protocol")
    if protocol not in ("HTTPS", "TLS") or "certificate_arn" in listener.attributes:
        return None
    return _line(listener, "protocol"), f"an {protocol} listener needs a certificate_arn"


def _target_group_without_vpc(graph: ModuleGraph, group: Resource) -> _Problem | None:
    if "vpc_id" in group.attributes:
        return None
    if _value_or_default(group, "target_type", "instance") not in ("instance", "ip", "alb"):
        return None
    return group.def_range.start.line, "a target group needs the vpc_id of its targets"


def _linux_machine_without_login(graph: ModuleGraph, machine: Resource) -> _Problem | None:
    if _may_have_block(machine, "admin_ssh_key") or "os_managed_disk_id" in machine.attributes:
        return None
    if _value_or_default(machine, "disable_password_authentication", "true") != "true":
        return None
    return machine.def_range.start.line, (
        "password sign-in is off, the default, and there is no admin_ssh_key block"
    )


# --- settings of two resources --------------------------------------------


def _queue_hides_messages_too_briefly(graph: ModuleGraph, mapping: Resource) -> _Problem | None:
    """https://docs.aws.amazon.com/lambda/latest/dg/services-sqs-configure.html"""
    source = mapping.attributes.get("event_source_arn")
    function_name = mapping.attributes.get("function_name")
    if source is None or function_name is None:
        return None
    queue = referenced_resource(graph, mapping, source, "aws_sqs_queue")
    function = referenced_resource(graph, mapping, function_name, "aws_lambda_function")
    if queue is None or function is None:
        return None
    hidden = _value_or_default(queue, "visibility_timeout_seconds", "30") or ""
    timeout = _value_or_default(function, "timeout", "3") or ""
    if not (hidden.isdigit() and timeout.isdigit()) or int(timeout) <= int(hidden):
        return None
    return source.range.start.line, (
        f"{function.address()} may run for {timeout} seconds, and {queue.address()} hides a "
        f"message for {hidden}; set visibility_timeout_seconds to at least {timeout}, and AWS "
        f"advises {int(timeout) * 6}"
    )


def _flow_log_without_target(graph: ModuleGraph, flow_log: Resource) -> _Problem | None:
    if any(name.endswith("_id") for name in flow_log.attributes):
        return None
    return flow_log.def_range.start.line, (
        "a flow log must name what it records, with vpc_id, subnet_id, eni_id or a transit gateway"
    )


def _private_names_without_vpc_dns(graph: ModuleGraph, endpoint: Resource) -> _Problem | None:
    """https://docs.aws.amazon.com/vpc/latest/privatelink/create-interface-endpoint.html"""
    vpc_id = endpoint.attributes.get("vpc_id")
    if value(endpoint, "private_dns_enabled") != "true" or vpc_id is None:
        return None
    vpc = referenced_resource(graph, endpoint, vpc_id, "aws_vpc")
    if vpc is None:
        return None
    for argument, default in (("enable_dns_support", "true"), ("enable_dns_hostnames", "false")):
        if _value_or_default(vpc, argument, default) == "false":
            return _line(endpoint, "private_dns_enabled"), (
                f"private DNS names need {argument} = true on {vpc.address()}"
            )
    return None


_Check = Callable[[ModuleGraph, Resource], _Problem | None]

_CHECKS: dict[str, _Check] = {
    "aws_alb_listener": _listener_without_certificate,
    "aws_alb_target_group": _target_group_without_vpc,
    "aws_default_security_group": _ports_of_every_protocol,
    "aws_ebs_volume": _volume_iops,
    "aws_flow_log": _flow_log_without_target,
    "aws_lambda_event_source_mapping": _queue_hides_messages_too_briefly,
    "aws_lb_listener": _listener_without_certificate,
    "aws_lb_target_group": _target_group_without_vpc,
    "aws_security_group": _ports_of_every_protocol,
    "aws_vpc_endpoint": _private_names_without_vpc_dns,
    "azurerm_linux_virtual_machine": _linux_machine_without_login,
}


class SettingsRefusedTogetherRule:
    """Two settings that are each accepted, and refused together."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        graph = ModuleGraph(file_input)
        for resource in managed(file_input, *_CHECKS):
            problem = _CHECKS[resource.type](graph, resource)
            if problem is None:
                continue
            line, explanation = problem
            findings.append(
                finding(
                    file_input,
                    resource,
                    line,
                    "settings_refused_together",
                    Category.TUTORIAL_PATTERN,
                    Severity.HIGH,
                    f"{resource.address()} will be refused when it is applied: {explanation}",
                )
            )
        return findings


# --- S3 -------------------------------------------------------------------


class S3AclWithoutOwnershipControlsRule:
    """An ACL on a bucket that takes none, the default since April 2023."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        graph = ModuleGraph(file_input)
        for acl in managed(file_input, "aws_s3_bucket_acl"):
            bucket_attribute = acl.attributes.get("bucket")
            if bucket_attribute is None or value(acl, "acl") == "bucket-owner-full-control":
                continue
            bucket = referenced_resource(graph, acl, bucket_attribute, "aws_s3_bucket")
            # Controls written anywhere in the module may be for this bucket.
            if bucket is None or graph.managed("aws_s3_bucket_ownership_controls"):
                continue
            findings.append(
                finding(
                    file_input,
                    acl,
                    acl.def_range.start.line,
                    "s3_acl_without_ownership_controls",
                    Category.TUTORIAL_PATTERN,
                    Severity.MEDIUM,
                    f"{acl.address()} sets an ACL on {bucket.address()}, and a bucket created "
                    "since April 2023 refuses ACLs (AccessControlListNotSupported) — remove it, "
                    "or allow ACLs with aws_s3_bucket_ownership_controls",
                )
            )
        return findings


# --- network --------------------------------------------------------------


class NatGatewayInItsOwnSubnetRule:
    """A NAT gateway placed in a subnet whose way out is that same NAT gateway."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        graph = ModuleGraph(file_input)
        for gateway in managed(file_input, "aws_nat_gateway"):
            subnet = gateway.attributes.get("subnet_id")
            if subnet is None or value(gateway, "connectivity_type") == "private":
                continue
            written_subnet = graph.value_text(gateway, subnet)
            for association in graph.managed("aws_route_table_association"):
                associated = association.attributes.get("subnet_id")
                table_attribute = association.attributes.get("route_table_id")
                if associated is None or table_attribute is None:
                    continue
                if graph.value_text(association, associated) != written_subnet:
                    continue
                table = referenced_resource(graph, association, table_attribute, "aws_route_table")
                if table is None or not _leaves_through(graph, table, gateway):
                    continue
                findings.append(
                    finding(
                        file_input,
                        gateway,
                        subnet.range.start.line,
                        "nat_gateway_in_its_own_subnet",
                        Category.TUTORIAL_PATTERN,
                        Severity.HIGH,
                        f"{gateway.address()} is in a subnet whose route table, "
                        f"{table.address()}, sends traffic back to it — nothing reaches the "
                        "internet; put it in a public subnet, routed to an internet gateway",
                    )
                )
                break
        return findings


def _leaves_through(graph: ModuleGraph, table: Resource, gateway: Resource) -> bool:
    """Whether a route of the table, in it or beside it, points at the NAT gateway."""

    def points_at_gateway(holder: Resource, attribute: Attribute | None) -> bool:
        if attribute is None:
            return False
        found = referenced_resource(graph, holder, attribute, "aws_nat_gateway")
        return found is not None and found.name == gateway.name

    if any(
        points_at_gateway(table, route.attributes.get("nat_gateway_id"))
        for route in child_blocks(table, "route")
    ):
        return True
    for route in graph.managed("aws_route"):
        table_attribute = route.attributes.get("route_table_id")
        if (
            table_attribute is not None
            and referenced_resource(graph, route, table_attribute, "aws_route_table") is table
            and points_at_gateway(route, route.attributes.get("nat_gateway_id"))
        ):
            return True
    return False


# --- Kubernetes -----------------------------------------------------------

_POD_HOLDER_RE = re.compile(
    r"kubernetes_(?:daemonset|daemon_set|deployment|job|cron_job|pod|replication_controller"
    r"|stateful_set|manifest)(?:_v\d\w*)?"
)


class K8sServiceSelectsNothingRule:
    """A service whose selector matches no pod, beside the workload it was written for."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        graph = ModuleGraph(file_input)
        workloads = [r for r in graph.resources if _POD_HOLDER_RE.fullmatch(r.type)]
        for service in managed(file_input, "kubernetes_service", "kubernetes_service_v1"):
            for spec in child_blocks(service, "spec"):
                selector = known_map(spec, "selector")
                if not selector:
                    continue
                all_labels = [_pod_labels(workload) for workload in workloads]
                if any(
                    labels is None or selector.items() <= labels.items() for labels in all_labels
                ):
                    continue
                # A workload of the same name is the one the service was written for. Without it,
                # the pods may come from elsewhere.
                meant = next(
                    (w for w in workloads if _name(w) and _name(w) == _name(service)), None
                )
                if meant is None:
                    continue
                written = ", ".join(f'{name} = "{label}"' for name, label in selector.items())
                findings.append(
                    finding(
                        file_input,
                        service,
                        _line(spec, "selector"),
                        "k8s_service_selects_nothing",
                        Category.TUTORIAL_PATTERN,
                        Severity.HIGH,
                        f"{service.address()} selects the pods labelled {written}, and no "
                        f"workload here has them, {meant.address()} included — every request to "
                        "the service fails; use the labels of the pod template",
                    )
                )
        return findings


def _pod_labels(workload: Resource) -> dict[str, str] | None:
    """The labels of the workload's pods, or None when they are not known."""
    if workload.type.startswith("kubernetes_pod"):
        metadata = child_blocks(workload, "metadata")
    else:
        metadata = child_blocks(workload, "spec", "template", "metadata")
    return known_map(metadata[0], "labels") if len(metadata) == 1 else None


def _name(resource: Resource) -> str:
    metadata = child_blocks(resource, "metadata")
    return value(metadata[0], "name") or "" if metadata else ""


__all__ = [
    "K8sServiceSelectsNothingRule",
    "NatGatewayInItsOwnSubnetRule",
    "S3AclWithoutOwnershipControlsRule",
    "SettingsRefusedTogetherRule",
]
