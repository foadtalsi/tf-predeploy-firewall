"""Containers, machines and the load balancers in front of them."""

from __future__ import annotations

from collections.abc import Iterator

from ..parser import Resource
from .apply_checks import Problem, first_line, has, is_given, line_of, surely_has
from .apply_documents import encoded_documents
from .links import LinkCheck, Links
from .missing_protection import value, values
from .refused_wiring import child_blocks

# --- containers -----------------------------------------------------------


def _service_and_its_task(links: Links, service: Resource) -> Iterator[Problem]:
    task = links.target(service, service, "task_definition", "aws_ecs_task_definition")
    if task is None:
        return
    line = line_of(service, "task_definition")
    network_mode = value(task, "network_mode")
    if network_mode == "awsvpc" and not has(service, "network_configuration"):
        yield (
            line,
            f'{task.address()} has network_mode = "awsvpc", so the service needs a '
            "network_configuration block",
        )
    is_known = "network_mode" not in task.attributes or is_given(task, "network_mode")
    if value(service, "launch_type") == "FARGATE" and is_known and network_mode != "awsvpc":
        yield line, f'on Fargate, {task.address()} needs network_mode = "awsvpc"'
    yield from _published_port(service, task)


def _published_port(service: Resource, task: Resource) -> Iterator[Problem]:
    containers = {
        value(container, "name"): container
        for container in encoded_documents(task, "container_definitions")
    }
    for balancer in child_blocks(service, "load_balancer"):
        port = value(balancer, "container_port")
        container = containers.get(value(balancer, "container_name"))
        if port is None or container is None or container.partial:
            continue
        mappings = container.attributes.get("portMappings")
        if mappings is not None and not mappings.objects:
            continue
        published = [
            value(mapping, "containerPort") for mapping in (mappings.objects if mappings else [])
        ]
        if None not in published and port not in published:
            yield (
                line_of(balancer, "container_port"),
                f"the container does not list port {port} in its portMappings in {task.address()}",
            )


def _connected_port(links: Links, service: Resource) -> Iterator[Problem]:
    """https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_ServiceConnectService.html"""
    task = links.target(service, service, "task_definition", "aws_ecs_task_definition")
    containers = encoded_documents(task, "container_definitions") if task is not None else []
    if task is None or not containers or any(container.partial for container in containers):
        return
    mappings = [
        mapping
        for container in containers
        if "portMappings" in container.attributes
        for mapping in container.attributes["portMappings"].objects
    ]
    names = [value(mapping, "name") for mapping in mappings if "name" in mapping.attributes]
    if not mappings or None in names:
        return
    for connected in child_blocks(service, "service_connect_configuration", "service"):
        name = value(connected, "port_name")
        if name and name not in names:
            yield (
                line_of(connected, "port_name"),
                f'no portMappings of {task.address()} has the name "{name}"',
            )


def _nodes_without_rights(links: Links, group: Resource) -> Iterator[Problem]:
    """https://docs.aws.amazon.com/eks/latest/userguide/create-node-role.html"""
    role = links.target(group, group, "node_role_arn", "aws_iam_role")
    if role is None or links.is_given_to_a_module(role) or links.is_an_output(role):
        return
    given = links.settings_of(
        role, "role", "aws_iam_role_policy", "aws_iam_role_policy_attachment"
    ) or links.managed("aws_iam_policy_attachment", "aws_iam_role_policy_attachments_exclusive")
    if not given and not has(role, "inline_policy", "managed_policy_arns"):
        yield (
            line_of(group, "node_role_arn"),
            f"{role.address()} has no policy, so its machines cannot join the cluster: attach "
            "AmazonEKSWorkerNodePolicy",
        )


def _group_and_its_template(links: Links, group: Resource) -> Iterator[Problem]:
    for block in child_blocks(group, "launch_template"):
        template = links.target(group, block, "id", "aws_launch_template", attribute="id")
        if template is None:
            continue
        for names in (("image_id",), ("instance_type", "instance_requirements")):
            if not has(template, *names):
                yield (
                    line_of(block, "id"),
                    f"{template.address()} has no {names[0]}, and nothing else gives it",
                )
    for policy in child_blocks(group, "mixed_instances_policy", "launch_template"):
        for block in child_blocks(policy, "launch_template_specification"):
            template = links.target(group, block, "launch_template_id", "aws_launch_template")
            if template is not None and surely_has(template, "instance_market_options"):
                yield (
                    line_of(block, "launch_template_id"),
                    f"{template.address()} has instance_market_options, which a "
                    "mixed_instances_policy sets itself",
                )


def _node_group_and_its_template(links: Links, group: Resource) -> Iterator[Problem]:
    for block in child_blocks(group, "launch_template"):
        template = links.target(
            group, block, "id", "aws_launch_template", attribute="id"
        ) or links.target(group, block, "name", "aws_launch_template", attribute="name")
        if template is None:
            continue
        if is_given(template, "instance_type") and any(
            values(group.attributes.get("instance_types"))
        ):
            yield (
                line_of(group, "instance_types"),
                f"{template.address()} gives the instance_type already, and EKS takes one of the two",
            )
        for profile in child_blocks(template, "iam_instance_profile"):
            yield (
                line_of(group, "node_role_arn"),
                f"EKS refuses the iam_instance_profile of {template.address()} (line "
                f"{first_line(profile)}): node_role_arn takes its place",
            )


# --- load balancers -------------------------------------------------------

_WEB = ("HTTP", "HTTPS")
_NETWORK = ("TCP", "TCP_UDP", "TLS", "UDP")


def _listener_protocol(links: Links, listener: Resource) -> Iterator[Problem]:
    protocol = value(listener, "protocol")
    if protocol not in (*_WEB, *_NETWORK):
        return
    balancer = links.target(listener, listener, "load_balancer_arn", "aws_lb", "aws_alb")
    if balancer is not None:
        type_ = value(balancer, "load_balancer_type")
        if "load_balancer_type" not in balancer.attributes:
            type_ = "application"
        accepted = {"application": _WEB, "network": _NETWORK}.get(type_ or "", ())
        if accepted and protocol not in accepted:
            yield (
                line_of(listener, "protocol"),
                f"{balancer.address()} is of the type {type_}, which listens to "
                f"{', '.join(accepted)}, not {protocol}",
            )
            return
    for action in child_blocks(listener, "default_action"):
        group = links.target(
            listener, action, "target_group_arn", "aws_lb_target_group", "aws_alb_target_group"
        )
        spoken = value(group, "protocol") if group is not None else None
        if group is None or spoken not in (*_WEB, *_NETWORK):
            continue
        is_web = protocol in _WEB
        is_datagram = "UDP" in (protocol, spoken) and spoken not in (protocol, "TCP_UDP")
        if (spoken in _WEB) != is_web or is_datagram:
            yield (
                line_of(action, "target_group_arn"),
                f"the listener speaks {protocol} and {group.address()} speaks {spoken}",
            )


def _group_of_two_balancers(links: Links, listener: Resource) -> Iterator[Problem]:
    """https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-limits.html"""
    balancer = links.target(listener, listener, "load_balancer_arn", "aws_lb")
    if balancer is None:
        return
    for action in child_blocks(listener, "default_action"):
        group = links.target(listener, action, "target_group_arn", "aws_lb_target_group")
        for other in links.managed("aws_lb_listener"):
            there = links.target(other, other, "load_balancer_arn", "aws_lb")
            if group is None or there is None or there.name == balancer.name:
                continue
            if group.repetition or other.address() >= listener.address():
                continue
            if any(
                links.target(other, sent, "target_group_arn", "aws_lb_target_group") is group
                for sent in child_blocks(other, "default_action")
            ):
                yield (
                    line_of(action, "target_group_arn"),
                    f"{group.address()} is behind {there.address()} already, and a target group "
                    "has one load balancer",
                )
                return


def _attached_target(links: Links, attachment: Resource) -> Iterator[Problem]:
    """What a target group registers: instances unless its target_type says otherwise."""
    group = links.target(attachment, attachment, "target_group_arn", "aws_lb_target_group")
    if group is None:
        return
    kind = value(group, "target_type") if "target_type" in group.attributes else "instance"
    machine = links.target(attachment, attachment, "target_id", "aws_instance", attribute="id")
    function = links.target(attachment, attachment, "target_id", "aws_lambda_function")
    for target, wanted in ((machine, "instance"), (function, "lambda")):
        if target is not None and kind and kind != wanted:
            yield (
                line_of(attachment, "target_id"),
                f'{group.address()} has target_type = "{kind}", and {target.address()} needs '
                f'"{wanted}"',
            )


def _group_of_machines(links: Links, group: Resource) -> Iterator[Problem]:
    for target in links.targets(group, group, "target_group_arns", "aws_lb_target_group") or []:
        kind = value(target, "target_type")
        if kind and kind != "instance":
            yield (
                line_of(group, "target_group_arns"),
                f'{target.address()} has target_type = "{kind}", and machines need "instance"',
            )


def _protected_resource(links: Links, association: Resource) -> Iterator[Problem]:
    balancer = links.target(association, association, "resource_arn", "aws_lb")
    web_acl = links.target(association, association, "web_acl_arn", "aws_wafv2_web_acl")
    if balancer is not None and value(balancer, "load_balancer_type") in ("network", "gateway"):
        yield (
            line_of(association, "resource_arn"),
            f"a web ACL protects an application load balancer, and {balancer.address()} is a "
            f"{value(balancer, 'load_balancer_type')} one",
        )
    if web_acl is not None and value(web_acl, "scope") == "CLOUDFRONT":
        yield (
            line_of(association, "web_acl_arn"),
            f"{web_acl.address()} is for CloudFront, which names it in its web_acl_id",
        )


SERVICE_LINKS: dict[str, tuple[LinkCheck, ...]] = {
    "aws_autoscaling_group": (
        _group_of_machines,
        _group_and_its_template,
    ),
    "aws_ecs_service": (
        _service_and_its_task,
        _connected_port,
    ),
    "aws_eks_node_group": (
        _node_group_and_its_template,
        _nodes_without_rights,
    ),
    "aws_lb_listener": (
        _listener_protocol,
        _group_of_two_balancers,
    ),
    "aws_lb_target_group_attachment": (_attached_target,),
    "aws_wafv2_web_acl_association": (_protected_resource,),
}
