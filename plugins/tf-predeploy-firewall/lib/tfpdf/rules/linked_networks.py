"""AWS networks: resources of another zone, another VPC, or a VPC without a way out."""

from __future__ import annotations

from collections.abc import Iterator

from ..parser import Resource
from .apply_checks import Holder, Problem, has, line_of
from .links import LinkCheck, Links, network
from .missing_protection import value
from .refused_wiring import child_blocks


def _vpc_of(links: Links, resource: Resource | None) -> Resource | None:
    """The VPC of a subnet, a route table, an internet gateway or a NAT gateway."""
    if resource is not None and resource.type == "aws_nat_gateway":
        resource = links.target(resource, resource, "subnet_id", "aws_subnet")
    return links.target(resource, resource, "vpc_id", "aws_vpc") if resource is not None else None


# --- zones ----------------------------------------------------------------


def _two_subnets_in_a_zone(links: Links, resource: Resource) -> Iterator[Problem]:
    """https://docs.aws.amazon.com/vpc/latest/tgw/tgw-vpc-attachments.html"""
    argument = "subnets" if resource.type == "aws_lb" else "subnet_ids"
    if resource.type == "aws_vpc_endpoint" and value(resource, "vpc_endpoint_type") != "Interface":
        return
    subnets = links.targets(resource, resource, argument, "aws_subnet") or []
    if any(subnet.repetition for subnet in subnets):
        return
    zones = [value(subnet, "availability_zone") for subnet in subnets]
    for zone in sorted({zone for zone in zones if zone}):
        # When every subnet is in one zone, another check reports the balancer.
        is_reported = resource.type == "aws_lb" and set(zones) == {zone}
        if zones.count(zone) > 1 and not is_reported:
            yield (
                line_of(resource, argument),
                f"it takes one subnet of a zone, and two are in {zone}",
            )


def _mount_targets_in_a_zone(links: Links, mount: Resource) -> Iterator[Problem]:
    subnet = links.target(mount, mount, "subnet_id", "aws_subnet")
    if subnet is None or mount.repetition or subnet.repetition:
        return
    for other in links.managed("aws_efs_mount_target"):
        if other.repetition or other.address() >= mount.address():
            continue
        if links.text(other, other, "file_system_id") != links.text(mount, mount, "file_system_id"):
            continue
        there = links.target(other, other, "subnet_id", "aws_subnet")
        if there is None or there.repetition:
            continue
        zone = value(subnet, "availability_zone")
        if there is subnet or (zone and value(there, "availability_zone") == zone):
            yield (
                line_of(mount, "subnet_id"),
                f"{other.address()} is in the same zone, and a file system has one mount target "
                "in a zone",
            )
            return


def _machine_and_its_subnet(links: Links, machine: Resource) -> Iterator[Problem]:
    subnet = links.target(machine, machine, "subnet_id", "aws_subnet")
    here = value(machine, "availability_zone")
    there = value(subnet, "availability_zone") if subnet is not None else None
    if subnet is not None and here and there and here != there:
        yield (
            line_of(machine, "availability_zone"),
            f"{subnet.address()} is in {there}, not in {here}",
        )


# --- ways out -------------------------------------------------------------


def _has_no_way_out(links: Links, vpc: Resource) -> bool:
    return not links.is_given_to_a_module(vpc) and not links.settings_of(
        vpc, "vpc_id", "aws_internet_gateway", "aws_internet_gateway_attachment"
    )


def _public_without_gateway(links: Links, resource: Resource) -> Iterator[Problem]:
    if resource.type == "aws_nat_gateway":
        is_public, argument = "connectivity_type" not in resource.attributes, "subnet_id"
        subnet = links.target(resource, resource, argument, "aws_subnet")
    else:
        is_public = "internal" not in resource.attributes or value(resource, "internal") == "false"
        argument = "subnets"
        subnet = next(iter(links.targets(resource, resource, argument, "aws_subnet") or []), None)
    vpc = _vpc_of(links, subnet)
    if is_public and vpc is not None and _has_no_way_out(links, vpc):
        yield (
            line_of(resource, argument),
            f"it is reached from the internet, and {vpc.address()} has no aws_internet_gateway",
        )


#: The argument of a route -> what it goes through.
_GATEWAYS = {
    "gateway_id": ("aws_internet_gateway", "aws_vpn_gateway"),
    "nat_gateway_id": ("aws_nat_gateway",),
}


def _route_and_its_vpc(links: Links, resource: Resource) -> Iterator[Problem]:
    table: Resource | None = resource
    routes: list[Holder] = [*child_blocks(resource, "route")]
    destination = "cidr_block"
    if resource.type == "aws_route":
        table = links.target(resource, resource, "route_table_id", "aws_route_table")
        routes, destination = [resource], "destination_cidr_block"
    vpc = _vpc_of(links, table)
    if vpc is None:
        return
    for route in routes:
        for argument, types in _GATEWAYS.items():
            gateway = links.target(resource, route, argument, *types)
            other = _vpc_of(links, gateway)
            if gateway is not None and other is not None and other.name != vpc.name:
                yield (
                    line_of(route, argument),
                    f"{gateway.address()} is in {other.address()}, and the route in {vpc.address()}",
                )
        yield from _route_to_itself(route, destination, vpc)


def _route_to_itself(route: Holder, destination: str, vpc: Resource) -> Iterator[Problem]:
    """https://docs.aws.amazon.com/vpc/latest/userguide/subnet-route-tables.html"""
    to, own = network(value(route, destination) or ""), network(value(vpc, "cidr_block") or "")
    leaves = {"vpc_peering_connection_id", "transit_gateway_id"} & set(route.attributes)
    if to is not None and own is not None and leaves and to.subnet_of(own):
        yield (
            line_of(route, destination),
            f"{to} is in {vpc.address()} itself: the route takes the range of the other network",
        )


def _table_of_another_vpc(links: Links, association: Resource) -> Iterator[Problem]:
    subnet = links.target(association, association, "subnet_id", "aws_subnet")
    table = links.target(association, association, "route_table_id", "aws_route_table")
    here, there = _vpc_of(links, subnet), _vpc_of(links, table)
    if subnet and table and here and there and here.name != there.name:
        yield (
            line_of(association, "route_table_id"),
            f"{table.address()} is in {there.address()}, and {subnet.address()} in "
            f"{here.address()}",
        )


def _public_zone(links: Links, association: Resource) -> Iterator[Problem]:
    zone = links.target(association, association, "zone_id", "aws_route53_zone")
    if zone is not None and not has(zone, "vpc"):
        yield (
            line_of(association, "zone_id"),
            f"{zone.address()} is public: a private zone starts with a vpc block",
        )


NETWORK_LINKS: dict[str, tuple[LinkCheck, ...]] = {
    "aws_ec2_transit_gateway_vpc_attachment": (_two_subnets_in_a_zone,),
    "aws_efs_mount_target": (_mount_targets_in_a_zone,),
    "aws_instance": (_machine_and_its_subnet,),
    "aws_lb": (_two_subnets_in_a_zone, _public_without_gateway),
    "aws_nat_gateway": (_public_without_gateway,),
    "aws_route": (_route_and_its_vpc,),
    "aws_route_table": (_route_and_its_vpc,),
    "aws_route_table_association": (_table_of_another_vpc,),
    "aws_route53_zone_association": (_public_zone,),
    "aws_vpc_endpoint": (_two_subnets_in_a_zone,),
}
