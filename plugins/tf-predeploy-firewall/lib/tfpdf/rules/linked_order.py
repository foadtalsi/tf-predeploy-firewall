"""Resources created before what they need is ready.

Terraform orders resources by the names they use. Some need another one they do not name: a
certificate is refused until it is validated, by a resource of its own.
"""

from __future__ import annotations

from collections.abc import Iterator

from ..parser import Resource
from .apply_checks import Holder, Problem, line_of
from .links import LinkCheck, Links
from .missing_protection import value
from .refused_wiring import child_blocks


def _waits_for(links: Links, resource: Resource, type_: str) -> bool:
    """Whether `depends_on` names a resource of this type, or something that may hold one."""
    waited = links.text(resource, resource, "depends_on")
    return type_ in waited or "module." in waited


#: Resource type -> the block that holds the certificate, and its argument.
_CERTIFICATE_USERS = {
    "aws_api_gateway_domain_name": ((), ("certificate_arn", "regional_certificate_arn")),
    "aws_apigatewayv2_domain_name": (("domain_name_configuration",), ("certificate_arn",)),
    "aws_cloudfront_distribution": (("viewer_certificate",), ("acm_certificate_arn",)),
    "aws_cognito_user_pool_domain": ((), ("certificate_arn",)),
    "aws_lb_listener": ((), ("certificate_arn",)),
}


def _certificate_not_validated(links: Links, resource: Resource) -> Iterator[Problem]:
    blocks, arguments = _CERTIFICATE_USERS[resource.type]
    if _waits_for(links, resource, "aws_acm_certificate_validation"):
        return
    holders: list[Holder] = [*child_blocks(resource, *blocks)] if blocks else [resource]
    for holder in holders:
        for argument in arguments:
            certificate = links.target(resource, holder, argument, "aws_acm_certificate")
            # An imported certificate is valid at once.
            if certificate is None or "validation_method" not in certificate.attributes:
                continue
            yield (
                line_of(holder, argument),
                f"{certificate.address()} is refused until it is validated: use the "
                "certificate_arn of an aws_acm_certificate_validation",
            )


def _network_not_connected(links: Links, database: Resource) -> Iterator[Problem]:
    if "master_instance_name" in database.attributes:
        return  # It waits for the instance it copies.
    for settings in child_blocks(database, "settings", "ip_configuration"):
        network = links.target(database, settings, "private_network", "google_compute_network")
        if network is None or _waits_for(links, database, "google_service_networking_connection"):
            continue
        yield (
            line_of(settings, "private_network"),
            f"{network.address()} must be connected to Google's services first: name its "
            "google_service_networking_connection in depends_on",
        )


#: What takes a certificate of us-east-1 only, wherever it is itself.
_GLOBAL_CERTIFICATE_USERS = {
    "aws_api_gateway_domain_name": ((), "certificate_arn", "an edge domain"),
    "aws_cloudfront_distribution": (("viewer_certificate",), "acm_certificate_arn", "CloudFront"),
    "aws_cognito_user_pool_domain": ((), "certificate_arn", "Cognito"),
}


def _certificate_of_a_region(links: Links, resource: Resource) -> Iterator[Problem]:
    blocks, argument, user = _GLOBAL_CERTIFICATE_USERS[resource.type]
    holders: list[Holder] = [*child_blocks(resource, *blocks)] if blocks else [resource]
    for holder in holders:
        certificate = links.target(resource, holder, argument, "aws_acm_certificate")
        validation = links.target(resource, holder, argument, "aws_acm_certificate_validation")
        if validation is not None:
            certificate = links.target(
                validation, validation, "certificate_arn", "aws_acm_certificate"
            )
        region = links.region(certificate) if certificate is not None else None
        if certificate is not None and region and region != "us-east-1":
            yield (
                line_of(holder, argument),
                f"{user} reads certificates in us-east-1, and {certificate.address()} is in "
                f"{region}",
            )


# --- two resources of one place -------------------------------------------


def _azure_region(name: str) -> str:
    return name.replace(" ", "").lower()


#: Resource type -> the two arguments that name resources of one region.
_JOINED = {
    "azurerm_network_interface_security_group_association": (
        ("network_interface_id", ("azurerm_network_interface",)),
        ("network_security_group_id", ("azurerm_network_security_group",)),
    ),
    "azurerm_virtual_machine_data_disk_attachment": (
        ("managed_disk_id", ("azurerm_managed_disk",)),
        (
            "virtual_machine_id",
            ("azurerm_linux_virtual_machine", "azurerm_windows_virtual_machine"),
        ),
    ),
}


def _joined_across_regions(links: Links, link: Resource) -> Iterator[Problem]:
    (first_argument, first_types), (second_argument, second_types) = _JOINED[link.type]
    first = links.target(link, link, first_argument, *first_types)
    second = links.target(link, link, second_argument, *second_types)
    if first is None or second is None:
        return
    here, there = value(first, "location"), value(second, "location")
    if here and there and _azure_region(here) != _azure_region(there):
        yield (
            line_of(link, first_argument),
            f"{first.address()} is in {here}, and {second.address()} in {there}",
        )


#: Resource type -> its region, the blocks to go through, the argument, what it names, and the
#: region of that.
_GOOGLE_PLACES = {
    "google_cloud_run_v2_service": (
        ("location", ("template", "vpc_access"), "connector"),
        ("google_vpc_access_connector", "region"),
    ),
    "google_compute_forwarding_rule": (
        ("region", (), "backend_service"),
        ("google_compute_region_backend_service", "region"),
    ),
    "google_compute_router_nat": (("region", (), "router"), ("google_compute_router", "region")),
}


def _in_another_region(links: Links, resource: Resource) -> Iterator[Problem]:
    (own_region, blocks, argument), (type_, other_region) = _GOOGLE_PLACES[resource.type]
    here = value(resource, own_region)
    holders: list[Holder] = [*child_blocks(resource, *blocks)] if blocks else [resource]
    for holder in holders:
        named = links.target(resource, holder, argument, type_)
        there = value(named, other_region) if named is not None else None
        if named is not None and here and there and here != there:
            yield line_of(holder, argument), f"{named.address()} is in {there}, and it in {here}"


ORDER_LINKS: dict[str, tuple[LinkCheck, ...]] = {
    **dict.fromkeys(_JOINED, (_joined_across_regions,)),
    **dict.fromkeys(_GOOGLE_PLACES, (_in_another_region,)),
    **dict.fromkeys(_CERTIFICATE_USERS, (_certificate_not_validated,)),
    **dict.fromkeys(
        _GLOBAL_CERTIFICATE_USERS, (_certificate_not_validated, _certificate_of_a_region)
    ),
    "google_sql_database_instance": (_network_not_connected,),
}
