"""Google resources that name each other and do not go together."""

from __future__ import annotations

from collections.abc import Iterator

from ..parser import Resource
from .apply_checks import Problem, has, line_of
from .links import LinkCheck, Links, overlapping
from .missing_protection import value
from .refused_wiring import child_blocks


def _pool_and_its_cluster(links: Links, pool: Resource) -> Iterator[Problem]:
    cluster = links.target(pool, pool, "cluster", "google_container_cluster")
    if cluster is None:
        return
    if value(cluster, "enable_autopilot") == "true":
        yield line_of(pool, "cluster"), f"{cluster.address()} is Autopilot, and makes its own nodes"
    here, there = value(pool, "location"), value(cluster, "location")
    if here and there and here != there:
        yield (
            line_of(pool, "location"),
            f"{cluster.address()} is in {there}: its zones go in node_locations",
        )


def _scheme_of_the_backend(links: Links, rule: Resource) -> Iterator[Problem]:
    service = links.target(rule, rule, "backend_service", "google_compute_region_backend_service")
    if service is None:
        return
    name = "load_balancing_scheme"
    here = value(rule, name) if name in rule.attributes else "EXTERNAL"
    there = value(service, name) if name in service.attributes else "INTERNAL"
    if here and there and here != there:
        yield (
            line_of(rule, "backend_service"),
            f"its {name} is {here}, and that of {service.address()} is {there}",
        )


def _record_and_its_zone(links: Links, record: Resource) -> Iterator[Problem]:
    zone = links.target(record, record, "managed_zone", "google_dns_managed_zone")
    name, domain = value(record, "name"), value(zone, "dns_name") if zone is not None else None
    if zone is None or not name or not domain:
        return
    if not f".{name}".endswith(f".{domain.lstrip('.')}"):
        yield line_of(record, "name"), f'"{name}" does not end with "{domain}", its zone'


def _acl_of_uniform_bucket(links: Links, rule: Resource) -> Iterator[Problem]:
    bucket = links.target(rule, rule, "bucket", "google_storage_bucket")
    if bucket is not None and value(bucket, "uniform_bucket_level_access") == "true":
        yield (
            line_of(rule, "bucket"),
            f"{bucket.address()} has uniform_bucket_level_access = true, and takes no ACL: use an "
            "IAM member",
        )


#: The place of the keys of a multi-region bucket, when it has another name.
_KEY_PLACES = {"eu": "europe"}


def _bucket_and_its_key(links: Links, bucket: Resource) -> Iterator[Problem]:
    location = (value(bucket, "location") or "").lower()
    for encryption in child_blocks(bucket, "encryption"):
        key = links.target(
            bucket, encryption, "default_kms_key_name", "google_kms_crypto_key", attribute="id"
        )
        ring = links.target(key, key, "key_ring", "google_kms_key_ring") if key else None
        place = (value(ring, "location") or "").lower() if ring is not None else ""
        if ring is None or not location or not place or has(bucket, "custom_placement_config"):
            continue
        if place != _KEY_PLACES.get(location, location):
            yield (
                line_of(encryption, "default_kms_key_name"),
                f"{ring.address()} is in {place}, and the bucket in {location}",
            )


def _google_overlap(links: Links, subnet: Resource) -> Iterator[Problem]:
    yield from overlapping(links, subnet, "ip_cidr_range", "network")


def _machine_and_its_zone(links: Links, machine: Resource) -> Iterator[Problem]:
    zone = value(machine, "zone")
    if not zone:
        return
    for card in child_blocks(machine, "network_interface"):
        subnet = links.target(machine, card, "subnetwork", "google_compute_subnetwork")
        region = value(subnet, "region") if subnet is not None else None
        if subnet is not None and region and zone.rpartition("-")[0] != region:
            yield (
                line_of(card, "subnetwork"),
                f"{subnet.address()} is in {region}, and the machine in {zone}",
            )
    for attached in child_blocks(machine, "attached_disk"):
        disk = links.target(machine, attached, "source", "google_compute_disk")
        place = value(disk, "zone") if disk is not None else None
        if disk is not None and place and place != zone:
            yield (
                line_of(attached, "source"),
                f"{disk.address()} is in {place}, and the machine in {zone}",
            )


def _named_ranges(links: Links, cluster: Resource) -> Iterator[Problem]:
    subnet = links.target(cluster, cluster, "subnetwork", "google_compute_subnetwork")
    if subnet is None or "secondary_ip_range" in subnet.attributes:
        return
    if any(block.type == "dynamic" for block in subnet.blocks):
        return
    names = [value(block, "range_name") for block in child_blocks(subnet, "secondary_ip_range")]
    if None in names:
        return
    for policy in child_blocks(cluster, "ip_allocation_policy"):
        for argument in ("cluster_secondary_range_name", "services_secondary_range_name"):
            wanted = value(policy, argument)
            if wanted and wanted not in names:
                yield (
                    line_of(policy, argument),
                    f'{subnet.address()} has no secondary_ip_range named "{wanted}"',
                )


def _networks_of_the_same_ranges(links: Links, peering: Resource) -> Iterator[Problem]:
    """https://cloud.google.com/vpc/docs/subnets#auto-mode-considerations"""
    names = ("network", "peer_network")
    found = [links.target(peering, peering, name, "google_compute_network") for name in names]
    both = [network for network in found if network is not None]
    argument = "auto_create_subnetworks"
    if len(both) == 2 and all(
        argument not in network.attributes or value(network, argument) == "true" for network in both
    ):
        yield (
            line_of(peering, "peer_network"),
            f"{both[0].address()} and {both[1].address()} create their subnets themselves, with "
            "the same ranges: set auto_create_subnetworks = false",
        )


def _trigger_and_its_bucket(links: Links, function: Resource) -> Iterator[Problem]:
    for trigger in child_blocks(function, "event_trigger"):
        region = value(trigger, "trigger_region")
        for event_filter in child_blocks(trigger, "event_filters"):
            bucket = links.target(function, event_filter, "value", "google_storage_bucket")
            place = (value(bucket, "location") or "").lower() if bucket is not None else ""
            if bucket is not None and region and place and region.lower() != place:
                yield (
                    line_of(trigger, "trigger_region"),
                    f"{bucket.address()} is in {place}, and the trigger in {region}",
                )


_GLOBAL_PROXIES = ("google_compute_target_http_proxy", "google_compute_target_https_proxy")
_REGIONAL_PROXIES = (
    "google_compute_region_target_http_proxy",
    "google_compute_region_target_https_proxy",
)
#: Resource type -> its argument, what it names when it is wrong, and what it takes.
_REACHES = {
    "google_compute_backend_service": (
        "health_checks",
        ("google_compute_region_health_check",),
        "it is global, and takes a google_compute_health_check",
    ),
    "google_compute_forwarding_rule": (
        "target",
        _GLOBAL_PROXIES,
        "it is regional, and a global proxy takes a google_compute_global_forwarding_rule",
    ),
    "google_compute_global_forwarding_rule": (
        "target",
        _REGIONAL_PROXIES,
        "it is global, and a regional proxy takes a google_compute_forwarding_rule",
    ),
    "google_compute_region_target_http_proxy": (
        "url_map",
        ("google_compute_url_map",),
        "it is regional, and takes a google_compute_region_url_map",
    ),
    "google_compute_region_target_https_proxy": (
        "ssl_certificates",
        ("google_compute_managed_ssl_certificate", "google_compute_ssl_certificate"),
        "it is regional, and takes a google_compute_region_ssl_certificate",
    ),
    "google_compute_region_url_map": (
        "default_service",
        ("google_compute_backend_service",),
        "it is regional, and takes a google_compute_region_backend_service",
    ),
    "google_compute_target_http_proxy": (
        "url_map",
        ("google_compute_region_url_map",),
        "it is global, and takes a google_compute_url_map",
    ),
    "google_compute_target_https_proxy": (
        "url_map",
        ("google_compute_region_url_map",),
        "it is global, and takes a google_compute_url_map",
    ),
    "google_compute_url_map": (
        "default_service",
        ("google_compute_region_backend_service",),
        "it is global, and takes a google_compute_backend_service",
    ),
}


def _regional_and_global(links: Links, resource: Resource) -> Iterator[Problem]:
    argument, wrong_types, explanation = _REACHES[resource.type]
    named = [links.target(resource, resource, argument, *wrong_types)]
    for type_ in wrong_types:
        named += links.targets(resource, resource, argument, type_) or []
    for target in named:
        if target is not None:
            yield line_of(resource, argument), f"{explanation}, not {target.address()}"
            return


GOOGLE_LINKS: dict[str, tuple[LinkCheck, ...]] = {
    **dict.fromkeys(_REACHES, (_regional_and_global,)),
    "google_compute_forwarding_rule": (_regional_and_global, _scheme_of_the_backend),
    "google_compute_instance": (_machine_and_its_zone,),
    "google_compute_subnetwork": (_google_overlap,),
    "google_container_cluster": (_named_ranges,),
    "google_container_node_pool": (_pool_and_its_cluster,),
    "google_dns_record_set": (_record_and_its_zone,),
    "google_storage_bucket": (_bucket_and_its_key,),
    **dict.fromkeys(
        (
            "google_storage_bucket_access_control",
            "google_storage_bucket_acl",
            "google_storage_default_object_access_control",
            "google_storage_default_object_acl",
            "google_storage_object_access_control",
            "google_storage_object_acl",
        ),
        (_acl_of_uniform_bucket,),
    ),
    "google_cloudfunctions2_function": (_trigger_and_its_bucket,),
    "google_compute_network_peering": (_networks_of_the_same_ranges,),
}
