"""Settings Azure and Google refuse when they are applied."""

from __future__ import annotations

import re
from collections.abc import Iterator
from ipaddress import ip_address, ip_network

from ..parser import Resource
from .apply_checks import Check, Problem, is_surely_given, line_of, number
from .missing_protection import value, values
from .refused_wiring import child_blocks

# --- Azure ----------------------------------------------------------------


def _storage_account(account: Resource) -> Iterator[Problem]:
    replication = value(account, "account_replication_type")
    is_premium = value(account, "account_tier") == "Premium"
    if is_premium and replication and replication not in ("LRS", "ZRS"):
        yield (
            line_of(account, "account_replication_type"),
            f"a Premium account is replicated by LRS or ZRS, not {replication}",
        )


def _public_ip(address: Resource) -> Iterator[Problem]:
    if value(address, "sku") == "Basic":
        yield (
            line_of(address, "sku"),
            "Azure no longer creates Basic addresses, unless this one already exists",
        )
    elif value(address, "allocation_method") == "Dynamic" and value(address, "sku"):
        yield (
            line_of(address, "allocation_method"),
            'a Standard address needs allocation_method = "Static"',
        )


def _redis_cache(cache: Resource) -> Iterator[Problem]:
    sku, family = value(cache, "sku_name"), value(cache, "family")
    wanted = {"Basic": "C", "Standard": "C", "Premium": "P"}.get(sku or "")
    if wanted and family in ("C", "P") and family != wanted:
        yield line_of(cache, "family"), f'a {sku} cache is of family "{wanted}", not "{family}"'


# --- Google ---------------------------------------------------------------


def _firewall(firewall: Resource) -> Iterator[Problem]:
    if value(firewall, "direction") != "EGRESS":
        return
    for argument in ("source_ranges", "source_tags", "source_service_accounts"):
        if any(values(firewall.attributes.get(argument))):
            yield (
                line_of(firewall, argument),
                f"a rule on outgoing traffic takes destination_ranges, not {argument}",
            )


def _sql_instance(instance: Resource) -> Iterator[Problem]:
    """https://cloud.google.com/sql/docs/postgres/editions-intro"""
    version = value(instance, "database_version") or ""
    postgres = re.fullmatch(r"POSTGRES_(\d+)(?:_\d+)?", version)
    for settings in instance.blocks:
        tier = value(settings, "tier") if settings.type == "settings" else None
        if not tier:
            continue
        if re.fullmatch(r"db-n1-(?:standard|highmem)-\d+", tier) and (
            postgres or version.startswith("SQLSERVER")
        ):
            yield (
                line_of(settings, "tier"),
                f'"{tier}" is a size for MySQL; {version} takes one such as db-custom-2-7680',
            )
            continue
        edition = value(settings, "edition")
        if edition is None and "edition" not in settings.attributes:
            is_recent = postgres is not None and int(postgres.group(1)) >= 16
            edition = "ENTERPRISE_PLUS" if is_recent else "ENTERPRISE"
        if edition == "ENTERPRISE_PLUS" and re.match(r"db-(?:custom-|f1-|g1-)", tier):
            yield (
                line_of(settings, "tier"),
                f'"{tier}" needs edition = "ENTERPRISE", which is not the default of {version}'
                if "edition" not in settings.attributes
                else f'"{tier}" needs edition = "ENTERPRISE"',
            )
        if value(settings, "edition") == "ENTERPRISE" and tier.startswith("db-perf-optimized-"):
            yield line_of(settings, "tier"), f'"{tier}" needs edition = "ENTERPRISE_PLUS"'


def _google_autoscaling(holder: Resource) -> Iterator[Problem]:
    for blocks, smallest, largest in (
        (("autoscaling",), "min_node_count", "max_node_count"),
        (("template", "scaling"), "min_instance_count", "max_instance_count"),
    ):
        for scaling in child_blocks(holder, *blocks):
            least, most = number(scaling, smallest), number(scaling, largest)
            if least is not None and most and least > most:
                yield (
                    line_of(scaling, smallest),
                    f"{smallest} = {least} is above {largest} = {most}",
                )


#: https://cloud.google.com/run/docs/container-contract
_RUN_VARIABLES = ("K_CONFIGURATION", "K_REVISION", "K_SERVICE", "PORT")


def _run_variables(service: Resource) -> Iterator[Problem]:
    for path in (("template", "containers"), ("template", "spec", "containers")):
        containers = child_blocks(service, *path)
        for variable in [env for container in containers for env in child_blocks(container, "env")]:
            name = value(variable, "name")
            # A container beside the one that receives the requests chooses its own port.
            if name in _RUN_VARIABLES and (name != "PORT" or len(containers) == 1):
                yield line_of(variable, "name"), f"Cloud Run sets {name} itself and refuses it here"


def _google_schedule(job: Resource) -> Iterator[Problem]:
    schedule = value(job, "schedule") or ""
    # The App Engine syntax holds words: "1st monday of month 09:00".
    is_cron = re.fullmatch(r"[\d*/,\s?LW#-]+", schedule)
    if is_cron and len(schedule.split()) != 5:
        yield line_of(job, "schedule"), f'"{schedule}" does not have the 5 fields of a schedule'


def _google_subnetwork(subnetwork: Resource) -> Iterator[Problem]:
    size = re.fullmatch(r"[\d.]+/(\d+)", value(subnetwork, "ip_cidr_range") or "")
    if size and not 4 <= int(size.group(1)) <= 29:
        yield line_of(subnetwork, "ip_cidr_range"), "a subnetwork is a /29 or larger"


# --- Azure databases ------------------------------------------------------

_REFUSED_ADMINISTRATORS = frozenset(
    {
        *("admin", "administrator", "azure_superuser", "azure_pg_admin", "guest", "public"),
        *("root", "sa"),
    }
)


def _administrator(server: Resource) -> Iterator[Problem]:
    login = value(server, "administrator_login") or ""
    if login.lower() in _REFUSED_ADMINISTRATORS:
        yield line_of(server, "administrator_login"), f'Azure keeps the name "{login}" for itself'


def _database_zone(server: Resource) -> Iterator[Problem]:
    subnet = server.attributes.get("delegated_subnet_id")
    if subnet is None or "private_dns_zone_id" in server.attributes:
        return
    if is_surely_given(subnet):
        yield line_of(server, "delegated_subnet_id"), "in a subnet, it needs a private_dns_zone_id"


def _cache_in_a_network(cache: Resource) -> Iterator[Problem]:
    subnet, size = cache.attributes.get("subnet_id"), value(cache, "sku_name")
    if subnet is not None and is_surely_given(subnet) and size and size != "Premium":
        yield line_of(cache, "subnet_id"), f"a {size} cache joins no network: take a Premium one"


def _service_address(cluster: Resource) -> Iterator[Problem]:
    for profile in child_blocks(cluster, "network_profile"):
        address, range_ = value(profile, "dns_service_ip"), value(profile, "service_cidr")
        try:
            is_outside = ip_address(address or "") not in ip_network(range_ or "")
        except ValueError:
            continue
        if is_outside:
            yield line_of(profile, "dns_service_ip"), f"{address} is not in service_cidr, {range_}"


# --- Azure application gateway --------------------------------------------

#: A block and its argument -> the block that must have this name.
_GATEWAY_NAMES = {
    ("backend_http_settings", "probe_name"): "probe",
    ("http_listener", "frontend_ip_configuration_name"): "frontend_ip_configuration",
    ("http_listener", "frontend_port_name"): "frontend_port",
    ("http_listener", "ssl_certificate_name"): "ssl_certificate",
    ("request_routing_rule", "backend_address_pool_name"): "backend_address_pool",
    ("request_routing_rule", "backend_http_settings_name"): "backend_http_settings",
    ("request_routing_rule", "http_listener_name"): "http_listener",
    ("request_routing_rule", "redirect_configuration_name"): "redirect_configuration",
    ("request_routing_rule", "url_path_map_name"): "url_path_map",
}


def _gateway_names(gateway: Resource) -> Iterator[Problem]:
    for (block_type, argument), named_type in _GATEWAY_NAMES.items():
        names = [value(named, "name") for named in child_blocks(gateway, named_type)]
        is_dynamic = any(
            block.type == "dynamic" and named_type in block.labels for block in gateway.blocks
        )
        if is_dynamic or None in names:
            continue
        for block in child_blocks(gateway, block_type):
            wanted = value(block, argument)
            if wanted and wanted != "null" and wanted not in names:
                yield line_of(block, argument), f'no {named_type} block has the name "{wanted}"'


AZURE_AND_GOOGLE_CHECKS: dict[str, tuple[Check, ...]] = {
    "azurerm_application_gateway": (_gateway_names,),
    "azurerm_mssql_server": (_administrator,),
    "azurerm_mysql_flexible_server": (_administrator, _database_zone),
    "azurerm_postgresql_flexible_server": (_administrator, _database_zone),
    "azurerm_public_ip": (_public_ip,),
    "azurerm_kubernetes_cluster": (_service_address,),
    "azurerm_redis_cache": (_redis_cache, _cache_in_a_network),
    "azurerm_storage_account": (_storage_account,),
    "google_cloud_run_service": (_run_variables,),
    "google_cloud_run_v2_job": (_run_variables,),
    "google_cloud_run_v2_service": (
        _google_autoscaling,
        _run_variables,
    ),
    "google_cloud_scheduler_job": (_google_schedule,),
    "google_compute_firewall": (_firewall,),
    "google_compute_subnetwork": (_google_subnetwork,),
    "google_container_node_pool": (_google_autoscaling,),
    "google_sql_database_instance": (_sql_instance,),
}
