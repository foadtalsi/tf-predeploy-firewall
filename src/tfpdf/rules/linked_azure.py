"""Azure resources that name each other and do not go together."""

from __future__ import annotations

import re
from collections.abc import Iterator

from ..parser import Resource
from .apply_checks import Problem, first_line, has, is_given, line_of, surely_has
from .links import LinkCheck, Links, network, overlapping
from .missing_protection import value, values
from .refused_wiring import child_blocks


def _azure_overlap(links: Links, subnet: Resource) -> Iterator[Problem]:
    yield from overlapping(links, subnet, "address_prefixes", "virtual_network_name")


def _rules_of_one_priority(links: Links, group: Resource) -> Iterator[Problem]:
    seen: dict[tuple[str | None, str], str | None] = {}
    for rule in child_blocks(group, "security_rule"):
        priority, direction = value(rule, "priority"), value(rule, "direction")
        if priority is None or direction is None:
            continue
        if (priority, direction) in seen:
            yield (
                line_of(rule, "priority"),
                f"two {direction} rules have the priority {priority}, and Azure gives it to one",
            )
        seen[priority, direction] = value(rule, "name")


#: Resource type -> the block that names a subnet, and the name Azure wants for it.
_RESERVED_SUBNETS = {
    "azurerm_bastion_host": ("ip_configuration", "AzureBastionSubnet"),
    "azurerm_firewall": ("ip_configuration", "AzureFirewallSubnet"),
    "azurerm_virtual_network_gateway": ("ip_configuration", "GatewaySubnet"),
}


def _reserved_subnet(links: Links, resource: Resource) -> Iterator[Problem]:
    block_type, wanted = _RESERVED_SUBNETS[resource.type]
    for block in child_blocks(resource, block_type):
        subnet = links.target(resource, block, "subnet_id", "azurerm_subnet")
        name = value(subnet, "name") if subnet is not None else None
        if subnet is not None and name and name.lower() != wanted.lower():
            yield (
                line_of(block, "subnet_id"),
                f'Azure wants {subnet.address()} to be named "{wanted}", not "{name}"',
            )


#: The subnets of these names, and the longest prefix Azure takes for them.
_SMALLEST_SUBNETS = {"AzureBastionSubnet": 26, "AzureFirewallSubnet": 26, "GatewaySubnet": 29}


def _small_reserved_subnet(links: Links, subnet: Resource) -> Iterator[Problem]:
    longest = _SMALLEST_SUBNETS.get(value(subnet, "name") or "")
    for written in values(subnet.attributes.get("address_prefixes")):
        prefix = written.partition("/")[2]
        if longest and "." in written and prefix.isdigit() and int(prefix) > longest:
            yield (
                line_of(subnet, "address_prefixes"),
                f"{value(subnet, 'name')} needs a /{longest} or larger, not a /{prefix}",
            )


_DATABASE_DELEGATIONS = {
    "azurerm_mysql_flexible_server": "Microsoft.DBforMySQL/flexibleServers",
    "azurerm_postgresql_flexible_server": "Microsoft.DBforPostgreSQL/flexibleServers",
}


def _subnet_not_delegated(links: Links, server: Resource) -> Iterator[Problem]:
    subnet = links.target(server, server, "delegated_subnet_id", "azurerm_subnet")
    if subnet is not None and not has(subnet, "delegation"):
        yield (
            line_of(server, "delegated_subnet_id"),
            f"{subnet.address()} needs a delegation to {_DATABASE_DELEGATIONS[server.type]}",
        )


def _public_container(links: Links, container: Resource) -> Iterator[Problem]:
    access = value(container, "container_access_type")
    account = links.target(
        container, container, "storage_account_id", "azurerm_storage_account"
    ) or links.target(container, container, "storage_account_name", "azurerm_storage_account")
    if account is None or access not in ("blob", "container"):
        return
    if value(account, "allow_nested_items_to_be_public") == "false":
        yield (
            line_of(container, "container_access_type"),
            f"{account.address()} has allow_nested_items_to_be_public = false",
        )


def _application_plan(links: Links, app: Resource) -> Iterator[Problem]:
    plan = links.target(app, app, "service_plan_id", "azurerm_service_plan")
    system = value(plan, "os_type") if plan is not None else None
    wanted = "Linux" if "_linux_" in app.type else "Windows"
    if plan is not None and system in ("Linux", "Windows") and system != wanted:
        yield line_of(app, "service_plan_id"), f'{plan.address()} has os_type = "{system}"'
    is_consumption = plan is not None and value(plan, "sku_name") == "Y1"
    if is_consumption and "azurerm_subnet." in links.text(app, app, "virtual_network_subnet_id"):
        yield (
            line_of(app, "virtual_network_subnet_id"),
            "a Consumption plan (Y1) joins no network",
        )


def _slot_of_small_plan(links: Links, slot: Resource) -> Iterator[Problem]:
    argument = "app_service_id" if "web_app" in slot.type else "function_app_id"
    app = links.target(slot, slot, argument, slot.type.removesuffix("_slot"))
    plan = links.target(app, app, "service_plan_id", "azurerm_service_plan") if app else None
    size = value(plan, "sku_name") if plan is not None else None
    if plan is not None and size and re.fullmatch(r"B\d|D1|F1", size):
        yield (
            line_of(slot, argument),
            f"{plan.address()} is of the size {size}, and slots start with the Standard sizes",
        )


def _machine_and_its_network(links: Links, machine: Resource) -> Iterator[Problem]:
    here = value(machine, "location")
    for card in (
        links.targets(machine, machine, "network_interface_ids", "azurerm_network_interface") or []
    ):
        there = value(card, "location")
        if here and there and _azure_region(here) != _azure_region(there):
            yield (
                line_of(machine, "network_interface_ids"),
                f"{card.address()} is in {there}, and the machine in {here}",
            )


def _azure_region(name: str) -> str:
    return name.replace(" ", "").lower()


def _peered_networks(links: Links, peering: Resource) -> Iterator[Problem]:
    here = links.target(peering, peering, "virtual_network_name", "azurerm_virtual_network")
    there = links.target(peering, peering, "remote_virtual_network_id", "azurerm_virtual_network")
    if here is None or there is None or here is there:
        return
    for written in values(here.attributes.get("address_space")):
        for other in values(there.attributes.get("address_space")):
            first, second = network(written), network(other)
            if first and second and first.overlaps(second):
                yield (
                    line_of(peering, "remote_virtual_network_id"),
                    f"{first} of {here.address()} overlaps {second} of {there.address()}",
                )


def _endpoint_in_delegated_subnet(links: Links, endpoint: Resource) -> Iterator[Problem]:
    subnet = links.target(endpoint, endpoint, "subnet_id", "azurerm_subnet")
    if subnet is not None and surely_has(subnet, "delegation"):
        yield (
            line_of(endpoint, "subnet_id"),
            f"{subnet.address()} is delegated to a service, and takes no private endpoint",
        )


def _key_of_unprotected_vault(links: Links, user: Resource) -> Iterator[Problem]:
    vault = links.target(user, user, "key_vault_id", "azurerm_key_vault")
    argument = "key_vault_id"
    for name in ("key_vault_key_id", "managed_disk_customer_managed_key_id"):
        key = links.target(user, user, name, "azurerm_key_vault_key")
        if key is not None:
            vault, argument = links.target(key, key, "key_vault_id", "azurerm_key_vault"), name
    if vault is None:
        return
    protection = "purge_protection_enabled"
    if protection not in vault.attributes or value(vault, protection) == "false":
        yield line_of(user, argument), f"{vault.address()} needs {protection} = true"


def _app_and_its_plan(links: Links, app: Resource) -> Iterator[Problem]:
    plan = links.target(app, app, "service_plan_id", "azurerm_service_plan")
    here, there = value(app, "location"), value(plan, "location") if plan is not None else None
    if plan is not None and here and there and _azure_region(here) != _azure_region(there):
        yield (
            line_of(app, "service_plan_id"),
            f"{plan.address()} is in {there}, and the app in {here}",
        )


def _card_and_its_network(links: Links, card: Resource) -> Iterator[Problem]:
    here = value(card, "location")
    for block in child_blocks(card, "ip_configuration"):
        subnet = links.target(card, block, "subnet_id", "azurerm_subnet")
        if subnet is None:
            continue
        parent = links.target(subnet, subnet, "virtual_network_name", "azurerm_virtual_network")
        there = value(parent, "location") if parent is not None else None
        if parent and here and there and _azure_region(here) != _azure_region(there):
            yield (
                line_of(block, "subnet_id"),
                f"{parent.address()} is in {there}, and the interface in {here}",
            )


#: Resource type -> its argument that names a namespace, the type of that, and what Basic lacks.
_NOT_IN_BASIC = {
    "azurerm_eventhub_consumer_group": (
        ("namespace_name", "azurerm_eventhub_namespace"),
        "consumer groups besides $Default",
    ),
    "azurerm_servicebus_topic": (("namespace_id", "azurerm_servicebus_namespace"), "topics"),
}


def _basic_namespace(links: Links, resource: Resource) -> Iterator[Problem]:
    (argument, type_), missing = _NOT_IN_BASIC[resource.type]
    namespace = links.target(resource, resource, argument, type_)
    if namespace is not None and value(namespace, "sku") == "Basic":
        yield line_of(resource, argument), f"{namespace.address()} is Basic, which has no {missing}"


def _serverless_throughput(links: Links, held: Resource) -> Iterator[Problem]:
    account = links.target(held, held, "account_name", "azurerm_cosmosdb_account")
    if account is None or not is_given(held, "throughput"):
        return
    if any(
        value(capability, "name") == "EnableServerless"
        for capability in child_blocks(account, "capabilities")
    ):
        yield line_of(held, "throughput"), f"{account.address()} is serverless, without throughput"


def _registry_password(links: Links, registry: Resource) -> Iterator[Problem]:
    if "admin_enabled" in registry.attributes and value(registry, "admin_enabled") != "false":
        return
    password = re.compile(rf"\b{re.escape(registry.address())}(\[[^\]]*\])?\.admin_password\b")
    for reader in links.graph.resources:
        if password.search(links.graph.resource_text(reader)):
            yield (
                first_line(registry),
                f"{reader.address()} reads its admin_password, which is empty without "
                "admin_enabled = true",
            )
            return


def _pool_and_its_size(links: Links, database: Resource) -> Iterator[Problem]:
    size = value(database, "sku_name")
    pool = links.target(database, database, "elastic_pool_id", "azurerm_mssql_elasticpool")
    if pool is not None and size and size != "ElasticPool":
        yield (
            line_of(database, "sku_name"),
            f'a database of {pool.address()} has sku_name = "ElasticPool", not "{size}"',
        )


def _policy_of_a_vault_with_roles(links: Links, policy: Resource) -> Iterator[Problem]:
    vault = links.target(policy, policy, "key_vault_id", "azurerm_key_vault")
    for argument in ("enable_rbac_authorization", "rbac_authorization_enabled"):
        if vault is not None and value(vault, argument) == "true":
            yield (
                line_of(policy, "key_vault_id"),
                f"{vault.address()} has {argument} = true, and ignores access policies: give a "
                "role with azurerm_role_assignment",
            )


def _cluster_ranges(links: Links, cluster: Resource) -> Iterator[Problem]:
    subnets = [
        links.target(cluster, pool, "vnet_subnet_id", "azurerm_subnet")
        for pool in child_blocks(cluster, "default_node_pool")
    ]
    for profile in child_blocks(cluster, "network_profile"):
        services = network(value(profile, "service_cidr") or "")
        for subnet in subnets:
            for written in values(subnet.attributes.get("address_prefixes") if subnet else None):
                taken = network(written)
                if subnet and services and taken and services.overlaps(taken):
                    yield (
                        line_of(profile, "service_cidr"),
                        f"{services} overlaps {taken} of {subnet.address()}",
                    )


def _database_before_its_zone(links: Links, server: Resource) -> Iterator[Problem]:
    zone = links.target(server, server, "private_dns_zone_id", "azurerm_private_dns_zone")
    link_type = "azurerm_private_dns_zone_virtual_network_link"
    named = [
        link
        for link in links.managed(link_type)
        if zone is not None and f"{zone.address()}." in links.graph.resource_text(link)
    ]
    if zone is not None and named and not links.waits_for(server, link_type):
        yield (
            line_of(server, "private_dns_zone_id"),
            f"{zone.address()} must be linked to the network first: name {named[0].address()} in "
            "depends_on",
        )


AZURE_LINKS: dict[str, tuple[LinkCheck, ...]] = {
    **dict.fromkeys(_RESERVED_SUBNETS, (_reserved_subnet,)),
    **{
        f"azurerm_{system}_{kind}_app": (_application_plan, _app_and_its_plan)
        for system in ("linux", "windows")
        for kind in ("web", "function")
    },
    **{
        f"azurerm_{system}_{kind}_app_slot": (_slot_of_small_plan,)
        for system in ("linux", "windows")
        for kind in ("web", "function")
    },
    "azurerm_container_registry": (_registry_password,),
    **dict.fromkeys(
        (
            "azurerm_cosmosdb_mongo_collection",
            "azurerm_cosmosdb_mongo_database",
            "azurerm_cosmosdb_sql_container",
            "azurerm_cosmosdb_sql_database",
        ),
        (_serverless_throughput,),
    ),
    "azurerm_disk_encryption_set": (_key_of_unprotected_vault,),
    "azurerm_linux_virtual_machine": (_machine_and_its_network,),
    "azurerm_network_interface": (_card_and_its_network,),
    "azurerm_network_security_group": (_rules_of_one_priority,),
    **dict.fromkeys(_DATABASE_DELEGATIONS, (_subnet_not_delegated, _database_before_its_zone)),
    "azurerm_private_endpoint": (_endpoint_in_delegated_subnet,),
    **dict.fromkeys(_NOT_IN_BASIC, (_basic_namespace,)),
    "azurerm_storage_account_customer_managed_key": (_key_of_unprotected_vault,),
    "azurerm_storage_container": (_public_container,),
    "azurerm_subnet": (_azure_overlap, _small_reserved_subnet),
    "azurerm_virtual_network_peering": (_peered_networks,),
    "azurerm_windows_virtual_machine": (_machine_and_its_network,),
    "azurerm_key_vault_access_policy": (_policy_of_a_vault_with_roles,),
    "azurerm_kubernetes_cluster": (_cluster_ranges,),
    "azurerm_mssql_database": (_pool_and_its_size,),
}
