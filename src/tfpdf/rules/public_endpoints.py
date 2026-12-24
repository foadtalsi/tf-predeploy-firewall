"""Machines, clusters and search domains that anyone on the internet can talk to.

Each of these has a protection in front of it, a firewall or a login. The rules report that it is
the only one. All of them start `experimental`, so they report and never block.
"""

from __future__ import annotations

import re

from ..parser import Attribute, NestedBlock, Resource
from ..report.finding import Category, Finding, Severity
from ..schema import KnowledgeBase
from .aws_graph import ModuleGraph
from .base import FileInput
from .iam_reach import condition_keys, names_everyone, policy_statements_of
from .missing_protection import finding, managed, registry_modules, value


def _child_blocks(holder: Resource | NestedBlock, name: str) -> list[NestedBlock]:
    """The blocks of this name, written as blocks or as objects."""
    attribute = holder.attributes.get(name)
    written_as_objects = attribute.objects if attribute is not None else []
    return [block for block in holder.blocks if block.type == name] + written_as_objects


def _may_set(resource: Resource, name: str) -> bool:
    """Whether the resource holds this block or argument, a `dynamic` block included."""
    return name in resource.attributes or any(
        block.type == name or (block.type == "dynamic" and name in block.labels)
        for block in resource.blocks
    )


# --- machines -------------------------------------------------------------


class MachineHasPublicAddressRule:
    """A virtual machine with an address of its own on the internet."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        machines = managed(
            file_input,
            "aws_instance",
            "aws_launch_configuration",
            "aws_launch_template",
            "azurerm_network_interface",
            "google_compute_instance",
        )
        for resource in (*machines, *registry_modules(file_input, "ec2-instance")):
            place = _public_address(resource)
            if place is None:
                continue
            line, argument = place
            findings.append(
                finding(
                    file_input,
                    resource,
                    line,
                    "machine_has_public_address",
                    Category.PUBLIC_EXPOSURE,
                    Severity.LOW,
                    f"{argument} gives {resource.address()} a public address — one firewall rule "
                    "is then all that separates the machine from the internet; keep it on a "
                    "private address behind a load balancer, a NAT gateway or a bastion",
                )
            )
        return findings


def _public_address(resource: Resource) -> tuple[int, str] | None:
    """Where the resource asks for a public address, and with which argument."""
    if resource.type == "azurerm_network_interface":
        for block in _child_blocks(resource, "ip_configuration"):
            address = block.attributes.get("public_ip_address_id")
            if address is not None and _asks_for_an_address(address):
                return address.range.start.line, "public_ip_address_id"
        return None
    if resource.type == "google_compute_instance":
        for interface in _child_blocks(resource, "network_interface"):
            for access in _child_blocks(interface, "access_config"):
                return access.range.start.line or interface.range.start.line, "access_config"
        return None
    holders: list[Resource | NestedBlock] = [
        resource,
        *_child_blocks(resource, "network_interfaces"),
    ]
    for holder in holders:
        if value(holder, "associate_public_ip_address") == "true":
            line = holder.attributes["associate_public_ip_address"].range.start.line
            return line, "associate_public_ip_address = true"
    return None


def _asks_for_an_address(attribute: Attribute) -> bool:
    """Whether the argument is a public address itself: not null, and not a choice left to a
    variable or a conditional."""
    if attribute.is_literal:
        return attribute.raw_value not in ("", "null")
    return attribute.reference_roots in (("azurerm_public_ip",), ("data",))


# --- Kubernetes control planes --------------------------------------------

#: What limits who reaches the cluster API, and what takes it off the internet.
_CLUSTER_LIMITS = {
    "azurerm_kubernetes_cluster": (
        "api_server_access_profile",
        "api_server_authorized_ip_ranges",
        "private_cluster_enabled",
        "public_network_access_enabled",
    ),
    "google_container_cluster": (
        "master_authorized_networks_config",
        "control_plane_endpoints_config",
    ),
}


class ClusterApiOpenToInternetRule:
    """An AKS or GKE cluster whose API answers any address because nothing narrows it."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for resource in managed(file_input, *_CLUSTER_LIMITS):
            limits = [
                name
                for name in _CLUSTER_LIMITS[resource.type]
                if _may_set(resource, name)
                # Written with its default, the argument limits nothing.
                and (name, value(resource, name))
                not in (
                    ("private_cluster_enabled", "false"),
                    ("public_network_access_enabled", "true"),
                )
            ]
            private_endpoint = any(
                "enable_private_endpoint" in block.attributes
                and value(block, "enable_private_endpoint") != "false"
                for block in _child_blocks(resource, "private_cluster_config")
            )
            if limits or private_endpoint:
                continue
            findings.append(
                finding(
                    file_input,
                    resource,
                    resource.def_range.start.line,
                    "cluster_api_open_to_internet",
                    Category.PUBLIC_EXPOSURE,
                    Severity.MEDIUM,
                    f"{resource.address()} leaves the Kubernetes API reachable from any address, "
                    "the default — a stolen credential then works from anywhere; list the ranges "
                    "that administer it, or make the endpoint private",
                )
            )
        return findings


# --- search domains -------------------------------------------------------

_SEARCH_DOMAINS = ("aws_elasticsearch_domain", "aws_opensearch_domain")
_SEARCH_POLICIES = {
    "aws_elasticsearch_domain_policy": "aws_elasticsearch_domain",
    "aws_opensearch_domain_policy": "aws_opensearch_domain",
}


class SearchDomainOpenToEveryoneRule:
    """An Elasticsearch or OpenSearch domain whose policy admits anyone, on a public endpoint."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        graph: ModuleGraph | None = None
        for resource in managed(file_input, *_SEARCH_DOMAINS, *_SEARCH_POLICIES):
            policy = resource.attributes.get("access_policies")
            if policy is None or not any(
                statement.get("Effect") == "Allow"
                and names_everyone(statement.get("Principal"))
                and not condition_keys(statement.get("Condition"))
                for statement in policy_statements_of(file_input, policy)
            ):
                continue
            domain: Resource | None = resource
            if resource.type in _SEARCH_POLICIES:
                graph = graph or ModuleGraph(file_input)
                domain = _domain_of(graph, resource)
            # In a VPC the network limits the callers, and with fine-grained access control the
            # domain asks for a login: AWS recommends an open policy for both.
            if domain is None or any(
                _may_set(domain, name) for name in ("vpc_options", "advanced_security_options")
            ):
                continue
            findings.append(
                finding(
                    file_input,
                    resource,
                    policy.range.start.line,
                    "search_domain_open_to_everyone",
                    Category.PUBLIC_EXPOSURE,
                    Severity.HIGH,
                    f"the access policy on {resource.address()} allows every principal, and the "
                    "domain has a public endpoint and no login — anyone on the internet can read "
                    "and delete what it holds; name the roles that use it, or put it in a VPC",
                )
            )
        return findings


def _domain_of(graph: ModuleGraph, policy: Resource) -> Resource | None:
    """The domain a separate policy is attached to, when it is in the same module."""
    name = policy.attributes.get("domain_name")
    if name is None:
        return None
    domain_type = _SEARCH_POLICIES[policy.type]
    text = graph.value_text(policy, name)
    for domain in graph.managed(domain_type):
        if re.search(rf"\b{domain_type}\.{re.escape(domain.name)}\b", text):
            return domain
    return None


__all__ = [
    "ClusterApiOpenToInternetRule",
    "MachineHasPublicAddressRule",
    "SearchDomainOpenToEveryoneRule",
]
