"""How `linked_resources_refused` goes from an argument to the resource it names."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Iterator

from ..parser import Kind, Resource
from .apply_checks import Holder, Problem, line_of
from .aws_graph import ModuleGraph
from .base import FileInput
from .missing_protection import value, values

#: `aws_iam_role.app.arn`, `aws_subnet.private[0].id` or `data.aws_iam_policy_document.a.json`, alone.
_REFERENCE = re.compile(
    r"(?P<data>data\.)?(?P<type>\w+)\.(?P<name>[\w-]+)(?P<key>\[[^\]\[]*\])?\.(?P<attribute>\w+)"
)
Network = ipaddress.IPv4Network


class Links:
    """The resources of a directory, and what their arguments name."""

    def __init__(self, file_input: FileInput) -> None:
        self.graph = ModuleGraph(file_input)

    def managed(self, *types: str) -> list[Resource]:
        return self.graph.managed(*types)

    def text(self, resource: Resource, holder: Holder, argument: str) -> str:
        """What is written after the equals sign, or "" when the argument is not there."""
        attribute = holder.attributes.get(argument)
        return self.graph.value_text(resource, attribute) if attribute is not None else ""

    def _named(self, text: str, types: tuple[str, ...], attribute: str = "") -> Resource | None:
        found = _REFERENCE.fullmatch(text.strip())
        if found is None or found["type"] not in types:
            return None
        if attribute and found["attribute"] != attribute:
            return None
        # What `data` reads exists already, and its settings are not written here. A policy document
        # is the exception.
        is_document = found["type"] == "aws_iam_policy_document"
        if found["data"] and not is_document:
            return None
        kind = Kind.DATA if is_document else Kind.RESOURCE
        return self.graph.find(kind, found["type"], found["name"])

    def target(
        self, resource: Resource, holder: Holder, argument: str, *types: str, attribute: str = ""
    ) -> Resource | None:
        """The resource of these types an argument of a block names, directly."""
        return self._named(self.text(resource, holder, argument), types, attribute)

    def targets(
        self, resource: Resource, holder: Holder, argument: str, type_: str
    ) -> list[Resource] | None:
        """The resources a list names, or None unless each element is a reference to one."""
        text = self.text(resource, holder, argument)
        if not (text.startswith("[") and text.endswith("]")):
            return None
        written = [element for element in text[1:-1].split(",") if element.strip()]
        found = [self._named(element, (type_,)) for element in written]
        known = [target for target in found if target is not None]
        return known if known and len(known) == len(found) else None

    def may_name(self, resource: Resource, argument: str, target: Resource) -> bool:
        """Whether an argument names a resource, or something this directory does not tell."""
        written = self.graph.with_locals_written_out(self.text(resource, resource, argument))
        named = re.findall(
            rf"\b{target.type}\.([\w-]+)", self.graph.expanded_text(resource, written)
        )
        return target.name in named if named else True

    def settings_of(self, target: Resource, argument: str, *types: str) -> list[Resource]:
        """The resources of these types that name, or may name, a resource in this argument."""
        return [other for other in self.managed(*types) if self.may_name(other, argument, target)]

    def is_given_to_a_module(self, target: Resource) -> bool:
        return any(
            re.search(rf"\b{re.escape(target.address())}\b", self.graph.resource_text(module))
            for module in self.graph.resources
            if module.kind is Kind.MODULE
        )

    def is_an_output(self, target: Resource) -> bool:
        """Whether who calls this directory as a module receives the resource."""
        outputs = re.compile(rf'^output "[^"]*" \{{[^}}]*\b{re.escape(target.address())}\b', re.M)
        return any(
            outputs.search(source.decode("utf-8", errors="replace"))
            for source in self.graph.sources.values()
        )

    def waits_for(self, resource: Resource, *types: str) -> bool:
        """Whether a block names a resource of these types, or something that may hold one."""
        text = self.graph.expanded_text(resource, self.graph.resource_text(resource))
        written = self.graph.with_locals_written_out(text)
        return any(re.search(rf"\b{type_}\.", written) for type_ in (*types, "module"))

    def region(self, resource: Resource) -> str | None:
        """The region an AWS resource is created in, when it is written in the directory."""
        if "region" in resource.attributes:
            return value(resource, "region")
        alias = self.text(resource, resource, "provider").partition(".")[2]
        for provider in self.graph.resources:
            is_aws = provider.kind is Kind.PROVIDER and provider.type == "aws"
            if is_aws and (value(provider, "alias") or "") == alias:
                return value(provider, "region")
        return None


LinkCheck = Callable[[Links, Resource], Iterator[Problem]]


def network(written: str) -> Network | None:
    try:
        return Network(written)
    except ValueError:
        return None


def overlapping(links: Links, subnet: Resource, argument: str, parent: str) -> Iterator[Problem]:
    """A range that another subnet of the same network already takes."""
    if subnet.repetition or not links.text(subnet, subnet, parent):
        return
    for other in links.managed(subnet.type):
        if other.repetition or other.address() >= subnet.address():
            continue
        if links.text(other, other, parent) != links.text(subnet, subnet, parent):
            continue
        for written in values(subnet.attributes.get(argument)):
            for taken in values(other.attributes.get(argument)):
                here, there = network(written), network(taken)
                if here and there and here.overlaps(there):
                    yield (
                        line_of(subnet, argument),
                        f"{here} overlaps {there} of {other.address()} in the same network",
                    )


#: Resource type -> the arguments that name the one place there is, and why it is only one.
_PLACES: dict[str, tuple[tuple[str, ...], str]] = {
    "aws_ecr_lifecycle_policy": (("repository",), "a repository has one"),
    "aws_ecr_repository_policy": (("repository",), "a repository has one"),
    "aws_internet_gateway": (("vpc_id",), "a VPC has one internet gateway"),
    "aws_lb_listener": (("load_balancer_arn", "port"), "a port has one listener"),
    "aws_lb_listener_rule": (("listener_arn", "priority"), "a priority is given to one rule"),
    "aws_route": (
        ("route_table_id", "destination_cidr_block"),
        "a table has one route to a destination",
    ),
    "aws_route53_record": (
        ("zone_id", "name", "type"),
        "a zone has one record of a name and type, which holds several values",
    ),
    "aws_route_table_association": (("subnet_id",), "a subnet has one route table"),
    "aws_security_group": (("vpc_id", "name"), "a name is used once in a VPC"),
    "azurerm_network_security_rule": (
        ("resource_group_name", "network_security_group_name", "direction", "priority"),
        "a priority is given to one rule of a direction",
    ),
    **{
        f"aws_s3_bucket_{setting}": (("bucket",), "a bucket has one, so each undoes the other")
        for setting in (
            "cors_configuration",
            "lifecycle_configuration",
            "notification",
            "policy",
            "replication_configuration",
            "server_side_encryption_configuration",
            "website_configuration",
        )
    },
    **{
        type_: ((argument,), "a name is used once in a region of an account")
        for type_, argument in (
            ("aws_cloudwatch_log_group", "name"),
            ("aws_db_instance", "identifier"),
            ("aws_db_subnet_group", "name"),
            ("aws_dynamodb_table", "name"),
            ("aws_ecr_repository", "name"),
            ("aws_iam_instance_profile", "name"),
            ("aws_iam_policy", "name"),
            ("aws_iam_user", "name"),
            ("aws_kms_alias", "name"),
            ("aws_lb", "name"),
            ("aws_lb_target_group", "name"),
            ("aws_rds_cluster", "cluster_identifier"),
            ("aws_secretsmanager_secret", "name"),
            ("aws_ssm_parameter", "name"),
        )
    },
}
#: What tells apart two resources written alike.
_TELLING_APART = ("count", "for_each", "provider", "region", "path", "set_identifier")


def _place(links: Links, resource: Resource) -> tuple[str, ...] | None:
    names, _ = _PLACES[resource.type]
    texts = tuple(links.text(resource, resource, name) for name in names)
    # A repeated block is written once for several resources.
    if "" in texts or resource.repetition:
        return None
    # route_table_duplicate_default_route reports these.
    if resource.type == "aws_route" and "0.0.0.0/0" in texts[-1]:
        return None
    return texts + tuple(links.text(resource, resource, name) for name in _TELLING_APART)


def set_twice(links: Links, resource: Resource) -> Iterator[Problem]:
    """Two resources that take the one place there is."""
    names, reason = _PLACES[resource.type]
    place = _place(links, resource)
    if place is None:
        return
    for other in links.managed(resource.type):
        if other.address() < resource.address() and _place(links, other) == place:
            yield (
                line_of(resource, names[-1]),
                f"it has the same {' and '.join(names)} as {other.address()}, and {reason}",
            )
            return


TAKEN_ONCE: dict[str, tuple[LinkCheck, ...]] = dict.fromkeys(_PLACES, (set_twice,))
