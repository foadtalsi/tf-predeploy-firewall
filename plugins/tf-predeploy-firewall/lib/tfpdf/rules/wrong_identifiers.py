"""Arguments that are given the identifier of another thing, or another identifier of the right one.

`subnet_id = aws_vpc.main.id` and `role = aws_iam_role.app.name` where an ARN is expected: `terraform
validate` accepts both, because the value is a text it does not know yet. The cloud refuses it in the
middle of the apply.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, replace

from ..hcl.ast import (
    Body,
    ConditionalExpr,
    Expression,
    ParenthesesExpr,
    RelativeTraversalExpr,
    ScopeTraversalExpr,
    TupleConsExpr,
)
from ..hcl.traversal import TraverseAttr
from ..report.finding import Finding
from ..schema import KnowledgeBase, signatures
from .argument_checks import arguments_of
from .base import FileInput
from .expression_validity import address_of, locals_of, refused_finding
from .validity import parse_body

# --- AWS: what a resource gives -------------------------------------------

#: The types whose `id` starts with letters of its own, and what to call it.
_AWS_IDS: dict[str, tuple[str, ...]] = {
    "a VPC": ("aws_vpc", "aws_default_vpc"),
    "a subnet": ("aws_subnet", "aws_default_subnet"),
    "a security group": ("aws_security_group", "aws_default_security_group"),
    "a route table": ("aws_route_table", "aws_default_route_table"),
    "an internet gateway": ("aws_internet_gateway",),
    "an egress-only internet gateway": ("aws_egress_only_internet_gateway",),
    "a NAT gateway": ("aws_nat_gateway",),
    "an Elastic IP allocation": ("aws_eip",),
    "a network interface": ("aws_network_interface",),
    "a VPC endpoint": ("aws_vpc_endpoint",),
    "a VPC peering connection": ("aws_vpc_peering_connection",),
    "a network ACL": ("aws_network_acl", "aws_default_network_acl"),
    "a transit gateway": ("aws_ec2_transit_gateway",),
    "a VPN gateway": ("aws_vpn_gateway",),
    "a customer gateway": ("aws_customer_gateway",),
    "an instance": ("aws_instance",),
    "a launch template": ("aws_launch_template",),
    "an EFS file system": ("aws_efs_file_system",),
    "an EFS access point": ("aws_efs_access_point",),
}
_AWS_ID_OF_TYPE = {type_: what for what, types in _AWS_IDS.items() for type_ in types}
#: Attributes that give the same thing on any resource and on any module.
_AWS_ID_OF_ATTRIBUTE = {
    "vpc_id": "a VPC",
    "subnet_id": "a subnet",
    "security_group_id": "a security group",
    "route_table_id": "a route table",
    "internet_gateway_id": "an internet gateway",
    "igw_id": "an internet gateway",
    "nat_gateway_id": "a NAT gateway",
}
#: Types whose `id` is neither an ARN nor one of the identifiers above.
_AWS_ID_IS_A_NAME = frozenset(
    {
        "aws_api_gateway_rest_api",
        "aws_apigatewayv2_api",
        "aws_autoscaling_group",
        "aws_cloudfront_distribution",
        "aws_cloudwatch_event_rule",
        "aws_cloudwatch_log_group",
        "aws_cognito_user_pool",
        "aws_db_instance",
        "aws_db_subnet_group",
        "aws_dynamodb_table",
        "aws_ecr_repository",
        "aws_ecs_task_definition",
        "aws_eks_cluster",
        "aws_iam_group",
        "aws_iam_instance_profile",
        "aws_iam_role",
        "aws_iam_user",
        "aws_kms_key",
        "aws_lambda_function",
        "aws_rds_cluster",
        "aws_route53_zone",
        "aws_s3_bucket",
        "aws_sqs_queue",
        "aws_wafv2_web_acl",
    }
)
#: Attributes that are never an ARN and never one of the identifiers above.
_AWS_PLAIN_ATTRIBUTES = frozenset(
    {
        *("name", "bucket", "bucket_domain_name", "bucket_regional_domain_name", "cidr_block"),
        *("dns_name", "domain_name", "endpoint", "family", "function_name", "key_id"),
        *("private_ip", "public_ip", "repository_url", "unique_id", "url"),
    }
)
_AN_ARN = "an ARN"

# --- AWS: what an argument takes ------------------------------------------

_AWS_TAKES_ID: dict[str, str] = {
    "vpc_id": "a VPC",
    "subnet_id": "a subnet",
    "subnet_ids": "a subnet",
    "subnets": "a subnet",
    "vpc_subnet_ids": "a subnet",
    "vpc_zone_identifier": "a subnet",
    "security_group_id": "a security group",
    "security_group_ids": "a security group",
    "source_security_group_id": "a security group",
    "referenced_security_group_id": "a security group",
    "vpc_security_group_ids": "a security group",
    "route_table_id": "a route table",
    "route_table_ids": "a route table",
    "nat_gateway_id": "a NAT gateway",
    "egress_only_gateway_id": "an egress-only internet gateway",
    "allocation_id": "an Elastic IP allocation",
    "network_interface_id": "a network interface",
    "vpc_endpoint_id": "a VPC endpoint",
    "vpc_peering_connection_id": "a VPC peering connection",
    "network_acl_id": "a network ACL",
    "transit_gateway_id": "a transit gateway",
    "vpn_gateway_id": "a VPN gateway",
    "customer_gateway_id": "a customer gateway",
}
#: `security_groups` takes names on an instance outside a VPC, and identifiers on these.
_SECURITY_GROUPS_BY_ID = ("aws_lb", "aws_alb", "aws_elb", "aws_efs_mount_target", "aws_ecs_service")


@dataclass(frozen=True, slots=True)
class _ArnOf:
    """Arguments that take the ARN of one kind of thing."""

    argument: re.Pattern[str]
    what: str
    #: The beginnings of the types that have such an ARN.
    types: tuple[str, ...]


_ARNS = (
    _ArnOf(re.compile(r"(\w+_)?role_arn|service_role"), "an IAM role", ("aws_iam_",)),
    _ArnOf(
        re.compile(r"kms_(master_)?key_(id|arn)"),
        "a KMS key",
        ("aws_kms_", "aws_paymentcryptography"),
    ),
    _ArnOf(
        re.compile(r"(lb_)?target_group_arns?"),
        "a target group",
        ("aws_lb_target_group", "aws_alb_target_group", "aws_vpclattice_target_group"),
    ),
    _ArnOf(re.compile(r"load_balancer_arn"), "a load balancer", ("aws_lb", "aws_alb")),
    _ArnOf(
        re.compile(r"(acm_)?certificate_arn"),
        "a certificate",
        ("aws_acm", "aws_iam_server_certificate", "aws_transfer_", "aws_iot_", "aws_dms_"),
    ),
    _ArnOf(re.compile(r"sns_topic_arn"), "an SNS topic", ("aws_sns_topic",)),
)
_NOT_A_LOAD_BALANCER = re.compile(r"aws_a?lb_")
#: An IAM thing with an ARN that is no role.
_NOT_A_ROLE = re.compile(
    r"aws_iam_(policy|user|group|instance_profile|openid_connect_provider|saml_provider"
    r"|server_certificate)$"
)


@dataclass(frozen=True, slots=True)
class _AttributeOf:
    """Arguments that take one attribute of a type, when they are given this type."""

    arguments: frozenset[str]
    type_: str
    accepted: tuple[str, ...]


#: The first attribute accepted is the one advised.
_AWS_ATTRIBUTES = (
    _AttributeOf(
        frozenset({"iam_instance_profile"}), "aws_iam_instance_profile", ("name", "id", "role")
    ),
    _AttributeOf(frozenset({"event_source_arn"}), "aws_dynamodb_table", ("stream_arn",)),
    _AttributeOf(frozenset({"endpoint"}), "aws_sqs_queue", ("arn",)),
    _AttributeOf(frozenset({"endpoint"}), "aws_lambda_function", ("arn", "qualified_arn")),
    _AttributeOf(frozenset({"queue_url"}), "aws_sqs_queue", ("url", "id")),
    _AttributeOf(frozenset({"zone_id", "hosted_zone_id"}), "aws_route53_zone", ("zone_id", "id")),
    _AttributeOf(frozenset({"db_subnet_group_name"}), "aws_db_subnet_group", ("name", "id")),
    _AttributeOf(frozenset({"bucket"}), "aws_s3_bucket", ("id", "bucket")),
)
#: Arguments given a resource that is never what they take: the argument, what it takes, the types.
_NEVER_TAKEN = (
    ("iam_instance_profile", "the name of an instance profile", ("aws_iam_role", "aws_iam_policy")),
    ("policy_arn", "the ARN of a policy", ("aws_iam_role", "aws_iam_user", "aws_iam_group")),
    ("role", "an IAM role", ("aws_iam_policy", "aws_iam_instance_profile")),
    ("iam_role", "an IAM role", ("aws_iam_policy", "aws_iam_instance_profile")),
    ("task_definition", "a task definition", ("aws_ecs_cluster", "aws_ecs_service")),
    ("cluster", "a cluster", ("aws_ecs_task_definition", "aws_ecs_service")),
    ("secret_id", "a secret", ("aws_kms_key", "aws_iam_role")),
    (
        "gateway_id",
        "the ID of an internet gateway or of a VPN gateway",
        ("aws_nat_gateway", "aws_vpc", "aws_subnet", "aws_egress_only_internet_gateway"),
    ),
    ("target_key_id", "a KMS key", ("aws_iam_role", "aws_iam_policy", "aws_s3_bucket")),
    ("db_subnet_group_name", "a subnet group", ("aws_subnet", "aws_vpc", "aws_security_group")),
)
#: Lists of ARNs whose name does not say so.
_LISTS_OF_ARNS = frozenset({"alarm_actions", "insufficient_data_actions", "ok_actions"})


@dataclass(frozen=True, slots=True)
class _Given:
    """A reference an argument is given as it is."""

    #: As written, without its index: "aws_vpc.main.id".
    shown: str
    #: "aws_vpc", or "" for the output of a module.
    type_: str
    attribute: str
    line: int

    def other(self, attribute: str) -> str:
        return f"{self.shown.rpartition('.')[0]}.{attribute}"


class WrongIdentifierRule:
    """An argument given the identifier of another kind of thing."""

    reads_only_the_text = True

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        body = parse_body(file_input.path, file_input.head_source)
        locals_by_name = locals_of(file_input)
        findings = []
        for block in body.blocks if body is not None else []:
            if block.type not in ("resource", "data", "module") or not block.labels:
                continue
            type_ = block.labels[0] if block.type != "module" else ""
            arguments = arguments_of(block, file_input, knowledge_base) or {}
            for path, name, expression in _written(block.body, ""):
                accepted = arguments.get(path)
                format_ = accepted.formats.get(name, "") if accepted is not None else ""
                for given in _given(expression, locals_by_name):
                    problem = _problem(block.type, type_, path, name, format_, given)
                    if problem:
                        findings.append(
                            refused_finding(
                                file_input,
                                given.line,
                                "wrong_identifier",
                                address_of(block),
                                f"{name} {problem} — Terraform cannot tell before the apply, which "
                                "then fails",
                            )
                        )
        return findings


def _written(body: Body, path: str) -> Iterator[tuple[str, str, Expression]]:
    """The path of the block, the name and the value of every argument."""
    for name, attribute in body.attributes.items():
        yield path, name, attribute.expr
    for nested in body.blocks:
        if nested.type in ("lifecycle", "provisioner", "connection"):
            continue
        is_dynamic = nested.type == "dynamic" and len(nested.labels) == 1
        name = nested.labels[0] if is_dynamic else nested.type
        contents = nested.body.blocks_of_type("content") if is_dynamic else [nested]
        for content in contents:
            yield from _written(content.body, f"{path}.{name}" if path else name)


def _given(expression: Expression, locals_by_name: dict[str, Expression]) -> Iterator[_Given]:
    """The references an argument is given as they are, not those a function works on."""
    if isinstance(expression, ParenthesesExpr):
        yield from _given(expression.wrapped, locals_by_name)
    elif isinstance(expression, ConditionalExpr):
        yield from _given(expression.true_result, locals_by_name)
        yield from _given(expression.false_result, locals_by_name)
    elif isinstance(expression, TupleConsExpr):
        for element in expression.exprs:
            yield from _given(element, locals_by_name)
    elif isinstance(expression, (ScopeTraversalExpr, RelativeTraversalExpr)):
        references = expression.variables()
        if not references:
            return
        steps = [references[0].root_name]
        steps += [step.name for step in references[0][1:] if isinstance(step, TraverseAttr)]
        line = expression.range.start.line
        is_data = steps[0] == "data"
        if steps[0] == "local" and len(steps) == 2 and steps[1] in locals_by_name:
            # A local that reads another one is left alone: it could be itself.
            for given in _given(locals_by_name[steps[1]], {}):
                yield replace(given, line=line)
        elif steps[0] == "module" and len(steps) == 3:
            yield _Given(".".join(steps), "", steps[2], line)
        elif len(steps) == (4 if is_data else 3) and "_" in steps[-3]:
            yield _Given(".".join(steps), steps[-3], steps[-1], line)


def _problem(block_type: str, type_: str, path: str, name: str, format_: str, given: _Given) -> str:
    if block_type == "module":
        # A module names its variables as it likes: only two identifiers of different things.
        return _wrong_aws_id(type_, path, name, given) if _aws_gives(given) != _AN_ARN else ""
    if type_.startswith("aws_"):
        return (
            _wrong_aws_thing(type_, path, name, given)
            or _wrong_aws_id(type_, path, name, given)
            or _wrong_arn(type_, name, format_, given)
        )
    if type_.startswith("azurerm_"):
        return _wrong_azure_id(type_, name, format_, given)
    if type_.startswith("google_") and block_type == "resource":
        return _wrong_google_identifier(type_, name, given)
    return ""


# --- AWS ------------------------------------------------------------------


def _aws_gives(given: _Given) -> str:
    """What a reference gives: one of the identifiers, an ARN, "a name" for what is neither, or ""
    when it is not known."""
    attribute = given.attribute
    if attribute in _AWS_ID_OF_ATTRIBUTE and (not given.type_ or given.type_.startswith("aws_")):
        return _AWS_ID_OF_ATTRIBUTE[attribute]
    if not given.type_.startswith("aws_"):
        return ""
    if attribute == "arn" or attribute.endswith("_arn"):
        return _AN_ARN
    if attribute == "id":
        is_a_name = given.type_ in _AWS_ID_IS_A_NAME
        return _AWS_ID_OF_TYPE.get(given.type_, "a name" if is_a_name else "")
    return "a name" if attribute in _AWS_PLAIN_ATTRIBUTES else ""


def _wrong_aws_thing(type_: str, path: str, name: str, given: _Given) -> str:
    for argument, what, types in _NEVER_TAKEN:
        # An instance profile also gives the name of its role.
        if name == argument and given.type_ in types and not given.attribute.startswith("role"):
            return f"takes {what}, and {given.shown} belongs to an {given.type_}"
    for of in _AWS_ATTRIBUTES:
        if name not in of.arguments or given.type_ != of.type_ or given.attribute in of.accepted:
            continue
        if name == "bucket" and (path or not type_.startswith("aws_s3_")):
            continue  # The destination of a replication is given by its ARN.
        if name == "endpoint" and type_ != "aws_sns_topic_subscription":
            continue
        return f"does not take {given.shown}: write {given.other(of.accepted[0])}"
    is_a_repository = given.type_ == "aws_ecr_repository" and type_.startswith("aws_ecr_")
    if name == "repository" and is_a_repository and given.attribute not in ("name", "id"):
        return f"takes the name of the repository: write {given.other('name')}"
    is_called = given.type_ == "aws_lambda_function" and type_.startswith("aws_api_gateway_")
    if name in ("uri", "authorizer_uri") and is_called and "invoke_arn" not in given.attribute:
        return f"takes the ARN that calls the function: write {given.other('invoke_arn')}"
    return ""


def _wrong_aws_id(type_: str, path: str, name: str, given: _Given) -> str:
    if type_.startswith("aws_storagegateway_"):
        return ""  # Its network_interface_id is an IP address.
    wanted = _AWS_TAKES_ID.get(name, "")
    gives = _aws_gives(given)
    if name == "security_groups":
        by_id = type_ in _SECURITY_GROUPS_BY_ID
        wanted = "a security group" if by_id or gives in _AWS_IDS else ""
    if not wanted or not gives or gives == wanted:
        return ""
    if gives in _AWS_IDS:
        return f"takes the ID of {wanted}, and {given.shown} is the ID of {gives}"
    if _AWS_ID_OF_TYPE.get(given.type_) == wanted:
        shown = "its ARN" if gives == _AN_ARN else f"its {given.attribute}"
        return f"takes the ID of {wanted}, and {given.shown} is {shown}: write {given.other('id')}"
    return f"takes the ID of {wanted}, and {given.shown} is not one"


def _wrong_arn(type_: str, name: str, format_: str, given: _Given) -> str:
    gives = _aws_gives(given)
    takes_an_arn = format_ == "arn" or name.endswith(("_arn", "_arns")) or name in _LISTS_OF_ARNS
    if takes_an_arn and gives and gives != _AN_ARN:
        return f"takes an ARN, and {given.shown} is not one: write {given.other('arn')}"
    if gives != _AN_ARN or given.attribute != "arn":
        return ""
    for arn in _ARNS:
        if arn.argument.fullmatch(name) and not _is_arn_of(arn, given.type_):
            return f"takes the ARN of {arn.what}, and {given.shown} is the ARN of {given.type_}"
    return ""


def _is_arn_of(arn: _ArnOf, type_: str) -> bool:
    if arn.what == "an IAM role" and _NOT_A_ROLE.match(type_):
        return False
    if arn.what == "a load balancer" and _NOT_A_LOAD_BALANCER.match(type_):
        return False
    return type_.startswith(arn.types)


# --- Azure ----------------------------------------------------------------


#: Attributes that are never the ID of a resource.
_AZURE_PLAIN_ATTRIBUTES = frozenset(
    {
        *("name", "location", "vault_uri", "fqdn", "fully_qualified_domain_name"),
        *("client_id", "principal_id", "tenant_id"),
    }
)
#: Where Azure looks for the principal, and refuses the number of its application.
_AZURE_GRANTS = ("azurerm_role_assignment", "azurerm_key_vault", "azurerm_key_vault_access_policy")


def _wrong_azure_id(type_: str, name: str, format_: str, given: _Given) -> str:
    gives = signatures.azure_identifiers().get(given.type_, "") if given.attribute == "id" else ""
    if format_.startswith("/subscriptions/"):
        wanted = signatures.azure_identifier(format_)
        types = [t for t, held in signatures.azure_identifiers().items() if held == wanted]
        # A list of every type that has one would be long: the shortest name is the plain one.
        what = min(types, key=lambda type_: (len(type_), type_)) if types else wanted
        what = given.type_ if given.type_ in types else what
        if gives and gives != wanted:
            return f"takes the ID of {what}, and {given.shown} is the ID of {given.type_}"
        # The workspace_id of a workspace is the number its agents use.
        is_a_number = given.shown.endswith(".workspace_id") and given.type_ in types
        is_plain = given.attribute in _AZURE_PLAIN_ATTRIBUTES or is_a_number
        if is_plain and given.type_.startswith("azurerm_"):
            advice = f": write {given.other('id')}" if given.type_ in types else ""
            is_ = "a name" if given.attribute == "name" else "something else"
            return f"takes the ID of {what}, and {given.shown} is {is_}{advice}"
        return ""
    if type_ in _AZURE_GRANTS and name in ("principal_id", "object_id"):
        is_an_application = given.type_ in (
            "azurerm_user_assigned_identity",
            "azurerm_client_config",
        )
        if is_an_application and given.attribute == "client_id":
            right = "object_id" if given.type_ == "azurerm_client_config" else "principal_id"
            return (
                f"takes the ID of the principal, and {given.shown} is the one of its application: "
                f"write {given.other(right)}"
            )
    if type_ == "azurerm_role_assignment" and name == "scope":
        if given.type_.startswith("azurerm_") and given.attribute in _AZURE_PLAIN_ATTRIBUTES:
            return f"takes the ID of a resource, /subscriptions/...: write {given.other('id')}"
        return ""
    if name == "location" and given.attribute == "name" and given.type_.startswith("azurerm_"):
        return f"takes a region: write {given.other('location')}"
    if not gives:
        return ""
    if format_ == "uuid":
        return (
            f"takes a UUID, and {given.shown} is the ID of the whole resource, /subscriptions/..."
        )
    if name.endswith("_name") or name == "location":
        advice = given.other("location" if name == "location" else "name")
        return f"takes a name, and {given.shown} is an ID, /subscriptions/...: write {advice}"
    return ""


# --- Google Cloud ---------------------------------------------------------

#: The arguments that take one type of thing, and the types that are something else.
_GOOGLE_TAKES = {
    "network": ("google_compute_network", ("google_compute_subnetwork",)),
    "subnetwork": ("google_compute_subnetwork", ("google_compute_network",)),
    "url_map": (
        "google_compute_url_map",
        ("google_compute_backend_service", "google_compute_region_backend_service"),
    ),
    "crypto_key_id": ("google_kms_crypto_key", ("google_kms_key_ring",)),
    "kms_key_name": ("google_kms_crypto_key", ("google_kms_key_ring",)),
    "router": ("google_compute_router", ("google_compute_network", "google_compute_subnetwork")),
    "topic": ("google_pubsub_topic", ("google_pubsub_subscription", "google_storage_bucket")),
    "subscription": ("google_pubsub_subscription", ("google_pubsub_topic",)),
    "default_service": (
        "google_compute_backend_service",
        ("google_compute_health_check", "google_compute_region_health_check"),
    ),
    "target": (
        "google_compute_target_https_proxy",
        ("google_compute_url_map", "google_compute_backend_service"),
    ),
}


@dataclass(frozen=True, slots=True)
class _RefusedOf:
    """Attributes of a type that an argument does not take, and the one it does."""

    argument: str
    type_: str
    refused: tuple[str, ...]
    advised: str
    #: The resource types concerned, or none for all of them.
    only_on: tuple[str, ...] = ()


_GOOGLE_REFUSED = (
    _RefusedOf("bucket", "google_storage_bucket", ("url", "self_link"), "name"),
    _RefusedOf("key_ring", "google_kms_key_ring", ("name",), "id"),
    _RefusedOf(
        "instance", "google_sql_database_instance", ("connection_name", "self_link"), "name"
    ),
    _RefusedOf("cluster", "google_container_cluster", ("endpoint",), "name"),
    _RefusedOf("managed_zone", "google_dns_managed_zone", ("dns_name",), "name"),
    _RefusedOf(
        "dataset_id", "google_bigquery_dataset", ("id",), "dataset_id", ("google_bigquery_table",)
    ),
    _RefusedOf(
        "secret",
        "google_secret_manager_secret",
        ("secret_id",),
        "id",
        ("google_secret_manager_secret_version",),
    ),
)


def _wrong_google_identifier(type_: str, name: str, given: _Given) -> str:
    wanted, others = _GOOGLE_TAKES.get(name, ("", ()))
    if given.type_ in others and given.attribute in ("id", "name", "self_link"):
        return f"takes a {wanted}, and {given.shown} is a {given.type_}"
    for of in _GOOGLE_REFUSED:
        is_concerned = not of.only_on or type_ in of.only_on
        is_given = (name, given.type_) == (of.argument, of.type_) and given.attribute in of.refused
        if is_concerned and is_given:
            return f"does not take {given.shown}: write {given.other(of.advised)}"
    is_a_key_name = given.type_ == "google_kms_crypto_key" and given.attribute == "name"
    if name in ("crypto_key_id", "kms_key_name") and is_a_key_name:
        return f"takes the ID of the key, not its name: write {given.other('id')}"
    if given.type_ != "google_service_account":
        return ""
    if name in ("member", "members") and given.attribute != "member" and "_iam_" in type_:
        return f"takes a member with its kind: write {given.other('member')}"
    if name == "service_account_id" and given.attribute in ("email", "account_id", "unique_id"):
        return f"takes the full name of the service account: write {given.other('name')}"
    return ""


__all__ = ["WrongIdentifierRule"]
