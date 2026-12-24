"""Protections a configuration leaves off without writing anything wrong.

Most rules judge a value someone wrote. These judge a choice the provider makes when nothing is
written, and only where that default is the unsafe one and turning it on later is costly or easily
forgotten: a volume cannot be encrypted in place, and nobody reads a policy ARN twice. Each one
starts `experimental`, so it reports and never blocks.

Settings whose default is already safe are left out on purpose. A new S3 bucket blocks public
access by itself since April 2023, so a missing aws_s3_bucket_public_access_block is not reported.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator

from .. import cloudname
from ..parser import Attribute, Kind, NestedBlock, Resource
from ..report.finding import Category, Finding, Severity
from ..schema import KnowledgeBase
from .base import FileInput
from .context import SENSITIVE_PORTS, WEB_PORTS
from .localtext import attribute_with_locals_written_out
from .policyfile import read_policy_file
from .unresolved import OPEN_SOURCES, ingress_sources


def value(holder: Resource | NestedBlock, name: str) -> str | None:
    """An argument's known value, or None when it is absent or not known."""
    attribute = holder.attributes.get(name)
    return attribute.raw_value if attribute is not None and attribute.is_literal else None


def values(attribute: Attribute | None) -> list[str]:
    """Every value a list or single argument is sure to hold."""
    if attribute is None:
        return []
    if attribute.is_literal:
        return list(attribute.elements) or [attribute.raw_value]
    return list(attribute.certain_elements)


def managed(file_input: FileInput, *types: str) -> Iterator[Resource]:
    for resource in file_input.head_resources:
        if resource.kind is Kind.RESOURCE and resource.type in types:
            yield resource


def finding(
    file_input: FileInput,
    resource: Resource,
    line: int,
    rule_name: str,
    category: Category,
    severity: Severity,
    message: str,
    suggestion: str = "",
) -> Finding:
    return Finding(
        file=file_input.path,
        line=line or resource.def_range.start.line,
        category=category,
        rule_name=rule_name,
        severity=severity,
        resource=resource.address(),
        cloud_name=cloudname.of(resource),
        message=message,
        suggestion=suggestion,
    )


# --- Azure firewall rules -------------------------------------------------


class AzureOpenIngressRule:
    """An Azure network security rule that lets the whole internet in."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for resource in managed(
            file_input, "azurerm_network_security_rule", "azurerm_network_security_group"
        ):
            for source, arguments in ingress_sources(resource):
                opened = [
                    value
                    for value in values(source)
                    if value in OPEN_SOURCES or value.endswith("/0")
                ]
                if not opened:
                    continue
                severity, ports = _azure_ports(arguments)
                findings.append(
                    finding(
                        file_input,
                        resource,
                        source.range.start.line,
                        "azure_nsg_open_to_internet",
                        Category.PUBLIC_EXPOSURE,
                        severity,
                        f'{source.name} = "{opened[0]}" on {resource.address()} admits the '
                        f"whole internet on {ports} — name the ranges that need access",
                        f'{source.name} = "203.0.113.0/24" # the range that needs access',
                    )
                )
        return findings


def _azure_ports(arguments: dict[str, Attribute]) -> tuple[Severity, str]:
    """How serious the opening is, from the destination ports, and how to name them."""
    protocol = arguments.get("protocol")
    if protocol is not None and protocol.is_literal and protocol.raw_value.lower() == "icmp":
        return Severity.LOW, "ICMP only"
    written = values(arguments.get("destination_port_range")) + values(
        arguments.get("destination_port_ranges")
    )
    if not written:
        return Severity.HIGH, "ports that are not known before plan"
    if "*" in written:
        return Severity.CRITICAL, "every port"
    ranges: list[tuple[int, int]] = []
    for text in written:
        low, _, high = text.partition("-")
        if low.isdigit() and (high or low).isdigit():
            ranges.append((int(low), int(high or low)))
    sensitive = [
        f"{port} ({service})"
        for port, service in SENSITIVE_PORTS.items()
        if any(low <= port <= high for low, high in ranges)
    ]
    if sensitive:
        return Severity.CRITICAL, "port " + ", ".join(sensitive[:4])
    shown = "port " + ", ".join(written[:4])
    if ranges and all(low == high and low in WEB_PORTS for low, high in ranges):
        return Severity.MEDIUM, shown
    return Severity.HIGH, shown


# --- AWS IAM --------------------------------------------------------------

#: The policy, and what it lets its holder do.
_ADMINISTRATOR_POLICIES = {
    "AdministratorAccess": "read, change or delete anything in the account",
    "IAMFullAccess": "grant itself any right in the account",
    "PowerUserAccess": "read, change or delete everything but users and permissions",
}
_ADMINISTRATOR_POLICY_RE = re.compile(
    r"arn:aws[a-z-]*:iam::aws:policy/(" + "|".join(_ADMINISTRATOR_POLICIES) + r")\b"
)
_ATTACHED_POLICY_ARGUMENTS = {
    "aws_iam_role_policy_attachment": "policy_arn",
    "aws_iam_user_policy_attachment": "policy_arn",
    "aws_iam_group_policy_attachment": "policy_arn",
    "aws_iam_policy_attachment": "policy_arn",
    "aws_iam_role": "managed_policy_arns",
    "aws_iam_role_policy_attachments_exclusive": "policy_arns",
    "aws_ssoadmin_managed_policy_attachment": "managed_policy_arn",
}


class AdministratorAccessGrantedRule:
    """An AWS managed policy that gives the whole account, attached to an identity."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for resource in managed(file_input, *_ATTACHED_POLICY_ARGUMENTS):
            attribute = resource.attributes.get(_ATTACHED_POLICY_ARGUMENTS[resource.type])
            if attribute is None:
                continue
            # "arn:${data.aws_partition.current.partition}:iam::aws:policy/..." is not known as
            # a whole, but the end of it is written in the file.
            texts = [*values(attribute), *("arn:aws" + text for text in attribute.fragments)]
            match = next(
                (found for text in texts if (found := _ADMINISTRATOR_POLICY_RE.search(text))), None
            )
            if match is None:
                continue
            findings.append(
                finding(
                    file_input,
                    resource,
                    attribute.range.start.line,
                    "administrator_access_granted",
                    Category.PERMISSIVE_IAM,
                    Severity.HIGH,
                    f"{resource.address()} attaches {match.group(1)} — whoever holds this "
                    f"identity can {_ADMINISTRATOR_POLICIES[match.group(1)]}; attach a policy "
                    "that names the actions it needs",
                )
            )
        for resource in managed(file_input, "aws_ssoadmin_permission_set_inline_policy"):
            for line, actions, resources in allowed_statements(file_input, resource):
                if "*" not in actions or "*" not in resources:
                    continue
                findings.append(
                    finding(
                        file_input,
                        resource,
                        line,
                        "administrator_access_granted",
                        Category.PERMISSIVE_IAM,
                        Severity.HIGH,
                        f"{resource.address()} allows every action on every resource — whoever "
                        "receives this permission set is an administrator of the account; name "
                        "the actions it needs",
                    )
                )
                break
        return findings


#: Services where every action on every resource means reading all the data, or taking over the
#: account.
_SENSITIVE_SERVICES = frozenset(
    {"dynamodb", "ec2", "iam", "kms", "lambda", "organizations", "rds", "s3", "secretsmanager"}
    | {"ssm", "sts"}
)
_POLICY_ARGUMENTS = ("policy", "policy_document", "inline_policy")


class IamServiceWildcardRule:
    """A policy allowing every action of a sensitive service on every resource."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for resource in file_input.head_resources:
            if not resource.type.startswith("aws_") or resource.type == "aws_kms_key":
                # In a key policy, Resource "*" means that key.
                continue
            for line, actions, resources in allowed_statements(file_input, resource):
                services = [
                    action.partition(":")[0].lower() for action in actions if action.endswith(":*")
                ]
                granted = [name for name in services if name in _SENSITIVE_SERVICES]
                if not granted or "*" not in resources:
                    continue
                shown = ", ".join(f"{service}:*" for service in dict.fromkeys(granted))
                findings.append(
                    finding(
                        file_input,
                        resource,
                        line,
                        "iam_service_wildcard",
                        Category.PERMISSIVE_IAM,
                        Severity.MEDIUM,
                        f'{resource.address()} allows {shown} on Resource "*" — every action of '
                        "the service on everything the account holds; name the actions and the "
                        "resources this needs",
                    )
                )
                break
        return findings


def allowed_statements(
    file_input: FileInput, resource: Resource
) -> Iterator[tuple[int, list[str], list[str]]]:
    """The line, actions and resources of each Allow statement without a condition.

    A statement that names a principal belongs to the policy of one resource, where Resource "*"
    means that resource: `kms:*` for the account is the key policy AWS recommends.
    """
    if resource.type == "aws_iam_policy_document":
        for block in resource.blocks:
            if block.type != "statement" or value(block, "effect") == "Deny":
                continue
            if any(child.type in ("condition", "principals") for child in block.blocks):
                continue
            yield (
                block.range.start.line,
                values(block.attributes.get("actions")),
                values(block.attributes.get("resources")),
            )
        return
    holders: list[Resource | NestedBlock] = [resource, *resource.blocks]
    for holder in holders:
        for name in _POLICY_ARGUMENTS:
            attribute = holder.attributes.get(name)
            if attribute is None:
                continue
            for statement in _statement_objects(attribute):
                yield statement.range.start.line, *_granted(statement)
            written_out = attribute_with_locals_written_out(file_input, attribute)
            if written_out is not None:
                for statement in _statement_objects(written_out):
                    yield attribute.range.start.line, *_granted(statement)
            policy_file = read_policy_file(file_input, attribute)
            if policy_file is not None:
                statements_json = json_statements(policy_file[1])
            elif attribute.is_literal:
                statements_json = json_statements(attribute.raw_value)
            else:
                source = attribute.range.slice(file_input.head_source)
                statements_json = template_statements(source.decode("utf-8", errors="replace"))
            for statement_json in statements_json:
                if statement_json.get("Effect") == "Allow" and not (
                    {"Condition", "Principal"} & statement_json.keys()
                ):
                    yield (
                        attribute.range.start.line,
                        as_list(statement_json.get("Action")),
                        as_list(statement_json.get("Resource")),
                    )


def _statement_objects(attribute: Attribute) -> Iterator[NestedBlock]:
    """The Allow statements without a condition of a policy written as an object."""
    for document in attribute.objects:
        statements = document.attributes.get("Statement")
        for statement in statements.objects if statements is not None else []:
            if value(statement, "Effect") == "Allow" and not (
                {"Condition", "Principal"} & statement.attributes.keys()
            ):
                yield statement


def _granted(statement: NestedBlock) -> tuple[list[str], list[str]]:
    """The actions and resources of a statement."""
    return (
        values(statement.attributes.get("Action")),
        values(statement.attributes.get("Resource")),
    )


def json_statements(text: str) -> list[dict[str, object]]:
    try:
        document = json.loads(text)
    except (ValueError, RecursionError):
        return []
    statements = document.get("Statement") if isinstance(document, dict) else None
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list):
        return []
    return [statement for statement in statements if isinstance(statement, dict)]


_INTERPOLATION_RE = re.compile(r"\$\{(?:[^{}]|\{[^{}]*\})*\}")


def template_statements(written: str) -> list[dict[str, object]]:
    """The statements of a JSON policy written with `${...}` inside its texts. Each computed part
    becomes a word that is neither an action, a resource nor an effect."""
    document = _INTERPOLATION_RE.sub("unknown", written)
    return json_statements(document[document.find("{") : document.rfind("}") + 1])


def registry_modules(file_input: FileInput, *names: str) -> Iterator[Resource]:
    """The calls of the public terraform-aws-modules of these names."""
    for resource in file_input.head_resources:
        if resource.kind is Kind.MODULE:
            source = (value(resource, "source") or "").removeprefix("registry.terraform.io/")
            if source in {f"terraform-aws-modules/{name}/aws" for name in names}:
                yield resource


def as_list(value: object) -> list[str]:
    return [str(element) for element in value] if isinstance(value, list) else [str(value or "")]


# --- encryption at rest ---------------------------------------------------

#: Data stores created unencrypted unless this argument is true. Encrypting one later means
#: replacing it and copying the data.
_ENCRYPTION_ARGUMENTS = {
    "aws_ebs_volume": "encrypted",
    "aws_efs_file_system": "encrypted",
    "aws_docdb_cluster": "storage_encrypted",
    "aws_neptune_cluster": "storage_encrypted",
    "aws_elasticache_replication_group": "at_rest_encryption_enabled",
}
#: Arguments that already decide it: the key, or the snapshot the data comes from.
_IMPLIES_ENCRYPTION = ("kms_key_id", "snapshot_id", "snapshot_identifier", "snapshot_name")
_VOLUME_BLOCKS = ("root_block_device", "ebs_block_device")


def _module_volumes(module: Resource) -> Iterator[tuple[str, NestedBlock]]:
    """The volumes described in the arguments of the widely used instance modules, which pass
    them to AWS as written. A module kept in the repository is judged on its own resources."""
    source = value(module, "source") or ""
    if "/ec2-instance/aws" not in source and "/autoscaling/aws" not in source:
        return
    for name in _VOLUME_BLOCKS:
        attribute = module.attributes.get(name)
        for volume in attribute.objects if attribute is not None else []:
            yield name, volume
    mappings = module.attributes.get("block_device_mappings")
    for mapping in mappings.objects if mappings is not None else []:
        volumes = mapping.attributes.get("ebs")
        for volume in volumes.objects if volumes is not None else []:
            yield "block_device_mappings.ebs", volume


class EncryptionNotEnabledRule:
    """A volume or data store that is created unencrypted because nothing says otherwise."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        encrypts_volumes_by_default = any(
            resource.type == "aws_ebs_encryption_by_default"
            and value(resource, "enabled") != "false"
            for resource in file_input.module_resources or file_input.head_resources
        )
        findings: list[Finding] = []
        for resource in managed(file_input, *_ENCRYPTION_ARGUMENTS):
            argument = _ENCRYPTION_ARGUMENTS[resource.type]
            if argument in resource.attributes:
                continue  # Written: encryption_at_rest_disabled judges the value.
            if any(name in resource.attributes for name in _IMPLIES_ENCRYPTION):
                continue
            if resource.type == "aws_ebs_volume" and encrypts_volumes_by_default:
                continue
            if value(resource, "engine") == "valkey":
                continue  # Encrypted at rest by default.
            findings.append(
                self._report(file_input, resource, resource.def_range.start.line, argument)
            )
        if encrypts_volumes_by_default:
            return findings
        for resource in managed(file_input, "aws_instance", "aws_launch_configuration"):
            for block in resource.blocks:
                if block.type not in _VOLUME_BLOCKS or "encrypted" in block.attributes:
                    continue
                if any(name in block.attributes for name in _IMPLIES_ENCRYPTION):
                    continue
                findings.append(
                    self._report(
                        file_input, resource, block.range.start.line, f"{block.type}.encrypted"
                    )
                )
                break
        for resource in file_input.head_resources:
            if resource.kind is not Kind.MODULE:
                continue
            for name, volume in _module_volumes(resource):
                if any(argument in volume.attributes for argument in _IMPLIES_ENCRYPTION):
                    continue
                if "encrypted" in volume.attributes or volume.partial:
                    continue
                findings.append(
                    self._report(file_input, resource, volume.range.start.line, f"{name}.encrypted")
                )
                break
        return findings

    @staticmethod
    def _report(file_input: FileInput, resource: Resource, line: int, argument: str) -> Finding:
        name = argument.rpartition(".")[2]
        return finding(
            file_input,
            resource,
            line,
            "encryption_not_enabled",
            Category.ENCRYPTION_DISABLED,
            Severity.MEDIUM,
            f"{resource.address()} does not set {argument}, and AWS then stores the data "
            "unencrypted unless the account changes that default — it cannot be turned on later "
            "without replacing the resource",
            f"{name} = true",
        )


# --- smaller defaults -----------------------------------------------------


class ImdsV1ByDefaultRule:
    """An EC2 instance whose metadata service may still answer without a session token."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        required_by_default = any(
            resource.type == "aws_ec2_instance_metadata_defaults"
            for resource in file_input.module_resources or file_input.head_resources
        )
        if required_by_default:
            return findings
        for resource in managed(
            file_input, "aws_instance", "aws_launch_template", "aws_launch_configuration"
        ):
            if "launch_template" in {block.type for block in resource.blocks}:
                continue
            options = [block for block in resource.blocks if block.type == "metadata_options"]
            if any(
                "http_tokens" in block.attributes or value(block, "http_endpoint") == "disabled"
                for block in options
            ):
                continue  # Written: imds_v1_allowed judges the value.
            findings.append(
                finding(
                    file_input,
                    resource,
                    resource.def_range.start.line,
                    "imds_v1_by_default",
                    Category.PUBLIC_EXPOSURE,
                    Severity.MEDIUM,
                    f"{resource.address()} does not require IMDSv2, so unless the image or the "
                    "account does, any request forgery in software running on it can read the "
                    "instance role's credentials",
                    'metadata_options {\n  http_tokens = "required"\n}',
                )
            )
        return findings


class KmsKeyRotationNotEnabledRule:
    """A symmetric KMS key that never rotates because nothing asks it to."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for resource in managed(file_input, "aws_kms_key"):
            if "enable_key_rotation" in resource.attributes:
                continue  # Written: kms_key_rotation_disabled judges the value.
            if any(
                name in resource.attributes and value(resource, name) != default
                for name, default in (
                    ("customer_master_key_spec", "SYMMETRIC_DEFAULT"),
                    ("key_usage", "ENCRYPT_DECRYPT"),
                )
            ):
                continue  # Only symmetric encryption keys rotate.
            if "custom_key_store_id" in resource.attributes:
                continue
            findings.append(
                finding(
                    file_input,
                    resource,
                    resource.def_range.start.line,
                    "kms_key_rotation_not_enabled",
                    Category.ENCRYPTION_DISABLED,
                    Severity.LOW,
                    f"{resource.address()} does not enable key rotation, which is off by "
                    "default — the same key material protects the data for as long as it lives",
                    "enable_key_rotation = true",
                )
            )
        return findings


class EksPublicEndpointByDefaultRule:
    """An EKS cluster whose API server answers the whole internet because nothing narrows it."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for resource in managed(file_input, "aws_eks_cluster"):
            for block in resource.blocks:
                if block.type != "vpc_config":
                    continue
                public = block.attributes.get("endpoint_public_access")
                if public is not None and not (public.is_literal and public.raw_value == "true"):
                    continue
                if "public_access_cidrs" in block.attributes:
                    continue  # Written: eks_public_endpoint_open judges the value.
                findings.append(
                    finding(
                        file_input,
                        resource,
                        block.range.start.line,
                        "eks_public_endpoint_by_default",
                        Category.PUBLIC_EXPOSURE,
                        Severity.MEDIUM,
                        f"{resource.address()} leaves the Kubernetes API reachable from any "
                        "address, the default — list the ranges that administer it, or turn "
                        "the public endpoint off",
                        'public_access_cidrs = ["203.0.113.0/24"] # the ranges that need access',
                    )
                )
        for module in registry_modules(file_input, "eks"):
            # Version 21 of the module removed the prefix.
            for prefix in ("cluster_", ""):
                public = module.attributes.get(f"{prefix}endpoint_public_access")
                ranges = module.attributes.get(f"{prefix}endpoint_public_access_cidrs")
                if public is None or value(module, public.name) != "true":
                    continue
                if ranges is not None and "0.0.0.0/0" not in values(ranges):
                    continue
                findings.append(
                    finding(
                        file_input,
                        module,
                        (ranges or public).range.start.line,
                        "eks_public_endpoint_by_default",
                        Category.PUBLIC_EXPOSURE,
                        Severity.MEDIUM,
                        f"{module.address()} opens the Kubernetes API to any address"
                        f"{'' if ranges else ', the default of the module'} — list the ranges "
                        "that administer it, or turn the public endpoint off",
                        f'{prefix}endpoint_public_access_cidrs = ["203.0.113.0/24"]',
                    )
                )
        return findings


_LOAD_BALANCER_REFERENCE_RE = re.compile(r"\baws_(?:lb|alb)\.([A-Za-z0-9_-]+)")


class LoadBalancerForwardsHttpRule:
    """A public load balancer that serves the application over plain HTTP."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        public_names = {
            resource.name
            for resource in file_input.module_resources or file_input.head_resources
            if resource.kind is Kind.RESOURCE
            and resource.type in ("aws_lb", "aws_alb")
            and value(resource, "load_balancer_type") in (None, "application")
            and ("internal" not in resource.attributes or value(resource, "internal") == "false")
        }
        for resource in managed(file_input, "aws_lb_listener", "aws_alb_listener"):
            protocol = resource.attributes.get("protocol")
            if protocol is None or value(resource, "protocol") != "HTTP":
                continue
            balancer = resource.attributes.get("load_balancer_arn")
            if balancer is None:
                continue
            text = balancer.range.slice(file_input.head_source).decode("utf-8", errors="replace")
            reference = _LOAD_BALANCER_REFERENCE_RE.search(text)
            if reference is None or reference.group(1) not in public_names:
                continue
            forwards = any(
                block.type == "default_action" and value(block, "type") == "forward"
                for block in resource.blocks
            )
            if not forwards:
                continue
            findings.append(
                finding(
                    file_input,
                    resource,
                    protocol.range.start.line,
                    "lb_listener_forwards_http",
                    Category.ENCRYPTION_DISABLED,
                    Severity.MEDIUM,
                    f"{resource.address()} forwards plain HTTP from an internet-facing load "
                    "balancer to the application — sessions and passwords cross the internet "
                    "in clear; redirect to HTTPS instead",
                    'default_action {\n  type = "redirect"\n  redirect {\n    port        = "443"\n'
                    '    protocol    = "HTTPS"\n    status_code = "HTTP_301"\n  }\n}',
                )
            )
        return findings
