"""Names, settings and versions the cloud refuses.

`terraform validate` accepts them, and the plan often does: the apply then stops half way, with part
of the change made. A value is judged only when it is known.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable
from dataclasses import dataclass

from .. import hcl
from ..hcl.ast import TupleConsExpr
from ..parser import Attribute, Kind, NestedBlock, Resource
from ..report.finding import Category, Finding, Severity
from ..schema import KnowledgeBase
from .aws_graph import ModuleGraph
from .base import FileInput
from .missing_protection import finding, managed, registry_modules, value, values

# --- names ----------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _NameRule:
    argument: str
    pattern: str
    explanation: str
    #: The block holding the argument, or "" for the resource itself.
    block: str = ""


_LOAD_BALANCER_NAME = _NameRule(
    "name",
    r"(?!internal-)[A-Za-z0-9](?:[A-Za-z0-9-]{0,30}[A-Za-z0-9])?",
    "at most 32 letters, digits and hyphens, without a hyphen at either end",
)
#: Only a load balancer is refused a name that starts with "internal-".
_TARGET_GROUP_NAME = _NameRule(
    "name",
    _LOAD_BALANCER_NAME.pattern.removeprefix("(?!internal-)"),
    _LOAD_BALANCER_NAME.explanation,
)
_DATABASE_NAME = "(?!.*--)[A-Za-z](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_DATABASE_NAME_EXPLANATION = (
    "at most 63 letters, digits and single hyphens, starting with a letter and not ending with a "
    "hyphen"
)
_GOOGLE_NAME = _NameRule(
    "name",
    r"[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?",
    "at most 63 lowercase letters, digits and hyphens, starting with a letter",
)
_KUBERNETES_NAME = _NameRule(
    "name",
    r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?",
    "lowercase letters, digits, hyphens and dots only",
    block="metadata",
)

_NAME_RULES: dict[str, _NameRule] = {
    "aws_lb": _LOAD_BALANCER_NAME,
    "aws_alb": _LOAD_BALANCER_NAME,
    "aws_elb": _LOAD_BALANCER_NAME,
    "aws_lb_target_group": _TARGET_GROUP_NAME,
    "aws_alb_target_group": _LOAD_BALANCER_NAME,
    "aws_s3_bucket": _NameRule(
        "bucket",
        r"(?!.*\.\.)[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]",
        "3 to 63 lowercase letters, digits, hyphens and dots",
    ),
    "aws_ecr_repository": _NameRule(
        "name",
        r"[a-z0-9]+(?:(?:[._/]|__|-+)[a-z0-9]+)*",
        "lowercase letters and digits, separated by hyphens, underscores, dots or slashes",
    ),
    "aws_db_instance": _NameRule("identifier", _DATABASE_NAME, _DATABASE_NAME_EXPLANATION),
    "aws_rds_cluster": _NameRule("cluster_identifier", _DATABASE_NAME, _DATABASE_NAME_EXPLANATION),
    "aws_iam_role": _NameRule(
        "name", r"[\w+=,.@-]{1,64}", "at most 64 letters, digits and the characters +=,.@_-"
    ),
    "aws_sqs_queue": _NameRule(
        "name", r"[\w-]{1,80}|[\w-]{1,75}\.fifo", "at most 80 letters, digits, hyphens and _"
    ),
    "azurerm_storage_account": _NameRule(
        "name", r"[a-z0-9]{3,24}", "3 to 24 lowercase letters and digits, nothing else"
    ),
    "azurerm_key_vault": _NameRule(
        "name",
        r"(?!.*--)[A-Za-z][A-Za-z0-9-]{1,22}[A-Za-z0-9]",
        "3 to 24 letters, digits and hyphens, starting with a letter",
    ),
    "azurerm_container_registry": _NameRule(
        "name", r"[A-Za-z0-9]{5,50}", "5 to 50 letters and digits, nothing else"
    ),
    "google_storage_bucket": _NameRule(
        "name",
        r"[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]",
        "at least 3 lowercase letters, digits, hyphens, underscores and dots",
    ),
    "google_compute_instance": _GOOGLE_NAME,
    "google_compute_network": _GOOGLE_NAME,
    "google_compute_subnetwork": _GOOGLE_NAME,
    "google_compute_firewall": _GOOGLE_NAME,
    "google_container_cluster": _GOOGLE_NAME,
    **{
        resource_type + version: _KUBERNETES_NAME
        for resource_type in (
            "kubernetes_config_map",
            "kubernetes_deployment",
            "kubernetes_namespace",
            "kubernetes_pod",
            "kubernetes_secret",
            "kubernetes_service",
        )
        for version in ("", "_v1")
    },
}


_VARIABLE_REFERENCE_RE = re.compile(r"(?<![\w.])var\.([\w-]+)")


def _waits_for_an_input(graph: ModuleGraph, resource: Resource, attribute: Attribute) -> bool:
    """Whether the value is built from a variable whose default is "": a module leaves its input
    empty for the caller to fill, and the value it gives until then is not the real one."""
    scope = attribute.context
    while scope is not None and "var" not in scope.variables:
        scope = scope.parent
    if scope is None:
        return False
    inputs = scope.variables["var"].as_value_map()
    text = graph.with_locals_written_out(graph.value_text(resource, attribute))
    for name in _VARIABLE_REFERENCE_RE.findall(text):
        given = inputs.get(name)
        if given is not None and given.is_wholly_known() and hcl.to_string(given)[0] == "":
            return True
    return False


class NameRefusedByCloudRule:
    """A resource name with a character or a length the cloud does not accept."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        graph = ModuleGraph(file_input)
        for resource in managed(file_input, *_NAME_RULES):
            rule = _NAME_RULES[resource.type]
            for holder in _holders(resource, rule.block):
                name = value(holder, rule.argument)
                if not name or re.fullmatch(rule.pattern, name):
                    continue
                if _waits_for_an_input(graph, resource, holder.attributes[rule.argument]):
                    continue
                findings.append(
                    finding(
                        file_input,
                        resource,
                        holder.attributes[rule.argument].range.start.line,
                        "name_refused_by_cloud",
                        Category.TUTORIAL_PATTERN,
                        Severity.HIGH,
                        f'{rule.argument} = "{name}" ({len(name)} characters) on '
                        f"{resource.address()} is refused when the resource is created — use "
                        f"{rule.explanation}",
                    )
                )
        return findings


def _holders(resource: Resource, block_type: str) -> list[Resource | NestedBlock]:
    if not block_type:
        return [resource]
    return [block for block in resource.blocks if block.type == block_type]


# --- settings -------------------------------------------------------------

#: The line of the refused value, and why it is refused.
_Problem = tuple[int, str]


def _line(holder: Resource | NestedBlock, argument: str) -> int:
    return holder.attributes[argument].range.start.line


def _whole_number(holder: Resource | NestedBlock, argument: str) -> int | None:
    written = value(holder, argument) or ""
    return int(written) if written.isdigit() else None


#: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_PutRetentionPolicy.html
#: Zero keeps the logs for ever.
_LOG_RETENTION_DAYS = (
    *(0, 1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545, 731, 1096, 1827, 2192, 2557),
    *(2922, 3288, 3653),
)


def _log_retention(graph: ModuleGraph, resource: Resource) -> _Problem | None:
    days = _whole_number(resource, "retention_in_days")
    if days is None or days in _LOG_RETENTION_DAYS:
        return None
    nearest = min(_LOG_RETENTION_DAYS, key=lambda allowed: abs(allowed - days))
    return (
        _line(resource, "retention_in_days"),
        f"CloudWatch has no retention of {days} days; the nearest is {nearest}",
    )


def _schedule(graph: ModuleGraph, resource: Resource) -> _Problem | None:
    """https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-scheduled-rule-pattern.html"""
    schedule = value(resource, "schedule_expression") or ""
    cron = re.fullmatch(r"cron\((.*)\)", schedule.strip())
    if cron is None:
        return None
    fields = cron.group(1).split()
    line = _line(resource, "schedule_expression")
    if len(fields) != 6:
        return line, (
            f'"{schedule}" has {len(fields)} fields, and AWS wants six: minutes, hours, day of '
            "month, month, day of week, year"
        )
    if "?" not in (fields[2], fields[4]):
        return line, (
            f'"{schedule}" sets both the day of the month and the day of the week — one of them '
            "must be ?"
        )
    return None


#: Resource type -> the block holding the sizes, then the smallest, largest and wanted size.
_SIZE_ARGUMENTS = {
    "aws_autoscaling_group": ("", "min_size", "max_size", "desired_capacity"),
    "aws_eks_node_group": ("scaling_config", "min_size", "max_size", "desired_size"),
    "aws_appautoscaling_target": ("", "min_capacity", "max_capacity", ""),
    **{
        f"kubernetes_horizontal_pod_autoscaler{version}": (
            *("spec", "min_replicas", "max_replicas"),
            "",
        )
        for version in ("", "_v1", "_v2", "_v2beta2")
    },
}


def _group_sizes(graph: ModuleGraph, resource: Resource) -> _Problem | None:
    block, smallest_name, largest_name, wanted_name = _SIZE_ARGUMENTS[resource.type]
    for holder in _holders(resource, block):
        smallest = _whole_number(holder, smallest_name)
        largest = _whole_number(holder, largest_name)
        wanted = _whole_number(holder, wanted_name)
        if smallest is not None and largest is not None and smallest > largest:
            return (
                _line(holder, smallest_name),
                f"{smallest_name} = {smallest} is above {largest_name} = {largest}",
            )
        if wanted is None:
            continue
        if smallest is not None and wanted < smallest:
            return (
                _line(holder, wanted_name),
                f"{wanted_name} = {wanted} is below {smallest_name} = {smallest}",
            )
        if largest is not None and wanted > largest:
            return (
                _line(holder, wanted_name),
                f"{wanted_name} = {wanted} is above {largest_name} = {largest}",
            )
    return None


def _fifo_name(graph: ModuleGraph, resource: Resource) -> _Problem | None:
    argument = "fifo_queue" if resource.type == "aws_sqs_queue" else "fifo_topic"
    name = value(resource, "name")
    if not name:
        return None
    if value(resource, argument) == "true" and not name.endswith(".fifo"):
        return _line(resource, "name"), f'with {argument} = true, "{name}" must end with .fifo'
    if name.endswith(".fifo") and value(resource, argument) in (None, "false"):
        if argument in resource.attributes and value(resource, argument) is None:
            return None  # Decided elsewhere.
        return _line(resource, "name"), f'"{name}" ends with .fifo, which needs {argument} = true'
    return None


def _network_size(graph: ModuleGraph, resource: Resource) -> _Problem | None:
    try:
        network = ipaddress.IPv4Network(value(resource, "cidr_block") or "", strict=False)
    except ValueError:
        return None
    if 16 <= network.prefixlen <= 28:
        return None
    return _line(resource, "cidr_block"), f"{network} is not between a /16 and a /28"


_SUBNET_ARGUMENTS = {
    "aws_db_subnet_group": "subnet_ids",
    "aws_lb": "subnets",
    "aws_alb": "subnets",
}


def _single_subnet(graph: ModuleGraph, resource: Resource) -> _Problem | None:
    """A list of exactly one subnet, where AWS wants two in different zones."""
    if value(resource, "load_balancer_type") not in (None, "application"):
        return None
    if "load_balancer_type" in resource.attributes and not value(resource, "load_balancer_type"):
        return None  # Decided elsewhere.
    argument = _SUBNET_ARGUMENTS[resource.type]
    subnets = resource.attributes.get(argument)
    if subnets is None or not isinstance(subnets.expression, TupleConsExpr):
        return None
    written = graph.value_text(resource, subnets)
    # `aws_subnet.a.id` is one subnet; a variable, a splat or a call may be several.
    one_subnet = r'\[\s*(?:aws_subnet\.[\w-]+(?:\[[\w".]+\])?\.id|"subnet-\w+")\s*,?\s*\]'
    if not re.fullmatch(one_subnet, written):
        return None
    return _line(resource, argument), "AWS wants subnets in at least two availability zones"


def _table_capacity(graph: ModuleGraph, resource: Resource) -> _Problem | None:
    if any(name.startswith("restore_") for name in resource.attributes):
        return None
    billing = value(resource, "billing_mode")
    if billing is None and "billing_mode" in resource.attributes:
        return None
    if billing not in (None, "PROVISIONED"):
        return None
    missing = [
        name for name in ("read_capacity", "write_capacity") if name not in resource.attributes
    ]
    if not missing:
        return None
    return resource.def_range.start.line, (
        f"the table is billed by provisioned capacity and does not set {' and '.join(missing)}; "
        'set them, or billing_mode = "PAY_PER_REQUEST"'
    )


def _reserved_username(graph: ModuleGraph, resource: Resource) -> _Problem | None:
    argument = "username" if resource.type == "aws_db_instance" else "master_username"
    if value(resource, "engine") not in ("postgres", "aurora-postgresql"):
        return None
    if (value(resource, argument) or "").lower() != "admin":
        return None
    return _line(resource, argument), 'PostgreSQL reserves the user name "admin"'


def _database_storage(graph: ModuleGraph, resource: Resource) -> _Problem | None:
    """https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_CreateDBInstance.html"""
    size = _whole_number(resource, "allocated_storage")
    if size is None:
        return None
    largest = _whole_number(resource, "max_allocated_storage")
    if largest and largest < size:
        return (
            _line(resource, "max_allocated_storage"),
            f"max_allocated_storage = {largest} is below allocated_storage = {size}",
        )
    storage = value(resource, "storage_type")
    if "storage_type" not in resource.attributes and "iops" not in resource.attributes:
        storage = "gp2"  # The provider's default.
    if size < 20 and storage in ("gp2", "gp3"):
        return _line(resource, "allocated_storage"), f"{storage} storage starts at 20 GiB"
    return None


def _role_given_by_arn(graph: ModuleGraph, resource: Resource) -> _Problem | None:
    role = resource.attributes.get("role")
    if role is None:
        return None
    written = graph.value_text(resource, role)
    if not re.fullmatch(r'"?(?:\$\{)?aws_iam_role\.[\w-]+(?:\[[^\]]*\])?\.arn\}?"?', written) and (
        not role.raw_value.startswith("arn:")
    ):
        return None
    return _line(resource, "role"), "role takes the name of the role, not its ARN"


_INSTANCE_SIZE_RE = re.compile(
    r"(?:cache\.)?[a-z][a-z0-9-]*"
    r"\.(?:nano|micro|small|medium|large|xlarge|\d+xlarge|metal|metal-\d+xl)"
)
_INSTANCE_TYPE_ARGUMENTS = {
    "aws_instance": ("instance_type", ""),
    "aws_launch_template": ("instance_type", ""),
    "aws_elasticache_cluster": ("node_type", "cache."),
    "aws_elasticache_replication_group": ("node_type", "cache."),
}


def _instance_type(graph: ModuleGraph, resource: Resource) -> _Problem | None:
    argument, prefix = _INSTANCE_TYPE_ARGUMENTS[resource.type]
    written = value(resource, argument)
    # RDS classes are judged by invalid_aws_enum_or_type.
    if not written or written.count(".") != (2 if prefix else 1):
        return None
    if _INSTANCE_SIZE_RE.fullmatch(written) and written.startswith(prefix):
        return None
    return _line(resource, argument), f'"{written}" is not an instance type'


_POLICY_VERSION_RE = re.compile(r'\bVersion"?\s*[:=]\s*"([\d-]+)"')
_POLICY_VERSIONS = ("2012-10-17", "2008-10-17")


def _policy_version(graph: ModuleGraph, resource: Resource) -> _Problem | None:
    for argument in ("policy", "assume_role_policy", "access_policy", "access_policies"):
        attribute = resource.attributes.get(argument)
        if attribute is None:
            continue
        for version in _POLICY_VERSION_RE.findall(graph.value_text(resource, attribute)):
            if version not in _POLICY_VERSIONS:
                return attribute.range.start.line, (
                    f'"{version}" is not a version of the policy language, whose current one is '
                    "2012-10-17 — it is not the date of the policy"
                )
    return None


def _alias_at_zone_apex(graph: ModuleGraph, resource: Resource) -> _Problem | None:
    if value(resource, "type") != "CNAME":
        return None
    name = resource.attributes.get("name")
    zone_reference = resource.attributes.get("zone_id")
    if name is None or zone_reference is None:
        return None
    found = re.search(
        r"\b(data\.)?aws_route53_zone\.([\w-]+)", graph.value_text(resource, zone_reference)
    )
    if found is None:
        return None
    zone = graph.find(
        Kind.DATA if found.group(1) else Kind.RESOURCE, "aws_route53_zone", found.group(2)
    )
    zone_name = (value(zone, "name") or "").rstrip(".") if zone is not None else ""
    record_name = name.raw_value.rstrip(".") if name.is_literal else None
    is_apex = record_name is not None and record_name in ("", zone_name) and zone_name != ""
    if not is_apex and graph.value_text(resource, name) != f"{found.group(0)}.name":
        return None
    return name.range.start.line, (
        "a CNAME cannot stand at the top of a zone, beside its NS and SOA records — use an A "
        "record with an alias block"
    )


def _unknown_origin(graph: ModuleGraph, resource: Resource) -> _Problem | None:
    origins: list[str] = []
    for block in resource.blocks:
        if block.type == "dynamic" and {"origin", "origin_group"} & set(block.labels):
            return None
        if block.type in ("origin", "origin_group"):
            origin = value(block, "origin_id")
            if origin is None:
                return None  # Not known.
            origins.append(origin)
    for block in resource.blocks:
        if block.type not in ("default_cache_behavior", "ordered_cache_behavior"):
            continue
        target = value(block, "target_origin_id")
        if origins and target and target not in origins:
            return _line(block, "target_origin_id"), (
                f'target_origin_id = "{target}" names no origin of the distribution, which has '
                + ", ".join(f'"{origin}"' for origin in origins)
            )
    return None


_GOOGLE_MEMBER_RE = re.compile(
    r"allUsers|allAuthenticatedUsers"
    r"|(?:user|serviceAccount|group|domain|principal|principalSet|deleted"
    r"|project(?:Owner|Editor|Viewer)):.+"
)
_GOOGLE_ROLE_RE = re.compile(r"(?:roles|projects/[^/]+/roles|organizations/[^/]+/roles)/[\w.]+")


def _google_grant(graph: ModuleGraph, resource: Resource) -> _Problem | None:
    for argument in ("member", "members"):
        attribute = resource.attributes.get(argument)
        if attribute is not None and _waits_for_an_input(graph, resource, attribute):
            continue
        for member in values(attribute):
            if member and not _GOOGLE_MEMBER_RE.fullmatch(member):
                return _line(resource, argument), (
                    f'"{member}" does not say what kind of member it is, as in user:, group: or '
                    "serviceAccount:"
                )
    role = value(resource, "role")
    if role and not _GOOGLE_ROLE_RE.fullmatch(role):
        return _line(resource, "role"), f'"{role}" is not a full role name, as in roles/viewer'
    return None


def _google_zone(graph: ModuleGraph, resource: Resource) -> _Problem | None:
    zone = value(resource, "zone")
    if zone is None or not re.fullmatch(r"[a-z]+-[a-z]+\d+", zone):
        return None
    return _line(resource, "zone"), f'"{zone}" is a region; a zone has a letter, as in {zone}-b'


def _azure_subnet(graph: ModuleGraph, resource: Resource) -> _Problem | None:
    """A subnet outside the address space of its virtual network."""
    reference = resource.attributes.get("virtual_network_name")
    prefixes = resource.attributes.get("address_prefixes")
    if reference is None or prefixes is None:
        return None
    found = re.fullmatch(
        r"azurerm_virtual_network\.([\w-]+)\.name", graph.value_text(resource, reference)
    )
    network = (
        graph.find(Kind.RESOURCE, "azurerm_virtual_network", found.group(1)) if found else None
    )
    space = network.attributes.get("address_space") if network is not None else None
    if network is None or space is None or not (space.is_literal and prefixes.is_literal):
        return None
    try:
        ranges = [ipaddress.IPv4Network(written) for written in values(space)]
        subnets = [ipaddress.IPv4Network(written) for written in values(prefixes)]
    except ValueError:
        return None
    for subnet in subnets:
        if not any(subnet.subnet_of(range_) for range_ in ranges):
            return _line(resource, "address_prefixes"), (
                f"{subnet} is outside {network.address()} "
                f"({', '.join(str(range_) for range_ in ranges)})"
            )
    return None


#: https://learn.microsoft.com/en-us/rest/api/compute/virtual-machines/create-or-update
_AZURE_REFUSED_USER_NAMES = frozenset(
    {
        *("1", "123", "a", "actuser", "adm", "admin", "admin1", "admin2", "administrator"),
        *("aspnet", "backup", "console", "david", "guest", "john", "owner", "root", "server"),
        *("sql", "support", "support_388945a0", "sys", "test", "test1", "test2", "test3"),
        *("user", "user1", "user2", "user3", "user4", "user5"),
    }
)


def _azure_user_name(graph: ModuleGraph, resource: Resource) -> _Problem | None:
    name = value(resource, "admin_username") or ""
    if name.lower() not in _AZURE_REFUSED_USER_NAMES:
        return None
    return (
        _line(resource, "admin_username"),
        f'Azure does not accept "{name}" as the name of the administrator',
    )


def _node_port(graph: ModuleGraph, resource: Resource) -> _Problem | None:
    for spec in _holders(resource, "spec"):
        for port in spec.blocks:
            number = _whole_number(port, "node_port") if port.type == "port" else None
            if number and not 30000 <= number <= 32767:
                return (
                    _line(port, "node_port"),
                    f"node_port = {number} is outside the range Kubernetes uses, 30000 to 32767",
                )
    return None


_Check = Callable[[ModuleGraph, Resource], _Problem | None]


#: What each type is checked for.
def _key_deletion_window(graph: ModuleGraph, key: Resource) -> _Problem | None:
    days = value(key, "deletion_window_in_days") or ""
    if not days.isdigit() or 7 <= int(days) <= 30:
        return None
    return _line(key, "deletion_window_in_days"), (
        f"KMS waits 7 to 30 days before it deletes a key, and deletion_window_in_days is {days}"
    )


_VALUE_CHECKS: dict[str, tuple[_Check, ...]] = {
    "aws_alb": (_single_subnet,),
    "aws_appautoscaling_target": (_group_sizes,),
    "aws_autoscaling_group": (_group_sizes,),
    "aws_cloudfront_distribution": (_unknown_origin,),
    "aws_cloudwatch_event_rule": (_schedule,),
    "aws_cloudwatch_log_group": (_log_retention,),
    "aws_db_instance": (_reserved_username, _database_storage),
    "aws_db_subnet_group": (_single_subnet,),
    "aws_dynamodb_table": (_table_capacity,),
    "aws_eks_node_group": (_group_sizes,),
    "aws_elasticache_cluster": (_instance_type,),
    "aws_elasticache_replication_group": (_instance_type,),
    "aws_iam_instance_profile": (_role_given_by_arn,),
    "aws_iam_policy": (_policy_version,),
    "aws_iam_role": (_policy_version,),
    "aws_iam_role_policy": (_role_given_by_arn, _policy_version),
    "aws_iam_role_policy_attachment": (_role_given_by_arn,),
    "aws_instance": (_instance_type,),
    "aws_kms_key": (_policy_version, _key_deletion_window),
    "aws_launch_template": (_instance_type,),
    "aws_lb": (_single_subnet,),
    "aws_rds_cluster": (_reserved_username,),
    "aws_route53_record": (_alias_at_zone_apex,),
    "aws_s3_bucket_policy": (_policy_version,),
    "aws_scheduler_schedule": (_schedule,),
    "aws_sns_topic": (_fifo_name,),
    "aws_sqs_queue": (_fifo_name,),
    "aws_subnet": (_network_size,),
    "aws_vpc": (_network_size,),
    "azurerm_linux_virtual_machine": (_azure_user_name,),
    "azurerm_subnet": (_azure_subnet,),
    "azurerm_windows_virtual_machine": (_azure_user_name,),
    "google_compute_disk": (_google_zone,),
    "google_compute_instance": (_google_zone,),
    "google_project_iam_binding": (_google_grant,),
    "google_project_iam_member": (_google_grant,),
    "google_service_account_iam_member": (_google_grant,),
    "google_storage_bucket_iam_member": (_google_grant,),
    "kubernetes_horizontal_pod_autoscaler": (_group_sizes,),
    "kubernetes_horizontal_pod_autoscaler_v1": (_group_sizes,),
    "kubernetes_horizontal_pod_autoscaler_v2": (_group_sizes,),
    "kubernetes_horizontal_pod_autoscaler_v2beta2": (_group_sizes,),
    "kubernetes_service": (_node_port,),
    "kubernetes_service_v1": (_node_port,),
}


class ValueRefusedByCloudRule:
    """A setting that is written correctly and that the cloud does not accept."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        graph = ModuleGraph(file_input)
        judged = [
            *((found, _VALUE_CHECKS[found.type]) for found in managed(file_input, *_VALUE_CHECKS)),
            *((module, (_key_deletion_window,)) for module in registry_modules(file_input, "kms")),
        ]
        for resource, checks in judged:
            for check in checks:
                problem = check(graph, resource)
                if problem is None:
                    continue
                line, explanation = problem
                findings.append(
                    finding(
                        file_input,
                        resource,
                        line,
                        "value_refused_by_cloud",
                        Category.TUTORIAL_PATTERN,
                        Severity.HIGH,
                        f"{resource.address()} will be refused when it is applied: {explanation}",
                    )
                )
        return findings


# --- versions -------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _Versions:
    """The versions of a service AWS no longer creates, and those it charges extra to keep."""

    product: str
    oldest_accepted: tuple[int, ...]
    oldest_at_the_normal_price: tuple[int, ...]


#: Read on 2026-12-23:
#: https://docs.aws.amazon.com/eks/latest/userguide/kubernetes-versions.html
#: https://docs.aws.amazon.com/AmazonRDS/latest/PostgreSQLReleaseNotes/postgresql-release-calendar.html
#: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/MySQL.Concepts.VersionMgmt.html
_EKS = _Versions("Kubernetes", (1, 32), (1, 35))
_DATABASES = {
    "postgres": _Versions("PostgreSQL", (11,), (14,)),
    "mysql": _Versions("MySQL", (5, 7), (8, 4)),
}


class RetiredEngineVersionRule:
    """An EKS cluster or an RDS database on a version AWS has retired."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        clusters = [
            *((cluster, "version") for cluster in managed(file_input, "aws_eks_cluster")),
            # Version 21 of the module renamed cluster_version.
            *(
                (module, argument)
                for module in registry_modules(file_input, "eks")
                for argument in ("cluster_version", "kubernetes_version")
            ),
        ]
        databases = [
            (database, "engine_version")
            for database in (
                *managed(file_input, "aws_db_instance"),
                *registry_modules(file_input, "rds"),
            )
        ]
        for resource, argument in (*clusters, *databases):
            versions = _EKS
            if argument == "engine_version":
                engine = _DATABASES.get(value(resource, "engine") or "")
                if engine is None:
                    continue
                versions = engine
            written = value(resource, argument) or ""
            if not re.fullmatch(r"\d+(?:\.\d+)*", written):
                continue
            numbers = tuple(int(part) for part in written.split("."))
            if numbers < versions.oldest_accepted:
                severity = Severity.HIGH
                consequence = "AWS no longer creates it"
            elif numbers[: len(versions.oldest_at_the_normal_price)] < (
                versions.oldest_at_the_normal_price
            ) and len(numbers) >= len(versions.oldest_at_the_normal_price):
                severity = Severity.LOW
                consequence = (
                    "its standard support has ended, and AWS charges Extended Support on top of "
                    "the normal price"
                )
            else:
                continue
            findings.append(
                finding(
                    file_input,
                    resource,
                    _line(resource, argument),
                    "retired_engine_version",
                    Category.TUTORIAL_PATTERN,
                    severity,
                    f"{resource.address()} runs {versions.product} {written} — {consequence}; "
                    "move to a supported version",
                )
            )
        return findings


__all__ = ["NameRefusedByCloudRule", "RetiredEngineVersionRule", "ValueRefusedByCloudRule"]
