"""Settings AWS refuses when they are applied."""

from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Iterator

from ..parser import Resource
from .apply_checks import (
    Check,
    Holder,
    Problem,
    first_line,
    has,
    is_given,
    is_surely_given,
    known_list,
    line_of,
    number,
    surely_has,
)
from .missing_protection import value, values
from .refused_wiring import child_blocks


def _table_capacity(table: Resource) -> Iterator[Problem]:
    if value(table, "billing_mode") == "PAY_PER_REQUEST":
        return
    for argument in ("read_capacity", "write_capacity"):
        capacity = number(table, argument)
        if capacity is not None and capacity < 1:
            yield line_of(table, argument), f"{argument} = {capacity}, and the lowest is 1"


#: https://docs.aws.amazon.com/lambda/latest/dg/configuration-envvars.html
_LAMBDA_VARIABLES = frozenset(
    {
        *("_HANDLER", "_X_AMZN_TRACE_ID", "AWS_DEFAULT_REGION", "AWS_REGION"),
        *("AWS_EXECUTION_ENV", "AWS_LAMBDA_FUNCTION_NAME", "AWS_LAMBDA_FUNCTION_MEMORY_SIZE"),
        *("AWS_LAMBDA_FUNCTION_VERSION", "AWS_LAMBDA_INITIALIZATION_TYPE"),
        *("AWS_LAMBDA_LOG_GROUP_NAME", "AWS_LAMBDA_LOG_STREAM_NAME", "AWS_ACCESS_KEY"),
        *("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"),
        *("AWS_LAMBDA_RUNTIME_API", "LAMBDA_TASK_ROOT", "LAMBDA_RUNTIME_DIR"),
    }
)


def _function(function: Resource) -> Iterator[Problem]:
    if value(function, "package_type") == "Image":
        for argument in ("handler", "runtime", "layers"):
            if argument in function.attributes and value(function, argument) not in ("", "null"):
                yield (
                    line_of(function, argument),
                    f"a function made from an image takes no {argument}, which the image holds",
                )
    if has(function, "file_system_config") and not has(function, "vpc_config"):
        yield (
            first_line(function),
            "a function reaches a file system from its VPC: add a vpc_config",
        )
    for block in function.blocks:
        variables = block.attributes.get("variables") if block.type == "environment" else None
        if variables is None:
            continue
        for held in variables.objects:
            for name in sorted(_LAMBDA_VARIABLES & set(held.attributes)):
                yield variables.range.start.line, f"Lambda sets {name} itself and refuses it here"


def _deduplication(queue: Resource) -> Iterator[Problem]:
    fifo = "fifo_queue" if queue.type == "aws_sqs_queue" else "fifo_topic"
    if value(queue, "content_based_deduplication") != "true":
        return
    if fifo not in queue.attributes or value(queue, fifo) == "false":
        yield (
            line_of(queue, "content_based_deduplication"),
            f"content_based_deduplication needs {fifo} = true",
        )


def _database(database: Resource) -> Iterator[Problem]:
    storage = value(database, "storage_type")
    if storage in ("io1", "io2") and "iops" not in database.attributes:
        yield line_of(database, "storage_type"), f"{storage} storage must say how many iops it has"
    if storage in ("gp2", "standard") and is_given(database, "iops"):
        yield line_of(database, "iops"), f"{storage} storage takes no iops"


def _target_group(group: Resource) -> Iterator[Problem]:
    for check in group.blocks:
        if check.type != "health_check":
            continue
        interval, timeout = number(check, "interval"), number(check, "timeout")
        if interval is not None and timeout is not None and timeout > interval:
            yield (
                line_of(check, "timeout"),
                f"a health check waits {timeout} seconds, longer than the {interval} between two",
            )


def _listener(listener: Resource) -> Iterator[Problem]:
    for action in listener.blocks:
        if action.type not in ("default_action", "action") or value(action, "type") != "forward":
            continue
        has_a_target = "target_group_arn" in action.attributes or action.blocks
        if not has_a_target:
            yield line_of(action, "type"), "a forward action must name a target_group_arn"


def _alarm(alarm: Resource) -> Iterator[Problem]:
    if "metric_name" in alarm.attributes and not has(alarm, "statistic", "extended_statistic"):
        yield line_of(alarm, "metric_name"), "an alarm on a metric needs a statistic"
    period = number(alarm, "period")
    if period is not None and period not in (10, 20, 30) and (period < 60 or period % 60):
        yield line_of(alarm, "period"), f"period is 10, 20, 30 or a multiple of 60, not {period}"


def _secret(secret: Resource) -> Iterator[Problem]:
    days = number(secret, "recovery_window_in_days")
    if days is not None and days != 0 and not 7 <= days <= 30:
        yield (
            line_of(secret, "recovery_window_in_days"),
            f"recovery_window_in_days is 0 or 7 to 30, not {days}",
        )


_VOLUMES_WITH_IOPS = ("gp3", "io1", "io2")
#: https://docs.aws.amazon.com/ebs/latest/userguide/general-purpose.html
_LARGEST_OF_GP3 = {"iops": 80000, "throughput": 2000}


def _volume(volume: Holder, argument: str) -> Iterator[Problem]:
    type_ = value(volume, argument)
    if type_ is None:
        return
    if type_ != "gp3" and is_given(volume, "throughput"):
        yield line_of(volume, "throughput"), f"only a gp3 volume takes a throughput, not {type_}"
    if type_ not in _VOLUMES_WITH_IOPS and is_given(volume, "iops"):
        yield line_of(volume, "iops"), f"a {type_} volume takes no iops"
    for name, largest in _LARGEST_OF_GP3.items() if type_ == "gp3" else ():
        if (number(volume, name) or 0) > largest:
            yield line_of(volume, name), f"a gp3 volume has at most {largest} {name}"


def _ebs_volume(volume: Resource) -> Iterator[Problem]:
    # `settings_refused_together` reports the iops of these.
    for line, explanation in _volume(volume, "type"):
        if "takes no iops" not in explanation:
            yield line, explanation


def _machine_disks(machine: Resource) -> Iterator[Problem]:
    for block in machine.blocks:
        if block.type in ("root_block_device", "ebs_block_device"):
            yield from _volume(block, "volume_type")
        if block.type == "block_device_mappings":
            for ebs in block.blocks:
                yield from _volume(ebs, "volume_type")


def _cache_cluster(cluster: Resource) -> Iterator[Problem]:
    nodes = number(cluster, "num_cache_nodes")
    engine = value(cluster, "engine")
    if engine in ("redis", "valkey") and nodes is not None and nodes > 1:
        yield (
            line_of(cluster, "num_cache_nodes"),
            f"a {engine} cluster has one node; use aws_elasticache_replication_group for more",
        )


def _cache_group(group: Resource) -> Iterator[Problem]:
    fails_over = "false"  # When it is not set.
    if "automatic_failover_enabled" in group.attributes:
        fails_over = value(group, "automatic_failover_enabled") or ""
    if fails_over == "true" and number(group, "num_cache_clusters") == 1:
        yield (
            line_of(group, "num_cache_clusters"),
            "automatic_failover_enabled = true needs at least 2 clusters",
        )
    if fails_over == "false" and value(group, "multi_az_enabled") == "true":
        yield (
            line_of(group, "multi_az_enabled"),
            "multi_az_enabled = true needs automatic_failover_enabled = true",
        )


def _is_an_address(written: str, version: int) -> bool:
    try:
        return ipaddress.ip_address(written).version == version
    except ValueError:
        return False


def _dns_record(record: Resource) -> Iterator[Problem]:
    if "records" not in record.attributes:
        return
    if "ttl" not in record.attributes:
        yield line_of(record, "records"), "a record that is not an alias needs a ttl"
    type_ = value(record, "type")
    written = values(record.attributes["records"])
    if type_ == "CNAME" and len(written) > 1:
        yield line_of(record, "records"), "a CNAME record has one value"
    version = {"A": 4, "AAAA": 6}.get(type_ or "")
    for address in written if version else ():
        if address and not _is_an_address(address, version or 0):
            yield line_of(record, "records"), f'"{address}" is not an IPv{version} address'


def _nat_gateway(gateway: Resource) -> Iterator[Problem]:
    if has(gateway, "allocation_id", "availability_mode") or not has(gateway, "subnet_id"):
        return
    if "connectivity_type" in gateway.attributes and (
        value(gateway, "connectivity_type") != "public"
    ):
        return
    yield (
        gateway.def_range.start.line,
        'a public NAT gateway needs the allocation_id of an address, or connectivity_type = "private"',
    )


# --- storage --------------------------------------------------------------


def _bucket_lifecycle(lifecycle: Resource) -> Iterator[Problem]:
    for rule in child_blocks(lifecycle, "rule"):
        actions = [
            *("abort_incomplete_multipart_upload", "expiration", "transition"),
            *("noncurrent_version_expiration", "noncurrent_version_transition"),
        ]
        if not has(rule, *actions):
            yield first_line(rule), "a lifecycle rule does something, such as an expiration"
        moved = [number(block, "days") for block in child_blocks(rule, "transition")]
        for expiration in child_blocks(rule, "expiration"):
            days = number(expiration, "days")
            if days and any(moment is not None and moment >= days for moment in moved):
                yield (
                    line_of(expiration, "days"),
                    f"objects expire after {days} days, not later than they are moved",
                )


_CORS_METHODS = ("DELETE", "GET", "HEAD", "POST", "PUT")


def _bucket_cors(configuration: Resource) -> Iterator[Problem]:
    for rule in child_blocks(configuration, "cors_rule"):
        for method in values(rule.attributes.get("allowed_methods")):
            if method and method not in _CORS_METHODS:
                yield (
                    line_of(rule, "allowed_methods"),
                    f'"{method}" is not one of {", ".join(_CORS_METHODS)}',
                )


def _bucket_notification(notification: Resource) -> Iterator[Problem]:
    for block in notification.blocks:
        for event in values(block.attributes.get("events")):
            if event in ("s3:ObjectCreated", "s3:ObjectRemoved", "s3:ObjectTagging"):
                yield line_of(block, "events"), f'"{event}" is not an event: write "{event}:*"'
            elif event and not event.startswith("s3:"):
                yield line_of(block, "events"), f'the event "{event}" starts with s3:'


# --- events, messages and functions ---------------------------------------


def _permission(permission: Resource) -> Iterator[Problem]:
    principal = value(permission, "principal")
    if principal and re.fullmatch(r"[a-z][a-z0-9-]*", principal):
        yield (
            line_of(permission, "principal"),
            f'"{principal}" is not a service: write "{principal}.amazonaws.com"',
        )


def _event_source(mapping: Resource) -> str:
    """The service whose events a function reads, or "" when it is not known."""
    source = mapping.attributes.get("event_source_arn")
    if source is None:
        return ""
    if source.is_literal:
        found = re.match(r"arn:[\w-]+:(\w+):", source.raw_value)
        return found.group(1) if found else ""
    types = {
        "aws_dynamodb_table": "dynamodb",
        "aws_kinesis_stream": "kinesis",
        "aws_sqs_queue": "sqs",
    }
    roots = source.reference_roots
    return types.get(roots[0], "") if len(roots) == 1 else ""


def _event_source_mapping(mapping: Resource) -> Iterator[Problem]:
    """https://docs.aws.amazon.com/lambda/latest/api/API_CreateEventSourceMapping.html"""
    service = _event_source(mapping)
    if service in ("dynamodb", "kinesis") and "starting_position" not in mapping.attributes:
        yield line_of(mapping, "event_source_arn"), "reading a stream needs a starting_position"
    batch = number(mapping, "batch_size") or 0
    if service == "sqs" and batch > 10:
        window = mapping.attributes.get("maximum_batching_window_in_seconds")
        if window is None or number(mapping, "maximum_batching_window_in_seconds") == 0:
            yield (
                line_of(mapping, "batch_size"),
                "a batch of more than 10 messages needs maximum_batching_window_in_seconds",
            )


def _event_target(target: Resource) -> Iterator[Problem]:
    written = value(target, "input")
    if not written or written == "null":
        return
    try:
        json.loads(written)
    except ValueError:
        yield line_of(target, "input"), "input is a JSON text: use jsonencode"


def _subscription(subscription: Resource) -> Iterator[Problem]:
    protocol, endpoint = value(subscription, "protocol"), value(subscription, "endpoint")
    forms = {
        "email": (r"[^@\s]+@[^@\s]+", "an e-mail address"),
        "http": (r"http://.+", "an address that starts with http://"),
        "https": (r"https://.+", "an address that starts with https://"),
        "sms": (r"\+\d+", "a phone number that starts with + and the country"),
    }
    if protocol in forms and endpoint and not re.fullmatch(forms[protocol][0], endpoint):
        yield (
            line_of(subscription, "endpoint"),
            f'with protocol = "{protocol}", endpoint is {forms[protocol][1]}, not "{endpoint}"',
        )


# --- databases ------------------------------------------------------------


def _minutes(window: str) -> tuple[int, int] | None:
    """The start and the end of `03:00-04:00`, or of `mon:03:00-mon:04:00` within one day."""
    found = re.fullmatch(
        r"(?:(\w{3}):)?(\d\d):(\d\d)-(?:(\w{3}):)?(\d\d):(\d\d)", window, re.IGNORECASE
    )
    if found is None or (found[1] or "").lower() != (found[4] or "").lower():
        return None
    start, end = int(found[2]) * 60 + int(found[3]), int(found[5]) * 60 + int(found[6])
    return (start, end) if start < end else None


def _database_settings(database: Resource) -> Iterator[Problem]:
    """https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_CreateDBInstance.html"""
    argument = "password" if "password" in database.attributes else "master_password"
    password = value(database, argument)
    if password and password != "null":
        if len(password) < 8:
            yield line_of(database, argument), "the password has at least 8 characters"
        elif re.search(r'[/@" ]', password):
            yield line_of(database, argument), "the password holds no /, @, quote or space"
    engine = value(database, "engine") or ""
    name_argument = "db_name" if database.type == "aws_db_instance" else "database_name"
    name = value(database, name_argument)
    is_judged = engine.startswith(("aurora", "mariadb", "mysql", "postgres"))
    if is_judged and name and name != "null" and not re.fullmatch(r"[A-Za-z]\w{0,63}", name):
        yield (
            line_of(database, name_argument),
            f'"{name}": the name of a database holds letters, digits and underscores, '
            "and starts with a letter",
        )
    days = number(database, "performance_insights_retention_period")
    if days and days not in (7, 731) and days % 31:
        yield (
            line_of(database, "performance_insights_retention_period"),
            f"performance_insights_retention_period is 7, 731 or a multiple of 31, not {days}",
        )
    if number(database, "monitoring_interval") and "monitoring_role_arn" not in database.attributes:
        yield line_of(database, "monitoring_interval"), "monitoring needs a monitoring_role_arn"
    backup_argument = (
        "backup_window" if "backup_window" in database.attributes else ("preferred_backup_window")
    )
    maintenance_argument = (
        "maintenance_window"
        if "maintenance_window" in database.attributes
        else ("preferred_maintenance_window")
    )
    backup = _minutes(value(database, backup_argument) or "")
    maintenance = _minutes(value(database, maintenance_argument) or "")
    if backup and maintenance and backup[0] < maintenance[1] and maintenance[0] < backup[1]:
        yield line_of(database, maintenance_argument), "maintenance starts while the backup is made"


# --- networks -------------------------------------------------------------


def _vpc_endpoint(endpoint: Resource) -> Iterator[Problem]:
    service = value(endpoint, "service_name")
    if service and "." not in service:
        yield (
            line_of(endpoint, "service_name"),
            f'"{service}" is not a service name, as in com.amazonaws.us-east-1.{service}',
        )
    kind = value(endpoint, "vpc_endpoint_type")
    if "vpc_endpoint_type" not in endpoint.attributes:
        kind = "Gateway"
    refused = {
        "Gateway": ("security_group_ids", "subnet_ids"),
        "Interface": ("route_table_ids",),
    }
    for argument in refused.get(kind or "", ()):
        attribute = endpoint.attributes.get(argument)
        if attribute is not None and is_surely_given(attribute):
            yield line_of(endpoint, argument), f"a {kind} endpoint takes no {argument}"
    # `"com.amazonaws.${var.region}.sqs"` ends with a piece that is written.
    offered = endpoint.attributes.get("service_name")
    pieces = [offered.raw_value, *offered.fragments] if offered is not None else []
    named = re.search(r"\.([a-z][\w-]*)$", pieces[-1] or pieces[0]) if pieces else None
    written_kind = endpoint.attributes.get("vpc_endpoint_type")
    is_a_default = written_kind is not None and bool(written_kind.resolved_from)
    if (
        kind == "Gateway"
        and not is_a_default
        and named
        and named[1] not in ("dynamodb", "s3", "s3express")
    ):
        yield (
            line_of(endpoint, "service_name"),
            f'{named[1]} has no Gateway endpoint: set vpc_endpoint_type = "Interface"',
        )


# --- web ------------------------------------------------------------------

_ALLOWED_METHODS = (
    {"GET", "HEAD"},
    {"GET", "HEAD", "OPTIONS"},
    {"DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT"},
)


def _distribution(distribution: Resource) -> Iterator[Problem]:
    """https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_AllowedMethods.html"""
    has_names = bool(known_list(distribution, "aliases"))
    for certificate in child_blocks(distribution, "viewer_certificate"):
        if has_names and value(certificate, "cloudfront_default_certificate") == "true":
            yield (
                line_of(certificate, "cloudfront_default_certificate"),
                "aliases need a certificate for these names, not the default one",
            )
    for block in ("default_cache_behavior", "ordered_cache_behavior"):
        for behavior in child_blocks(distribution, block):
            methods = known_list(behavior, "allowed_methods")
            if methods and set(methods) not in _ALLOWED_METHODS:
                yield (
                    line_of(behavior, "allowed_methods"),
                    "allowed_methods is GET and HEAD, those with OPTIONS, or the seven methods",
                )
            if not has(behavior, "cache_policy_id", "forwarded_values"):
                yield first_line(behavior), f"{block} needs a cache_policy_id"


def _app_client(client: Resource) -> Iterator[Problem]:
    flows = known_list(client, "allowed_oauth_flows") or []
    others = [flow for flow in flows if flow in ("code", "implicit")]
    if "client_credentials" in flows and others:
        yield (
            line_of(client, "allowed_oauth_flows"),
            f"client_credentials is not accepted together with {others[0]}",
        )
    elif others and "callback_urls" not in client.attributes:
        yield line_of(client, "allowed_oauth_flows"), f"the flow {others[0]} needs callback_urls"
    for argument in ("callback_urls", "logout_urls"):
        for address in values(client.attributes.get(argument)):
            if re.match(r"http://(?!localhost\b)", address):
                yield line_of(client, argument), f'"{address}" uses http: only localhost may'


def _app_domain(domain: Resource) -> Iterator[Problem]:
    prefix = value(domain, "domain") or ""
    if "certificate_arn" in domain.attributes or "." in prefix:
        return
    for reserved in ("amazon", "aws", "cognito"):
        if reserved in prefix.lower():
            yield line_of(domain, "domain"), f'a domain prefix does not hold "{reserved}"'


# --- clusters -------------------------------------------------------------

_ARM_INSTANCE_RE = re.compile(r"(?:a1|[a-z]+\d+g[a-z]*)\.")


def _node_group_disk(group: Resource) -> Iterator[Problem]:
    if surely_has(group, "launch_template") and is_given(group, "disk_size"):
        yield line_of(group, "disk_size"), "with a launch_template, the template sets the disk size"


def _template_interfaces(template: Resource) -> Iterator[Problem]:
    for argument in ("security_group_names", "vpc_security_group_ids"):
        groups = template.attributes.get(argument)
        if groups is None or not is_surely_given(groups):
            continue
        if surely_has(template, "network_interfaces"):
            yield (
                line_of(template, argument),
                "with a network_interfaces block, the groups go in its security_groups: no machine "
                "starts with both",
            )


def _scaling_on_requests(policy: Resource) -> Iterator[Problem]:
    for block_type in ("target_tracking_configuration", _TRACKING):
        for metric in child_blocks(policy, block_type, "predefined_metric_specification"):
            kind = value(metric, "predefined_metric_type")
            if kind == "ALBRequestCountPerTarget" and "resource_label" not in metric.attributes:
                yield (
                    line_of(metric, "predefined_metric_type"),
                    f"{kind} needs a resource_label, which names the balancer and the target group",
                )


_TRACKING = "target_tracking_scaling_policy_configuration"


def _daemon(service: Resource) -> Iterator[Problem]:
    if value(service, "launch_type") == "FARGATE" and (
        value(service, "scheduling_strategy") == "DAEMON"
    ):
        yield line_of(service, "scheduling_strategy"), "Fargate runs no DAEMON service"


def _method_authorizer(method: Resource) -> Iterator[Problem]:
    kind = value(method, "authorization")
    if kind in ("CUSTOM", "COGNITO_USER_POOLS") and "authorizer_id" not in method.attributes:
        yield line_of(method, "authorization"), f"{kind} needs an authorizer_id"


def _peering(peering: Resource) -> Iterator[Problem]:
    if value(peering, "auto_accept") == "true" and is_given(peering, "peer_region"):
        yield (
            line_of(peering, "auto_accept"),
            "a peering with another region is accepted there, by an "
            "aws_vpc_peering_connection_accepter",
        )


def _node_group(group: Resource) -> Iterator[Problem]:
    image = value(group, "ami_type") or ""
    is_arm = "ARM_64" in image
    if not is_arm and "x86_64" not in image:
        return
    for instance in values(group.attributes.get("instance_types")):
        if instance and bool(_ARM_INSTANCE_RE.match(instance)) != is_arm:
            yield (
                line_of(group, "ami_type"),
                f'"{instance}" runs {"x86" if is_arm else "ARM"}, and {image} does not',
            )


def _cache_password(group: Resource) -> Iterator[Problem]:
    if value(group, "auth_token") in ("", "null") or "auth_token" not in group.attributes:
        return
    encryption = value(group, "transit_encryption_enabled")
    if "transit_encryption_enabled" not in group.attributes or encryption == "false":
        yield line_of(group, "auth_token"), "auth_token needs transit_encryption_enabled = true"


def _broker_count(cluster: Resource) -> Iterator[Problem]:
    brokers = number(cluster, "number_of_broker_nodes")
    for nodes in child_blocks(cluster, "broker_node_group_info"):
        subnets = known_list(nodes, "client_subnets")
        if brokers and subnets and brokers % len(subnets):
            yield (
                line_of(cluster, "number_of_broker_nodes"),
                f"{brokers} brokers do not spread evenly over {len(subnets)} subnets",
            )


def _search_domain(domain: Resource) -> Iterator[Problem]:
    suffix = ".search" if domain.type == "aws_opensearch_domain" else ".elasticsearch"
    for cluster in child_blocks(domain, "cluster_config"):
        for argument in ("instance_type", "dedicated_master_type", "warm_type"):
            instance = value(cluster, argument)
            if instance and not instance.endswith((".search", ".elasticsearch")):
                yield line_of(cluster, argument), f'"{instance}" ends with {suffix}'


AWS_CHECKS: dict[str, tuple[Check, ...]] = {
    "aws_alb_listener": (_listener,),
    "aws_alb_target_group": (_target_group,),
    "aws_api_gateway_method": (_method_authorizer,),
    "aws_appautoscaling_policy": (_scaling_on_requests,),
    "aws_autoscaling_policy": (_scaling_on_requests,),
    "aws_cloudfront_distribution": (_distribution,),
    "aws_cloudwatch_event_target": (_event_target,),
    "aws_cloudwatch_metric_alarm": (_alarm,),
    "aws_cognito_user_pool_client": (_app_client,),
    "aws_cognito_user_pool_domain": (_app_domain,),
    "aws_db_instance": (
        _database,
        _database_settings,
    ),
    "aws_dynamodb_table": (_table_capacity,),
    "aws_ebs_volume": (_ebs_volume,),
    "aws_ecs_service": (_daemon,),
    "aws_eks_node_group": (_node_group, _node_group_disk),
    "aws_elasticache_cluster": (_cache_cluster,),
    "aws_elasticache_replication_group": (
        _cache_group,
        _cache_password,
    ),
    "aws_elasticsearch_domain": (_search_domain,),
    "aws_instance": (_machine_disks,),
    "aws_lambda_event_source_mapping": (_event_source_mapping,),
    "aws_lambda_function": (_function,),
    "aws_lambda_permission": (_permission,),
    "aws_launch_template": (_machine_disks, _template_interfaces),
    "aws_lb_listener": (_listener,),
    "aws_lb_listener_rule": (_listener,),
    "aws_lb_target_group": (_target_group,),
    "aws_msk_cluster": (_broker_count,),
    "aws_nat_gateway": (_nat_gateway,),
    "aws_opensearch_domain": (_search_domain,),
    "aws_rds_cluster": (_database_settings,),
    "aws_route53_record": (_dns_record,),
    "aws_s3_bucket_cors_configuration": (_bucket_cors,),
    "aws_s3_bucket_lifecycle_configuration": (_bucket_lifecycle,),
    "aws_s3_bucket_notification": (_bucket_notification,),
    "aws_secretsmanager_secret": (_secret,),
    "aws_sns_topic": (_deduplication,),
    "aws_sns_topic_subscription": (_subscription,),
    "aws_sqs_queue": (_deduplication,),
    "aws_vpc_endpoint": (_vpc_endpoint,),
    "aws_vpc_peering_connection": (_peering,),
}
