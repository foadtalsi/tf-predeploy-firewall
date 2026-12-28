"""AWS resources that name each other and do not go together."""

from __future__ import annotations

import re
from collections.abc import Iterator

from ..parser import Resource
from .apply_checks import Problem, first_line, has, line_of, number
from .apply_documents import encoded_documents
from .links import LinkCheck, Links
from .missing_protection import value
from .refused_wiring import child_blocks

# --- networks -------------------------------------------------------------


def _subnets_in_one_zone(links: Links, resource: Resource) -> Iterator[Problem]:
    argument = "subnets" if resource.type == "aws_lb" else "subnet_ids"
    if value(resource, "load_balancer_type") in ("network", "gateway"):
        return
    is_cluster = resource.type == "aws_eks_cluster"
    for holder in child_blocks(resource, "vpc_config") if is_cluster else [resource]:
        subnets = links.targets(resource, holder, argument, "aws_subnet")
        if subnets is None or len(subnets) < 2 or any(subnet.repetition for subnet in subnets):
            continue
        zones = {value(subnet, "availability_zone") for subnet in subnets}
        if len(zones) == 1 and None not in zones:
            yield (
                line_of(holder, argument),
                f"its subnets are all in {zones.pop()}, and AWS wants two availability zones",
            )


def _zone_of_another_region(links: Links, resource: Resource) -> Iterator[Problem]:
    zone, region = value(resource, "availability_zone"), links.region(resource)
    if not (zone and region and re.fullmatch(r"[a-z]{2}(-[a-z]+)+-\d[a-z]", zone)):
        return
    if not zone.startswith(region):
        yield (
            line_of(resource, "availability_zone"),
            f"{zone} is not in {region}, the region of its provider",
        )


#: Resource type -> the block, the argument that names subnets, and the one that names groups.
_IN_A_VPC = {
    "aws_alb": ((), "subnets", "security_groups"),
    "aws_ecs_service": (("network_configuration",), "subnets", "security_groups"),
    "aws_eks_cluster": (("vpc_config",), "subnet_ids", "security_group_ids"),
    "aws_instance": ((), "subnet_id", "vpc_security_group_ids"),
    "aws_lambda_function": (("vpc_config",), "subnet_ids", "security_group_ids"),
    "aws_lb": ((), "subnets", "security_groups"),
    "aws_vpc_endpoint": ((), "subnet_ids", "security_group_ids"),
}


def _group_of_another_vpc(links: Links, resource: Resource) -> Iterator[Problem]:
    blocks, subnet_argument, group_argument = _IN_A_VPC[resource.type]
    for holder in child_blocks(resource, *blocks) if blocks else [resource]:
        subnets = links.targets(resource, holder, subnet_argument, "aws_subnet") or []
        subnet = links.target(resource, holder, subnet_argument, "aws_subnet")
        groups = links.targets(resource, holder, group_argument, "aws_security_group") or []
        for placed in (*subnets, *([subnet] if subnet else [])):
            vpc = links.target(placed, placed, "vpc_id", "aws_vpc")
            for group in groups:
                other = links.target(group, group, "vpc_id", "aws_vpc")
                if vpc is not None and other is not None and vpc.name != other.name:
                    yield (
                        line_of(holder, group_argument),
                        f"{group.address()} is in {other.address()}, and {placed.address()} in "
                        f"{vpc.address()}",
                    )
                    return


def _database_group_of_another_vpc(links: Links, database: Resource) -> Iterator[Problem]:
    if database.type.startswith("aws_elasticache_"):
        name, type_ = "subnet_group_name", "aws_elasticache_subnet_group"
        group_argument = "security_group_ids"
    else:
        name, type_ = "db_subnet_group_name", "aws_db_subnet_group"
        group_argument = "vpc_security_group_ids"
    subnet_group = links.target(database, database, name, type_)
    groups = links.targets(database, database, group_argument, "aws_security_group") or []
    if subnet_group is None:
        return
    subnets = links.targets(subnet_group, subnet_group, "subnet_ids", "aws_subnet") or []
    vpcs = [links.target(subnet, subnet, "vpc_id", "aws_vpc") for subnet in subnets]
    for group in groups:
        other = links.target(group, group, "vpc_id", "aws_vpc")
        for vpc in vpcs:
            if vpc is not None and other is not None and vpc.name != other.name:
                yield (
                    line_of(database, group_argument),
                    f"{group.address()} is in {other.address()}, and {subnet_group.address()} in "
                    f"{vpc.address()}",
                )
                return


def _group_given_by_name(links: Links, machine: Resource) -> Iterator[Problem]:
    written = links.text(machine, machine, "security_groups")
    if "subnet_id" in machine.attributes and re.search(
        r"\baws_security_group\.[\w-]+(\[[^\]]*\])?\.name\b", written
    ):
        yield (
            line_of(machine, "security_groups"),
            "in a subnet, groups are given by vpc_security_group_ids, with their id",
        )


def _volume_in_another_zone(links: Links, attachment: Resource) -> Iterator[Problem]:
    volume = links.target(attachment, attachment, "volume_id", "aws_ebs_volume")
    machine = links.target(attachment, attachment, "instance_id", "aws_instance")
    if volume is None or machine is None:
        return
    zones = value(volume, "availability_zone"), value(machine, "availability_zone")
    if None not in zones and zones[0] != zones[1]:
        yield (
            line_of(attachment, "volume_id"),
            f"{volume.address()} is in {zones[0]} and {machine.address()} in {zones[1]}",
        )


# --- CloudFront -----------------------------------------------------------


def _distribution_and_its_origin(links: Links, distribution: Resource) -> Iterator[Problem]:
    web_acl = links.target(distribution, distribution, "web_acl_id", "aws_wafv2_web_acl")
    if web_acl is not None and value(web_acl, "scope") == "REGIONAL":
        yield (
            line_of(distribution, "web_acl_id"),
            f'{web_acl.address()} needs scope = "CLOUDFRONT", in us-east-1',
        )
    for origin in child_blocks(distribution, "origin"):
        name = links.text(distribution, origin, "domain_name")
        if name.endswith(".website_endpoint") and not has(origin, "custom_origin_config"):
            yield (
                line_of(origin, "domain_name"),
                "a website endpoint of S3 needs a custom_origin_config block; only the "
                "bucket_regional_domain_name goes without",
            )


def _global_web_acl_in_a_region(links: Links, web_acl: Resource) -> Iterator[Problem]:
    region = links.region(web_acl)
    if value(web_acl, "scope") == "CLOUDFRONT" and region and region != "us-east-1":
        yield (
            line_of(web_acl, "scope"),
            f"a CLOUDFRONT scope exists only in us-east-1, and this one is in {region}",
        )


#: What an alias names -> the attribute that gives its zone.
_ALIAS_ZONES = {
    "aws_alb": "zone_id",
    "aws_api_gateway_domain_name": "regional_zone_id or cloudfront_zone_id",
    "aws_apigatewayv2_domain_name": "domain_name_configuration[0].hosted_zone_id",
    "aws_cloudfront_distribution": "hosted_zone_id",
    "aws_elb": "zone_id",
    "aws_lb": "zone_id",
    "aws_s3_bucket": "hosted_zone_id",
    "aws_s3_bucket_website_configuration": "hosted_zone_id",
}


def _alias_zone(links: Links, record: Resource) -> Iterator[Problem]:
    for alias in child_blocks(record, "alias"):
        named = re.match(r"(?:data\.)?(aws_\w+)\.[\w-]+", links.text(record, alias, "name"))
        zone = links.text(record, alias, "zone_id")
        if named and named[1] in _ALIAS_ZONES and re.match(r"(data\.)?aws_route53_zone\.", zone):
            yield (
                line_of(alias, "zone_id"),
                f"an alias takes the zone of what it names, {named[0]}.{_ALIAS_ZONES[named[1]]}, "
                "not the zone of the record",
            )


# --- queues, topics and streams -------------------------------------------


def _is_fifo(resource: Resource) -> bool | None:
    argument = "fifo_topic" if resource.type == "aws_sns_topic" else "fifo_queue"
    if argument not in resource.attributes:
        return False
    return {"true": True, "false": False}.get(value(resource, argument) or "")


def _dead_letter_queue_kind(links: Links, queue: Resource) -> Iterator[Problem]:
    for policy in encoded_documents(queue, "redrive_policy"):
        other = links.target(queue, policy, "deadLetterTargetArn", "aws_sqs_queue")
        kinds = (_is_fifo(queue), _is_fifo(other)) if other is not None else (None, None)
        if other is not None and None not in kinds and kinds[0] != kinds[1]:
            wanted = "a FIFO queue too" if kinds[0] else "a standard queue too"
            yield line_of(queue, "redrive_policy"), f"{other.address()} must be {wanted}"


def _subscribed_fifo_queue(links: Links, subscription: Resource) -> Iterator[Problem]:
    topic = links.target(subscription, subscription, "topic_arn", "aws_sns_topic")
    queue = links.target(subscription, subscription, "endpoint", "aws_sqs_queue")
    if topic is None or queue is None:
        return
    if _is_fifo(topic) is False and _is_fifo(queue):
        yield (
            line_of(subscription, "endpoint"),
            f"{queue.address()} is a FIFO queue, and {topic.address()} a standard topic",
        )


def _fifo_topic_subscriber(links: Links, subscription: Resource) -> Iterator[Problem]:
    topic = links.target(subscription, subscription, "topic_arn", "aws_sns_topic")
    protocol = value(subscription, "protocol")
    if topic is not None and _is_fifo(topic) and protocol and protocol != "sqs":
        yield (
            line_of(subscription, "protocol"),
            f"{topic.address()} is a FIFO topic, which only delivers to sqs, not {protocol}",
        )


def _notified_fifo_queue(links: Links, notification: Resource) -> Iterator[Problem]:
    for block_type, argument, type_ in (
        ("queue", "queue_arn", "aws_sqs_queue"),
        ("topic", "topic_arn", "aws_sns_topic"),
    ):
        for block in child_blocks(notification, block_type):
            told = links.target(notification, block, argument, type_)
            if told is not None and _is_fifo(told):
                yield line_of(block, argument), f"S3 does not notify a FIFO {block_type}"


def _table_without_stream(links: Links, mapping: Resource) -> Iterator[Problem]:
    table = links.target(
        mapping, mapping, "event_source_arn", "aws_dynamodb_table", attribute="stream_arn"
    )
    if table is None or has(table, "stream_view_type", "replica"):
        return
    if "stream_enabled" not in table.attributes or value(table, "stream_enabled") == "false":
        yield (
            line_of(mapping, "event_source_arn"),
            f"{table.address()} has no stream: set stream_enabled and stream_view_type",
        )


# --- keys -----------------------------------------------------------------


def _replica_of_regional_key(links: Links, replica: Resource) -> Iterator[Problem]:
    key = links.target(replica, replica, "primary_key_arn", "aws_kms_key")
    if key is not None and (
        "multi_region" not in key.attributes or value(key, "multi_region") == "false"
    ):
        yield line_of(replica, "primary_key_arn"), f"{key.address()} needs multi_region = true"


# --- databases ------------------------------------------------------------


def _cluster_member(links: Links, member: Resource) -> Iterator[Problem]:
    cluster = links.target(member, member, "cluster_identifier", "aws_rds_cluster")
    if cluster is None:
        return
    engines = value(member, "engine"), value(cluster, "engine")
    if None not in engines and engines[0] != engines[1]:
        yield (
            line_of(member, "engine"),
            f"its engine is {engines[0]}, and that of {cluster.address()} is {engines[1]}",
        )
    if value(member, "instance_class") == "db.serverless" and not has(
        cluster, "serverlessv2_scaling_configuration"
    ):
        yield (
            line_of(member, "instance_class"),
            f"db.serverless needs a serverlessv2_scaling_configuration on {cluster.address()}",
        )


def _parameter_family(links: Links, database: Resource) -> Iterator[Problem]:
    group = links.target(database, database, "parameter_group_name", "aws_db_parameter_group")
    engine, version = value(database, "engine"), value(database, "engine_version") or ""
    family = value(group, "family") if group is not None else None
    if group is None or not family or engine not in ("postgres", "mysql", "mariadb"):
        return
    wanted = re.escape(engine) + r"[\d.]+"
    major = re.match(r"9\.\d+|\d+" if engine == "postgres" else r"\d+\.\d+", version)
    if major:
        wanted = re.escape(engine + major[0])
    if not re.fullmatch(wanted, family):
        yield (
            line_of(database, "parameter_group_name"),
            f"{group.address()} is for {family}, and the database runs {engine} {version}".rstrip(),
        )


def _cluster_parameter_family(links: Links, cluster: Resource) -> Iterator[Problem]:
    group = links.target(
        cluster, cluster, "db_cluster_parameter_group_name", "aws_rds_cluster_parameter_group"
    )
    engine, version = value(cluster, "engine"), value(cluster, "engine_version") or ""
    family = value(group, "family") if group is not None else None
    if group is None or not family or not engine:
        return
    major = re.match(r"\d+" if "postgres" in engine else r"\d+\.\d+", version)
    wanted = re.escape(engine + major[0]) if major else re.escape(engine) + r"[\d.]+"
    if not re.fullmatch(wanted, family):
        yield (
            line_of(cluster, "db_cluster_parameter_group_name"),
            f"{group.address()} is for {family}, and the cluster runs {engine} {version}".rstrip(),
        )


def _cache_family(links: Links, cache: Resource) -> Iterator[Problem]:
    group = links.target(cache, cache, "parameter_group_name", "aws_elasticache_parameter_group")
    family = re.fullmatch(
        r"(redis|valkey)(\d+)(\.[\dx]+)?", (value(group, "family") or "") if group else ""
    )
    if group is None or family is None:
        return
    engine, version = value(cache, "engine"), value(cache, "engine_version") or ""
    major = re.match(r"\d+", version)
    is_other_engine = engine is not None and engine.lower() != family[1]
    if is_other_engine or (major and major[0] != family[2]):
        yield (
            line_of(cache, "parameter_group_name"),
            f"{group.address()} is for {family[0]}, and the cache runs {engine or ''} {version}",
        )


def _option_group(links: Links, database: Resource) -> Iterator[Problem]:
    group = links.target(database, database, "option_group_name", "aws_db_option_group")
    if group is None:
        return
    engine, version = value(database, "engine"), value(database, "engine_version")
    wanted, major = value(group, "engine_name"), value(group, "major_engine_version")
    is_other_version = version and major and not f"{version}.".startswith(f"{major}.")
    if (engine and wanted and engine != wanted) or is_other_version:
        yield (
            line_of(database, "option_group_name"),
            f"{group.address()} is for {wanted} {major}, and the database runs {engine} {version}",
        )


#: The family of a proxy -> how the engines it speaks to start.
_PROXY_ENGINES = {
    "MYSQL": ("aurora-mysql", "mariadb", "mysql"),
    "POSTGRESQL": ("aurora-postgresql", "postgres"),
    "SQLSERVER": ("sqlserver",),
}


def _proxy_target(links: Links, target: Resource) -> Iterator[Problem]:
    proxy = links.target(target, target, "db_proxy_name", "aws_db_proxy")
    family = value(proxy, "engine_family") if proxy is not None else None
    for argument, type_ in (
        ("db_instance_identifier", "aws_db_instance"),
        ("db_cluster_identifier", "aws_rds_cluster"),
    ):
        database = links.target(target, target, argument, type_)
        engine = value(database, "engine") if database is not None else None
        if proxy is None or database is None or not engine or family not in _PROXY_ENGINES:
            continue
        if not engine.startswith(_PROXY_ENGINES[family]):
            yield (
                line_of(target, argument),
                f"{proxy.address()} speaks {family}, and {database.address()} runs {engine}",
            )


def _replica_of_unsaved_database(links: Links, replica: Resource) -> Iterator[Problem]:
    source = links.target(replica, replica, "replicate_source_db", "aws_db_instance")
    if source is None or has(source, "snapshot_identifier", "replicate_source_db"):
        return
    if (
        "backup_retention_period" not in source.attributes
        or number(source, "backup_retention_period") == 0
    ):
        yield (
            line_of(replica, "replicate_source_db"),
            f"{source.address()} needs a backup_retention_period above 0 to have a replica",
        )


# --- functions ------------------------------------------------------------


def _concurrency_of_latest(links: Links, concurrency: Resource) -> Iterator[Problem]:
    function = links.target(
        concurrency, concurrency, "qualifier", "aws_lambda_function", attribute="version"
    )
    if function is not None and (
        "publish" not in function.attributes or value(function, "publish") == "false"
    ):
        yield (
            line_of(concurrency, "qualifier"),
            f"{function.address()} publishes no version, and $LATEST takes no provisioned "
            "concurrency: set publish = true",
        )


def _published_edge_function(links: Links, distribution: Resource) -> Iterator[Problem]:
    behaviors = [
        *child_blocks(distribution, "default_cache_behavior", "lambda_function_association"),
        *child_blocks(distribution, "ordered_cache_behavior", "lambda_function_association"),
    ]
    for association in behaviors:
        function = links.target(distribution, association, "lambda_arn", "aws_lambda_function")
        if function is None:
            continue
        publishes = "publish" in function.attributes and value(function, "publish") != "false"
        if links.text(distribution, association, "lambda_arn").endswith(".arn"):
            yield (
                line_of(association, "lambda_arn"),
                f"CloudFront runs a version: use the qualified_arn of {function.address()}, with "
                "publish = true",
            )
        elif not publishes:
            yield (
                line_of(association, "lambda_arn"),
                f"{function.address()} publishes no version, and CloudFront refuses $LATEST: set "
                "publish = true",
            )


def _fifo_queue_read_in_windows(links: Links, mapping: Resource) -> Iterator[Problem]:
    queue = links.target(mapping, mapping, "event_source_arn", "aws_sqs_queue")
    window = number(mapping, "maximum_batching_window_in_seconds")
    if queue is not None and _is_fifo(queue) and window:
        yield (
            line_of(mapping, "maximum_batching_window_in_seconds"),
            f"{queue.address()} is a FIFO queue, which takes no batching window",
        )


# --- interfaces -----------------------------------------------------------


def _deployed_too_early(links: Links, deployment: Resource) -> Iterator[Problem]:
    api = links.target(deployment, deployment, "rest_api_id", "aws_api_gateway_rest_api")
    if api is None or "body" in api.attributes:
        return
    methods = [
        method
        for method in links.managed("aws_api_gateway_method")
        if links.target(method, method, "rest_api_id", "aws_api_gateway_rest_api") is api
    ]
    text = links.graph.resource_text(deployment)
    if methods and not re.search(r"\b(aws_api_gateway_(?!rest_api)\w+|module|local)\.", text):
        yield (
            first_line(deployment),
            f"nothing makes it wait for {methods[0].address()}: name the methods and integrations "
            "in triggers or depends_on",
        )


def _lambda_called_with_another_verb(links: Links, integration: Resource) -> Iterator[Problem]:
    verb = value(integration, "integration_http_method")
    function = links.target(
        integration, integration, "uri", "aws_lambda_function", attribute="invoke_arn"
    )
    # With ANY, the function is called with the verb of the request.
    if function is not None and verb and verb not in ("POST", "ANY"):
        yield (
            line_of(integration, "integration_http_method"),
            f"{function.address()} is only called with POST, not {verb}",
        )


def _route_of_another_protocol(links: Links, route: Resource) -> Iterator[Problem]:
    api = links.target(route, route, "api_id", "aws_apigatewayv2_api")
    protocol, key = (
        value(api, "protocol_type") if api is not None else None,
        value(route, "route_key"),
    )
    if api is None or not key:
        return
    if protocol == "HTTP" and key != "$default" and not re.match(r"[A-Z]+ /", key):
        yield line_of(route, "route_key"), f'{api.address()} takes a route such as "GET /items"'
    if protocol == "WEBSOCKET" and re.match(r"[A-Z]+ /", key):
        yield line_of(route, "route_key"), f"{api.address()} is a WebSocket API, without paths"


def _stage_of_another_api(links: Links, stage: Resource) -> Iterator[Problem]:
    deployment = links.target(stage, stage, "deployment_id", "aws_api_gateway_deployment")
    api = links.target(stage, stage, "rest_api_id", "aws_api_gateway_rest_api")
    other = (
        links.target(deployment, deployment, "rest_api_id", "aws_api_gateway_rest_api")
        if deployment is not None
        else None
    )
    if deployment and api and other and api.name != other.name:
        yield (
            line_of(stage, "deployment_id"),
            f"{deployment.address()} deploys {other.address()}, not {api.address()}",
        )


#: What only a network load balancer stands behind.
_BEHIND_NETWORK_BALANCER = {
    "aws_api_gateway_vpc_link": "target_arns",
    "aws_vpc_endpoint_service": "network_load_balancer_arns",
}


def _behind_network_balancer(links: Links, link: Resource) -> Iterator[Problem]:
    argument = _BEHIND_NETWORK_BALANCER[link.type]
    for balancer in links.targets(link, link, argument, "aws_lb") or []:
        type_ = value(balancer, "load_balancer_type")
        if type_ == "application" or "load_balancer_type" not in balancer.attributes:
            yield (
                line_of(link, argument),
                f'{balancer.address()} needs load_balancer_type = "network"',
            )


# --- scaling --------------------------------------------------------------

_SCALED_RESOURCES = {
    "dynamodb": ("table/", "table/orders"),
    "ecs": ("service/", "service/cluster-name/service-name"),
    "lambda": ("function:", "function:name:alias"),
    "rds": ("cluster:", "cluster:name"),
}


def _scaled_resource(links: Links, target: Resource) -> Iterator[Problem]:
    service = value(target, "service_namespace")
    dimension, identifier = value(target, "scalable_dimension"), value(target, "resource_id")
    if service and dimension and ":" in dimension and dimension.partition(":")[0] != service:
        yield (
            line_of(target, "scalable_dimension"),
            f"{dimension} is not a dimension of {service}",
        )
    start, example = _SCALED_RESOURCES.get(service or "", ("", ""))
    if identifier and not identifier.startswith(start):
        yield line_of(target, "resource_id"), f'{service} takes an identifier such as "{example}"'


AWS_LINKS: dict[str, tuple[LinkCheck, ...]] = {
    "aws_api_gateway_deployment": (_deployed_too_early,),
    "aws_api_gateway_integration": (_lambda_called_with_another_verb,),
    "aws_api_gateway_stage": (_stage_of_another_api,),
    **dict.fromkeys(_BEHIND_NETWORK_BALANCER, (_behind_network_balancer,)),
    "aws_apigatewayv2_route": (_route_of_another_protocol,),
    "aws_appautoscaling_target": (_scaled_resource,),
    "aws_cloudfront_distribution": (
        _distribution_and_its_origin,
        _published_edge_function,
    ),
    "aws_db_instance": (
        _database_group_of_another_vpc,
        _option_group,
        _parameter_family,
        _replica_of_unsaved_database,
    ),
    "aws_db_proxy_target": (_proxy_target,),
    "aws_db_subnet_group": (_subnets_in_one_zone,),
    "aws_ebs_volume": (_zone_of_another_region,),
    "aws_ecs_service": (_group_of_another_vpc,),
    "aws_eks_cluster": (
        _group_of_another_vpc,
        _subnets_in_one_zone,
    ),
    "aws_elasticache_cluster": (
        _cache_family,
        _database_group_of_another_vpc,
    ),
    "aws_elasticache_replication_group": (
        _cache_family,
        _database_group_of_another_vpc,
    ),
    "aws_instance": (
        _group_of_another_vpc,
        _group_given_by_name,
        _zone_of_another_region,
    ),
    "aws_kms_replica_key": (_replica_of_regional_key,),
    "aws_lambda_event_source_mapping": (
        _table_without_stream,
        _fifo_queue_read_in_windows,
    ),
    "aws_lambda_function": (_group_of_another_vpc,),
    "aws_lb": (
        _group_of_another_vpc,
        _subnets_in_one_zone,
    ),
    "aws_lambda_provisioned_concurrency_config": (_concurrency_of_latest,),
    "aws_rds_cluster": (
        _cluster_parameter_family,
        _database_group_of_another_vpc,
    ),
    "aws_rds_cluster_instance": (_cluster_member,),
    "aws_route53_record": (_alias_zone,),
    "aws_s3_bucket_notification": (_notified_fifo_queue,),
    "aws_sns_topic_subscription": (
        _subscribed_fifo_queue,
        _fifo_topic_subscriber,
    ),
    "aws_sqs_queue": (_dead_letter_queue_kind,),
    "aws_subnet": (_zone_of_another_region,),
    "aws_volume_attachment": (_volume_in_another_zone,),
    "aws_vpc_endpoint": (_group_of_another_vpc,),
    "aws_wafv2_web_acl": (_global_web_acl_in_a_region,),
}
