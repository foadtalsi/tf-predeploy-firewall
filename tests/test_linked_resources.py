"""Resources that name each other and do not go together, and those that look alike and do."""

from __future__ import annotations

import pytest

from tfpdf.diff import ChangedFile
from tfpdf.rules import default_rules, run
from tfpdf.schema import KnowledgeBase
from tfpdf.schema import load as load_schema


@pytest.fixture(scope="module")
def kb() -> KnowledgeBase:
    return load_schema()


def reported(source: str, kb: KnowledgeBase) -> list[str]:
    findings = run([ChangedFile(path="main.tf", head_content=source.encode())], kb, default_rules())
    return [
        found.message
        for found in findings.findings
        if found.rule_name == "linked_resources_refused"
    ]


def block(type_: str, name: str, body: str) -> str:
    return f'resource "{type_}" "{name}" {{\n{body}\n}}\n'


def trusting(service: str) -> str:
    return block(
        "aws_iam_role",
        "app",
        'assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{ '
        'Effect = "Allow", Action = "sts:AssumeRole", '
        f'Principal = {{ Service = "{service}" }} }}] }})',
    )


def container(port: int) -> str:
    return (
        'container_definitions = jsonencode([{ name = "web", image = "nginx", memory = 128, '
        f"portMappings = [{{ containerPort = {port} }}] }}])"
    )


def task(body: str) -> str:
    return block("aws_ecs_task_definition", "app", body)


def service(body: str = "") -> str:
    return block(
        "aws_ecs_service", "app", f"task_definition = aws_ecs_task_definition.app.arn\n{body}"
    )


def listener(protocol: str) -> str:
    return block(
        "aws_lb_listener",
        "app",
        f'load_balancer_arn = aws_lb.app.arn\nport = 80\nprotocol = "{protocol}"\n'
        'default_action {\ntype = "forward"\ntarget_group_arn = aws_lb_target_group.app.arn\n}',
    )


def balancer(type_: str, protocol: str) -> str:
    return block("aws_lb", "app", f'load_balancer_type = "{type_}"') + block(
        "aws_lb_target_group", "app", f'port = 80\nprotocol = "{protocol}"'
    )


def subnets(*zones: str) -> str:
    return "".join(
        block("aws_subnet", f"s{at}", f'availability_zone = "{zone}"')
        for at, zone in enumerate(zones)
    ) + block("aws_lb", "app", "subnets = [aws_subnet.s0.id, aws_subnet.s1.id]")


def queues(queue: str, dead_letters: str) -> str:
    return block("aws_sqs_queue", "dead", dead_letters) + block(
        "aws_sqs_queue",
        "app",
        f"{queue}\nredrive_policy = jsonencode({{ deadLetterTargetArn = aws_sqs_queue.dead.arn, "
        "maxReceiveCount = 3 })",
    )


def web_acl(provider: str) -> str:
    return (
        'provider "aws" {\nregion = "eu-west-1"\n}\n'
        'provider "aws" {\nalias = "global"\nregion = "us-east-1"\n}\n'
    ) + block("aws_wafv2_web_acl", "app", f'provider = {provider}\nscope = "CLOUDFRONT"')


def member(cluster: str, body: str) -> str:
    return block("aws_rds_cluster", "app", cluster) + block(
        "aws_rds_cluster_instance", "app", f"cluster_identifier = aws_rds_cluster.app.id\n{body}"
    )


def database(group: str, version: str) -> str:
    return block("aws_db_parameter_group", "app", f'family = "{group}"') + block(
        "aws_db_instance",
        "app",
        f'engine = "postgres"\nengine_version = "{version}"\n'
        "parameter_group_name = aws_db_parameter_group.app.name",
    )


def replica(source: str) -> str:
    return block("aws_db_instance", "main", source) + block(
        "aws_db_instance", "copy", "replicate_source_db = aws_db_instance.main.identifier"
    )


BUCKET = block("aws_s3_bucket", "app", "")
REPLICATION = block(
    "aws_s3_bucket_replication_configuration", "app", "bucket = aws_s3_bucket.app.id"
)
VERSIONS = block("aws_s3_bucket_versioning", "app", "bucket = aws_s3_bucket.app.id")


def bucket_policy(principal: str, resource: str) -> str:
    return (
        BUCKET
        + block("aws_s3_bucket", "logs", "")
        + block(
            "aws_s3_bucket_public_access_block",
            "app",
            "bucket = aws_s3_bucket.app.id\nblock_public_policy = true",
        )
        + block(
            "aws_s3_bucket_policy",
            "app",
            "bucket = aws_s3_bucket.app.id\n"
            'policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "s3:GetObject", '
            f"Principal = {principal}, Resource = {resource} }}] }})",
        )
    )


def deployment(body: str) -> str:
    api = "rest_api_id = aws_api_gateway_rest_api.app.id"
    return (
        block("aws_api_gateway_rest_api", "app", "")
        + block("aws_api_gateway_method", "app", api)
        + block("aws_api_gateway_deployment", "app", f"{api}\n{body}")
    )


def route(protocol: str, key: str) -> str:
    return block("aws_apigatewayv2_api", "app", f'protocol_type = "{protocol}"') + block(
        "aws_apigatewayv2_route",
        "app",
        f'api_id = aws_apigatewayv2_api.app.id\nroute_key = "{key}"',
    )


def machine_groups(vpc: str) -> str:
    return (
        block("aws_vpc", "one", "")
        + block("aws_vpc", "two", "")
        + block("aws_subnet", "app", "vpc_id = aws_vpc.one.id")
        + block("aws_security_group", "app", f"vpc_id = aws_vpc.{vpc}.id")
        + block(
            "aws_instance",
            "app",
            "subnet_id = aws_subnet.app.id\nvpc_security_group_ids = [aws_security_group.app.id]",
        )
    )


def azure_subnets(second: str) -> str:
    network = "virtual_network_name = azurerm_virtual_network.app.name"
    return block("azurerm_subnet", "a", f'{network}\naddress_prefixes = ["10.0.0.0/23"]') + block(
        "azurerm_subnet", "b", f'{network}\naddress_prefixes = ["{second}"]'
    )


def security_rules(direction: str) -> str:
    return block(
        "azurerm_network_security_group",
        "app",
        'security_rule {\npriority = 100\ndirection = "Inbound"\n}\n'
        f'security_rule {{\npriority = 100\ndirection = "{direction}"\n}}',
    )


def bastion(name: str) -> str:
    return block("azurerm_subnet", "app", f'name = "{name}"') + block(
        "azurerm_bastion_host", "app", "ip_configuration {\nsubnet_id = azurerm_subnet.app.id\n}"
    )


def azure_app(plan: str) -> str:
    return (
        block("azurerm_service_plan", "app", plan)
        + block("azurerm_linux_web_app", "app", "service_plan_id = azurerm_service_plan.app.id")
        + block(
            "azurerm_linux_web_app_slot", "app", "app_service_id = azurerm_linux_web_app.app.id"
        )
    )


def google_machine(zone: str) -> str:
    return (
        block("google_compute_subnetwork", "app", 'region = "europe-west1"')
        + block("google_compute_disk", "app", 'zone = "europe-west1-b"')
        + block(
            "google_compute_instance",
            "app",
            f'zone = "{zone}"\n'
            "network_interface {\nsubnetwork = google_compute_subnetwork.app.id\n}\n"
            "attached_disk {\nsource = google_compute_disk.app.id\n}",
        )
    )


def google_cluster(range_name: str) -> str:
    return block(
        "google_compute_subnetwork", "app", 'secondary_ip_range {\nrange_name = "pods"\n}'
    ) + block(
        "google_container_cluster",
        "app",
        "subnetwork = google_compute_subnetwork.app.id\n"
        f'ip_allocation_policy {{\ncluster_secondary_range_name = "{range_name}"\n}}',
    )


FUNCTION = block("aws_lambda_function", "app", "role = aws_iam_role.app.arn")
BALANCED = 'load_balancer {\ncontainer_name = "web"\ncontainer_port = 80\n}'
FIFO = "fifo_queue = true"


def integration(verb: str) -> str:
    return block("aws_lambda_function", "app", "") + block(
        "aws_api_gateway_integration",
        "app",
        f'integration_http_method = "{verb}"\nuri = aws_lambda_function.app.invoke_arn',
    )


def scaled(dimension: str, identifier: str) -> str:
    return block(
        "aws_appautoscaling_target",
        "app",
        f'service_namespace = "ecs"\nscalable_dimension = "{dimension}"\n'
        f'resource_id = "{identifier}"',
    )


def subscription(topic: str) -> str:
    return (
        block("aws_sns_topic", "app", topic)
        + block("aws_sqs_queue", "app", FIFO)
        + block(
            "aws_sns_topic_subscription",
            "app",
            "topic_arn = aws_sns_topic.app.arn\nendpoint = aws_sqs_queue.app.arn",
        )
    )


def stream(table: str) -> str:
    return block("aws_dynamodb_table", "app", table) + block(
        "aws_lambda_event_source_mapping",
        "app",
        "event_source_arn = aws_dynamodb_table.app.stream_arn",
    )


def rules_of_a_listener(second: int) -> str:
    return block(
        "aws_lb_listener_rule", "a", "listener_arn = aws_lb_listener.app.arn\npriority = 10"
    ) + block(
        "aws_lb_listener_rule", "b", f"listener_arn = aws_lb_listener.app.arn\npriority = {second}"
    )


def attached(zone: str) -> str:
    return (
        block("aws_ebs_volume", "app", 'availability_zone = "eu-west-1a"')
        + block("aws_instance", "app", f'availability_zone = "{zone}"')
        + block(
            "aws_volume_attachment",
            "app",
            "volume_id = aws_ebs_volume.app.id\ninstance_id = aws_instance.app.id",
        )
    )


CERTIFICATE = block("aws_acm_certificate", "app", 'validation_method = "DNS"')
VALIDATION = block(
    "aws_acm_certificate_validation", "app", "certificate_arn = aws_acm_certificate.app.arn"
)


def secured(certificate: str) -> str:
    return CERTIFICATE + block("aws_lb_listener", "app", f"certificate_arn = {certificate}")


def distribution(region: str) -> str:
    return (
        f'provider "aws" {{\nregion = "{region}"\n}}\n'
        + CERTIFICATE
        + VALIDATION
        + block(
            "aws_cloudfront_distribution",
            "app",
            "viewer_certificate {\n"
            "acm_certificate_arn = aws_acm_certificate_validation.app.certificate_arn\n}",
        )
    )


def website(body: str) -> str:
    return block(
        "aws_cloudfront_distribution",
        "app",
        "origin {\ndomain_name = aws_s3_bucket_website_configuration.app.website_endpoint\n"
        f"{body}\n}}",
    )


def registered(target_type: str) -> str:
    return (
        block("aws_instance", "app", "")
        + block("aws_lb_target_group", "app", f'target_type = "{target_type}"')
        + block(
            "aws_lb_target_group_attachment",
            "app",
            "target_group_arn = aws_lb_target_group.app.arn\ntarget_id = aws_instance.app.id",
        )
        + block("aws_autoscaling_group", "app", "target_group_arns = [aws_lb_target_group.app.arn]")
    )


def protected(type_: str, scope: str) -> str:
    return (
        block("aws_lb", "app", f'load_balancer_type = "{type_}"')
        + block("aws_wafv2_web_acl", "app", f'scope = "{scope}"')
        + block(
            "aws_wafv2_web_acl_association",
            "app",
            "resource_arn = aws_lb.app.arn\nweb_acl_arn = aws_wafv2_web_acl.app.arn",
        )
    )


def ready_functions(function: str) -> str:
    return block("aws_lambda_function", "app", function) + block(
        "aws_lambda_provisioned_concurrency_config",
        "app",
        "qualifier = aws_lambda_function.app.version",
    )


def lifecycles(second: str) -> str:
    configuration = "aws_s3_bucket_lifecycle_configuration"
    return block(configuration, "a", "bucket = aws_s3_bucket.app.id") + block(
        configuration, "b", f"bucket = aws_s3_bucket.{second}.id"
    )


def reserved(prefix: int) -> str:
    return block(
        "azurerm_subnet",
        "app",
        f'name = "AzureBastionSubnet"\naddress_prefixes = ["10.0.0.0/{prefix}"]',
    )


def azure_database(subnet: str) -> str:
    return block("azurerm_subnet", "app", subnet) + block(
        "azurerm_postgresql_flexible_server",
        "app",
        "delegated_subnet_id = azurerm_subnet.app.id",
    )


def public_container(is_allowed: str) -> str:
    return block(
        "azurerm_storage_account", "app", f"allow_nested_items_to_be_public = {is_allowed}"
    ) + block(
        "azurerm_storage_container",
        "app",
        'storage_account_id = azurerm_storage_account.app.id\ncontainer_access_type = "blob"',
    )


def function_in_a_network(size: str) -> str:
    return block("azurerm_service_plan", "app", f'sku_name = "{size}"') + block(
        "azurerm_linux_function_app",
        "app",
        "service_plan_id = azurerm_service_plan.app.id\n"
        "virtual_network_subnet_id = azurerm_subnet.app.id",
    )


def network_card(location: str) -> str:
    return (
        block("azurerm_network_interface", "app", 'location = "West Europe"')
        + block("azurerm_network_security_group", "app", f'location = "{location}"')
        + block(
            "azurerm_network_interface_security_group_association",
            "app",
            "network_interface_id = azurerm_network_interface.app.id\n"
            "network_security_group_id = azurerm_network_security_group.app.id",
        )
    )


def google_router(region: str) -> str:
    return block("google_compute_router", "app", 'region = "europe-west1"') + block(
        "google_compute_router_nat",
        "app",
        f'router = google_compute_router.app.name\nregion = "{region}"',
    )


def google_database(body: str) -> str:
    return block("google_compute_network", "app", "") + block(
        "google_sql_database_instance",
        "app",
        "settings {\nip_configuration {\n"
        f"private_network = google_compute_network.app.id\n}}\n}}\n{body}",
    )


#: What is refused, a part of the explanation, and the same resources set up right.
@pytest.mark.parametrize(
    ("refused", "expected", "accepted"),
    [
        (
            trusting("ec2.amazonaws.com") + FUNCTION,
            "must name lambda.amazonaws.com",
            trusting("lambda.amazonaws.com") + FUNCTION,
        ),
        (
            task('network_mode = "awsvpc"\n' + container(80)) + service(),
            "needs a network_configuration block",
            task('network_mode = "awsvpc"\n' + container(80)) + service("network_configuration {}"),
        ),
        (
            task(container(80)) + service('launch_type = "FARGATE"\nnetwork_configuration {}'),
            'needs network_mode = "awsvpc"',
            task(container(80)) + service('launch_type = "EC2"'),
        ),
        (
            task(container(8080)) + service(BALANCED),
            "does not list port 80",
            task(container(80)) + service(BALANCED),
        ),
        (
            balancer("network", "TCP") + listener("HTTP"),
            "of the type network",
            balancer("network", "TCP") + listener("TCP"),
        ),
        (
            balancer("application", "TCP") + listener("HTTP"),
            "speaks TCP",
            balancer("application", "HTTPS") + listener("HTTP"),
        ),
        (
            subnets("eu-west-1a", "eu-west-1a"),
            "two availability zones",
            subnets("eu-west-1a", "eu-west-1b"),
        ),
        (
            queues(FIFO, ""),
            "must be a FIFO queue too",
            queues(FIFO, FIFO),
        ),
        (subscription(""), "a standard topic", subscription("fifo_topic = true")),
        (
            stream('hash_key = "id"'),
            "has no stream",
            stream('stream_enabled = true\nstream_view_type = "NEW_IMAGE"'),
        ),
        (web_acl("aws"), "only in us-east-1", web_acl("aws.global")),
        (
            member('engine = "aurora-mysql"', 'engine = "aurora-postgresql"'),
            "its engine is aurora-postgresql",
            member('engine = "aurora-mysql"', "engine = aws_rds_cluster.app.engine"),
        ),
        (
            member("", 'instance_class = "db.serverless"'),
            "serverlessv2_scaling_configuration",
            member("serverlessv2_scaling_configuration {}", 'instance_class = "db.serverless"'),
        ),
        (database("postgres15", "16.3"), "is for postgres15", database("postgres16", "16.3")),
        (database("mysql8.0", ""), "is for mysql8.0", database("postgres16", "")),
        (
            replica(""),
            "backup_retention_period above 0",
            replica("backup_retention_period = 7"),
        ),
        (BUCKET + REPLICATION, "keeps no versions", BUCKET + VERSIONS + REPLICATION),
        (
            bucket_policy('"*"', '"arn:aws:s3:::app/*"'),
            "open to everyone",
            bucket_policy('{ AWS = "123456789012" }', '"arn:aws:s3:::app/*"'),
        ),
        (
            bucket_policy('{ AWS = "123456789012" }', '"${aws_s3_bucket.logs.arn}/*"'),
            "names aws_s3_bucket.logs",
            bucket_policy('{ AWS = "123456789012" }', '"${aws_s3_bucket.app.arn}/*"'),
        ),
        (
            deployment(""),
            "nothing makes it wait",
            deployment("depends_on = [aws_api_gateway_method.app]"),
        ),
        (integration("GET"), "only called with POST", integration("POST")),
        (route("HTTP", "$connect"), 'such as "GET /items"', route("HTTP", "GET /items")),
        (route("WEBSOCKET", "GET /items"), "without paths", route("WEBSOCKET", "$connect")),
        (
            scaled("dynamodb:table:ReadCapacityUnits", "service/a/b"),
            "not a dimension of ecs",
            scaled("ecs:service:DesiredCount", "service/a/b"),
        ),
        (
            scaled("ecs:service:DesiredCount", "a/b"),
            "service/cluster-name/service-name",
            scaled("ecs:service:DesiredCount", "service/a/b"),
        ),
        (machine_groups("two"), "is in aws_vpc.two", machine_groups("one")),
        (attached("eu-west-1b"), "aws_instance.app in eu-west-1b", attached("eu-west-1a")),
        (rules_of_a_listener(10), "a priority is given to one rule", rules_of_a_listener(20)),
        (azure_subnets("10.0.1.0/24"), "overlaps 10.0.0.0/23", azure_subnets("10.0.2.0/24")),
        (security_rules("Inbound"), "have the priority 100", security_rules("Outbound")),
        (bastion("bastion"), 'to be named "AzureBastionSubnet"', bastion("AzureBastionSubnet")),
        (
            azure_app('os_type = "Windows"\nsku_name = "S1"'),
            'has os_type = "Windows"',
            azure_app('os_type = "Linux"\nsku_name = "S1"'),
        ),
        (
            azure_app('os_type = "Linux"\nsku_name = "B1"'),
            "start with the Standard sizes",
            azure_app('os_type = "Linux"\nsku_name = "P1v3"'),
        ),
        (google_machine("europe-west2-b"), "is in europe-west1", google_machine("europe-west1-b")),
        (google_cluster("gke-pods"), 'named "gke-pods"', google_cluster("pods")),
        (
            secured("aws_acm_certificate.app.arn"),
            "refused until it is validated",
            VALIDATION + secured("aws_acm_certificate_validation.app.certificate_arn"),
        ),
        (distribution("eu-west-1"), "reads certificates in us-east-1", distribution("us-east-1")),
        (website(""), "needs a custom_origin_config", website("custom_origin_config {}")),
        (registered("ip"), 'and machines need "instance"', registered("instance")),
        (registered("ip"), 'aws_instance.app needs "instance"', registered("instance")),
        (
            protected("network", "REGIONAL"),
            "protects an application load balancer",
            protected("application", "REGIONAL"),
        ),
        (
            protected("application", "CLOUDFRONT"),
            "is for CloudFront",
            protected("application", "REGIONAL"),
        ),
        (ready_functions(""), "set publish = true", ready_functions("publish = true")),
        (lifecycles("app"), "each undoes the other", lifecycles("logs")),
        (reserved(27), "needs a /26 or larger", reserved(26)),
        (azure_database(""), "needs a delegation", azure_database("delegation {}")),
        (public_container("false"), "allow_nested_items", public_container("true")),
        (function_in_a_network("Y1"), "joins no network", function_in_a_network("EP1")),
        (network_card("northeurope"), "in northeurope", network_card("westeurope")),
        (google_router("us-central1"), "is in europe-west1", google_router("europe-west1")),
        (
            google_database(""),
            "must be connected",
            google_database("depends_on = [google_service_networking_connection.app]"),
        ),
        (
            google_database(""),
            "must be connected",
            google_database("master_instance_name = google_sql_database_instance.main.name"),
        ),
    ],
)
def test_refused_and_accepted(
    refused: str, expected: str, accepted: str, kb: KnowledgeBase
) -> None:
    messages = reported(refused, kb)
    assert any(expected in message for message in messages), messages
    assert reported(accepted, kb) == []


def test_a_link_that_may_be_another_resource_is_not_followed(kb: KnowledgeBase) -> None:
    role = "role = var.role != null ? var.role : aws_iam_role.app.arn"
    source = 'variable "role" {}\n' + trusting("ec2.amazonaws.com")
    assert reported(source + block("aws_lambda_function", "app", role), kb) == []


def test_a_policy_document_is_read(kb: KnowledgeBase) -> None:
    source = (
        'data "aws_iam_policy_document" "trust" {\nstatement {\nprincipals {\ntype = "Service"\n'
        'identifiers = ["events.amazonaws.com"]\n}\n}\n}\n'
        + block(
            "aws_iam_role",
            "app",
            "assume_role_policy = data.aws_iam_policy_document.trust.json",
        )
        + FUNCTION
    )
    assert "only events.amazonaws.com may use" in reported(source, kb)[0]


def test_two_subnets_that_never_exist_together(kb: KnowledgeBase) -> None:
    source = azure_subnets("10.0.1.0/24").replace(
        "virtual_network_name", "count = 1\nvirtual_network_name"
    )
    assert reported(source, kb) == []
