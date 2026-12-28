"""Resources whose network, permission or first step is somewhere else, and is wrong or missing.

Each case is a refused configuration, a part of the message, and the change that repairs it.
"""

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
        if found.rule_name in ("linked_resources_refused", "refused_at_apply")
    ]


def block(type_: str, name: str, *lines: str) -> str:
    return "\n".join((f'resource "{type_}" "{name}" {{', *lines, "}", ""))


def vpc(name: str, cidr_block: str) -> str:
    return block("aws_vpc", name, f'cidr_block = "{cidr_block}"')


def subnet(name: str, network: str, zone: str) -> str:
    return block(
        "aws_subnet", name, f"vpc_id = aws_vpc.{network}.id", f'availability_zone = "{zone}"'
    )


TWO_NETWORKS = vpc("a", "10.0.0.0/16") + vpc("b", "10.1.0.0/16")
SUBNETS = subnet("a", "a", "eu-west-1a") + subnet("b", "a", "eu-west-1a")
BOTH = "[aws_subnet.a.id, aws_subnet.b.id]"
GATEWAY = block("aws_internet_gateway", "a", "vpc_id = aws_vpc.a.id")
BUCKET = block("aws_s3_bucket", "a", 'bucket = "logs-of-a"')
FUNCTION = block("aws_lambda_function", "a", 'function_name = "a"')
PERMISSION = block(
    "aws_lambda_permission",
    "a",
    "function_name = aws_lambda_function.a.function_name",
    'principal = "s3.amazonaws.com"',
    "source_arn = aws_s3_bucket.a.arn",
)
BUCKET_POLICY = block(
    "aws_s3_bucket_policy", "a", "bucket = aws_s3_bucket.a.id", "policy = var.policy"
)
VAULT = block(
    "azurerm_key_vault",
    "a",
    "rbac_authorization_enabled = false",
    "purge_protection_enabled = true",
)
ACCESS = block("azurerm_key_vault_access_policy", "a", "key_vault_id = azurerm_key_vault.a.id")
SECRET = block("azurerm_key_vault_secret", "a", "key_vault_id = azurerm_key_vault.a.id")


def with_a_last_line(source: str, line: str) -> str:
    """The configuration with one more line in its last block."""
    return source.rstrip().removesuffix("}") + line + "\n}\n"


NETWORKS = [
    (
        TWO_NETWORKS
        + block("aws_route_table", "a", "vpc_id = aws_vpc.a.id")
        + block(
            "aws_route",
            "a",
            "route_table_id = aws_route_table.a.id",
            'destination_cidr_block = "10.0.0.0/16"',
            "vpc_peering_connection_id = var.peering",
        ),
        "is in aws_vpc.a itself",
        ('destination_cidr_block = "10.0.0.0/16"', 'destination_cidr_block = "10.1.0.0/16"'),
    ),
    (
        TWO_NETWORKS
        + GATEWAY
        + block(
            "aws_route_table",
            "b",
            "vpc_id = aws_vpc.b.id",
            "route {",
            'cidr_block = "0.0.0.0/0"',
            "gateway_id = aws_internet_gateway.a.id",
            "}",
        ),
        "is in aws_vpc.a, and the route in aws_vpc.b",
        ("vpc_id = aws_vpc.b.id", "vpc_id = aws_vpc.a.id"),
    ),
    (
        TWO_NETWORKS
        + SUBNETS
        + block("aws_route_table", "b", "vpc_id = aws_vpc.b.id")
        + block(
            "aws_route_table_association",
            "a",
            "subnet_id = aws_subnet.a.id",
            "route_table_id = aws_route_table.b.id",
        ),
        "aws_route_table.b is in aws_vpc.b",
        ("vpc_id = aws_vpc.b.id", "vpc_id = aws_vpc.a.id"),
    ),
    (
        TWO_NETWORKS
        + SUBNETS
        + block(
            "aws_efs_mount_target", "a", "file_system_id = var.f", "subnet_id = aws_subnet.a.id"
        )
        + block(
            "aws_efs_mount_target", "b", "file_system_id = var.f", "subnet_id = aws_subnet.b.id"
        ),
        "one mount target in a zone",
        ('aws_vpc.a.id\navailability_zone = "eu-west-1a"\n}\nresource "aws_efs', None),
    ),
    (
        TWO_NETWORKS
        + SUBNETS
        + block("aws_ec2_transit_gateway_vpc_attachment", "a", f"subnet_ids = {BOTH}"),
        "two are in eu-west-1a",
        ('aws_vpc.a.id\navailability_zone = "eu-west-1a"\n}\nresource "aws_ec2', None),
    ),
    (
        TWO_NETWORKS
        + SUBNETS
        + block("aws_eks_cluster", "a", "vpc_config {", f"subnet_ids = {BOTH}", "}"),
        "wants two availability zones",
        ('aws_vpc.a.id\navailability_zone = "eu-west-1a"\n}\nresource "aws_eks', None),
    ),
    (
        TWO_NETWORKS
        + SUBNETS
        + block(
            "aws_instance",
            "a",
            "subnet_id = aws_subnet.a.id",
            'availability_zone = "eu-west-1b"',
        ),
        "aws_subnet.a is in eu-west-1a",
        ("eu-west-1b", "eu-west-1a"),
    ),
    (
        TWO_NETWORKS
        + SUBNETS
        + block(
            "aws_nat_gateway", "a", "allocation_id = var.address", "subnet_id = aws_subnet.a.id"
        ),
        "aws_vpc.a has no aws_internet_gateway",
        ("resource", GATEWAY + "resource"),
    ),
    (
        TWO_NETWORKS + SUBNETS + block("aws_lb", "a", "subnets = [aws_subnet.a.id]"),
        "aws_vpc.a has no aws_internet_gateway",
        ("subnets =", "internal = true\nsubnets ="),
    ),
    (
        vpc("a", "10.0.0.0/16") + GATEWAY + GATEWAY.replace('"a"', '"b"'),
        "a VPC has one internet gateway",
        (GATEWAY, ""),
    ),
    (
        TWO_NETWORKS
        + SUBNETS
        + block("aws_security_group", "b", "vpc_id = aws_vpc.b.id")
        + block("aws_elasticache_subnet_group", "a", "subnet_ids = [aws_subnet.a.id]")
        + block(
            "aws_elasticache_cluster",
            "a",
            "subnet_group_name = aws_elasticache_subnet_group.a.name",
            "security_group_ids = [aws_security_group.b.id]",
        ),
        "aws_security_group.b is in aws_vpc.b",
        ("vpc_id = aws_vpc.b.id", "vpc_id = aws_vpc.a.id"),
    ),
    (
        block("aws_vpc_endpoint", "a", 'service_name = "com.amazonaws.${var.region}.sqs"'),
        "sqs has no Gateway endpoint",
        (".sqs", ".s3"),
    ),
    (
        block("aws_vpc_peering_connection", "a", 'peer_region = "eu-west-1"', "auto_accept = true"),
        "is accepted there",
        ("auto_accept = true", ""),
    ),
    (
        block("azurerm_virtual_network", "a", 'address_space = ["10.0.0.0/16"]')
        + block("azurerm_virtual_network", "b", 'address_space = ["10.0.4.0/24"]')
        + block(
            "azurerm_virtual_network_peering",
            "a",
            "virtual_network_name = azurerm_virtual_network.a.name",
            "remote_virtual_network_id = azurerm_virtual_network.b.id",
        ),
        "overlaps 10.0.4.0/24",
        ("10.0.4.0/24", "10.1.4.0/24"),
    ),
    (
        block("azurerm_virtual_network", "a", 'location = "northeurope"')
        + block("azurerm_subnet", "a", "virtual_network_name = azurerm_virtual_network.a.name")
        + block(
            "azurerm_network_interface",
            "a",
            'location = "westeurope"',
            "ip_configuration {",
            "subnet_id = azurerm_subnet.a.id",
            "}",
        ),
        "is in northeurope",
        ("northeurope", "West Europe"),
    ),
    (
        block("azurerm_subnet", "a", "delegation {", 'name = "d"', "}")
        + block("azurerm_private_endpoint", "a", "subnet_id = azurerm_subnet.a.id"),
        "takes no private endpoint",
        ('delegation {\nname = "d"\n}', ""),
    ),
]

NEEDS = [
    (
        BUCKET + block("aws_cloudtrail", "a", "s3_bucket_name = aws_s3_bucket.a.id"),
        "lets cloudtrail.amazonaws.com write",
        ("resource", BUCKET_POLICY + "resource"),
    ),
    (
        BUCKET
        + block(
            "aws_lb", "a", "access_logs {", "bucket = aws_s3_bucket.a.id", "enabled = true", "}"
        ),
        "lets the balancer write",
        ("enabled = true", "enabled = false"),
    ),
    (
        BUCKET
        + block(
            "aws_cloudfront_distribution",
            "a",
            "logging_config {",
            "bucket = aws_s3_bucket.a.bucket_domain_name",
            "}",
        ),
        "writes its logs with an ACL",
        (
            "resource",
            block("aws_s3_bucket_ownership_controls", "a", "bucket = aws_s3_bucket.a.id")
            + "resource",
        ),
    ),
    (
        FUNCTION
        + block(
            "aws_secretsmanager_secret_rotation",
            "a",
            "rotation_lambda_arn = aws_lambda_function.a.arn",
        ),
        "lets secretsmanager.amazonaws.com call",
        ("resource", PERMISSION.replace("s3.", "secretsmanager.") + "resource"),
    ),
    (
        BUCKET
        + FUNCTION
        + PERMISSION
        + block(
            "aws_s3_bucket_notification",
            "a",
            "bucket = aws_s3_bucket.a.id",
            "lambda_function {",
            "lambda_function_arn = aws_lambda_function.a.arn",
            'events = ["s3:ObjectCreated:*"]',
            "}",
        ),
        "name aws_lambda_permission.a in depends_on",
        (
            "bucket = aws_s3_bucket.a.id",
            "depends_on = [aws_lambda_permission.a]\nbucket = aws_s3_bucket.a.id",
        ),
    ),
    (
        block("aws_lb_target_group", "a", 'target_type = "ip"')
        + block(
            "aws_ecs_service",
            "a",
            "load_balancer {",
            "target_group_arn = aws_lb_target_group.a.arn",
            "}",
        ),
        "no listener sends to aws_lb_target_group.a",
        ("resource", 'output "group" {\nvalue = aws_lb_target_group.a.arn\n}\nresource'),
    ),
    (
        block("aws_config_configuration_recorder", "a", "role_arn = var.role")
        + block("aws_config_config_rule", "a", 'name = "a"'),
        "wants its recorder first",
        ('name = "a"', "depends_on = [aws_config_configuration_recorder.a]"),
    ),
    (
        block("aws_config_configuration_recorder_status", "a", "is_enabled = true"),
        "aws_config_delivery_channel: add one",
        ("is_enabled = true", "is_enabled = false"),
    ),
    (
        block("aws_api_gateway_integration", "a", 'type = "MOCK"')
        + block("aws_api_gateway_integration_response", "a", 'status_code = "200"'),
        "wants the integration first",
        ('status_code = "200"', "http_method = aws_api_gateway_integration.a.http_method"),
    ),
    (
        block("aws_cognito_user_pool", "a", 'name = "a"')
        + block(
            "aws_cognito_user_pool_client",
            "a",
            "user_pool_id = aws_cognito_user_pool.a.id",
            'supported_identity_providers = ["COGNITO", "Google"]',
        ),
        'no aws_cognito_identity_provider named "Google"',
        (', "Google"', ""),
    ),
    (VAULT + SECRET, "has no access policy", ("enabled = false", "enabled = true")),
    (
        VAULT + ACCESS + SECRET,
        "name azurerm_key_vault_access_policy.a in depends_on",
        (
            SECRET,
            with_a_last_line(SECRET, "depends_on = [azurerm_key_vault_access_policy.a]"),
        ),
    ),
    (
        VAULT.replace("protection_enabled = true", "protection_enabled = false")
        + block("azurerm_key_vault_key", "a", "key_vault_id = var.vault").replace(
            "var.vault", "azurerm_key_vault.a.id\ndepends_on = [azurerm_key_vault_access_policy.a]"
        )
        + ACCESS
        + block(
            "azurerm_disk_encryption_set", "a", "key_vault_key_id = azurerm_key_vault_key.a.id"
        ),
        "needs purge_protection_enabled = true",
        ("protection_enabled = false", "protection_enabled = true"),
    ),
]

SETTINGS = [
    (
        block("aws_lb", "a", "internal = true")
        + block(
            "aws_route53_record",
            "a",
            "alias {",
            "name = aws_lb.a.dns_name",
            "zone_id = data.aws_route53_zone.a.zone_id",
            "}",
        ),
        "takes the zone of what it names, aws_lb.a.zone_id",
        ("data.aws_route53_zone.a.zone_id", "aws_lb.a.zone_id"),
    ),
    (
        block("aws_route53_record", "a", "zone_id = var.z", 'name = "www"', 'type = "A"')
        + block("aws_route53_record", "b", "zone_id = var.z", 'name = "www"', 'type = "A"'),
        "one record of a name and type",
        ('type = "A"', 'type = "A"\nset_identifier = "blue"'),
    ),
    (
        block("aws_kinesis_stream", "a", 'name = "a"')
        + block(
            "aws_cloudwatch_log_subscription_filter",
            "a",
            "destination_arn = aws_kinesis_stream.a.arn",
        ),
        "needs a role_arn",
        ("destination_arn", "role_arn = var.role\ndestination_arn"),
    ),
    (
        block("aws_rds_cluster_parameter_group", "a", 'family = "aurora-postgresql14"')
        + block(
            "aws_rds_cluster",
            "a",
            'engine = "aurora-postgresql"',
            'engine_version = "16.4"',
            "db_cluster_parameter_group_name = aws_rds_cluster_parameter_group.a.name",
        ),
        "is for aurora-postgresql14",
        ("postgresql14", "postgresql16"),
    ),
    (
        block("aws_elasticache_parameter_group", "a", 'family = "redis7"')
        + block(
            "aws_elasticache_replication_group",
            "a",
            'engine = "valkey"',
            "parameter_group_name = aws_elasticache_parameter_group.a.name",
        ),
        "is for redis7",
        ('family = "redis7"', 'family = "valkey8"'),
    ),
    (
        block(
            "aws_launch_template",
            "a",
            "vpc_security_group_ids = [aws_security_group.a.id]",
            "network_interfaces {",
            "}",
        ),
        "no machine starts with both",
        ("vpc_security_group_ids = [aws_security_group.a.id]", "vpc_security_group_ids = []"),
    ),
    (
        block("aws_launch_template", "a", 'instance_type = "t3.large"')
        + block(
            "aws_eks_node_group",
            "a",
            'instance_types = ["t3.large"]',
            "launch_template {",
            "id = aws_launch_template.a.id",
            "}",
        ),
        "gives the instance_type already",
        ('instance_types = ["t3.large"]', ""),
    ),
    (
        block("aws_eks_node_group", "a", "disk_size = 50", "launch_template {", "}"),
        "the template sets the disk size",
        ("disk_size = 50", ""),
    ),
    (
        block("aws_kms_key", "a", 'description = "a"')
        + block("aws_kms_replica_key", "a", "primary_key_arn = aws_kms_key.a.arn"),
        "needs multi_region = true",
        ('description = "a"', "multi_region = true"),
    ),
    (
        block("aws_sns_topic", "a", 'name = "a.fifo"', "fifo_topic = true")
        + block(
            "aws_sns_topic_subscription",
            "a",
            "topic_arn = aws_sns_topic.a.arn",
            'protocol = "lambda"',
        ),
        "only delivers to sqs, not lambda",
        ('"lambda"', '"sqs"'),
    ),
    (
        FUNCTION
        + block(
            "aws_cloudfront_distribution",
            "a",
            "default_cache_behavior {",
            "lambda_function_association {",
            "lambda_arn = aws_lambda_function.a.arn",
            "}",
            "}",
        ),
        "use the qualified_arn of aws_lambda_function.a",
        ("aws_lambda_function.a.arn", "aws_lambda_alias.a.arn"),
    ),
    (
        block("aws_sqs_queue", "a", 'name = "a.fifo"', "fifo_queue = true")
        + block(
            "aws_lambda_event_source_mapping",
            "a",
            "event_source_arn = aws_sqs_queue.a.arn",
            "maximum_batching_window_in_seconds = 5",
        ),
        "takes no batching window",
        ("in_seconds = 5", "in_seconds = 0"),
    ),
    (
        block(
            "aws_ecs_task_definition",
            "a",
            'container_definitions = jsonencode([{ name = "web", portMappings = [{ '
            'name = "web", containerPort = 80 }] }])',
        )
        + block(
            "aws_ecs_service",
            "a",
            "task_definition = aws_ecs_task_definition.a.arn",
            "service_connect_configuration {",
            "service {",
            'port_name = "http"',
            "}",
            "}",
        ),
        'has the name "http"',
        ('port_name = "http"', 'port_name = "web"'),
    ),
    (
        block("aws_ecs_service", "a", 'launch_type = "FARGATE"', 'scheduling_strategy = "DAEMON"'),
        "runs no DAEMON",
        ('"FARGATE"', '"EC2"'),
    ),
    (
        block("aws_api_gateway_method", "a", 'authorization = "CUSTOM"'),
        "needs an authorizer_id",
        ('"CUSTOM"', '"AWS_IAM"'),
    ),
    (
        block(
            "aws_autoscaling_policy",
            "a",
            "target_tracking_configuration {",
            "predefined_metric_specification {",
            'predefined_metric_type = "ALBRequestCountPerTarget"',
            "}",
            "}",
        ),
        "needs a resource_label",
        ("ALBRequestCountPerTarget", "ASGAverageCPUUtilization"),
    ),
    (
        block("aws_lambda_function", "a", "file_system_config {", "}"),
        "add a vpc_config",
        ("file_system_config {", "vpc_config {\n}\nfile_system_config {"),
    ),
    (
        BUCKET
        + block("aws_s3_bucket", "b", 'bucket = "copy-of-a"')
        + block("aws_s3_bucket_versioning", "a", "bucket = aws_s3_bucket.a.id")
        + block(
            "aws_s3_bucket_replication_configuration",
            "a",
            "bucket = aws_s3_bucket.a.id",
            "rule {",
            "destination {",
            "bucket = aws_s3_bucket.b.arn",
            "}",
            "}",
        ),
        "aws_s3_bucket.b keeps no versions",
        ("aws_s3_bucket.b.arn", "var.copy"),
    ),
]

AZURE_AND_GOOGLE = [
    (
        block("azurerm_service_plan", "a", 'location = "northeurope"')
        + block(
            "azurerm_linux_web_app",
            "a",
            'location = "westeurope"',
            "service_plan_id = azurerm_service_plan.a.id",
        ),
        "is in northeurope, and the app in westeurope",
        ("northeurope", "westeurope"),
    ),
    (
        block("azurerm_servicebus_namespace", "a", 'sku = "Basic"')
        + block(
            "azurerm_servicebus_topic", "a", "namespace_id = azurerm_servicebus_namespace.a.id"
        ),
        "is Basic, which has no topics",
        ("Basic", "Standard"),
    ),
    (
        block("azurerm_cosmosdb_account", "a", "capabilities {", 'name = "EnableServerless"', "}")
        + block(
            "azurerm_cosmosdb_sql_database",
            "a",
            "account_name = azurerm_cosmosdb_account.a.name",
            "throughput = 400",
        ),
        "is serverless",
        ("throughput = 400", ""),
    ),
    (
        block("azurerm_container_registry", "a", 'sku = "Basic"')
        + block(
            "azurerm_key_vault_secret", "a", "value = azurerm_container_registry.a.admin_password"
        ),
        "admin_enabled = true",
        ('sku = "Basic"', "admin_enabled = true"),
    ),
    (
        block(
            "azurerm_application_gateway",
            "a",
            "frontend_port {",
            'name = "http"',
            "}",
            "http_listener {",
            'frontend_port_name = "port-80"',
            "}",
        ),
        'no frontend_port block has the name "port-80"',
        ('"port-80"', '"http"'),
    ),
    (
        block(
            "azurerm_postgresql_flexible_server", "a", "delegated_subnet_id = azurerm_subnet.a.id"
        ),
        "needs a private_dns_zone_id",
        ("delegated_subnet_id", "private_dns_zone_id = var.zone\ndelegated_subnet_id"),
    ),
    (
        block("google_container_cluster", "a", 'location = "europe-west1"')
        + block(
            "google_container_node_pool",
            "a",
            "cluster = google_container_cluster.a.name",
            'location = "europe-west1-b"',
        ),
        "its zones go in node_locations",
        ("europe-west1-b", "europe-west1"),
    ),
    (
        block("google_container_cluster", "a", "enable_autopilot = true")
        + block("google_container_node_pool", "a", "cluster = google_container_cluster.a.id"),
        "is Autopilot",
        ("enable_autopilot = true", "enable_autopilot = false"),
    ),
    (
        block("google_compute_region_backend_service", "a", 'name = "a"')
        + block(
            "google_compute_forwarding_rule",
            "a",
            "backend_service = google_compute_region_backend_service.a.id",
        ),
        "is EXTERNAL, and that of",
        ("backend_service =", 'load_balancing_scheme = "INTERNAL"\nbackend_service ='),
    ),
    (
        block("google_dns_managed_zone", "a", 'dns_name = "example.com."')
        + block(
            "google_dns_record_set",
            "a",
            'name = "www.example.org."',
            "managed_zone = google_dns_managed_zone.a.name",
        ),
        "does not end with",
        ("www.example.org.", "example.com."),
    ),
    (
        block("google_storage_bucket", "a", "uniform_bucket_level_access = true")
        + block("google_storage_bucket_acl", "a", "bucket = google_storage_bucket.a.name"),
        "takes no ACL",
        ("access = true", "access = false"),
    ),
    (
        block("google_kms_key_ring", "a", 'location = "europe-west1"')
        + block("google_kms_crypto_key", "a", "key_ring = google_kms_key_ring.a.id")
        + block(
            "google_storage_bucket",
            "a",
            'location = "EU"',
            "encryption {",
            "default_kms_key_name = google_kms_crypto_key.a.id",
            "}",
        ),
        "is in europe-west1, and the bucket in eu",
        ("europe-west1", "europe"),
    ),
]


KEY = block("aws_kms_key", "a", 'description = "a"')
LOG_GROUP = block("aws_cloudwatch_log_group", "a", 'name = "web"')
FIFO_QUEUE = block("aws_sqs_queue", "a", 'name = "a.fifo"', "fifo_queue = true")
EVERYONE = (
    'policy = jsonencode({ Statement = [{ Effect = "Allow", Principal = "*", '
    'Action = "s3:GetObject", Resource = "${aws_s3_bucket.a.arn}/*" }] })'
)


def public_access(name: str, setting: str) -> str:
    return block("aws_s3_bucket_public_access_block", name, "bucket = aws_s3_bucket.a.id", setting)


def template(*lines: str) -> str:
    return block("aws_launch_template", "a", *lines) + block(
        "aws_autoscaling_group", "a", "launch_template {", "id = aws_launch_template.a.id", "}"
    )


DELIVERIES = [
    (
        KEY + block("aws_cloudwatch_log_group", "a", "kms_key_id = aws_kms_key.a.arn"),
        "must let logs.<region>.amazonaws.com use it",
        (
            'description = "a"',
            'policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "kms:*", '
            'Resource = "*", Principal = { Service = "logs.eu-west-1.amazonaws.com" } }] })',
        ),
    ),
    (
        LOG_GROUP + block("aws_flow_log", "a", "log_destination = aws_cloudwatch_log_group.a.arn"),
        "needs an iam_role_arn",
        ("log_destination =", "iam_role_arn = var.role\nlog_destination ="),
    ),
    (
        BUCKET + block("aws_flow_log", "a", "log_destination = aws_s3_bucket.a.arn"),
        'log_destination_type must be "s3"',
        ("log_destination =", 'log_destination_type = "s3"\nlog_destination ='),
    ),
    (
        LOG_GROUP
        + block(
            "aws_wafv2_web_acl_logging_configuration",
            "a",
            "log_destination_configs = [aws_cloudwatch_log_group.a.arn]",
        ),
        "must start with aws-waf-logs-",
        ('"web"', '"aws-waf-logs-web"'),
    ),
    (
        block("aws_ecs_cluster", "a", 'name = "a"')
        + block("aws_cloudwatch_event_target", "a", "arn = aws_ecs_cluster.a.arn"),
        "needs a role_arn",
        ("arn = aws_ecs", "role_arn = var.role\narn = aws_ecs"),
    ),
    (
        FIFO_QUEUE + block("aws_cloudwatch_event_target", "a", "arn = aws_sqs_queue.a.arn"),
        "give a message_group_id",
        ("arn = aws_sqs", 'sqs_target {\nmessage_group_id = "a"\n}\narn = aws_sqs'),
    ),
    (
        block("aws_cloudwatch_event_bus", "a", 'name = "a"')
        + block(
            "aws_cloudwatch_event_rule", "a", "event_bus_name = aws_cloudwatch_event_bus.a.name"
        )
        + block("aws_cloudwatch_event_target", "a", "rule = aws_cloudwatch_event_rule.a.name"),
        "is on another bus",
        ("rule = aws", "event_bus_name = aws_cloudwatch_event_bus.a.name\nrule = aws"),
    ),
]

BUCKETS = [
    (
        BUCKET + block("aws_s3_bucket_policy", "a", "bucket = aws_s3_bucket.a.id", EVERYONE),
        "sets block_public_policy = false",
        ('Principal = "*"', "Principal = { AWS = var.account }"),
    ),
    (
        BUCKET
        + public_access("a", "block_public_policy = false")
        + block("aws_s3_bucket_policy", "a", "bucket = aws_s3_bucket.a.id", EVERYONE),
        "until aws_s3_bucket_public_access_block.a is applied",
        (
            "policy = jsonencode",
            "depends_on = [aws_s3_bucket_public_access_block.a]\npolicy = jsonencode",
        ),
    ),
    (
        BUCKET
        + public_access("a", "block_public_acls = true")
        + block("aws_s3_bucket_acl", "a", "bucket = aws_s3_bucket.a.id", 'acl = "public-read"'),
        "has block_public_acls = true",
        ("public-read", "private"),
    ),
    (
        BUCKET
        + block("aws_s3_bucket_object_lock_configuration", "a", "bucket = aws_s3_bucket.a.id"),
        "set object_lock_enabled = true",
        ('bucket = "logs-of-a"', "object_lock_enabled = true"),
    ),
]

SERVICES = [
    (
        template('instance_type = "t3.micro"'),
        "has no image_id",
        ("instance_type", "image_id = var.image\ninstance_type"),
    ),
    (
        template("image_id = var.image"),
        "has no instance_type",
        ("image_id", "instance_requirements {\n}\nimage_id"),
    ),
    (
        block("aws_launch_template", "a", "instance_market_options {", "}")
        + block(
            "aws_autoscaling_group",
            "a",
            "mixed_instances_policy {",
            "launch_template {",
            "launch_template_specification {",
            "launch_template_id = aws_launch_template.a.id",
            "}",
            "}",
            "}",
        ),
        "has instance_market_options",
        ("instance_market_options {\n}", ""),
    ),
    (
        block("aws_iam_role", "a", 'name = "a"')
        + block("aws_eks_node_group", "a", "node_role_arn = aws_iam_role.a.arn"),
        "attach AmazonEKSWorkerNodePolicy",
        (
            "resource",
            block("aws_iam_role_policy_attachment", "a", "role = aws_iam_role.a.name") + "resource",
        ),
    ),
    (
        block(
            "aws_ecs_task_definition",
            "a",
            'container_definitions = jsonencode([{ name = "a", secrets = [{ name = "KEY", '
            "valueFrom = var.secret }] }])",
        ),
        "needs an execution_role_arn",
        ("container_definitions", "execution_role_arn = var.role\ncontainer_definitions"),
    ),
    (
        block("aws_lb_target_group", "a", 'protocol = "UDP"')
        + block(
            "aws_lb_listener",
            "a",
            'protocol = "TCP"',
            "default_action {",
            "target_group_arn = aws_lb_target_group.a.arn",
            "}",
        ),
        "speaks UDP",
        ('"UDP"', '"TCP_UDP"'),
    ),
    (
        block("aws_lb_target_group", "a", 'protocol = "HTTP"')
        + "".join(
            block("aws_lb", name, "internal = true")
            + block(
                "aws_lb_listener",
                name,
                f"load_balancer_arn = aws_lb.{name}.arn",
                "default_action {",
                "target_group_arn = aws_lb_target_group.a.arn",
                "}",
            )
            for name in ("a", "b")
        ),
        "is behind aws_lb.a already",
        ("load_balancer_arn = aws_lb.b.arn", "load_balancer_arn = aws_lb.a.arn"),
    ),
    (
        block("aws_db_option_group", "a", 'engine_name = "mysql"', 'major_engine_version = "5.7"')
        + block(
            "aws_db_instance",
            "a",
            'engine = "mysql"',
            'engine_version = "8.0.35"',
            "option_group_name = aws_db_option_group.a.name",
        ),
        "is for mysql 5.7",
        ('"5.7"', '"8.0"'),
    ),
    (
        block("aws_db_proxy", "a", 'engine_family = "MYSQL"')
        + block("aws_db_instance", "a", 'engine = "postgres"')
        + block(
            "aws_db_proxy_target",
            "a",
            "db_proxy_name = aws_db_proxy.a.name",
            "db_instance_identifier = aws_db_instance.a.identifier",
        ),
        "speaks MYSQL",
        ('"postgres"', '"mariadb"'),
    ),
    (
        block("aws_api_gateway_rest_api", "a", 'body = "{}"')
        + block("aws_api_gateway_rest_api", "b", 'body = "{}"')
        + block("aws_api_gateway_deployment", "b", "rest_api_id = aws_api_gateway_rest_api.b.id")
        + block(
            "aws_api_gateway_stage",
            "a",
            "rest_api_id = aws_api_gateway_rest_api.a.id",
            "deployment_id = aws_api_gateway_deployment.b.id",
        ),
        "deploys aws_api_gateway_rest_api.b",
        (
            "rest_api_id = aws_api_gateway_rest_api.a.id",
            "rest_api_id = aws_api_gateway_rest_api.b.id",
        ),
    ),
    (
        block("aws_lb", "a", "internal = true")
        + block("aws_api_gateway_vpc_link", "a", "target_arns = [aws_lb.a.arn]"),
        'needs load_balancer_type = "network"',
        ("internal = true", 'load_balancer_type = "network"\ninternal = true'),
    ),
    (
        block("aws_route53_zone", "a", 'name = "a.internal"')
        + block("aws_route53_zone_association", "a", "zone_id = aws_route53_zone.a.zone_id"),
        "a private zone starts with a vpc block",
        ('name = "a.internal"', "vpc {\nvpc_id = var.vpc\n}"),
    ),
]

MORE_AZURE_AND_GOOGLE = [
    (
        VAULT.replace("authorization_enabled = false", "authorization_enabled = true") + ACCESS,
        "ignores access policies",
        ("authorization_enabled = true", "authorization_enabled = false"),
    ),
    (
        block("azurerm_mssql_elasticpool", "a", 'name = "a"')
        + block(
            "azurerm_mssql_database",
            "a",
            "elastic_pool_id = azurerm_mssql_elasticpool.a.id",
            'sku_name = "S0"',
        ),
        'has sku_name = "ElasticPool"',
        ('"S0"', '"ElasticPool"'),
    ),
    (
        block("azurerm_subnet", "a", 'address_prefixes = ["10.0.0.0/16"]')
        + block(
            "azurerm_kubernetes_cluster",
            "a",
            "default_node_pool {",
            "vnet_subnet_id = azurerm_subnet.a.id",
            "}",
            "network_profile {",
            'service_cidr = "10.0.8.0/24"',
            "}",
        ),
        "overlaps 10.0.0.0/16 of azurerm_subnet.a",
        ("10.0.8.0/24", "10.1.8.0/24"),
    ),
    (
        block(
            "azurerm_kubernetes_cluster",
            "a",
            "network_profile {",
            'service_cidr = "10.1.0.0/16"',
            'dns_service_ip = "10.2.0.10"',
            "}",
        ),
        "is not in service_cidr",
        ("10.2.0.10", "10.1.0.10"),
    ),
    (
        block("azurerm_private_dns_zone", "a", 'name = "a.postgres.database.azure.com"')
        + block(
            "azurerm_private_dns_zone_virtual_network_link",
            "a",
            "private_dns_zone_name = azurerm_private_dns_zone.a.name",
        )
        + block(
            "azurerm_postgresql_flexible_server",
            "a",
            "private_dns_zone_id = azurerm_private_dns_zone.a.id",
        ),
        "must be linked to the network first",
        (
            "private_dns_zone_id",
            "depends_on = [azurerm_private_dns_zone_virtual_network_link.a]\nprivate_dns_zone_id",
        ),
    ),
    (
        block(
            "azurerm_redis_cache", "a", 'sku_name = "Standard"', "subnet_id = azurerm_subnet.a.id"
        ),
        "take a Premium one",
        ('"Standard"', '"Premium"'),
    ),
    (
        block("google_compute_network", "a", 'name = "a"')
        + block("google_compute_network", "b", 'name = "b"')
        + block(
            "google_compute_network_peering",
            "a",
            "network = google_compute_network.a.id",
            "peer_network = google_compute_network.b.id",
        ),
        "create their subnets themselves",
        ('name = "b"', "auto_create_subnetworks = false"),
    ),
    (
        block("google_storage_bucket", "a", 'location = "US"')
        + block(
            "google_cloudfunctions2_function",
            "a",
            "event_trigger {",
            'trigger_region = "us-central1"',
            "event_filters {",
            "value = google_storage_bucket.a.name",
            "}",
            "}",
        ),
        "is in us, and the trigger in us-central1",
        ('"US"', '"US-CENTRAL1"'),
    ),
    (
        block("google_compute_region_health_check", "a", 'name = "a"')
        + block(
            "google_compute_backend_service",
            "a",
            "health_checks = [google_compute_region_health_check.a.id]",
        ),
        "takes a google_compute_health_check",
        (
            "google_compute_region_health_check.a.id",
            "google_compute_health_check.a.id",
        ),
    ),
]


@pytest.mark.parametrize(
    ("refused", "expected", "repair"),
    [
        *NETWORKS,
        *NEEDS,
        *SETTINGS,
        *AZURE_AND_GOOGLE,
        *DELIVERIES,
        *BUCKETS,
        *SERVICES,
        *MORE_AZURE_AND_GOOGLE,
    ],
)
def test_refused_then_repaired(
    refused: str, expected: str, repair: tuple[str, str | None], kb: KnowledgeBase
) -> None:
    messages = reported(refused, kb)
    assert any(expected in message for message in messages), messages

    old, new = repair
    assert old in refused
    # None moves the second subnet to another zone.
    repaired = refused.replace(old, old.replace("1a", "1b") if new is None else new, 1)
    assert not any(expected in message for message in reported(repaired, kb))


def test_what_a_module_may_add_is_not_reported(kb: KnowledgeBase) -> None:
    trail = BUCKET + block("aws_cloudtrail", "a", "s3_bucket_name = aws_s3_bucket.a.id")
    module = 'module "policy" {\nsource = "./policy"\nbucket = aws_s3_bucket.a.id\n}\n'
    assert reported(trail, kb)
    assert reported(trail + module, kb) == []


def test_a_policy_whose_bucket_is_not_known_may_be_the_one(kb: KnowledgeBase) -> None:
    trail = BUCKET + block("aws_cloudtrail", "a", "s3_bucket_name = aws_s3_bucket.a.id")
    policy = block("aws_s3_bucket_policy", "all", "for_each = var.buckets", "bucket = each.value")
    assert reported(trail + policy, kb) == []
