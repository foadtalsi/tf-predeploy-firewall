"""Settings `terraform validate` accepts and the cloud refuses."""

from __future__ import annotations

import pytest

from tfpdf.diff import ChangedFile
from tfpdf.rules import default_rules, run
from tfpdf.rules.needed_with import NEEDS, Need
from tfpdf.schema import KnowledgeBase
from tfpdf.schema import load as load_schema


@pytest.fixture(scope="module")
def kb() -> KnowledgeBase:
    return load_schema()


def reported(source: str, kb: KnowledgeBase) -> list[str]:
    findings = run([ChangedFile(path="main.tf", head_content=source.encode())], kb, default_rules())
    return [found.message for found in findings.findings if found.rule_name == "refused_at_apply"]


def written(need: Need, also: str = "") -> str:
    """The resource with the argument, and what it needs when `also` names it."""
    given = need.values[0] if need.values else "written"
    lines = [] if need.default else [f'{need.argument} = "{given}"']
    if also:
        lines.append(f"{also} = var.given")
    body = "\n".join(lines)
    for block in reversed(need.blocks):
        body = f"{block} {{\n{body}\n}}"
    return f'variable "given" {{}}\nresource "{need.types[0]}" "a" {{\n{body}\n}}\n'


@pytest.mark.parametrize("need", NEEDS, ids=lambda need: f"{need.types[0]}-{need.needed[0]}")
def test_what_a_value_needs(need: Need, kb: KnowledgeBase) -> None:
    def is_reported(source: str) -> bool:
        needed = " or ".join(need.needed)
        return any(f"needs {needed}" in message for message in reported(source, kb))

    assert is_reported(written(need))
    assert not is_reported(written(need, also=need.needed[0]))


ALARM = 'comparison_operator = "GreaterThanThreshold"\nevaluation_periods = 1\nalarm_name = "a"\n'
RECORD = 'zone_id = "Z1"\nname = "a"\n'
REFUSED = [
    ("aws_dynamodb_table", 'name = "a"\nread_capacity = 0', "the lowest is 1"),
    ("aws_lambda_function", 'package_type = "Image"\nhandler = "a.b"', "takes no handler"),
    (
        "aws_lambda_function",
        'environment {\nvariables = {\nAWS_REGION = "eu-west-1"\n}\n}',
        "Lambda sets AWS_REGION itself",
    ),
    ("aws_sqs_queue", "content_based_deduplication = true", "needs fifo_queue"),
    ("aws_sns_topic", "content_based_deduplication = true", "needs fifo_topic"),
    ("aws_db_instance", 'storage_type = "io1"', "how many iops"),
    ("aws_db_instance", 'storage_type = "gp2"\niops = 3000', "takes no iops"),
    ("aws_lb_target_group", "health_check {\ninterval = 5\ntimeout = 10\n}", "waits 10 seconds"),
    ("aws_lb_listener", 'default_action {\ntype = "forward"\n}', "target_group_arn"),
    ("aws_cloudwatch_metric_alarm", ALARM + 'metric_name = "CPU"', "needs a statistic"),
    ("aws_cloudwatch_metric_alarm", ALARM + "period = 45", "a multiple of 60"),
    ("aws_secretsmanager_secret", "recovery_window_in_days = 3", "0 or 7 to 30"),
    ("aws_instance", 'root_block_device {\nvolume_type = "gp2"\niops = 300\n}', "no iops"),
    ("aws_ebs_volume", 'type = "gp2"\nthroughput = 200', "only a gp3 volume"),
    ("aws_ebs_volume", 'type = "gp3"\niops = 90000', "at most 80000"),
    ("aws_ebs_volume", 'availability_zone = "us-east-1"', "this is a region"),
    ("aws_elasticache_cluster", 'engine = "redis"\nnum_cache_nodes = 2', "has one node"),
    (
        "aws_elasticache_replication_group",
        "automatic_failover_enabled = true\nnum_cache_clusters = 1",
        "at least 2 clusters",
    ),
    ("aws_elasticache_replication_group", "multi_az_enabled = true", "automatic_failover_enabled"),
    ("aws_route53_record", RECORD + 'type = "A"\nrecords = ["192.0.2.1"]', "needs a ttl"),
    ("aws_route53_record", RECORD + 'type = "A"\nttl = 60\nrecords = ["a.example"]', "not an IPv4"),
    ("aws_route53_record", RECORD + 'type = "CNAME"\nttl = 60\nrecords = ["a", "b"]', "one value"),
    ("aws_nat_gateway", 'subnet_id = "subnet-0123456789abcdef0"', "needs the allocation_id"),
    ("aws_vpc", 'cidr_block = "10.0.1.0/16"', 'write "10.0.0.0/16"'),
    ("aws_ssm_parameter", 'name = "orders/password"', "starts with one"),
    ("aws_kms_alias", 'name = "orders"', "starts with alias/"),
    ("azurerm_public_ip", 'sku = "Standard"\nallocation_method = "Dynamic"', "Static"),
    ("azurerm_public_ip", 'sku = "Basic"', "no longer creates Basic"),
    ("azurerm_redis_cache", 'sku_name = "Premium"\nfamily = "C"', 'family "P"'),
    (
        "azurerm_storage_account",
        'account_tier = "Premium"\naccount_replication_type = "GRS"',
        "LRS or ZRS",
    ),
    ("azurerm_subnet", 'address_prefixes = ["10.0.0.0/33"]', "not a range of addresses"),
    ("azurerm_linux_web_app", 'identity {\ntype = "UserAssigned"\n}', "needs identity_ids"),
    (
        "google_compute_firewall",
        'direction = "EGRESS"\nsource_ranges = ["0.0.0.0/0"]',
        "destination_ranges",
    ),
    (
        "google_sql_database_instance",
        'database_version = "POSTGRES_17"\nsettings {\ntier = "db-custom-2-7680"\n}',
        'needs edition = "ENTERPRISE"',
    ),
    (
        "google_sql_database_instance",
        'database_version = "POSTGRES_15"\nsettings {\ntier = "db-n1-standard-1"\n}',
        "a size for MySQL",
    ),
    ("google_service_account", 'account_id = "sa"', "6 to 30"),
    (
        "aws_s3_bucket_lifecycle_configuration",
        "rule {\ntransition {\ndays = 60\n}\nexpiration {\ndays = 30\n}\n}",
        "not later than they are moved",
    ),
    ("aws_s3_bucket_lifecycle_configuration", 'rule {\nid = "a"\n}', "does something"),
    (
        "aws_s3_bucket_cors_configuration",
        'cors_rule {\nallowed_methods = ["OPTIONS"]\n}',
        "OPTIONS",
    ),
    ("aws_s3_bucket_notification", 'queue {\nevents = ["s3:ObjectCreated"]\n}', "ObjectCreated:*"),
    ("aws_lambda_permission", 'principal = "events"', "events.amazonaws.com"),
    (
        "aws_lambda_event_source_mapping",
        "event_source_arn = aws_kinesis_stream.a.arn",
        "needs a starting_position",
    ),
    (
        "aws_lambda_event_source_mapping",
        "event_source_arn = aws_sqs_queue.a.arn\nbatch_size = 100",
        "maximum_batching_window_in_seconds",
    ),
    ("aws_cloudwatch_event_target", 'input = "hello"', "use jsonencode"),
    ("aws_sns_topic_subscription", 'protocol = "email"\nendpoint = "a"', "an e-mail address"),
    ("aws_db_instance", 'engine = "mysql"\ndb_name = "my-db"', "the name of a database"),
    ("aws_db_instance", "monitoring_interval = 60", "monitoring_role_arn"),
    ("aws_db_instance", "performance_insights_retention_period = 30", "a multiple of 31"),
    (
        "aws_db_instance",
        'backup_window = "03:00-04:00"\nmaintenance_window = "sun:03:30-sun:04:30"',
        "while the backup is made",
    ),
    ("aws_vpc_endpoint", 'service_name = "s3"', "is not a service name"),
    (
        "aws_vpc_endpoint",
        'vpc_endpoint_type = "Interface"\nroute_table_ids = [aws_route_table.a.id]',
        "takes no route_table_ids",
    ),
    (
        "aws_cloudfront_distribution",
        'aliases = ["a.example"]\nviewer_certificate {\ncloudfront_default_certificate = true\n}',
        "aliases need a certificate",
    ),
    (
        "aws_cloudfront_distribution",
        'default_cache_behavior {\nallowed_methods = ["GET", "POST"]\n}',
        "the seven methods",
    ),
    ("aws_cognito_user_pool_client", 'allowed_oauth_flows = ["code"]', "needs callback_urls"),
    ("aws_cognito_user_pool_client", 'callback_urls = ["http://a.example"]', "only localhost"),
    ("aws_cognito_user_pool_domain", 'domain = "my-aws-app"', 'does not hold "aws"'),
    (
        "aws_eks_node_group",
        'ami_type = "AL2023_x86_64_STANDARD"\ninstance_types = ["t4g.large"]',
        "runs ARM",
    ),
    ("aws_elasticache_replication_group", "auth_token = var.given", "transit_encryption_enabled"),
    (
        "aws_msk_cluster",
        'number_of_broker_nodes = 2\nbroker_node_group_info {\nclient_subnets = ["a", "b", "c"]\n}',
        "do not spread evenly",
    ),
    ("aws_opensearch_domain", 'cluster_config {\ninstance_type = "t3.small"\n}', ".search"),
    ("aws_eks_addon", 'addon_name = "ebs-csi-driver"', "aws-ebs-csi-driver"),
    ("aws_acm_certificate", 'domain_name = "https://a.example"', "a domain name"),
    ("aws_network_acl_rule", "rule_number = 40000", "1 to 32766"),
    ("azurerm_mssql_server", 'administrator_login = "admin"', "keeps the name"),
    (
        "google_container_node_pool",
        "autoscaling {\nmin_node_count = 3\nmax_node_count = 1\n}",
        "is above max_node_count",
    ),
    ("google_cloud_scheduler_job", 'schedule = "* * *"', "5 fields"),
    # Values written almost like the ones the documentation lists.
    ("google_sql_database_instance", 'database_version = "postgres_14"', 'write "POSTGRES_14"'),
    ("aws_autoscaling_group", 'termination_policies = ["oldest_instance"]', '"OldestInstance"'),
    ("google_compute_subnetwork", 'ip_cidr_range = "10.0.0.0/30"', "a /29 or larger"),
    (
        "google_cloud_run_v2_service",
        'template {\ncontainers {\nenv {\nname = "PORT"\n}\n}\n}',
        "Cloud Run sets PORT",
    ),
    ("google_project_service", 'service = "compute"', "compute.googleapis.com"),
]


@pytest.mark.parametrize(("type_", "body", "expected"), REFUSED)
def test_refused(type_: str, body: str, expected: str, kb: KnowledgeBase) -> None:
    source = f'variable "given" {{}}\nresource "{type_}" "a" {{\n{body}\n}}\n'
    messages = reported(source, kb)
    assert any(expected in message for message in messages), messages


ACCEPTED = [
    ("aws_dynamodb_table", 'name = "a"\nbilling_mode = "PAY_PER_REQUEST"\nread_capacity = 0'),
    ("aws_lambda_function", 'package_type = "Image"\nimage_uri = "a"'),
    ("aws_lambda_function", 'environment {\nvariables = {\nREGION = "eu-west-1"\n}\n}'),
    ("aws_sqs_queue", "content_based_deduplication = true\nfifo_queue = var.given"),
    ("aws_lb_target_group", "health_check {\ninterval = 30\ntimeout = 5\n}"),
    (
        "aws_lb_listener",
        'default_action {\ntype = "forward"\nforward {\ntarget_group {\narn = var.given\n}\n}\n}',
    ),
    (
        "aws_cloudwatch_metric_alarm",
        ALARM + 'metric_name = "CPU"\nstatistic = "Sum"\nperiod = 300',
    ),
    ("aws_ebs_volume", 'type = "gp3"\nthroughput = 200\navailability_zone = "us-east-1a"'),
    (
        "aws_elasticache_replication_group",
        "multi_az_enabled = true\nautomatic_failover_enabled = var.given",
    ),
    ("aws_route53_record", RECORD + 'type = "A"\nalias {\nname = "a"\nzone_id = "Z2"\n}'),
    ("aws_route53_record", RECORD + 'type = "A"\nttl = 60\nrecords = [aws_eip.a.public_ip]'),
    ("aws_nat_gateway", 'subnet_id = "subnet-0123456789abcdef0"\nconnectivity_type = "private"'),
    ("aws_ssm_parameter", 'name = "/orders/password"'),
    ("aws_ssm_parameter", 'name = "/awsome/password"'),
    ("azurerm_public_ip", 'allocation_method = "Static"\nsku = "Standard"'),
    ("google_compute_firewall", 'direction = "EGRESS"\nsource_ranges = []'),
    (
        "google_sql_database_instance",
        'database_version = "POSTGRES_17"\nsettings {\ntier = "db-custom-2-7680"\nedition = var.given\n}',
    ),
    (
        "google_sql_database_instance",
        'database_version = "MYSQL_8_0"\nsettings {\ntier = "db-n1-standard-1"\n}',
    ),
    ("google_compute_subnetwork", 'ip_cidr_range = "10.0.0.1/16"'),
    ("aws_cognito_user_pool_client", 'callback_urls = ["http://localhost:3000"]'),
    ("aws_cognito_user_pool_domain", 'domain = "auth.aws.example"\ncertificate_arn = var.given'),
    ("aws_eks_node_group", 'ami_type = "AL2_x86_64_GPU"\ninstance_types = ["g4dn.xlarge"]'),
    ("aws_eks_addon", 'addon_name = "vpc-cni"'),
    # The provider does not read the case of this argument.
    ("aws_elasticache_user", 'engine = "VALKEY"'),
    # The lists of the documentation miss some values.
    ("google_sql_database_instance", 'database_version = "SQLSERVER_2019_STANDARD"'),
    ("aws_ebs_volume", 'type = "gp2"\nthroughput = lookup({ gp3 = 200 }, "gp2", null)'),
    (
        "aws_db_instance",
        'backup_window = "03:00-04:00"\nmaintenance_window = "sun:04:00-sun:05:00"',
    ),
    (
        "google_cloud_run_v2_service",
        'template {\ncontainers {\nports {}\n}\ncontainers {\nenv {\nname = "PORT"\n}\n}\n}',
    ),
    ("google_cloud_scheduler_job", 'schedule = "every 5 minutes"'),
]


@pytest.mark.parametrize(("type_", "body"), ACCEPTED)
def test_accepted(type_: str, body: str, kb: KnowledgeBase) -> None:
    source = f'variable "given" {{}}\nresource "{type_}" "a" {{\n{body}\n}}\n'
    assert reported(source, kb) == []


def test_a_dynamic_block_is_enough(kb: KnowledgeBase) -> None:
    source = """
resource "aws_autoscaling_policy" "a" {
  policy_type = "StepScaling"
  dynamic "step_adjustment" {
    for_each = var.steps
    content {
      scaling_adjustment = step_adjustment.value
    }
  }
}
variable "steps" {}
"""
    assert reported(source, kb) == []
