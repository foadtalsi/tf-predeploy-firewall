"""What a value makes necessary: `stream_enabled = true` needs a `stream_view_type`.

Read in the documentation of the providers, which says "required when". `terraform validate` accepts
the value alone, and the apply fails.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Need:
    types: tuple[str, ...]
    argument: str
    #: The values that need something, or none when setting the argument is enough.
    values: tuple[str, ...]
    #: One of these arguments or blocks is needed.
    needed: tuple[str, ...]
    #: The blocks the argument is in, or none for the resource itself.
    blocks: tuple[str, ...] = ()
    #: What the argument is worth when it is not set.
    default: str = ""


_LISTENERS = ("aws_lb_listener", "aws_alb_listener")
_LISTENER_RULES = ("aws_lb_listener_rule", "aws_alb_listener_rule")
_SEARCH_DOMAINS = ("aws_opensearch_domain", "aws_elasticsearch_domain")
_FLEXIBLE_SERVERS = ("azurerm_postgresql_flexible_server", "azurerm_mysql_flexible_server")
_GATEWAY = ("aws_api_gateway_integration",)
_CALLED = ("AWS", "AWS_PROXY", "HTTP", "HTTP_PROXY")
_SOURCE_OF_A_COPY = ("GeoRestore", "PointInTimeRestore", "Replica")
_NODE_POOLS = "azurerm_kubernetes_cluster_node_pool"

NEEDS = (
    *(
        Need(types, "type", (type_,), (type_.replace("-", "_"),), (block,))
        for types, block in ((_LISTENERS, "default_action"), (_LISTENER_RULES, "action"))
        for type_ in ("authenticate-cognito", "authenticate-oidc", "fixed-response", "redirect")
    ),
    Need(_GATEWAY, "connection_type", ("VPC_LINK",), ("connection_id",)),
    Need(_GATEWAY, "type", _CALLED, ("uri",)),
    Need(_GATEWAY, "type", _CALLED, ("integration_http_method",)),
    Need(
        ("aws_api_gateway_authorizer",),
        "type",
        ("TOKEN", "REQUEST"),
        ("authorizer_uri",),
        default="TOKEN",
    ),
    Need(("aws_api_gateway_authorizer",), "type", ("COGNITO_USER_POOLS",), ("provider_arns",)),
    Need(("aws_apigatewayv2_authorizer",), "authorizer_type", ("JWT",), ("jwt_configuration",)),
    Need(("aws_apigatewayv2_authorizer",), "authorizer_type", ("REQUEST",), ("authorizer_uri",)),
    Need(
        ("aws_apigatewayv2_integration",),
        "integration_type",
        ("HTTP", "HTTP_PROXY"),
        ("integration_method", "integration_subtype"),
    ),
    Need(
        ("aws_appautoscaling_policy",),
        "policy_type",
        ("TargetTrackingScaling",),
        ("target_tracking_scaling_policy_configuration",),
    ),
    Need(
        ("aws_autoscaling_policy",),
        "policy_type",
        ("TargetTrackingScaling",),
        ("target_tracking_configuration",),
    ),
    Need(("aws_autoscaling_policy",), "policy_type", ("StepScaling",), ("step_adjustment",)),
    Need(("aws_appsync_datasource",), "type", ("AWS_LAMBDA",), ("lambda_config",)),
    Need(("aws_appsync_datasource",), "type", ("AMAZON_DYNAMODB",), ("dynamodb_config",)),
    Need(("aws_appsync_datasource",), "type", ("HTTP",), ("http_config",)),
    Need(
        ("aws_appsync_graphql_api",),
        "authentication_type",
        ("AMAZON_COGNITO_USER_POOLS",),
        ("user_pool_config",),
    ),
    Need(
        ("aws_appsync_graphql_api",),
        "authentication_type",
        ("OPENID_CONNECT",),
        ("openid_connect_config",),
    ),
    Need(("aws_ce_anomaly_monitor",), "monitor_type", ("DIMENSIONAL",), ("monitor_dimension",)),
    Need(("aws_ce_anomaly_monitor",), "monitor_type", ("CUSTOM",), ("monitor_specification",)),
    Need(
        ("aws_cloudfront_distribution",),
        "acm_certificate_arn",
        (),
        ("ssl_support_method",),
        ("viewer_certificate",),
    ),
    Need(
        ("aws_cloudfront_distribution",),
        "restriction_type",
        ("whitelist", "blacklist"),
        ("locations",),
        ("restrictions", "geo_restriction"),
    ),
    Need(
        ("aws_cloudwatch_event_target",),
        "launch_type",
        ("FARGATE",),
        ("network_configuration",),
        ("ecs_target",),
    ),
    Need(("aws_codebuild_project",), "type", ("NO_SOURCE",), ("buildspec",), ("source",)),
    Need(
        ("aws_cognito_user_pool",),
        "email_sending_account",
        ("DEVELOPER",),
        ("source_arn",),
        ("email_configuration",),
    ),
    Need(("aws_dynamodb_table",), "stream_enabled", ("true",), ("stream_view_type",)),
    Need(("aws_dynamodb_table",), "enabled", ("true",), ("attribute_name",), ("ttl",)),
    *(
        Need(
            ("aws_dynamodb_table",),
            "projection_type",
            ("INCLUDE",),
            ("non_key_attributes",),
            (index,),
        )
        for index in ("global_secondary_index", "local_secondary_index")
    ),
    Need(
        ("aws_efs_file_system",),
        "throughput_mode",
        ("provisioned",),
        ("provisioned_throughput_in_mibps",),
    ),
    *(
        Need(("aws_flow_log",), recorded, (), ("traffic_type",))
        for recorded in ("eni_id", "subnet_id", "vpc_id")
    ),
    *(
        Need(
            ("aws_kinesis_firehose_delivery_stream",),
            "destination",
            (destination,),
            (f"{destination}_configuration",),
        )
        for destination in ("extended_s3", "http_endpoint", "opensearch", "redshift", "splunk")
    ),
    Need(
        ("aws_kinesis_firehose_delivery_stream",),
        "key_type",
        ("CUSTOMER_MANAGED_CMK",),
        ("key_arn",),
        ("server_side_encryption",),
    ),
    Need(("aws_lb_target_group",), "type", ("app_cookie",), ("cookie_name",), ("stickiness",)),
    Need(_SEARCH_DOMAINS, "ebs_enabled", ("true",), ("volume_size",), ("ebs_options",)),
    Need(_SEARCH_DOMAINS, "warm_enabled", ("true",), ("warm_count",), ("cluster_config",)),
    Need(_SEARCH_DOMAINS, "warm_enabled", ("true",), ("warm_type",), ("cluster_config",)),
    Need(
        ("aws_route53_health_check",),
        "type",
        ("HTTP", "HTTPS", "HTTP_STR_MATCH", "HTTPS_STR_MATCH", "TCP"),
        ("fqdn", "ip_address"),
    ),
    Need(
        ("aws_route53_health_check",),
        "type",
        ("HTTP_STR_MATCH", "HTTPS_STR_MATCH"),
        ("search_string",),
    ),
    *(
        Need(("aws_route53_record",), f"{policy}_routing_policy", (), ("set_identifier",))
        for policy in ("failover", "geolocation", "latency", "weighted")
    ),
    Need(("aws_sns_topic_subscription",), "protocol", ("firehose",), ("subscription_role_arn",)),
    Need(("aws_transfer_server",), "endpoint_type", ("VPC",), ("endpoint_details",)),
    Need(("aws_transfer_server",), "identity_provider_type", ("AWS_LAMBDA",), ("function",)),
    Need(("aws_transfer_server",), "identity_provider_type", ("API_GATEWAY",), ("url",)),
    Need(
        ("azurerm_api_management",),
        "virtual_network_type",
        ("External", "Internal"),
        ("virtual_network_configuration",),
    ),
    Need(
        ("azurerm_application_gateway",),
        "policy_type",
        ("Predefined",),
        ("policy_name",),
        ("ssl_policy",),
    ),
    Need(("azurerm_cognitive_account",), "network_acls", (), ("custom_subdomain_name",)),
    Need(("azurerm_key_vault_key",), "key_type", ("RSA", "RSA-HSM"), ("key_size",)),
    *(
        Need(types, "auto_scaling_enabled", ("true",), (count,), blocks)
        for types, blocks in (
            (("azurerm_kubernetes_cluster",), ("default_node_pool",)),
            ((_NODE_POOLS,), ()),
        )
        for count in ("min_count", "max_count")
    ),
    Need(("azurerm_lb_probe",), "protocol", ("Http", "Https"), ("request_path",)),
    Need(("azurerm_managed_disk",), "create_option", ("Copy",), ("source_resource_id",)),
    Need(("azurerm_managed_disk",), "create_option", ("Import",), ("storage_account_id",)),
    Need(("azurerm_managed_disk",), "create_option", ("Upload",), ("upload_size_bytes",)),
    Need(
        ("azurerm_managed_disk",),
        "create_option",
        ("FromImage",),
        ("image_reference_id", "gallery_image_reference_id"),
    ),
    Need(_FLEXIBLE_SERVERS, "create_mode", _SOURCE_OF_A_COPY, ("source_server_id",)),
    Need(
        ("azurerm_postgresql_flexible_server",),
        "create_mode",
        ("Default",),
        ("version",),
        default="Default",
    ),
    Need(("azurerm_route",), "next_hop_type", ("VirtualAppliance",), ("next_hop_in_ip_address",)),
    Need(
        ("azurerm_route_table",),
        "next_hop_type",
        ("VirtualAppliance",),
        ("next_hop_in_ip_address",),
        ("route",),
    ),
    Need(
        ("azurerm_windows_virtual_machine",),
        "protocol",
        ("Https",),
        ("certificate_url",),
        ("winrm_listener",),
    ),
    Need(
        ("google_compute_security_policy",),
        "versioned_expr",
        ("SRC_IPS_V1",),
        ("config",),
        ("rule", "match"),
    ),
    Need(
        ("google_compute_security_policy",),
        "action",
        ("rate_based_ban", "throttle"),
        ("rate_limit_options",),
        ("rule",),
    ),
    Need(
        ("google_storage_bucket",),
        "type",
        ("SetStorageClass",),
        ("storage_class",),
        ("lifecycle_rule", "action"),
    ),
)
#: The `identity` block that most Azure resources share.
AZURE_IDENTITY = Need(
    (),
    "type",
    ("UserAssigned", "SystemAssigned, UserAssigned"),
    ("identity_ids",),
    ("identity",),
)
