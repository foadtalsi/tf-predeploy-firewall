"""Settings the CIS benchmarks and the providers recommend, and that a configuration leaves off.

None of them is a mistake on its own, so every finding is `low`, never blocks, and belongs to one
category, `recommended_setting`, that reports fold away and that one line of configuration turns
off. A rule covers one subject, across the services that share it.

The table is read by the same code as `unsafe_settings`: an absent argument is reported only when
the provider's own default leaves the protection off.
"""

from __future__ import annotations

from typing import Any

from ..report.finding import Severity
from .unsafe_settings import _AZURE_WEB_APPS, UnsafeSetting

_LOW = Severity.LOW


def _off(
    resource_types: str | tuple[str, ...],
    path: str,
    consequence: str,
    fix: str,
    unsafe: str = "false",
    **conditions: Any,
) -> UnsafeSetting:
    """A setting that is off when it is not written."""
    types = (resource_types,) if isinstance(resource_types, str) else resource_types
    return UnsafeSetting(
        types, path, consequence, fix, severity=_LOW, unsafe=unsafe, absent=_LOW, **conditions
    )


def _bad(
    resource_types: str | tuple[str, ...],
    path: str,
    consequence: str,
    fix: str,
    unsafe: str = "false",
    **conditions: Any,
) -> UnsafeSetting:
    """A setting whose default is fine and whose written value is not."""
    types = (resource_types,) if isinstance(resource_types, str) else resource_types
    return UnsafeSetting(types, path, consequence, fix, severity=_LOW, unsafe=unsafe, **conditions)


_OWN_KEY = (
    "AWS holds the key, so nobody can restrict, audit or revoke its use; a KMS key of your own can"
)
_AZURE_OWN_KEY = "Microsoft holds the key, so nobody here can revoke it"


# --- AWS --------------------------------------------------------------------

_AWS: dict[str, list[UnsafeSetting]] = {
    "machine_without_role": [
        _off(
            "aws_instance",
            "iam_instance_profile",
            "programs on the machine that call AWS will need an access key, which never expires",
            "iam_instance_profile = aws_iam_instance_profile.application.name",
            unsafe="",
        ),
    ],
    "copied_image_not_encrypted": [
        _off(
            "aws_ami_copy",
            "encrypted",
            "the copy of the disk is stored in clear",
            "encrypted = true",
        ),
        _off(
            "aws_ami",
            "ebs_block_device.encrypted",
            "the disk of the image is stored in clear",
            "encrypted = true",
            unless_resource_sets=("snapshot_id",),
            optional_blocks=("ebs_block_device",),
            unless_set=("snapshot_id",),
        ),
    ],
    "vpn_connections_not_logged": [
        _off(
            "aws_ec2_client_vpn_endpoint",
            "connection_log_options.enabled",
            "nothing shows who connected to the network",
            "connection_log_options {\n  enabled              = true\n  cloudwatch_log_group = aws_cloudwatch_log_group.vpn.name\n}",
        ),
    ],
    "vpn_uses_old_key_exchange": [
        _bad(
            "google_compute_vpn_tunnel",
            "ike_version",
            "IKEv1 is deprecated by RFC 9395 and lacks modern ciphers",
            "ike_version = 2",
            unsafe="1",
        ),
        _bad(
            "aws_vpn_connection",
            "tunnel1_ike_versions",
            "IKEv1 is deprecated by RFC 9395 and lacks modern ciphers",
            'tunnel1_ike_versions = ["ikev2"]',
            unsafe="(?:.*,)?ikev1(?:,.*)?",
        ),
        _bad(
            "aws_vpn_connection",
            "tunnel2_ike_versions",
            "IKEv1 is deprecated by RFC 9395 and lacks modern ciphers",
            'tunnel2_ike_versions = ["ikev2"]',
            unsafe="(?:.*,)?ikev1(?:,.*)?",
        ),
    ],
    "resources_shared_outside_organization": [
        _bad(
            "aws_ram_resource_share",
            "allow_external_principals",
            "the resources can be shared with an account outside the organization",
            "allow_external_principals = false",
            unsafe="true",
        ),
    ],
    "answers_without_strict_transport": [
        _off(
            "aws_cloudfront_response_headers_policy",
            "security_headers_config.strict_transport_security.access_control_max_age_sec",
            "a browser may still try plain HTTP, where the answer can be replaced",
            "security_headers_config {\n  strict_transport_security {\n    access_control_max_age_sec = 31536000\n    override                   = true\n  }\n}",
            unsafe="0",
            unless_resource_sets=("cors_config",),
        ),
    ],
    "search_domain_accepts_old_tls": [
        _off(
            (
                "aws_opensearch_domain",
                "aws_elasticsearch_domain",
            ),
            "domain_endpoint_options.tls_security_policy",
            "the domain accepts TLS 1.0, which RFC 8996 deprecates",
            'tls_security_policy = "Policy-Min-TLS-1-2-2019-07"',
            unsafe="Policy-Min-TLS-1-0-2019-07",
        ),
        _off(
            "aws_cloudsearch_domain",
            "endpoint_options.tls_security_policy",
            "the domain accepts TLS 1.0, which RFC 8996 deprecates",
            'tls_security_policy = "Policy-Min-TLS-1-2-2019-07"',
            unsafe="Policy-Min-TLS-1-0-2019-07",
        ),
    ],
    "search_domain_in_one_zone": [
        _off(
            (
                "aws_opensearch_domain",
                "aws_elasticsearch_domain",
            ),
            "cluster_config.zone_awareness_enabled",
            "every copy of the indexes sits in one zone, and is lost with it",
            "zone_awareness_enabled = true",
        ),
    ],
    "search_domain_without_master_nodes": [
        _off(
            (
                "aws_opensearch_domain",
                "aws_elasticsearch_domain",
            ),
            "cluster_config.dedicated_master_enabled",
            "a node busy with a search also runs the cluster, which can then stop answering",
            "dedicated_master_enabled = true",
        ),
    ],
    "api_payloads_logged": [
        _bad(
            "aws_api_gateway_method_settings",
            "settings.data_trace_enabled",
            "the logs keep every request and answer in full, passwords and personal data included",
            "data_trace_enabled = false",
            unsafe="true",
        ),
    ],
    "transfer_server_accepts_old_ciphers": [
        _off(
            "aws_transfer_server",
            "security_policy_name",
            "the oldest policy accepts ciphers and key exchanges based on SHA-1",
            'security_policy_name = "TransferSecurityPolicy-2024-01"',
            unsafe="TransferSecurityPolicy-2018-11",
        ),
    ],
    "domain_transfer_not_locked": [
        _bad(
            "aws_route53domains_registered_domain",
            "transfer_lock",
            "the domain can be moved to another registrar without a second step",
            "transfer_lock = true",
        ),
    ],
    "file_access_point_not_confined": [
        _off(
            "aws_efs_access_point",
            "root_directory.path",
            "whoever mounts it sees the whole file system",
            'root_directory {\n  path = "/application"\n}',
            unsafe="/",
        ),
        _off(
            "aws_efs_access_point",
            "posix_user.uid",
            "a client chooses the user it acts as, root included",
            "posix_user {\n  uid = 1000\n  gid = 1000\n}",
            unsafe="0",
        ),
    ],
    "secret_rotated_too_slowly": [
        _bad(
            "aws_secretsmanager_secret_rotation",
            "rotation_rules.automatically_after_days",
            "a secret that leaked stays valid for months",
            "automatically_after_days = 90",
            unsafe="9[1-9]|[1-9]\\d\\d+",
        ),
    ],
    "fargate_version_pinned": [
        _bad(
            "aws_ecs_service",
            "platform_version",
            "tasks stay on an old platform and miss its security updates",
            'platform_version = "LATEST"',
            unsafe="1\\.[0-3]\\.0",
        ),
    ],
    "user_pool_without_mfa": [
        _off(
            "aws_cognito_user_pool",
            "mfa_configuration",
            "a stolen password is enough to sign in",
            'mfa_configuration = "OPTIONAL"\nsoftware_token_mfa_configuration {\n  enabled = true\n}',
            unsafe="OFF",
        ),
    ],
    "user_pool_accepts_short_passwords": [
        _bad(
            "aws_cognito_user_pool",
            "password_policy.minimum_length",
            "short passwords can be guessed",
            "minimum_length = 12",
            unsafe="[0-7]",
        ),
    ],
    "bucket_deletes_without_mfa": [
        _off(
            "aws_s3_bucket_versioning",
            "versioning_configuration.mfa_delete",
            "a stolen access key is enough to erase every version of an object",
            'mfa_delete = "Enabled"',
            unsafe="Disabled",
        ),
        _off(
            "aws_s3_bucket",
            "versioning.mfa_delete",
            "a stolen access key is enough to erase every version of an object",
            "mfa_delete = true",
            optional_blocks=("versioning",),
        ),
    ],
    "metadata_reachable_from_containers": [
        _bad(
            (
                "aws_instance",
                "aws_launch_template",
                "aws_launch_configuration",
            ),
            "metadata_options.http_put_response_hop_limit",
            "a container on the machine can read the credentials of its role",
            "http_put_response_hop_limit = 1",
            unsafe="[2-9]|\\d\\d+",
        ),
        _bad(
            (
                "module:terraform-aws-modules/ec2-instance/aws",
                "module:terraform-aws-modules/autoscaling/aws",
            ),
            "metadata_options.http_put_response_hop_limit",
            "a container on the machine can read the credentials of its role",
            "metadata_options = {\n  http_put_response_hop_limit = 1\n}",
            unsafe="[2-9]|\\d\\d+",
        ),
    ],
    "notebook_accepts_old_metadata_service": [
        _off(
            "aws_sagemaker_notebook_instance",
            "instance_metadata_service_configuration.minimum_instance_metadata_service_version",
            "a request forgery in the notebook can read the credentials of its role",
            'instance_metadata_service_configuration {\n  minimum_instance_metadata_service_version = "2"\n}',
            unsafe="1",
        ),
    ],
    "warehouse_default_database_name": [
        _off(
            "aws_redshift_cluster",
            "database_name",
            "every attack script tries the default name, dev, first",
            'database_name = "orders"',
            unsafe="dev",
            unless_resource_sets=(
                "snapshot_identifier",
                "snapshot_arn",
            ),
        ),
    ],
    "database_on_default_port": [
        _off(
            (
                "aws_db_instance",
                "aws_rds_cluster",
            ),
            "port",
            "every scanner tries the default port first",
            "port = 53306",
            unsafe="3306|5432|1433|1521|50000",
        ),
        _off(
            (
                "aws_elasticache_cluster",
                "aws_elasticache_replication_group",
            ),
            "port",
            "every scanner tries the default port first",
            "port = 56379",
            unsafe="6379|11211",
        ),
        _off(
            "aws_redshift_cluster",
            "port",
            "every scanner tries the default port first",
            "port = 55439",
            unsafe="5439",
        ),
    ],
    "broker_in_one_zone": [
        _off(
            "aws_mq_broker",
            "deployment_mode",
            "messages stop when its zone does",
            'deployment_mode = "ACTIVE_STANDBY_MULTI_AZ"',
            unsafe="SINGLE_INSTANCE",
        ),
    ],
    "broker_metrics_too_coarse": [
        _off(
            "aws_msk_cluster",
            "enhanced_monitoring",
            "nothing shows which broker is running out of disk or falling behind",
            'enhanced_monitoring = "PER_BROKER"',
            unsafe="DEFAULT",
        ),
    ],
    "stream_keeps_records_one_day": [
        _off(
            "aws_kinesis_stream",
            "retention_period",
            "a consumer that is down for a weekend loses records",
            "retention_period = 168",
            unsafe="\\d\\d|1[0-5]\\d|16[0-7]",
        ),
    ],
    "web_acl_metrics_off": [
        _bad(
            (
                "aws_wafv2_web_acl",
                "aws_wafv2_rule_group",
            ),
            "visibility_config.cloudwatch_metrics_enabled",
            "no alarm can tell that the firewall is refusing an attack",
            "cloudwatch_metrics_enabled = true",
        ),
        _bad(
            (
                "aws_wafv2_web_acl",
                "aws_wafv2_rule_group",
            ),
            "rule.visibility_config.cloudwatch_metrics_enabled",
            "no alarm can tell that the rule is refusing an attack",
            "cloudwatch_metrics_enabled = true",
        ),
    ],
    "connections_cut_on_removal": [
        _off(
            "aws_elb",
            "connection_draining",
            "requests in progress are cut when a machine leaves",
            "connection_draining = true",
        ),
    ],
    "target_group_in_clear": [
        _bad(
            (
                "aws_lb_target_group",
                "aws_alb_target_group",
            ),
            "protocol",
            "the traffic between the load balancer and the machines is not encrypted",
            'protocol = "HTTPS"',
            unsafe="HTTP",
        ),
    ],
    "customer_managed_key_missing": [
        _off(types, path, _OWN_KEY, f"{path.rsplit('.', 1)[-1]} = aws_kms_key.main.arn", unsafe="")
        for types, path in (
            ("aws_cloudwatch_log_group", "kms_key_id"),
            ("aws_cloudtrail", "kms_key_id"),
            ("aws_secretsmanager_secret", "kms_key_id"),
            ("aws_ecr_repository", "encryption_configuration.kms_key"),
            ("aws_sagemaker_endpoint_configuration", "kms_key_arn"),
            ("aws_sagemaker_notebook_instance", "kms_key_id"),
            ("aws_sagemaker_domain", "kms_key_id"),
            ("aws_backup_vault", "kms_key_arn"),
            ("aws_codebuild_project", "encryption_key"),
            ("aws_codeartifact_domain", "encryption_key"),
            ("aws_kinesis_video_stream", "kms_key_id"),
            ("aws_memorydb_cluster", "kms_key_arn"),
            ("aws_docdb_cluster", "kms_key_id"),
            ("aws_neptune_cluster", "kms_key_arn"),
            ("aws_redshift_cluster", "kms_key_id"),
            ("aws_dynamodb_table", "server_side_encryption.kms_key_arn"),
            ("aws_ebs_volume", "kms_key_id"),
            ("aws_efs_file_system", "kms_key_id"),
            ("aws_fsx_lustre_file_system", "kms_key_id"),
            ("aws_fsx_ontap_file_system", "kms_key_id"),
            ("aws_fsx_openzfs_file_system", "kms_key_id"),
            ("aws_fsx_windows_file_system", "kms_key_id"),
            ("aws_mq_broker", "encryption_options.kms_key_id"),
            ("aws_apprunner_service", "encryption_configuration.kms_key"),
            ("aws_dms_replication_instance", "kms_key_arn"),
            ("aws_elasticache_replication_group", "kms_key_id"),
            ("aws_scheduler_schedule", "kms_key_arn"),
            ("aws_keyspaces_table", "encryption_specification.kms_key_identifier"),
            ("aws_timestreamwrite_database", "kms_key_id"),
            ("aws_db_instance_automated_backups_replication", "kms_key_id"),
            ("aws_db_instance", "kms_key_id"),
            ("aws_rds_cluster", "kms_key_id"),
            ("aws_kinesis_stream", "kms_key_id"),
            ("aws_opensearch_domain", "encrypt_at_rest.kms_key_id"),
            ("aws_elasticsearch_domain", "encrypt_at_rest.kms_key_id"),
            ("aws_msk_cluster", "encryption_info.encryption_at_rest_kms_key_arn"),
            ("aws_dms_endpoint", "kms_key_arn"),
            ("aws_workspaces_workspace", "volume_encryption_key"),
            ("aws_appflow_flow", "kms_arn"),
            ("aws_appflow_connector_profile", "kms_arn"),
            ("aws_comprehend_entity_recognizer", "model_kms_key_id"),
            ("aws_comprehend_entity_recognizer", "volume_kms_key_id"),
            ("aws_bedrockagent_agent", "customer_encryption_key_arn"),
            ("aws_cloudtrail_event_data_store", "kms_key_id"),
            ("aws_codepipeline", "artifact_store.encryption_key.id"),
            ("aws_kendra_index", "server_side_encryption_configuration.kms_key_id"),
            ("aws_redshiftserverless_namespace", "kms_key_id"),
            ("aws_ebs_snapshot_copy", "kms_key_id"),
            ("aws_mwaa_environment", "kms_key"),
            ("aws_kinesis_firehose_delivery_stream", "server_side_encryption.key_arn"),
            ("aws_ami_copy", "kms_key_id"),
            ("aws_networkfirewall_rule_group", "encryption_configuration.key_id"),
            ("aws_networkfirewall_firewall_policy", "encryption_configuration.key_id"),
            ("aws_networkfirewall_firewall", "encryption_configuration.key_id"),
            ("aws_dms_s3_endpoint", "kms_key_arn"),
            ("aws_memorydb_snapshot", "kms_key_arn"),
            ("aws_dynamodb_table_replica", "kms_key_arn"),
            ("aws_s3_object_copy", "kms_key_id"),
            ("aws_imagebuilder_component", "kms_key_id"),
        )
    ],
    "queue_without_customer_managed_key": [
        _off(
            "aws_sqs_queue",
            "kms_master_key_id",
            _OWN_KEY,
            "kms_master_key_id = aws_kms_key.queue.arn",
            unsafe="",
            unless_set=("sqs_managed_sse_enabled",),
        ),
        _bad(
            "aws_sqs_queue",
            "kms_master_key_id",
            "an empty key leaves the queue without a KMS key",
            "kms_master_key_id = aws_kms_key.queue.arn",
            unsafe="(?:)",
        ),
    ],
    "athena_results_not_encrypted": [
        _off(
            "aws_athena_workgroup",
            "configuration.result_configuration.encryption_configuration.encryption_option",
            "query results are written without the encryption this workgroup could impose",
            'encryption_configuration {\n  encryption_option = "SSE_KMS"\n}',
            unsafe="",
        ),
        _off(
            "aws_athena_database",
            "encryption_configuration.encryption_option",
            "query results are written without the encryption this database could impose",
            'encryption_configuration {\n  encryption_option = "SSE_KMS"\n}',
            unsafe="",
        ),
    ],
    "build_artifacts_not_encrypted": [
        _bad(
            "aws_codebuild_project",
            "artifacts.encryption_disabled",
            "the artifacts are stored in clear",
            "encryption_disabled = false",
            unsafe="true",
        ),
        _bad(
            "aws_codebuild_project",
            "secondary_artifacts.encryption_disabled",
            "the artifacts are stored in clear",
            "encryption_disabled = false",
            unsafe="true",
        ),
    ],
    "tracing_not_enabled": [
        _off(
            "aws_api_gateway_stage",
            "xray_tracing_enabled",
            "a slow or failing request cannot be followed through the services behind the API",
            "xray_tracing_enabled = true",
        ),
        _off(
            "aws_lambda_function",
            "tracing_config.mode",
            "a slow or failing call cannot be followed through the services it uses",
            'tracing_config {\n  mode = "Active"\n}',
            unsafe="PassThrough",
        ),
        _off(
            "aws_sfn_state_machine",
            "tracing_configuration.enabled",
            "a slow or failing execution cannot be followed through the services it uses",
            "tracing_configuration {\n  enabled = true\n}",
        ),
        _off(
            "aws_appsync_graphql_api",
            "xray_enabled",
            "a slow or failing query cannot be followed through its resolvers",
            "xray_enabled = true",
        ),
    ],
    "function_without_dead_letter_queue": [
        _off(
            "aws_lambda_function",
            "dead_letter_config.target_arn",
            "an event that fails three times in asynchronous mode is lost without a trace",
            "dead_letter_config {\n  target_arn = aws_sqs_queue.failed.arn\n}",
            unsafe="",
        ),
    ],
    "api_client_certificate_missing": [
        _off(
            "aws_api_gateway_stage",
            "client_certificate_id",
            "the backend cannot tell a call from this API from a direct one",
            "client_certificate_id = aws_api_gateway_client_certificate.main.id",
            unsafe="",
        ),
    ],
    "api_compression_not_set": [
        _off(
            "aws_api_gateway_rest_api",
            "minimum_compression_size",
            "responses are sent uncompressed, which costs transfer and time",
            "minimum_compression_size = 1024",
            unsafe=r"-\d+|1048576\d+",
        ),
    ],
    "api_cache_not_encrypted": [
        _off(
            "aws_appsync_api_cache",
            "at_rest_encryption_enabled",
            "cached answers, which may hold personal data, sit on disk in clear",
            "at_rest_encryption_enabled = true",
        ),
        _off(
            "aws_appsync_api_cache",
            "transit_encryption_enabled",
            "cached answers cross the network in clear",
            "transit_encryption_enabled = true",
        ),
        _off(
            "aws_api_gateway_method_settings",
            "settings.cache_data_encrypted",
            "cached responses are stored in clear",
            "cache_data_encrypted = true",
            only_when={"caching_enabled": "true"},
        ),
    ],
    "api_metrics_disabled": [
        _off(
            "aws_api_gateway_method_settings",
            "settings.metrics_enabled",
            "nothing counts the errors and the latency of each method",
            "metrics_enabled = true",
        ),
    ],
    "instance_group_without_tags": [
        _off(
            "aws_autoscaling_group",
            "tag.key",
            "the machines it starts belong to nobody in the bill and in the inventory",
            'tag {\n  key                 = "Team"\n  value               = "platform"\n'
            "  propagate_at_launch = true\n}",
            unsafe="",
            unless_resource_sets=("tags",),
        ),
    ],
    "password_policy_too_weak": [
        _bad(
            "aws_iam_account_password_policy",
            "allow_users_to_change_password",
            "a user whose password leaked cannot replace it",
            "allow_users_to_change_password = true",
        ),
        *(
            _off(
                "aws_iam_account_password_policy",
                argument,
                "passwords are easier to guess",
                f"{argument} = true",
            )
            for argument in (
                "require_lowercase_characters",
                "require_uppercase_characters",
                "require_numbers",
                "require_symbols",
            )
        ),
    ],
    "password_reuse_allowed": [
        _off(
            "aws_iam_account_password_policy",
            "password_reuse_prevention",
            "a password that leaked once can come back; the CIS benchmark asks for 24",
            "password_reuse_prevention = 24",
            unsafe=r"\d|1\d|2[0-3]",
        ),
    ],
    "password_never_expires": [
        _off(
            "aws_iam_account_password_policy",
            "max_password_age",
            "a password that leaked stays valid until someone notices",
            "max_password_age = 90",
            unsafe=r"0|9[1-9]|[1-9]\d\d+",
        ),
    ],
    "trail_not_sent_to_cloudwatch": [
        _off(
            "aws_cloudtrail",
            "cloud_watch_logs_group_arn",
            "no alarm can watch what the trail records",
            'cloud_watch_logs_group_arn = "${aws_cloudwatch_log_group.trail.arn}:*"',
            unsafe="",
        ),
    ],
    "trail_without_object_events": [
        _off(
            "aws_cloudtrail",
            "event_selector.data_resource.type",
            "reads and writes of S3 objects leave no record",
            'event_selector {\n  read_write_type = "All"\n  data_resource {\n'
            '    type   = "AWS::S3::Object"\n    values = ["arn:aws:s3"]\n  }\n}',
            unsafe="",
            unless_resource_sets=("advanced_event_selector",),
        ),
        _bad(
            "aws_cloudtrail",
            "event_selector.read_write_type",
            "half of the reads and writes leave no record",
            'read_write_type = "All"',
            unsafe="ReadOnly|WriteOnly",
        ),
    ],
    "log_retention_not_set": [
        _off(
            "aws_cloudwatch_log_group",
            "retention_in_days",
            "the logs are kept, and billed, forever",
            "retention_in_days = 365",
            unsafe="0",
        ),
    ],
    "point_in_time_recovery_not_enabled": [
        _off(
            "aws_dynamodb_table",
            "point_in_time_recovery.enabled",
            "a bad write cannot be undone: there is no earlier state to restore",
            "point_in_time_recovery {\n  enabled = true\n}",
            unsafe="",
        ),
    ],
    "detailed_monitoring_not_enabled": [
        _off(
            ("aws_instance", "module:terraform-aws-modules/ec2-instance/aws"),
            "monitoring",
            "metrics arrive every five minutes, so an alarm reacts late",
            "monitoring = true",
        ),
        _off(
            "aws_launch_template",
            "monitoring.enabled",
            "metrics arrive every five minutes, so scaling and alarms react late",
            "monitoring {\n  enabled = true\n}",
        ),
        _bad(
            "aws_launch_configuration",
            "enable_monitoring",
            "metrics arrive every five minutes, so scaling and alarms react late",
            "enable_monitoring = true",
        ),
    ],
    "container_insights_not_enabled": [
        _off(
            "aws_ecs_cluster",
            "setting.value",
            "no metric tells which task ran out of memory or CPU",
            'setting {\n  name  = "containerInsights"\n  value = "enabled"\n}',
            unsafe="disabled",
        ),
    ],
    "task_network_mode_shared": [
        _bad(
            "aws_ecs_task_definition",
            "pid_mode",
            "the containers see every process of the host and may read its secrets",
            'pid_mode = "task"',
            unsafe="host",
        ),
        _bad(
            "aws_ecs_task_definition",
            "ipc_mode",
            "the containers share the memory segments of every process of the host",
            'ipc_mode = "none"',
            unsafe="host",
        ),
        _off(
            "aws_ecs_task_definition",
            "network_mode",
            "tasks share the network of the host, so no security group separates them",
            'network_mode = "awsvpc"',
            unsafe="bridge|host",
        ),
    ],
    "image_tag_mutable": [
        _off(
            "aws_ecr_repository",
            "image_tag_mutability",
            "a tag that was reviewed can later point at another image",
            'image_tag_mutability = "IMMUTABLE"',
            unsafe="MUTABLE",
        ),
    ],
    "image_scan_not_enabled": [
        _off(
            "aws_ecr_repository",
            "image_scanning_configuration.scan_on_push",
            "images with known vulnerabilities are not reported when they arrive",
            "image_scanning_configuration {\n  scan_on_push = true\n}",
        ),
    ],
    "cluster_logs_not_enabled": [
        _bad(
            "aws_ecs_cluster",
            "configuration.execute_command_configuration.logging",
            "nothing records the commands run inside the containers",
            'logging = "DEFAULT"',
            unsafe="NONE",
        ),
        _off(
            "aws_eks_cluster",
            "enabled_cluster_log_types",
            "nothing records who called the Kubernetes API",
            'enabled_cluster_log_types = ["api", "audit", "authenticator"]',
            unsafe="",
        ),
    ],
    "cluster_secrets_not_encrypted": [
        _off(
            "aws_eks_cluster",
            "encryption_config.resources",
            "Kubernetes secrets have no envelope encryption with a key of your own",
            'encryption_config {\n  resources = ["secrets"]\n  provider {\n'
            "    key_arn = aws_kms_key.eks.arn\n  }\n}",
            unsafe="",
        ),
    ],
    "node_ssh_open_to_all_sources": [
        _off(
            "aws_eks_node_group",
            "remote_access.source_security_group_ids",
            "EKS opens port 22 of the nodes to the whole internet when no group is named",
            "source_security_group_ids = [aws_security_group.bastion.id]",
            unsafe="",
            optional_blocks=("remote_access",),
        ),
    ],
    "cache_without_backup": [
        _off(
            "aws_elasticache_cluster",
            "snapshot_retention_limit",
            "the cache has no backup to restore from",
            "snapshot_retention_limit = 7",
            unsafe="0",
            only_when_resource={"engine": "redis|valkey"},
        ),
        _off(
            "aws_memorydb_cluster",
            "snapshot_retention_limit",
            "the cluster has no backup to restore from",
            "snapshot_retention_limit = 7",
            unsafe="0",
        ),
    ],
    "cache_outside_vpc": [
        _off(
            ("aws_elasticache_cluster", "aws_elasticache_replication_group"),
            "subnet_group_name",
            "the cache lands in the default VPC, beside everything else",
            "subnet_group_name = aws_elasticache_subnet_group.main.name",
            unsafe="",
            unless_resource_sets=("replication_group_id", "global_replication_group_id"),
        ),
    ],
    "automatic_failover_not_enabled": [
        _off(
            "aws_elasticache_replication_group",
            "automatic_failover_enabled",
            "the cache stays down until someone promotes a replica",
            "automatic_failover_enabled = true",
        ),
    ],
    "search_logs_disabled": [
        _off(
            ("aws_elasticsearch_domain", "aws_opensearch_domain"),
            "log_publishing_options.log_type",
            "slow queries and access leave no log",
            "log_publishing_options {\n  cloudwatch_log_group_arn = "
            'aws_cloudwatch_log_group.search.arn\n  log_type = "AUDIT_LOGS"\n}',
            unsafe="",
        ),
        _bad(
            ("aws_elasticsearch_domain", "aws_opensearch_domain"),
            "log_publishing_options.enabled",
            "slow queries and access leave no log",
            "enabled = true",
        ),
    ],
    "search_nodes_talk_in_clear": [
        _off(
            ("aws_elasticsearch_domain", "aws_opensearch_domain"),
            "node_to_node_encryption.enabled",
            "the nodes exchange documents in clear",
            "node_to_node_encryption {\n  enabled = true\n}",
        ),
    ],
    "load_balancer_logs_disabled": [
        # access_logging_missing reports an application load balancer without the block.
        _off(
            ("aws_lb", "aws_alb"),
            "access_logs.enabled",
            "the requests it served are not recorded",
            "enabled = true",
            optional_blocks=("access_logs",),
        ),
        _off(
            "aws_lb",
            "access_logs.bucket",
            "the connections it served are not recorded",
            "access_logs {\n  bucket  = aws_s3_bucket.logs.id\n  enabled = true\n}",
            unsafe="",
            only_when_resource={"load_balancer_type": "network"},
        ),
        _off(
            "aws_elb",
            "access_logs.bucket",
            "the requests it served are not recorded",
            "access_logs {\n  bucket = aws_s3_bucket.logs.id\n}",
            unsafe="",
        ),
        _bad(
            "aws_elb",
            "access_logs.enabled",
            "the requests it served are not recorded",
            "enabled = true",
        ),
    ],
    "invalid_headers_not_dropped": [
        _off(
            ("aws_lb", "aws_alb"),
            "drop_invalid_header_fields",
            "malformed headers reach the application, which request smuggling relies on",
            "drop_invalid_header_fields = true",
            only_when_resource={"load_balancer_type": "|application"},
        ),
    ],
    "load_balancer_deletion_allowed": [
        _off(
            ("aws_lb", "aws_alb"),
            "enable_deletion_protection",
            "one wrong apply deletes the entry point and its DNS name",
            "enable_deletion_protection = true",
        ),
    ],
    "graph_database_iam_auth_disabled": [
        _off(
            "aws_neptune_cluster",
            "iam_database_authentication_enabled",
            "whoever reaches the cluster on the network can query it",
            "iam_database_authentication_enabled = true",
        ),
    ],
    # rds_iam_auth_disabled judges the resources themselves.
    "database_iam_auth_disabled": [
        _off(
            module,
            "iam_database_authentication_enabled",
            "every client signs in with a password that nothing rotates",
            "iam_database_authentication_enabled = true",
            only_when_resource=engine,
        )
        for module, engine in (
            ("module:terraform-aws-modules/rds-aurora/aws", {"engine": "|aurora.*"}),
            ("module:terraform-aws-modules/rds/aws", {"engine": "aurora.*|mysql|postgres"}),
            (
                "module:terraform-aws-modules/rds/aws",
                # MariaDB accepts IAM sign-in since 10.6.
                {"engine": "mariadb", "engine_version": r"|10\.(?:[6-9]|1\d)(?:\..*)?|1[1-9].*"},
            ),
        )
    ],
    "database_logs_not_exported": [
        _bad(
            "aws_docdb_cluster_parameter_group",
            "parameter.value",
            "the cluster records no sign-in and no schema change",
            'value = "enabled"',
            unsafe="disabled",
            only_when={"name": "audit_logs"},
        ),
        _off(
            (
                "aws_db_instance",
                "aws_rds_cluster",
                "aws_docdb_cluster",
            ),
            "enabled_cloudwatch_logs_exports",
            "the database logs stay on the server, out of reach of alarms",
            'enabled_cloudwatch_logs_exports = ["audit"]',
            unsafe="",
        ),
        _off(
            "aws_neptune_cluster",
            "enable_cloudwatch_logs_exports",
            "the audit log stays on the server, out of reach of alarms",
            'enable_cloudwatch_logs_exports = ["audit"]',
            unsafe="",
        ),
    ],
    "minor_upgrades_disabled": [
        _bad(
            "aws_elastic_beanstalk_environment",
            "setting.value",
            "security fixes of the platform wait for someone to apply them",
            'value = "true"',
            unsafe="(?i:false)",
            only_when={"name": "ManagedActionsEnabled"},
        ),
        _bad(
            (
                "aws_db_instance",
                "aws_rds_cluster_instance",
                "aws_elasticache_cluster",
                "aws_elasticache_replication_group",
                "aws_neptune_cluster_instance",
                "aws_dms_replication_instance",
                "aws_memorydb_cluster",
            ),
            "auto_minor_version_upgrade",
            "security fixes of the engine wait for someone to apply them",
            "auto_minor_version_upgrade = true",
        ),
        _off(
            "aws_mq_broker",
            "auto_minor_version_upgrade",
            "security fixes of the engine wait for someone to apply them",
            "auto_minor_version_upgrade = true",
        ),
        _bad(
            "aws_redshift_cluster",
            "allow_version_upgrade",
            "security fixes of the engine wait for someone to apply them",
            "allow_version_upgrade = true",
        ),
    ],
    "database_deletion_protection_off": [
        _off(
            ("aws_db_instance", "aws_rds_cluster", "aws_docdb_cluster", "aws_neptune_cluster"),
            "deletion_protection",
            "one call to the API deletes the database",
            "deletion_protection = true",
        ),
        _off(
            "aws_dynamodb_table",
            "deletion_protection_enabled",
            "one call to the API deletes the table",
            "deletion_protection_enabled = true",
        ),
    ],
    "snapshot_tags_not_copied": [
        _off(
            (
                "aws_fsx_windows_file_system",
                "aws_fsx_lustre_file_system",
                "aws_fsx_openzfs_file_system",
            ),
            "copy_tags_to_backups",
            "backups lose the tags that say whose data they hold",
            "copy_tags_to_backups = true",
        ),
        _off(
            ("aws_db_instance", "aws_rds_cluster", "aws_neptune_cluster"),
            "copy_tags_to_snapshot",
            "snapshots lose the tags that say whose data they hold",
            "copy_tags_to_snapshot = true",
        ),
    ],
    "database_backup_too_short": [
        _off(
            ("aws_rds_cluster", "aws_docdb_cluster", "aws_neptune_cluster"),
            "backup_retention_period",
            "backups are kept for one day, so a mistake found on Monday cannot be undone",
            "backup_retention_period = 7",
            unsafe="[0-6]",
        ),
        _off(
            "aws_redshift_cluster",
            "automated_snapshot_retention_period",
            "snapshots are kept for one day, so a mistake found on Monday cannot be undone",
            "automated_snapshot_retention_period = 7",
            unsafe="[0-6]",
        ),
        _bad(
            "aws_db_instance",
            "backup_retention_period",
            "a mistake found a week later cannot be undone",
            "backup_retention_period = 7",
            unsafe="[1-6]",
        ),
    ],
    "notebook_root_access": [
        _off(
            "aws_sagemaker_notebook_instance",
            "root_access",
            "code run in the notebook can change the machine itself",
            'root_access = "Disabled"',
            unsafe="Enabled",
        ),
    ],
    "session_too_long": [
        _bad(
            "aws_ssoadmin_permission_set",
            "session_duration",
            "a stolen session stays valid for hours",
            'session_duration = "PT1H"',
            unsafe=r"PT(?:[2-9]|1[0-2])H.*|PT1H\d+M",
        ),
        _bad(
            "aws_iam_role",
            "max_session_duration",
            "a stolen session stays valid for hours",
            "max_session_duration = 3600",
            unsafe=r"(?!3600)\d{4,}",
        ),
    ],
    "stack_without_notifications": [
        _off(
            "aws_cloudformation_stack",
            "notification_arns",
            "nobody is told when the stack fails or is deleted",
            "notification_arns = [aws_sns_topic.operations.arn]",
            unsafe="",
        ),
    ],
    "stack_not_retained": [
        _off(
            "aws_cloudformation_stack_set_instance",
            "retain_stack",
            "removing the instance from Terraform deletes the stack and its resources",
            "retain_stack = true",
        ),
    ],
    "api_access_logs_disabled": [
        _off(
            ("aws_api_gateway_stage", "aws_apigatewayv2_stage"),
            "access_log_settings.destination_arn",
            "nothing records who called the API",
            "access_log_settings {\n  destination_arn = aws_cloudwatch_log_group.api.arn\n"
            '  format          = "$context.requestId $context.status"\n}',
            unsafe="",
        ),
    ],
    "cors_admits_every_header": [
        _bad(
            types,
            "cors_rule.allowed_headers",
            "a page of an allowed origin may send any header, those that sign requests included",
            'allowed_headers = ["Content-Type"]',
            unsafe=r".*\*.*",
        )
        for types in (
            (
                "aws_s3_bucket",
                "aws_s3_bucket_cors_configuration",
                "module:terraform-aws-modules/s3-bucket/aws",
            ),
        )
    ],
    "instance_in_default_security_group": [
        _off(
            "aws_instance",
            "vpc_security_group_ids",
            "the instance joins the default group of the VPC, with everything else that named none",
            "vpc_security_group_ids = [aws_security_group.app.id]",
            unsafe="",
            unless_resource_sets=(
                "security_groups",
                "network_interface",
                "primary_network_interface",
                "launch_template",
            ),
        ),
    ],
    "alarm_tells_nobody": [
        _bad(
            "aws_cloudwatch_metric_alarm",
            "actions_enabled",
            "the alarm changes state and runs none of its actions",
            "actions_enabled = true",
        ),
        _off(
            "aws_cloudwatch_metric_alarm",
            "alarm_actions",
            "it changes colour in the console and reaches nobody",
            "alarm_actions = [aws_sns_topic.operations.arn]",
            unsafe="",
            unless_resource_sets=("ok_actions", "insufficient_data_actions"),
        ),
        _off(
            "google_monitoring_alert_policy",
            "notification_channels",
            "it opens an incident in the console and reaches nobody",
            "notification_channels = [google_monitoring_notification_channel.email.id]",
            unsafe="",
        ),
        _off(
            (
                "azurerm_monitor_activity_log_alert",
                "azurerm_monitor_metric_alert",
            ),
            "action.action_group_id",
            "it shows in the portal and reaches nobody",
            "action {\n  action_group_id = azurerm_monitor_action_group.operations.id\n}",
            unsafe="",
        ),
    ],
    "flow_log_partial": [
        _bad(
            "aws_flow_log",
            "traffic_type",
            "half of the connections leave no record",
            'traffic_type = "ALL"',
            unsafe="ACCEPT|REJECT",
        ),
    ],
    "vpc_flow_logs_not_enabled_in_module": [
        _off(
            "module:terraform-aws-modules/vpc/aws",
            "enable_flow_log",
            "nothing records who talked to whom on the network",
            "enable_flow_log = true",
        ),
    ],
    "public_subnets_in_module": [
        _bad(
            "module:terraform-aws-modules/vpc/aws",
            "map_public_ip_on_launch",
            "every machine started in the public subnets gets a public address",
            "map_public_ip_on_launch = false",
            unsafe="true",
        ),
    ],
    "bucket_versioning_not_enabled_in_module": [
        _off(
            "module:terraform-aws-modules/s3-bucket/aws",
            "versioning.enabled",
            "an overwritten or deleted object cannot be brought back",
            "versioning = {\n  enabled = true\n}",
            unsafe="false|Suspended",
        ),
    ],
    "termination_protection_off": [
        _off(
            "aws_networkfirewall_firewall",
            "delete_protection",
            "one call to the API removes the firewall from the path of the traffic",
            "delete_protection = true",
        ),
        _off(
            "aws_emr_cluster",
            "termination_protection",
            "one call to the API ends the cluster and loses the data on its disks",
            "termination_protection = true",
        ),
    ],
    "workflow_logs_disabled": [
        _off(
            "aws_mwaa_environment",
            "logging_configuration.scheduler_logs.enabled",
            "a workflow that never starts leaves no trace",
            'scheduler_logs {\n  enabled   = true\n  log_level = "WARNING"\n}',
        ),
        _off(
            "aws_mwaa_environment",
            "logging_configuration.webserver_logs.enabled",
            "nothing records who signed in to Airflow",
            'webserver_logs {\n  enabled   = true\n  log_level = "WARNING"\n}',
        ),
        _off(
            "aws_sfn_state_machine",
            "logging_configuration.level",
            "a failed execution leaves nothing to read once its history expires",
            'logging_configuration {\n  level = "ERROR"\n}',
            unsafe="OFF",
        ),
        _off(
            "aws_appsync_graphql_api",
            "log_config.field_log_level",
            "failed queries leave no record",
            'log_config {\n  field_log_level = "ERROR"\n}',
            unsafe="NONE",
        ),
        _off(
            "aws_mq_broker",
            "logs.general",
            "nothing records who connected to the broker",
            "logs {\n  general = true\n}",
        ),
        _bad(
            "aws_codebuild_project",
            "logs_config.cloudwatch_logs.status",
            "a failed or tampered build leaves nothing to read",
            'status = "ENABLED"',
            unsafe="DISABLED",
        ),
    ],
    "accelerator_flow_logs_disabled": [
        _off(
            "aws_globalaccelerator_accelerator",
            "attributes.flow_logs_enabled",
            "nothing records the traffic that enters through the accelerator",
            "attributes {\n  flow_logs_enabled = true\n}",
        ),
    ],
    "delivery_stream_not_encrypted": [
        _off(
            "aws_kinesis_firehose_delivery_stream",
            "server_side_encryption.enabled",
            "records waiting for delivery are stored in clear",
            "server_side_encryption {\n  enabled = true\n}",
            unless_resource_sets=("kinesis_source_configuration",),
        ),
    ],
    "transfer_server_public": [
        _off(
            "aws_transfer_server",
            "endpoint_type",
            "the server answers the whole internet; a VPC endpoint can carry a security group",
            'endpoint_type = "VPC"',
            unsafe="PUBLIC",
        ),
    ],
    "ecs_service_public_address": [
        _bad(
            "aws_ecs_service",
            "network_configuration.assign_public_ip",
            "every task gets a public address, with only its security group in front",
            "assign_public_ip = false",
            unsafe="true",
        ),
    ],
    "build_runs_privileged": [
        _bad(
            "aws_codebuild_project",
            "environment.privileged_mode",
            "the build controls the Docker daemon of its host; only image builds need it",
            "privileged_mode = false",
            unsafe="true",
        ),
    ],
    "organization_without_guardrails": [
        _bad(
            "aws_organizations_organization",
            "feature_set",
            "no service control policy can limit what an account may do",
            'feature_set = "ALL"',
            unsafe="CONSOLIDATED_BILLING",
        ),
    ],
    "certificate_hidden_from_public_logs": [
        _bad(
            "aws_acm_certificate",
            "options.certificate_transparency_logging_preference",
            "browsers may refuse the certificate, and nobody notices one issued by mistake",
            'certificate_transparency_logging_preference = "ENABLED"',
            unsafe="DISABLED",
            # A private authority never publishes its certificates.
            unless_resource_sets=("certificate_authority_arn",),
        ),
    ],
    "kms_key_disabled": [
        _bad(
            "aws_kms_key",
            "is_enabled",
            "nothing encrypted with the key can be read",
            "is_enabled = true",
        ),
    ],
    "network_admits_unapproved_accounts": [
        _bad(
            "aws_vpc_endpoint_service",
            "acceptance_required",
            "an allowed account connects without anyone approving it",
            "acceptance_required = true",
        ),
        _bad(
            "aws_ec2_transit_gateway",
            "auto_accept_shared_attachments",
            "an account the gateway is shared with joins the network without anyone approving it",
            'auto_accept_shared_attachments = "disable"',
            unsafe="enable",
        ),
    ],
    "identity_pool_admits_guests": [
        _bad(
            "aws_cognito_identity_pool",
            "allow_unauthenticated_identities",
            "anyone receives AWS credentials without signing in",
            "allow_unauthenticated_identities = false",
            unsafe="true",
        ),
    ],
    "database_in_one_zone": [
        _off(
            "aws_db_instance",
            "multi_az",
            "the database stops when its zone does, and during each maintenance",
            "multi_az = true",
            unless_resource_sets=("replicate_source_db",),
        ),
        _off(
            "aws_dms_replication_instance",
            "multi_az",
            "the replication stops when its zone does",
            "multi_az = true",
        ),
    ],
    "enhanced_monitoring_not_enabled": [
        _off(
            ("aws_db_instance", "aws_rds_cluster_instance"),
            "monitoring_interval",
            "nothing shows which process of the server uses its memory and its CPU",
            "monitoring_interval = 60",
            unsafe="0",
        ),
    ],
    "performance_insights_not_enabled": [
        _off(
            ("aws_db_instance", "aws_rds_cluster_instance"),
            "performance_insights_enabled",
            "nothing shows which query slows the database down",
            "performance_insights_enabled = true",
        ),
    ],
    "database_default_admin_name": [
        _bad(
            types,
            argument,
            "the name every password-guessing tool tries first",
            f'{argument} = "orders_owner"',
            unsafe="(?i:admin|administrator|awsuser|master|postgres|root|sa)",
        )
        for types, argument in (
            ("aws_db_instance", "username"),
            (("aws_rds_cluster", "aws_redshift_cluster", "aws_docdb_cluster"), "master_username"),
        )
    ],
    "cross_zone_balancing_off": [
        _bad(
            "aws_elb",
            "cross_zone_load_balancing",
            "a zone with fewer machines receives as much traffic as the others",
            "cross_zone_load_balancing = true",
        ),
        _off(
            ("aws_lb", "aws_alb"),
            "enable_cross_zone_load_balancing",
            "a zone with fewer machines receives as much traffic as the others",
            "enable_cross_zone_load_balancing = true",
            only_when_resource={"load_balancer_type": "network|gateway"},
        ),
    ],
    "request_smuggling_only_monitored": [
        _bad(
            ("aws_lb", "aws_alb", "aws_elb"),
            "desync_mitigation_mode",
            "ambiguous requests reach the application, which may read them another way",
            'desync_mitigation_mode = "defensive"',
            unsafe="monitor",
        ),
    ],
    "warehouse_traffic_leaves_vpc": [
        _off(
            "aws_redshift_cluster",
            "enhanced_vpc_routing",
            "COPY and UNLOAD travel outside the VPC, past its flow logs and endpoint policies",
            "enhanced_vpc_routing = true",
        ),
        _off(
            "aws_redshift_cluster",
            "cluster_subnet_group_name",
            "nothing says which subnets the warehouse runs in",
            "cluster_subnet_group_name = aws_redshift_subnet_group.main.name",
            unsafe="",
        ),
    ],
    "search_domain_outside_vpc": [
        _off(
            ("aws_opensearch_domain", "aws_elasticsearch_domain"),
            "vpc_options.subnet_ids",
            "the domain has a public endpoint, with only its access policy in front",
            "vpc_options {\n  subnet_ids = aws_subnet.private[*].id\n}",
            unsafe="",
        ),
    ],
    "cache_without_password": [
        _off(
            "aws_elasticache_replication_group",
            "auth_token",
            "every machine that reaches the port reads and writes the cache",
            "auth_token = var.cache_token",
            unsafe="",
            unless_resource_sets=("user_group_ids",),
        ),
    ],
    "service_talks_in_clear": [
        _bad(
            "azurerm_api_management_api",
            "protocols",
            "keys and data cross the network in clear",
            'protocols = ["https"]',
            unsafe="(?:.*,)?http(?:,.*)?",
        ),
        _bad(
            "aws_sns_topic_subscription",
            "protocol",
            "messages cross the internet in clear",
            'protocol = "https"',
            unsafe="http",
        ),
        _bad(
            "aws_elb",
            "listener.lb_protocol",
            "sessions and passwords cross the network in clear",
            'lb_protocol = "https"',
            unsafe="(?i:http)",
        ),
        _bad(
            "aws_docdb_cluster_parameter_group",
            "parameter.value",
            "clients may send their password and the data in clear",
            'value = "enabled"',
            unsafe="disabled",
            only_when={"name": "tls"},
        ),
        _bad(
            "aws_redshift_parameter_group",
            "parameter.value",
            "clients may send their password and the data in clear",
            'value = "true"',
            unsafe="false",
            only_when={"name": "require_ssl"},
        ),
        _off(
            "aws_ses_configuration_set",
            "delivery_options.tls_policy",
            "a mail server without TLS receives the messages in clear",
            'delivery_options {\n  tls_policy = "Require"\n}',
            unsafe="Optional",
        ),
        _bad(
            "azurerm_api_management_backend",
            "url",
            "the gateway sends requests and their tokens to the backend in clear",
            'url = "https://backend.example.com"',
            unsafe="http://.*",
        ),
        _off(
            "aws_dax_cluster",
            "cluster_endpoint_encryption_type",
            "requests and cached items cross the network in clear",
            'cluster_endpoint_encryption_type = "TLS"',
            unsafe="NONE",
        ),
        _bad(
            "aws_memorydb_cluster",
            "tls_enabled",
            "passwords and data cross the network in clear",
            "tls_enabled = true",
        ),
        _off(
            "aws_cloudsearch_domain",
            "endpoint_options.enforce_https",
            "the domain also answers over plain HTTP",
            "endpoint_options {\n  enforce_https = true\n}",
        ),
        _bad(
            "aws_transfer_server",
            "protocols",
            "FTP sends the password and the files in clear",
            'protocols = ["SFTP"]',
            unsafe="(?:.*,)?FTP(?:,.*)?",
        ),
        _bad(
            "aws_sagemaker_data_quality_job_definition",
            "network_config.enable_inter_container_traffic_encryption",
            "the containers of the job exchange the data in clear",
            "enable_inter_container_traffic_encryption = true",
        ),
    ],
    "glue_data_not_encrypted": [
        _bad(
            "aws_glue_data_catalog_encryption_settings",
            "data_catalog_encryption_settings.encryption_at_rest.catalog_encryption_mode",
            "the catalog is stored in clear",
            'catalog_encryption_mode = "SSE-KMS"',
            unsafe="DISABLED",
        ),
        _bad(
            "aws_glue_data_catalog_encryption_settings",
            "data_catalog_encryption_settings.connection_password_encryption"
            ".return_connection_password_encrypted",
            "the passwords of the connections are readable by whoever reads the catalog",
            "return_connection_password_encrypted = true",
        ),
        *(
            _off(
                "aws_glue_security_configuration",
                f"encryption_configuration.{block}.{argument}",
                "what the jobs write there is stored in clear",
                f'{argument} = "{fix}"',
                unsafe="DISABLED",
            )
            for block, argument, fix in (
                ("cloudwatch_encryption", "cloudwatch_encryption_mode", "SSE-KMS"),
                ("job_bookmarks_encryption", "job_bookmarks_encryption_mode", "CSE-KMS"),
                ("s3_encryption", "s3_encryption_mode", "SSE-KMS"),
            )
        ),
        _off(
            ("aws_glue_job", "aws_glue_crawler", "aws_glue_dev_endpoint"),
            "security_configuration",
            "logs and results are written without the encryption a security configuration imposes",
            "security_configuration = aws_glue_security_configuration.main.name",
            unsafe="",
        ),
    ],
    "model_reaches_internet": [
        _off(
            "aws_sagemaker_model",
            "enable_network_isolation",
            "the model container can send data anywhere",
            "enable_network_isolation = true",
        ),
    ],
    "distribution_without_default_page": [
        _off(
            "aws_cloudfront_distribution",
            "default_root_object",
            "a request for the root goes to the origin as it is, and a bucket may answer with the list "
            "of its files",
            'default_root_object = "index.html"',
            unsafe="",
        ),
    ],
    "config_records_partially": [
        _bad(
            "aws_config_configuration_recorder",
            "recording_group.all_supported",
            "changes to the other resource types leave no record",
            "all_supported = true",
        ),
        _off(
            "aws_config_configuration_recorder",
            "recording_group.include_global_resource_types",
            "changes to IAM leave no record, unless another region records them",
            "include_global_resource_types = true",
            optional_blocks=("recording_group",),
        ),
        _off(
            "aws_config_configuration_aggregator",
            "account_aggregation_source.all_regions",
            "what happens in the other regions is not gathered",
            "all_regions = true",
            optional_blocks=("account_aggregation_source",),
        ),
        _off(
            "aws_config_configuration_aggregator",
            "organization_aggregation_source.all_regions",
            "what happens in the other regions is not gathered",
            "all_regions = true",
            optional_blocks=("organization_aggregation_source",),
        ),
    ],
    "workgroup_settings_optional": [
        _bad(
            "aws_athena_workgroup",
            "configuration.enforce_workgroup_configuration",
            "a client can write its results elsewhere, without encryption",
            "enforce_workgroup_configuration = true",
        ),
    ],
    "broker_logs_not_enabled": [
        _off(
            "aws_msk_cluster",
            "logging_info.broker_logs.cloudwatch_logs.enabled",
            "a broker that fails leaves nothing to read",
            "logging_info {\n  broker_logs {\n    cloudwatch_logs {\n"
            "      enabled   = true\n      log_group = aws_cloudwatch_log_group.brokers.name\n"
            "    }\n  }\n}",
            optional_blocks=("broker_logs", "cloudwatch_logs"),
        ),
    ],
}

# --- Azure ------------------------------------------------------------------

_LINUX_AND_WINDOWS_APPS = (
    "azurerm_linux_web_app",
    "azurerm_linux_web_app_slot",
    "azurerm_linux_function_app",
    "azurerm_linux_function_app_slot",
    "azurerm_windows_web_app",
    "azurerm_windows_web_app_slot",
    "azurerm_windows_function_app",
    "azurerm_windows_function_app_slot",
)
_OLD_APPS = (
    "azurerm_app_service",
    "azurerm_app_service_slot",
    "azurerm_function_app",
    "azurerm_function_app_slot",
)
_APPS = (*_LINUX_AND_WINDOWS_APPS, *_OLD_APPS)
_LINUX_AND_WINDOWS_MACHINES = (
    "azurerm_linux_virtual_machine",
    "azurerm_windows_virtual_machine",
    "azurerm_linux_virtual_machine_scale_set",
    "azurerm_windows_virtual_machine_scale_set",
)
_SINGLE_SERVERS = ("azurerm_mysql_server", "azurerm_postgresql_server")
_FLEXIBLE_SERVERS = ("azurerm_mysql_flexible_server", "azurerm_postgresql_flexible_server")


def _postgresql_flag(name: str, consequence: str) -> UnsafeSetting:
    return _bad(
        (
            "azurerm_postgresql_configuration",
            "azurerm_postgresql_flexible_server_configuration",
        ),
        "value",
        consequence,
        'value = "on"',
        unsafe="(?i:off)",
        only_when={"name": name},
    )


_AZURE: dict[str, list[UnsafeSetting]] = {
    "app_stops_when_idle": [
        _bad(
            _AZURE_WEB_APPS,
            "site_config.always_on",
            "the first visitor after a pause waits, and background jobs do not run",
            "always_on = true",
        ),
    ],
    "registry_in_one_zone": [
        _off(
            "azurerm_container_registry",
            "zone_redundancy_enabled",
            "no machine can start when its zone is down, because it cannot pull its image",
            "zone_redundancy_enabled = true",
            only_when_resource={"sku": "(?i:premium)"},
        ),
    ],
    "registry_keeps_untagged_images": [
        _off(
            "azurerm_container_registry",
            "retention_policy_in_days",
            "images without a tag stay for ever, with their old flaws",
            "retention_policy_in_days = 30",
            unsafe="0",
            only_when_resource={"sku": "(?i:premium)"},
            unless_resource_sets=("retention_policy",),
        ),
    ],
    "api_callable_without_subscription": [
        _bad(
            "azurerm_api_management_api",
            "subscription_required",
            "nothing limits or names the caller",
            "subscription_required = true",
        ),
        _bad(
            "azurerm_api_management_product",
            "subscription_required",
            "nothing limits or names the caller",
            "subscription_required = true",
        ),
    ],
    "machine_may_take_public_address": [
        _bad(
            (
                "azurerm_dev_test_linux_virtual_machine",
                "azurerm_dev_test_windows_virtual_machine",
            ),
            "disallow_public_ip_address",
            "the machine can be put on the internet",
            "disallow_public_ip_address = true",
        ),
    ],
    "remote_sessions_shareable": [
        _bad(
            "azurerm_bastion_host",
            "shareable_link_enabled",
            "whoever holds the link reaches the sign-in page of the machine without an Azure account",
            "shareable_link_enabled = false",
            unsafe="true",
        ),
    ],
    "aks_node_disks_in_clear": [
        _off(
            "azurerm_kubernetes_cluster",
            "default_node_pool.host_encryption_enabled",
            "temporary disks and caches of the nodes are stored in clear",
            "host_encryption_enabled = true",
        ),
        _off(
            "azurerm_kubernetes_cluster_node_pool",
            "host_encryption_enabled",
            "temporary disks and caches of the nodes are stored in clear",
            "host_encryption_enabled = true",
        ),
    ],
    "aks_threats_not_watched": [
        _off(
            "azurerm_kubernetes_cluster",
            "microsoft_defender.log_analytics_workspace_id",
            "nobody is told of a crypto miner or a shell opened in a pod",
            "microsoft_defender {\n  log_analytics_workspace_id = azurerm_log_analytics_workspace.main.id\n}",
            unsafe="",
        ),
    ],
    "configuration_store_can_be_purged": [
        _off(
            "azurerm_app_configuration",
            "purge_protection_enabled",
            "whoever deletes the store can also erase it before the retention ends",
            "purge_protection_enabled = true",
        ),
    ],
    "disk_can_be_exported_from_internet": [
        _off(
            "azurerm_snapshot",
            "public_network_access_enabled",
            "a link to the disk works from any network",
            'public_network_access_enabled = false\nnetwork_access_policy         = "DenyAll"',
            unsafe="true",
        ),
        _off(
            "azurerm_managed_disk",
            "public_network_access_enabled",
            "a link to the disk works from any network",
            'public_network_access_enabled = false\nnetwork_access_policy         = "DenyAll"',
            unsafe="true",
        ),
    ],
    "app_admits_every_origin": [
        _bad(
            _AZURE_WEB_APPS,
            "site_config.cors.allowed_origins",
            "a script on any website can call the application from the browser of a visitor",
            'allowed_origins = ["https://www.example.com"]',
            unsafe="(?:.*,)?\\*(?:,.*)?",
        ),
    ],
    "gateway_listens_without_tls": [
        _bad(
            "azurerm_application_gateway",
            "http_listener.protocol",
            "sessions and passwords cross the network in clear",
            'protocol = "Https"',
            unsafe="Http",
            unless_resource_sets=("redirect_configuration",),
        ),
    ],
    "storage_kept_in_one_datacenter": [
        _bad(
            "azurerm_storage_account",
            "account_replication_type",
            "a fire or a flood in that building loses every copy",
            'account_replication_type = "ZRS"',
            unsafe="LRS",
        ),
    ],
    "storage_local_users_allowed": [
        _off(
            "azurerm_storage_account",
            "local_user_enabled",
            "these users sign in with a password that Entra ID does not know",
            "local_user_enabled = false",
            unsafe="true",
        ),
    ],
    "storage_versioning_not_enabled": [
        _off(
            "azurerm_storage_account",
            "blob_properties.versioning_enabled",
            "an overwritten blob cannot be brought back",
            "blob_properties {\n  versioning_enabled = true\n}",
        ),
    ],
    "machine_boots_unverified": [
        _off(
            (
                "azurerm_linux_virtual_machine",
                "azurerm_windows_virtual_machine",
            ),
            "secure_boot_enabled",
            "a modified boot loader or kernel starts unnoticed",
            "secure_boot_enabled = true",
        ),
        _off(
            (
                "azurerm_linux_virtual_machine",
                "azurerm_windows_virtual_machine",
            ),
            "vtpm_enabled",
            "nothing records what the machine started",
            "vtpm_enabled = true",
        ),
    ],
    "vault_uses_access_policies": [
        _off(
            "azurerm_key_vault",
            "rbac_authorization_enabled",
            "a contributor of the vault can give itself access to every secret",
            "rbac_authorization_enabled = true",
            unless_set=("enable_rbac_authorization",),
        ),
        _bad(
            "azurerm_key_vault",
            "enable_rbac_authorization",
            "a contributor of the vault can give itself access to every secret",
            "enable_rbac_authorization = true",
        ),
    ],
    "fabric_cluster_without_directory": [
        _off(
            "azurerm_service_fabric_cluster",
            "azure_active_directory.tenant_id",
            "administrators share a certificate, and nothing says who used it",
            "azure_active_directory {\n  tenant_id              = data.azurerm_client_config.current.tenant_id\n  cluster_application_id = var.cluster_application_id\n  client_application_id  = var.client_application_id\n}",
            unsafe="",
        ),
    ],
    "app_http2_disabled": [
        _off(
            _APPS,
            "site_config.http2_enabled",
            "browsers fall back to HTTP/1.1, which is slower and allows request smuggling",
            "http2_enabled = true",
        ),
    ],
    "app_without_managed_identity": [
        _off(
            (*_APPS, "azurerm_logic_app_standard", "azurerm_logic_app_workflow"),
            "identity.type",
            "the application needs a password or a key to reach other services",
            'identity {\n  type = "SystemAssigned"\n}',
            unsafe="",
        ),
    ],
    "deleted_shares_not_kept": [
        _off(
            "azurerm_storage_account",
            "share_properties.retention_policy",
            "a deleted file share is gone at once",
            "share_properties {\n  retention_policy {\n    days = 30\n  }\n}",
            unsafe="",
        ),
    ],
    "app_client_certificate_not_required": [
        _off(
            ("azurerm_function_app", "azurerm_function_app_slot"),
            "client_cert_mode",
            "any client may call the application, with no certificate to show who it is",
            'client_cert_mode = "Required"',
            unsafe="Optional",
        ),
        _off(
            _LINUX_AND_WINDOWS_APPS,
            "client_certificate_enabled",
            "any client may call the application, with no certificate to show who it is",
            "client_certificate_enabled = true",
        ),
        _off(
            ("azurerm_app_service",),
            "client_cert_enabled",
            "any client may call the application, with no certificate to show who it is",
            "client_cert_enabled = true",
        ),
        _off(
            ("azurerm_function_app",),
            "client_cert_mode",
            "any client may call the application, with no certificate to show who it is",
            'client_cert_mode = "Required"',
            unsafe="Optional",
        ),
        _bad(
            _LINUX_AND_WINDOWS_APPS,
            "client_certificate_mode",
            "a client without a certificate is let in too",
            'client_certificate_mode = "Required"',
            unsafe="Optional.*",
        ),
    ],
    "app_authentication_disabled": [
        _off(
            _APPS,
            "auth_settings.enabled",
            "the platform lets anonymous requests through to the application",
            "auth_settings_v2 {\n  auth_enabled = true\n}",
            unless_resource_sets=("auth_settings_v2",),
        ),
    ],
    "app_logs_disabled": [
        *(
            _off(
                types,
                f"logs.{argument}",
                "the application leaves too little to understand a failure",
                f"{argument} = true",
            )
            for types, argument in (
                ("azurerm_app_service", "detailed_error_messages_enabled"),
                ("azurerm_app_service", "failed_request_tracing_enabled"),
                (("azurerm_linux_web_app", "azurerm_windows_web_app"), "detailed_error_messages"),
                (("azurerm_linux_web_app", "azurerm_windows_web_app"), "failed_request_tracing"),
            )
        ),
        _off(
            (
                "azurerm_app_service",
                "azurerm_linux_web_app",
                "azurerm_windows_web_app",
            ),
            "logs.http_logs",
            "the requests the application served are not recorded",
            "http_logs {\n  file_system {\n    retention_in_days = 90\n    retention_in_mb = 100\n"
            "  }\n}",
            unsafe="",
        ),
    ],
    "app_remote_debugging_enabled": [
        _bad(
            _APPS,
            "site_config.remote_debugging_enabled",
            "a debugger can attach from outside and read the memory of the application",
            "remote_debugging_enabled = false",
            unsafe="true",
        ),
    ],
    "app_tls_version_not_latest": [
        _bad(
            _APPS,
            f"site_config.{argument}",
            "TLS 1.3 is available, faster and stricter",
            f'{argument} = "1.3"',
            unsafe=r"1\.[0-2]",
        )
        for argument in ("minimum_tls_version", "min_tls_version")
    ],
    "app_runtime_outdated": [
        _bad(
            _APPS,
            path,
            "this version no longer receives security fixes",
            fix,
            unsafe=versions,
        )
        for path, versions, fix in (
            ("site_config.php_version", r"[5-7](?:\..*)?|8\.[01]", 'php_version = "8.4"'),
            (
                "site_config.application_stack.php_version",
                r"[5-7](?:\..*)?|8\.[01]",
                'php_version = "8.4"',
            ),
            ("site_config.python_version", r"2(?:\..*)?|3\.[0-9]", 'python_version = "3.13"'),
            (
                "site_config.application_stack.python_version",
                r"2(?:\..*)?|3\.[0-9]",
                'python_version = "3.13"',
            ),
            (
                "site_config.application_stack.node_version",
                r"~?(?:[4-9]|1[0-8])(?:\D.*)?",
                'node_version = "22-lts"',
            ),
            (
                "site_config.application_stack.dotnet_version",
                r"v?(?:[1-3]\.\d|[5-7]\.0)",
                'dotnet_version = "8.0"',
            ),
        )
    ],
    "aks_policy_not_enabled": [
        _off(
            "azurerm_kubernetes_cluster",
            "azure_policy_enabled",
            "nothing refuses a pod that breaks the rules of the company",
            "azure_policy_enabled = true",
            unless_resource_sets=("addon_profile",),
        ),
        _bad(
            "azurerm_kubernetes_cluster",
            "addon_profile.azure_policy.enabled",
            "nothing refuses a pod that breaks the rules of the company",
            "azure_policy_enabled = true",
        ),
    ],
    "aks_disks_without_own_key": [
        _off(
            "azurerm_kubernetes_cluster",
            "disk_encryption_set_id",
            _AZURE_OWN_KEY,
            "disk_encryption_set_id = azurerm_disk_encryption_set.main.id",
            unsafe="",
        ),
    ],
    "aks_public_api": [
        _off(
            "azurerm_kubernetes_cluster",
            "private_cluster_enabled",
            "the Kubernetes API has a public address",
            "private_cluster_enabled = true",
        ),
    ],
    "aks_local_accounts": [
        _off(
            "azurerm_kubernetes_cluster",
            "local_account_disabled",
            "a shared administrator certificate works beside the accounts of Entra ID",
            "local_account_disabled = true",
        ),
    ],
    "aks_network_policy_not_set": [
        _off(
            "azurerm_kubernetes_cluster",
            "network_profile.network_policy",
            "every pod can reach every other pod",
            'network_policy = "azure"',
            unsafe="",
        ),
    ],
    "aks_upgrades_not_automatic": [
        _off(
            "azurerm_kubernetes_cluster",
            "automatic_upgrade_channel",
            "security fixes of Kubernetes wait for someone to apply them",
            'automatic_upgrade_channel = "stable"',
            unsafe="none",
            unless_resource_sets=("automatic_channel_upgrade",),
        ),
    ],
    "geo_redundant_backup_off": [
        _off(
            (*_SINGLE_SERVERS, "azurerm_mariadb_server", *_FLEXIBLE_SERVERS),
            "geo_redundant_backup_enabled",
            "the loss of the region loses the backups with the database",
            "geo_redundant_backup_enabled = true",
        ),
    ],
    "infrastructure_encryption_off": [
        _off(
            (*_SINGLE_SERVERS, "azurerm_storage_account"),
            "infrastructure_encryption_enabled",
            "the data is encrypted once, by the service, and not a second time below it",
            "infrastructure_encryption_enabled = true",
        ),
    ],
    "database_threat_detection_off": [
        _off(
            _SINGLE_SERVERS,
            "threat_detection_policy.enabled",
            "nobody is told about an injection attempt or an unusual sign-in",
            "threat_detection_policy {\n  enabled = true\n}",
        ),
        _bad(
            "azurerm_mssql_database",
            "threat_detection_policy.state",
            "nobody is told about an injection attempt or an unusual sign-in",
            'state = "Enabled"',
            unsafe="Disabled",
        ),
    ],
    "security_alerts_disabled": [
        _bad(
            "azurerm_mssql_server_security_alert_policy",
            "state",
            "nobody is told about an injection attempt or an unusual sign-in",
            'state = "Enabled"',
            unsafe="Disabled",
        ),
        _bad(
            "azurerm_mssql_server_security_alert_policy",
            "disabled_alerts",
            "nobody is told about these attacks",
            "disabled_alerts = []",
            unsafe=".+",
        ),
    ],
    "security_alerts_not_sent": [
        _off(
            "azurerm_mssql_server_security_alert_policy",
            "email_account_admins_enabled",
            "the administrators do not hear about the alerts",
            "email_account_admins_enabled = true",
            unless_set=("email_account_admins",),
        ),
        _bad(
            "azurerm_mssql_server_security_alert_policy",
            "email_account_admins",
            "the administrators do not hear about the alerts",
            "email_account_admins = true",
        ),
        _bad(
            "azurerm_security_center_contact",
            "alert_notifications",
            "the security contact does not hear about the alerts",
            "alert_notifications = true",
        ),
        _bad(
            "azurerm_security_center_contact",
            "alerts_to_admins",
            "the administrators do not hear about the alerts",
            "alerts_to_admins = true",
        ),
    ],
    "database_connection_logs_off": [
        _postgresql_flag(
            "connection_throttling|connection_throttle.enable",
            "nothing slows down someone who tries passwords one after the other",
        ),
        _postgresql_flag(
            "log_connections|log_disconnections", "nothing records who signed in to the server"
        ),
        _postgresql_flag("log_checkpoints", "nothing explains a server that is slow to write"),
        _postgresql_flag(
            "log_retention|log_duration", "too little is kept to understand what the server did"
        ),
    ],
    "log_retention_too_short": [
        _bad(
            types,
            path,
            "an intrusion is found after 90 days or more on average, when these logs are gone",
            f"{path.rsplit('.', 1)[-1]} = 90",
            unsafe=r"[1-9]|[1-8]\d",
        )
        for types, path in (
            ("azurerm_network_watcher_flow_log", "retention_policy.days"),
            ("azurerm_mssql_server_extended_auditing_policy", "retention_in_days"),
            ("azurerm_mssql_database_extended_auditing_policy", "retention_in_days"),
            ("azurerm_mssql_server_security_alert_policy", "retention_days"),
            ("azurerm_storage_account", "queue_properties.logging.retention_policy_days"),
            ("azurerm_monitor_log_profile", "retention_policy.days"),
        )
    ],
    "flow_log_disabled": [
        _bad(
            "azurerm_network_watcher_flow_log",
            path,
            "nothing records who talked to whom on the network",
            "enabled = true",
        )
        for path in ("enabled", "retention_policy.enabled")
    ],
    "vault_secret_without_type": [
        _off(
            "azurerm_key_vault_secret",
            "content_type",
            "nobody can tell what the secret is and how to rotate it",
            'content_type = "password"',
            unsafe="",
        ),
    ],
    "vault_content_never_expires": [
        _off(
            ("azurerm_key_vault_secret", "azurerm_key_vault_key"),
            "expiration_date",
            "a copy that leaked stays valid until someone notices",
            'expiration_date = "2027-12-31T00:00:00Z"',
            unsafe="",
        ),
    ],
    "vault_reachable_from_everywhere": [
        _off(
            "azurerm_key_vault",
            "network_acls.default_action",
            "every network may try to sign in to the vault",
            'network_acls {\n  default_action = "Deny"\n  bypass         = "AzureServices"\n}',
            unsafe="",
        ),
    ],
    "trusted_services_not_admitted": [
        _bad(
            ("azurerm_storage_account", "azurerm_storage_account_network_rules"),
            path,
            "backups and monitoring by Azure itself are refused too",
            'bypass = ["AzureServices"]',
            unsafe=r"(?!.*AzureServices).*",
        )
        for path in ("network_rules.bypass", "bypass")
    ],
    "storage_shared_keys_allowed": [
        _off(
            "azurerm_storage_account",
            "shared_access_key_enabled",
            "whoever holds one of the two account keys reads and writes everything",
            "shared_access_key_enabled = false",
            unsafe="true",
        ),
    ],
    "storage_deleted_data_not_kept": [
        _off(
            "azurerm_storage_account",
            "blob_properties.delete_retention_policy.days",
            "a deleted file is gone at once",
            "blob_properties {\n  delete_retention_policy {\n    days = 30\n  }\n}",
            unsafe="[1-6]",
        ),
        _off(
            "azurerm_storage_account",
            "share_properties.retention_policy.days",
            "a deleted share is gone too soon to notice",
            "share_properties {\n  retention_policy {\n    days = 30\n  }\n}",
            unsafe="[1-6]",
            optional_blocks=("share_properties",),
        ),
    ],
    "storage_weak_smb_encryption": [
        _bad(
            "azurerm_storage_account",
            "share_properties.smb.channel_encryption_type",
            "files cross the network under a cipher weaker than AES-256-GCM",
            'channel_encryption_type = ["AES-256-GCM"]',
            unsafe=r".*AES-128.*",
        ),
        _off(
            "azurerm_storage_account",
            "share_properties.smb.channel_encryption_type",
            "ciphers weaker than AES-256-GCM are accepted",
            'channel_encryption_type = ["AES-256-GCM"]',
            unsafe="",
            optional_blocks=("share_properties",),
        ),
    ],
    "share_grants_every_permission": [
        _bad(
            "azurerm_storage_share",
            "acl.access_policy.permissions",
            "whoever holds the link can also delete the files",
            'permissions = "rl"',
            unsafe=r"(?=.*d)(?=.*w).*",
        ),
    ],
    "machine_disk_not_encrypted_on_host": [
        _off(
            _LINUX_AND_WINDOWS_MACHINES,
            "encryption_at_host_enabled",
            "temporary disks and caches are stored in clear on the host",
            "encryption_at_host_enabled = true",
        ),
    ],
    "machine_updates_not_automatic": [
        _bad(
            "azurerm_windows_virtual_machine",
            argument,
            "security fixes of Windows wait for someone to install them",
            f"{argument} = true",
        )
        for argument in ("enable_automatic_updates", "automatic_updates_enabled")
    ]
    + [
        _bad(
            "azurerm_windows_virtual_machine_scale_set",
            argument,
            "security fixes of Windows wait for someone to install them",
            f"{argument} = true",
        )
        for argument in ("enable_automatic_updates", "automatic_updates_enabled")
    ],
    "machine_without_managed_disk": [
        _off(
            "azurerm_virtual_machine",
            "storage_os_disk.managed_disk_type",
            "the disk is a file in a storage account, outside the encryption and the rights of "
            "managed disks",
            'managed_disk_type = "Premium_LRS"',
            unsafe="",
            unless_set=("managed_disk_id",),
        ),
        _bad(
            "azurerm_virtual_machine",
            "storage_os_disk.vhd_uri",
            "the disk is a file in a storage account, outside the encryption and the rights of "
            "managed disks",
            'managed_disk_type = "Premium_LRS"',
            unsafe=".+",
        ),
    ],
    "disk_without_own_key": [
        _off(
            "azurerm_managed_disk",
            "disk_encryption_set_id",
            _AZURE_OWN_KEY,
            "disk_encryption_set_id = azurerm_disk_encryption_set.main.id",
            unsafe="",
            unless_resource_sets=("encryption_settings", "secure_vm_disk_encryption_set_id"),
        ),
        _bad(
            "azurerm_managed_disk",
            "encryption_settings.enabled",
            "the disk is not encrypted by the machine that uses it",
            "enabled = true",
        ),
    ],
    "cache_without_identity": [
        _off(
            "azurerm_redis_cache",
            "identity.type",
            "the cache needs an access key to reach the storage account of its backups",
            'identity {\n  type = "SystemAssigned"\n}',
            unsafe="",
        ),
    ],
    "cache_without_patch_schedule": [
        _off(
            "azurerm_redis_cache",
            "patch_schedule.day_of_week",
            "Azure restarts the cache for its updates on any day, at any time",
            'patch_schedule {\n  day_of_week = "Sunday"\n}',
            unsafe="",
        ),
    ],
    "cosmos_reachable_from_everywhere": [
        _off(
            "azurerm_cosmosdb_account",
            "ip_range_filter",
            "every network may try the account keys",
            'ip_range_filter = ["203.0.113.0/24"]',
            unsafe="",
            unless_resource_value={"public_network_access_enabled": "false"},
            unless_resource_sets=("virtual_network_rule",),
        ),
    ],
    "local_authentication_enabled": [
        _off(
            types,
            argument,
            "a shared key works beside the accounts of Entra ID, and nothing says who used it",
            f"{argument} = {fix}",
            unsafe=unsafe,
        )
        for types, argument, unsafe, fix in (
            (
                (
                    "azurerm_cosmosdb_account",
                    "azurerm_eventhub_namespace",
                    "azurerm_search_service",
                ),
                "local_authentication_enabled",
                "true",
                "false",
            ),
            ("azurerm_servicebus_namespace", "local_auth_enabled", "true", "false"),
            ("azurerm_cognitive_account", "local_auth_enabled", "true", "false"),
            (
                (
                    "azurerm_app_configuration",
                    "azurerm_eventgrid_domain",
                    "azurerm_eventgrid_topic",
                    "azurerm_machine_learning_compute_cluster",
                    "azurerm_signalr_service",
                    "azurerm_web_pubsub",
                ),
                "local_auth_enabled",
                "true",
                "false",
            ),
        )
    ],
    "workspace_outside_managed_network": [
        _off(
            "azurerm_synapse_workspace",
            "managed_virtual_network_enabled",
            "jobs reach the internet directly, and no private endpoint can be required",
            "managed_virtual_network_enabled = true",
        ),
    ],
    "vault_backups_not_immutable": [
        _off(
            "azurerm_recovery_services_vault",
            "immutability",
            "someone with rights on the vault can shorten or delete the backups",
            'immutability = "Unlocked"',
            unsafe="Disabled",
        ),
    ],
    "network_without_ddos_plan": [
        _off(
            "azurerm_virtual_network",
            "ddos_protection_plan.enable",
            "only the basic protection of the platform stands against a flood",
            "ddos_protection_plan {\n  id     = azurerm_network_ddos_protection_plan.main.id\n"
            "  enable = true\n}",
        ),
    ],
    "gateway_without_firewall": [
        _off(
            "azurerm_application_gateway",
            "waf_configuration.enabled",
            "requests reach the application without a filter for known attacks",
            'waf_configuration {\n  enabled       = true\n  firewall_mode = "Prevention"\n'
            '  rule_set_version = "3.2"\n}',
            unless_resource_sets=("firewall_policy_id",),
        ),
    ],
    "firewall_only_detects": [
        _bad(
            types,
            path,
            "attacks are written down and let through",
            f'{path.rsplit(".", 1)[-1]} = "Prevention"',
            unsafe="Detection",
        )
        for types, path in (
            ("azurerm_web_application_firewall_policy", "policy_settings.mode"),
            ("azurerm_application_gateway", "waf_configuration.firewall_mode"),
            ("azurerm_cdn_frontdoor_firewall_policy", "mode"),
            ("azurerm_frontdoor_firewall_policy", "mode"),
        )
    ],
    "azure_activity_alert_too_narrow": [
        _bad(
            "azurerm_monitor_activity_log_alert",
            f"criteria.{argument}",
            "the alert stays silent for every other case of the same operation",
            f"# remove {argument}",
            unsafe=".+",
            only_when={"operation_name": ".+"},
        )
        for argument in (
            "caller",
            "level",
            "levels",
            "status",
            "statuses",
            "sub_status",
            "sub_statuses",
        )
    ],
    "azure_service_public_endpoint": [
        _off(
            types,
            argument,
            "the service answers every network, with only its keys in front",
            f"{argument} = {fix}",
            unsafe=unsafe,
        )
        for types, argument, unsafe, fix in (
            (
                (
                    "azurerm_automation_account",
                    "azurerm_batch_account",
                    "azurerm_cognitive_account",
                    "azurerm_container_registry",
                    "azurerm_eventgrid_domain",
                    "azurerm_eventgrid_topic",
                    "azurerm_eventhub_namespace",
                    "azurerm_iothub",
                    "azurerm_kusto_cluster",
                    "azurerm_machine_learning_workspace",
                    "azurerm_servicebus_namespace",
                    "azurerm_web_pubsub",
                    "azurerm_signalr_service",
                ),
                "public_network_access_enabled",
                "true",
                "false",
            ),
            ("azurerm_data_factory", "public_network_enabled", "true", "false"),
            (
                "azurerm_storage_sync",
                "incoming_traffic_policy",
                "AllowAllTraffic",
                '"AllowVirtualNetworksOnly"',
            ),
            (
                "azurerm_synapse_workspace",
                "public_network_access_enabled",
                "true",
                "false",
            ),
            ("azurerm_app_configuration", "public_network_access", "Enabled", '"Disabled"'),
        )
    ],
    "defender_plan_off": [
        _bad(
            "azurerm_security_center_subscription_pricing",
            "tier",
            "Microsoft Defender does not watch these resources",
            'tier = "Standard"',
            unsafe="Free",
        ),
    ],
    "front_door_without_firewall": [
        _off(
            "azurerm_frontdoor",
            "frontend_endpoint.web_application_firewall_policy_link_id",
            "requests reach the application unfiltered",
            "web_application_firewall_policy_link_id = azurerm_frontdoor_firewall_policy.main.id",
            unsafe="",
        ),
    ],
    "azure_service_without_identity": [
        _off(
            (
                "azurerm_api_management",
                "azurerm_automation_account",
                "azurerm_batch_account",
                "azurerm_cognitive_account",
                "azurerm_container_group",
                "azurerm_data_factory",
                "azurerm_eventgrid_domain",
                "azurerm_eventgrid_topic",
                "azurerm_kusto_cluster",
                "azurerm_mssql_server",
                "azurerm_web_pubsub",
            ),
            "identity.type",
            "the service needs a password or a key to reach other services",
            'identity {\n  type = "SystemAssigned"\n}',
            unsafe="",
        ),
    ],
    "gateway_accepts_old_tls": [
        _bad(
            "azurerm_application_gateway",
            "ssl_policy.min_protocol_version",
            "the gateway accepts protocol versions that RFC 8996 deprecates",
            'min_protocol_version = "TLSv1_2"',
            unsafe="TLSv1_[01]",
        ),
        _bad(
            "azurerm_application_gateway",
            "ssl_policy.policy_name",
            "the policy accepts protocol versions that RFC 8996 deprecates",
            'policy_name = "AppGwSslPolicy20220101"',
            unsafe="AppGwSslPolicy201(?:50501|70401)",
        ),
        *(
            _bad(
                "azurerm_api_management",
                f"security.{argument}",
                "the gateway accepts protocol versions broken for years",
                f"{argument} = false",
                unsafe="true",
            )
            for argument in (
                "enable_backend_ssl30",
                "enable_backend_tls10",
                "enable_backend_tls11",
                "enable_frontend_ssl30",
                "enable_frontend_tls10",
                "enable_frontend_tls11",
                "backend_ssl30_enabled",
                "backend_tls10_enabled",
                "backend_tls11_enabled",
                "frontend_ssl30_enabled",
                "frontend_tls10_enabled",
                "frontend_tls11_enabled",
            )
        ),
    ],
    "cdn_accepts_http": [
        _off(
            "azurerm_cdn_endpoint",
            "is_http_allowed",
            "the endpoint also answers over plain HTTP",
            "is_http_allowed = false",
            unsafe="true",
        ),
        _bad(
            "azurerm_cdn_endpoint",
            "is_https_allowed",
            "the endpoint answers over plain HTTP only",
            "is_https_allowed = true",
        ),
    ],
    "automation_variable_in_clear": [
        _off(
            (
                "azurerm_automation_variable_string",
                "azurerm_automation_variable_int",
                "azurerm_automation_variable_bool",
                "azurerm_automation_variable_datetime",
            ),
            "encrypted",
            "everyone who can read the automation account reads the value",
            "encrypted = true",
        ),
    ],
    "data_explorer_disks_in_clear": [
        _off(
            "azurerm_kusto_cluster",
            "disk_encryption_enabled",
            "the disks of the cluster are not encrypted by the machines that use them",
            "disk_encryption_enabled = true",
        ),
    ],
    "container_group_public": [
        _off(
            "azurerm_container_group",
            "ip_address_type",
            "the containers get a public address",
            'ip_address_type = "Private"\nsubnet_ids      = [azurerm_subnet.containers.id]',
            unsafe="Public",
        ),
    ],
    "app_without_health_check": [
        _off(
            _LINUX_AND_WINDOWS_APPS,
            "site_config.health_check_path",
            "requests keep going to an instance that no longer answers",
            'health_check_path = "/health"',
            unsafe="",
        ),
    ],
    "aks_http_routing_addon": [
        _bad(
            "azurerm_kubernetes_cluster",
            "http_application_routing_enabled",
            "the add-on publishes applications without TLS, and Microsoft has retired it",
            "http_application_routing_enabled = false",
            unsafe="true",
        ),
    ],
    "aks_secrets_not_rotated": [
        _off(
            "azurerm_kubernetes_cluster",
            "key_vault_secrets_provider.secret_rotation_enabled",
            "a secret changed in the vault never reaches the pods",
            "secret_rotation_enabled = true",
            optional_blocks=("key_vault_secrets_provider",),
        ),
    ],
    "firewall_ignores_known_threats": [
        _bad(
            resource_type,
            argument,
            "traffic with addresses known to be malicious passes unseen",
            f'{argument} = "Deny"',
            unsafe="Off",
        )
        for resource_type, argument in (
            ("azurerm_firewall", "threat_intel_mode"),
            ("azurerm_firewall_policy", "threat_intelligence_mode"),
        )
    ],
    "sql_server_without_directory_admin": [
        _off(
            "azurerm_mssql_server",
            "azuread_administrator.object_id",
            "people sign in with a shared password instead of their own account",
            'azuread_administrator {\n  login_username = "sql-admins"\n'
            "  object_id      = data.azuread_group.sql_admins.object_id\n}",
            unsafe="",
        ),
    ],
}

# --- Google Cloud -------------------------------------------------------------

_CLUSTER = "google_container_cluster"
_NODES = "google_container_node_pool"
_MACHINES = (
    "google_compute_instance",
    "google_compute_instance_template",
    "google_compute_region_instance_template",
)
_SQL = "google_sql_database_instance"


def _sql_flag(name: str, unsafe: str, fix: str, consequence: str, engine: str) -> UnsafeSetting:
    return _bad(
        _SQL,
        "settings.database_flags.value",
        consequence,
        f'value = "{fix}"',
        unsafe=unsafe,
        only_when={"name": name},
        only_when_resource={"database_version": engine},
    )


_GOOGLE: dict[str, list[UnsafeSetting]] = {
    "dns_queries_not_recorded": [
        _off(
            "google_dns_policy",
            "enable_logging",
            "nothing shows which names the machines look up",
            "enable_logging = true",
        ),
    ],
    "dns_signed_with_old_algorithm": [
        _bad(
            "google_dns_managed_zone",
            "dnssec_config.default_key_specs.algorithm",
            "SHA-1 signatures can be forged, and resolvers are ceasing to accept them",
            'algorithm = "ecdsap256sha256"',
            unsafe="(?i:rsasha1)",
        ),
    ],
    "gke_rights_not_given_to_groups": [
        _off(
            "google_container_cluster",
            "authenticator_groups_config.security_group",
            "rights inside the cluster are given person by person",
            'authenticator_groups_config {\n  security_group = "gke-security-groups@example.com"\n}',
            unsafe="",
        ),
    ],
    "pipeline_logs_disabled": [
        _off(
            "google_data_fusion_instance",
            "enable_stackdriver_logging",
            "nothing shows what the pipelines did",
            "enable_stackdriver_logging = true",
        ),
    ],
    "default_account_has_rights": [
        _bad(
            (
                "google_project_iam_member",
                "google_folder_iam_member",
                "google_organization_iam_member",
            ),
            "member",
            "every machine and function that names no account receives this right",
            'member = "serviceAccount:${google_service_account.application.email}"',
            unsafe="serviceAccount:.+(?:-compute@developer|@appspot)\\.gserviceaccount\\.com",
        ),
        _bad(
            (
                "google_project_iam_binding",
                "google_folder_iam_binding",
                "google_organization_iam_binding",
            ),
            "members",
            "every machine and function that names no account receives this right",
            'members = ["serviceAccount:${google_service_account.application.email}"]',
            unsafe="(?:.*,)?serviceAccount:[^,]+(?:-compute@developer|@appspot)\\.gserviceaccount\\.com(?:,.*)?",
        ),
    ],
    "service_invocable_by_anyone": [
        _bad(
            (
                "google_cloud_run_service_iam_member",
                "google_cloud_run_v2_service_iam_member",
                "google_cloudfunctions_function_iam_member",
                "google_cloudfunctions2_function_iam_member",
            ),
            "member",
            "anyone on the internet can call it, so its code must check every caller",
            'member = "serviceAccount:caller@example.iam.gserviceaccount.com"',
            unsafe="allUsers|allAuthenticatedUsers",
        ),
        _bad(
            (
                "google_cloud_run_service_iam_binding",
                "google_cloud_run_v2_service_iam_binding",
                "google_cloudfunctions_function_iam_binding",
                "google_cloudfunctions2_function_iam_binding",
            ),
            "members",
            "anyone on the internet can call it, so its code must check every caller",
            'members = ["serviceAccount:caller@example.iam.gserviceaccount.com"]',
            unsafe="(?:.*,)?(?:allUsers|allAuthenticatedUsers)(?:,.*)?",
        ),
    ],
    "gcs_versioning_not_enabled": [
        _off(
            "google_storage_bucket",
            "versioning.enabled",
            "an overwritten or deleted object cannot be brought back",
            "versioning {\n  enabled = true\n}",
        ),
    ],
    "gcs_object_acls_allowed": [
        _off(
            "google_storage_bucket",
            "uniform_bucket_level_access",
            "one object can be made public by its own ACL, whatever IAM says",
            "uniform_bucket_level_access = true",
        ),
    ],
    "gcs_public_access_possible": [
        _off(
            "google_storage_bucket",
            "public_access_prevention",
            "nothing stops a later change from making the bucket public",
            'public_access_prevention = "enforced"',
            unsafe="inherited",
        ),
    ],
    "gke_release_channel_not_set": [
        _bad(
            _CLUSTER,
            "release_channel.channel",
            "this channel gets versions weeks before the others, for tests rather than production",
            'channel = "REGULAR"',
            unsafe="RAPID",
        ),
        _off(
            _CLUSTER,
            "release_channel.channel",
            "the version of the cluster has to be followed and upgraded by hand",
            'release_channel {\n  channel = "REGULAR"\n}',
            unsafe="UNSPECIFIED",
            unless_resource_value={"enable_autopilot": "true"},
        ),
    ],
    "gke_without_labels": [
        _off(
            _CLUSTER,
            "resource_labels",
            "the cluster belongs to nobody in the bill and in the inventory",
            'resource_labels = {\n  team = "platform"\n}',
            unsafe="",
        ),
    ],
    "gke_alpha_features": [
        _bad(
            _CLUSTER,
            "enable_kubernetes_alpha",
            "an alpha cluster has no support, cannot be upgraded and is deleted after 30 days",
            "enable_kubernetes_alpha = false",
            unsafe="true",
        ),
    ],
    "gke_dashboard_enabled": [
        _bad(
            _CLUSTER,
            "addons_config.kubernetes_dashboard.disabled",
            "the web interface runs with rights over the whole cluster",
            "disabled = true",
        ),
    ],
    "gke_network_policy_disabled": [
        _off(
            _CLUSTER,
            "network_policy.enabled",
            "every pod can reach every other pod",
            "network_policy {\n  enabled = true\n}",
            unless_resource_value={
                "datapath_provider": "ADVANCED_DATAPATH",
                "enable_autopilot": "true",
            },
        ),
    ],
    "gke_shielded_nodes_disabled": [
        _bad(
            _CLUSTER,
            "enable_shielded_nodes",
            "a stolen node credential can be used to join the cluster as another machine",
            "enable_shielded_nodes = true",
        ),
        *(
            _off(
                types,
                path,
                "nothing checks that the node started an untouched system",
                "shielded_instance_config {\n  enable_secure_boot = true\n}",
                optional_blocks=("node_config",),
            )
            for types, path in (
                ((_CLUSTER, _NODES), "node_config.shielded_instance_config.enable_secure_boot"),
            )
        ),
        _bad(
            (_CLUSTER, _NODES),
            "node_config.shielded_instance_config.enable_integrity_monitoring",
            "a changed boot sequence goes unnoticed",
            "enable_integrity_monitoring = true",
        ),
    ],
    "gke_workload_identity_off": [
        _off(
            _CLUSTER,
            "workload_identity_config.workload_pool",
            "every pod acts with the rights of its node",
            'workload_identity_config {\n  workload_pool = "${var.project_id}.svc.id.goog"\n}',
            unsafe="",
            unless_resource_value={"enable_autopilot": "true"},
        ),
        _bad(
            (_CLUSTER, _NODES),
            "node_config.workload_metadata_config.mode",
            "a pod can read the credentials of its node",
            'mode = "GKE_METADATA"',
            unsafe="GCE_METADATA",
        ),
    ],
    "gke_node_maintenance_off": [
        _off(
            _NODES,
            "management.auto_upgrade",
            "security fixes of the nodes wait for someone to install them",
            "management {\n  auto_upgrade = true\n}",
        ),
        _off(
            _NODES,
            "management.auto_repair",
            "a broken node stays in the pool",
            "management {\n  auto_repair = true\n}",
        ),
    ],
    "gke_node_image_not_hardened": [
        _bad(
            (_CLUSTER, _NODES),
            "node_config.image_type",
            "Container-Optimized OS carries less software to attack, and updates itself",
            'image_type = "COS_CONTAINERD"',
            unsafe=r"(?i)(?!cos)(?!windows).+",
        ),
        _bad(
            _CLUSTER,
            "node_config.image_type",
            "this image no longer exists on supported versions",
            'image_type = "COS_CONTAINERD"',
            unsafe="(?i)cos",
        ),
    ],
    "gke_version_outdated": [
        _bad(
            _CLUSTER,
            argument,
            "Google no longer supports this version, and no security fix reaches it",
            f"# remove {argument} and set release_channel",
            unsafe=r"1\.(?:\d|1\d|2\d)(?:\..*)?",
        )
        for argument in ("min_master_version", "node_version")
    ],
    "subnet_flow_logs_off": [
        _off(
            "google_compute_subnetwork",
            "log_config.aggregation_interval",
            "nothing records who talked to whom on the network",
            'log_config {\n  aggregation_interval = "INTERVAL_5_SEC"\n}',
            unsafe="",
            unless_resource_value={
                "purpose": "REGIONAL_MANAGED_PROXY",
            },
        ),
    ],
    "subnet_private_google_access_off": [
        _off(
            "google_compute_subnetwork",
            "private_ip_google_access",
            "machines without a public address cannot reach the Google APIs, or go through NAT",
            "private_ip_google_access = true",
            unless_resource_value={"purpose": "REGIONAL_MANAGED_PROXY"},
        ),
    ],
    "network_with_automatic_subnets": [
        _off(
            "google_compute_network",
            "auto_create_subnetworks",
            "Google creates a subnet in every region, with ranges nobody chose",
            "auto_create_subnetworks = false",
            unsafe="true",
        ),
    ],
    "project_with_default_network": [
        _off(
            "google_project",
            "auto_create_network",
            "the project starts with the default network and its open firewall rules",
            "auto_create_network = false",
            unsafe="true",
        ),
    ],
    "kms_rotation_too_slow": [
        _bad(
            "google_kms_crypto_key",
            "rotation_period",
            "a key that leaked keeps opening new data for more than 90 days",
            'rotation_period = "7776000s"',
            unsafe=r"(?:77[89]\d{4}|7776[1-9]\d\d|77760[1-9]\d|777600[1-9]|7[89]\d{5}|[89]\d{6}|\d{8,})"
            r"(?:\.\d+)?s",
        ),
        _off(
            "google_kms_crypto_key",
            "rotation_period",
            "the key is never replaced",
            'rotation_period = "7776000s"',
            unsafe="",
            only_when_resource={"purpose": "|ENCRYPT_DECRYPT"},
        ),
    ],
    "machine_accepts_project_keys": [
        _off(
            _MACHINES,
            "metadata.block-project-ssh-keys",
            "an SSH key added to the project opens this machine too",
            'metadata = {\n  block-project-ssh-keys = "true"\n}',
            unsafe="(?i:false)",
        ),
    ],
    "machine_not_shielded": [
        _bad(
            "google_notebooks_instance",
            "shielded_instance_config.enable_vtpm",
            "nothing measures how the machine started",
            "enable_vtpm = true",
        ),
        _bad(
            "google_notebooks_instance",
            "shielded_instance_config.enable_integrity_monitoring",
            "a changed boot sequence goes unnoticed",
            "enable_integrity_monitoring = true",
        ),
        _off(
            _MACHINES,
            "shielded_instance_config.enable_secure_boot",
            "nothing checks that the machine started an untouched system",
            "shielded_instance_config {\n  enable_secure_boot = true\n}",
        ),
        _bad(
            _MACHINES,
            "shielded_instance_config.enable_vtpm",
            "nothing measures how the machine started",
            "enable_vtpm = true",
        ),
        _bad(
            _MACHINES,
            "shielded_instance_config.enable_integrity_monitoring",
            "a changed boot sequence goes unnoticed",
            "enable_integrity_monitoring = true",
        ),
    ],
    "sql_logs_incomplete": [
        _sql_flag(flag, unsafe, fix, consequence, "POSTGRES_.*")
        for flag, unsafe, fix, consequence in (
            ("log_connections", "off", "on", "nothing records who signed in"),
            ("log_disconnections", "off", "on", "nothing records how long a session lasted"),
            ("log_checkpoints", "off", "on", "nothing explains a server that is slow to write"),
            ("log_lock_waits", "off", "on", "nothing explains a query that waits"),
            ("log_hostname", "on", "off", "every sign-in waits for a DNS answer"),
            (
                "log_min_messages",
                "(?i:fatal|panic|log)",
                "error",
                "errors are not written to the log",
            ),
            (
                "log_min_error_statement",
                "(?i:fatal|panic|log)",
                "error",
                "the statement behind an error is not written to the log",
            ),
            ("log_temp_files", r"-1|[1-9]\d*", "0", "large sorts on disk go unnoticed"),
            (
                "log_min_duration_statement",
                r"\d+",
                "-1",
                "slow statements are logged with the values they carry, personal data included",
            ),
            (
                "log_statement",
                "none",
                "ddl",
                "nothing records who changed the structure of the database",
            ),
        )
    ],
    "sql_server_flag_unsafe": [
        _sql_flag(flag, unsafe, fix, consequence, "SQLSERVER_.*")
        for flag, unsafe, fix, consequence in (
            ("3625", "off", "on", "error messages show system details to every user"),
            ("remote access", "on", "off", "another server can run procedures on this one"),
            ("external scripts enabled", "on", "off", "a query can run R or Python code"),
            ("user options", "(?!0$).+", "", "options set for everyone override the safe defaults"),
        )
    ],
    "redis_hardening_missing": [
        _off(
            "google_redis_instance",
            "auth_enabled",
            "whoever reaches the cache on the network reads and writes it",
            "auth_enabled = true",
        ),
        _off(
            "google_redis_instance",
            "transit_encryption_mode",
            "clients reach the cache in clear",
            'transit_encryption_mode = "SERVER_AUTHENTICATION"',
            unsafe="DISABLED",
        ),
    ],
    "rights_given_to_one_person": [
        _bad(
            (
                "google_project_iam_member",
                "google_folder_iam_member",
                "google_organization_iam_member",
            ),
            "member",
            "the right stays when the person changes team; a group follows",
            'member = "group:operations@example.com"',
            unsafe="user:.+",
        ),
        _bad(
            (
                "google_project_iam_binding",
                "google_folder_iam_binding",
                "google_organization_iam_binding",
            ),
            "members",
            "the right stays when the person changes team; a group follows",
            'members = ["group:operations@example.com"]',
            unsafe=r"(?:.*,)?user:.+",
        ),
    ],
    "personal_account_has_rights": [
        _bad(
            (
                "google_project_iam_member",
                "google_folder_iam_member",
                "google_organization_iam_member",
            ),
            "member",
            "a personal account escapes the sign-in rules of the company",
            'member = "group:operations@example.com"',
            unsafe=r"user:.+@(?:gmail|googlemail)\.com",
        ),
        _bad(
            (
                "google_project_iam_binding",
                "google_folder_iam_binding",
                "google_organization_iam_binding",
            ),
            "members",
            "a personal account escapes the sign-in rules of the company",
            'members = ["group:operations@example.com"]',
            unsafe=r"(?:.*,)?user:[^,]+@(?:gmail|googlemail)\.com(?:,.*)?",
        ),
    ],
    "audit_log_exempts_someone": [
        _bad(
            "google_project_iam_audit_config",
            "audit_log_config.exempted_members",
            "what these accounts read leaves no record",
            "# remove exempted_members",
            unsafe=".+",
        ),
        _bad(
            "google_project_iam_audit_config",
            "service",
            "the other services keep no record of who reads their data",
            'service = "allServices"',
            unsafe="(?!allServices).+",
        ),
    ],
    "firewall_rule_opens_every_port": [
        _bad(
            "google_compute_firewall",
            "allow.ports",
            "the rule lets every service of the machine answer",
            'ports = ["443"]',
            unsafe=r"(?:.*,)?(?:0|1)-65535(?:,.*)?",
        ),
        _bad(
            "google_compute_firewall",
            "allow.protocol",
            "the rule lets every service of the machine answer",
            'protocol = "tcp"\nports    = ["443"]',
            unsafe="(?i:all)",
        ),
    ],
    "google_own_key_missing": [
        _off(
            types,
            path,
            "Google holds the key, so nobody here can revoke it",
            f"{path.rsplit('.', 1)[-1]} = google_kms_crypto_key.main.id",
            unsafe="",
        )
        for types, path in (
            ("google_storage_bucket", "encryption.default_kms_key_name"),
            ("google_alloydb_cluster", "encryption_config.kms_key_name"),
            ("google_composer_environment", "config.encryption_config.kms_key_name"),
            ("google_vertex_ai_metadata_store", "encryption_spec.kms_key_name"),
            ("google_sql_database_instance", "encryption_key_name"),
            ("google_bigquery_dataset", "default_encryption_configuration.kms_key_name"),
            ("google_pubsub_topic", "kms_key_name"),
            ("google_artifact_registry_repository", "kms_key_name"),
            ("google_bigtable_instance", "cluster.kms_key_name"),
            ("google_compute_disk", "disk_encryption_key.kms_key_self_link"),
            ("google_spanner_database", "encryption_config.kms_key_name"),
            ("google_dataflow_job", "kms_key_name"),
            ("google_dataproc_cluster", "cluster_config.encryption_config.kms_key_name"),
            ("google_redis_instance", "customer_managed_key"),
            ("google_filestore_instance", "kms_key_name"),
            ("google_vertex_ai_dataset", "encryption_spec.kms_key_name"),
        )
    ]
    + [
        _off(
            "google_bigquery_table",
            "encryption_configuration.kms_key_name",
            "Google holds the key, so nobody here can revoke it",
            "kms_key_name = google_kms_crypto_key.main.id",
            unsafe="",
            # These hold no data of their own.
            unless_resource_sets=("view", "materialized_view", "external_data_configuration"),
        )
    ],
    "google_workers_with_public_address": [
        _off(
            types,
            path,
            "the machines it starts are on the internet",
            fix,
            unsafe=unsafe,
        )
        for types, path, unsafe, fix in (
            (
                "google_dataproc_cluster",
                "cluster_config.gce_cluster_config.internal_ip_only",
                "false",
                "internal_ip_only = true",
            ),
            (
                "google_dataflow_job",
                "ip_configuration",
                "WORKER_IP_PUBLIC",
                'ip_configuration = "WORKER_IP_PRIVATE"',
            ),
            ("google_notebooks_instance", "no_public_ip", "false", "no_public_ip = true"),
            (
                "google_cloudbuild_worker_pool",
                "worker_config.no_external_ip",
                "false",
                "no_external_ip = true",
            ),
            ("google_data_fusion_instance", "private_instance", "false", "private_instance = true"),
        )
    ],
    "google_policy_accepts_old_tls": [
        _off(
            "google_compute_ssl_policy",
            "min_tls_version",
            "the load balancer accepts protocol versions that RFC 8996 deprecates",
            'min_tls_version = "TLS_1_2"',
            unsafe=r"TLS_1_[01]",
        ),
        _off(
            "google_compute_ssl_policy",
            "profile",
            "the load balancer accepts weak ciphers",
            'profile = "MODERN"',
            unsafe="COMPATIBLE",
        ),
    ],
    "function_open_to_every_network": [
        _off(
            "google_cloudfunctions_function",
            "ingress_settings",
            "the function answers the whole internet",
            'ingress_settings = "ALLOW_INTERNAL_AND_GCLB"',
            unsafe="ALLOW_ALL",
        ),
        _off(
            "google_cloudfunctions2_function",
            "service_config.ingress_settings",
            "the function answers the whole internet",
            'ingress_settings = "ALLOW_INTERNAL_AND_GCLB"',
            unsafe="ALLOW_ALL",
        ),
    ],
    "gke_without_alias_addresses": [
        _bad(
            _CLUSTER,
            "networking_mode",
            "pods have no address of their own in the VPC, so firewall rules cannot name them",
            'networking_mode = "VPC_NATIVE"',
            unsafe="ROUTES",
        ),
    ],
    "gke_pod_traffic_not_visible": [
        _off(
            _CLUSTER,
            "enable_intranode_visibility",
            "traffic between two pods of a node leaves no trace in the flow logs",
            "enable_intranode_visibility = true",
            # Autopilot turns it on by itself.
            unless_resource_value={"enable_autopilot": "true"},
        ),
    ],
    "gke_monitoring_disabled": [
        _bad(
            _CLUSTER,
            "monitoring_service",
            "nothing measures the cluster, so no alert can tell that it fails",
            'monitoring_service = "monitoring.googleapis.com/kubernetes"',
            unsafe="none",
        ),
    ],
    "gke_images_not_verified": [
        _off(
            _CLUSTER,
            "binary_authorization.evaluation_mode",
            "the cluster runs any image, whoever built it",
            'binary_authorization {\n  evaluation_mode = "PROJECT_SINGLETON_POLICY_ENFORCE"\n}',
            unsafe="DISABLED",
            unless_resource_sets=("enable_binary_authorization",),
        ),
        _bad(
            _CLUSTER,
            "enable_binary_authorization",
            "the cluster runs any image, whoever built it",
            "enable_binary_authorization = true",
        ),
    ],
    "firewall_rule_not_logged": [
        _off(
            "google_compute_firewall",
            "log_config.metadata",
            "nothing records the connections the rule allows or refuses",
            'log_config {\n  metadata = "INCLUDE_ALL_METADATA"\n}',
            unsafe="",
        ),
    ],
    "bucket_access_not_logged": [
        _off(
            "module:terraform-aws-modules/s3-bucket/aws",
            "logging.target_bucket",
            "nothing records who reads the objects",
            "logging = {\n  target_bucket = module.logs.s3_bucket_id\n}",
            unsafe="",
        ),
        _off(
            "google_storage_bucket",
            "logging.log_bucket",
            "nothing records who reads the objects",
            "logging {\n  log_bucket = google_storage_bucket.logs.name\n}",
            unsafe="",
        ),
    ],
    "sql_in_one_zone": [
        _off(
            _SQL,
            "settings.availability_type",
            "the database stops when its zone does",
            'availability_type = "REGIONAL"',
            unsafe="ZONAL",
            optional_blocks=("settings",),
            unless_resource_sets=("master_instance_name",),
        ),
    ],
    "backend_without_firewall": [
        _off(
            "google_compute_backend_service",
            "security_policy",
            "requests reach the application unfiltered",
            "security_policy = google_compute_security_policy.main.id",
            unsafe="",
            only_when_resource={"load_balancing_scheme": "|EXTERNAL|EXTERNAL_MANAGED"},
        ),
    ],
    "backend_requests_not_logged": [
        _off(
            "google_compute_backend_service",
            "log_config.enable",
            "nothing records the requests the load balancer receives",
            "log_config {\n  enable = true\n}",
        ),
    ],
}

# --- Kubernetes -----------------------------------------------------------------

_VERSIONED = {
    "spec": ("kubernetes_pod", "kubernetes_pod_v1"),
    "spec.template.spec": (
        "kubernetes_deployment",
        "kubernetes_deployment_v1",
        "kubernetes_stateful_set",
        "kubernetes_stateful_set_v1",
        "kubernetes_daemonset",
        "kubernetes_daemon_set_v1",
        "kubernetes_job",
        "kubernetes_job_v1",
        "kubernetes_replication_controller",
        "kubernetes_replication_controller_v1",
    ),
    "spec.job_template.spec.template.spec": (
        "kubernetes_cron_job",
        "kubernetes_cron_job_v1",
        "kubernetes_cron_job_v1beta1",
    ),
}
_EVERY_POD = tuple(_VERSIONED.items())
#: A job ends by itself: probes say nothing about it.
_LASTING_PODS = (
    ("spec", _VERSIONED["spec"]),
    (
        "spec.template.spec",
        tuple(name for name in _VERSIONED["spec.template.spec"] if "job" not in name),
    ),
)
_WITH_NAMESPACE = (
    *(name for names in _VERSIONED.values() for name in names),
    "kubernetes_config_map",
    "kubernetes_config_map_v1",
    "kubernetes_secret",
    "kubernetes_secret_v1",
    "kubernetes_service",
    "kubernetes_service_v1",
    "kubernetes_service_account",
    "kubernetes_service_account_v1",
    "kubernetes_ingress",
    "kubernetes_ingress_v1",
    "kubernetes_role",
    "kubernetes_role_v1",
    "kubernetes_role_binding",
    "kubernetes_role_binding_v1",
    "kubernetes_persistent_volume_claim",
    "kubernetes_persistent_volume_claim_v1",
)


def _pods(
    path: str,
    consequence: str,
    fix: str,
    unsafe: str = "false",
    where: tuple[tuple[str, tuple[str, ...]], ...] = _EVERY_POD,
    bad_only: bool = False,
    **conditions: Any,
) -> list[UnsafeSetting]:
    """The same setting of a pod, for each kind of resource that starts one."""
    build = _bad if bad_only else _off
    return [
        build(types, f"{base}.{path}", consequence, fix, unsafe=unsafe, **conditions)
        for base, types in where
    ]


_KUBERNETES: dict[str, list[UnsafeSetting]] = {
    "k8s_no_resource_limits": [
        *_pods(
            "container.resources.limits",
            "one container can use up the memory and the CPU of its node",
            'resources {\n  limits = {\n    cpu    = "500m"\n    memory = "512Mi"\n  }\n}',
            unsafe="",
        ),
    ],
    "k8s_no_resource_requests": [
        *_pods(
            "container.resources.requests",
            "Kubernetes may place the pod on a node that has no room for it",
            'resources {\n  requests = {\n    cpu    = "250m"\n    memory = "256Mi"\n  }\n}',
            unsafe="",
        ),
    ],
    "k8s_no_liveness_probe": [
        *_pods(
            "container.liveness_probe",
            "a container that hangs is never restarted",
            'liveness_probe {\n  http_get {\n    path = "/health"\n    port = 8080\n  }\n}',
            unsafe="",
            where=_LASTING_PODS,
        ),
    ],
    "k8s_no_readiness_probe": [
        *_pods(
            "container.readiness_probe",
            "requests reach the container before it can answer them",
            'readiness_probe {\n  http_get {\n    path = "/ready"\n    port = 8080\n  }\n}',
            unsafe="",
            where=_LASTING_PODS,
        ),
    ],
    "k8s_image_not_fixed_by_digest": [
        *_pods(
            "container.image",
            "whoever can push to the registry can change what this tag runs",
            'image = "nginx@sha256:<digest of the image>"',
            unsafe="[^@]+",
            bad_only=True,
        ),
    ],
    "k8s_tiller_deployed": [
        *_pods(
            "container.image",
            "Tiller, the server part of Helm 2, gives cluster administration to every pod that "
            "reaches it",
            "# Helm 3 needs no server: remove this workload.",
            unsafe=r"(?:.*/)?tiller(?:[:@].*)?",
            bad_only=True,
        ),
    ],
    "k8s_image_not_pulled_again": [
        *_pods(
            "container.image_pull_policy",
            "a node that already holds the tag keeps running the old image",
            'image_pull_policy = "Always"',
            unsafe="IfNotPresent|Never",
        ),
    ],
    "k8s_no_security_context": [
        *_pods(
            "container.security_context",
            "the container keeps every default, root user and writable file system included",
            "security_context {\n  run_as_non_root           = true\n"
            "  read_only_root_filesystem = true\n}",
            unsafe="",
        ),
    ],
    "k8s_may_run_as_root": [
        *_pods(
            "container.security_context.run_as_non_root",
            "code that escapes the application is root in the container",
            "run_as_non_root = true",
            bad_only=True,
        ),
        *_pods(
            "security_context.run_as_non_root",
            "code that escapes the application is root in the container",
            "run_as_non_root = true",
            bad_only=True,
        ),
        *_pods(
            "container.security_context.run_as_user",
            "code that escapes the application is root in the container",
            "run_as_user = 1000",
            unsafe="0",
            bad_only=True,
        ),
        *_pods(
            "security_context.run_as_user",
            "code that escapes the application is root in the container",
            "run_as_user = 1000",
            unsafe="0",
            bad_only=True,
        ),
    ],
    "k8s_writable_root_filesystem": [
        *_pods(
            "container.security_context.read_only_root_filesystem",
            "an attacker can rewrite the application and install tools",
            "read_only_root_filesystem = true",
        ),
    ],
    "k8s_capabilities_not_dropped": [
        *_pods(
            "container.security_context.capabilities.drop",
            "the container keeps rights such as NET_RAW, which lets it forge packets",
            'capabilities {\n  drop = ["ALL"]\n}',
            unsafe=r"(?i)(?!.*\b(?:all|net_raw|cap_net_raw)\b).*",
        ),
    ],
    "k8s_capability_added": [
        *_pods(
            "container.security_context.capabilities.add",
            "the container gets rights over its node that applications rarely need",
            "# remove add",
            # k8s_dangerous_capability judges the ones that take over the node.
            unsafe=r"(?!.*(?:ALL|SYS_ADMIN|SYS_PTRACE|SYS_MODULE|SYS_RAWIO|NET_ADMIN|BPF"
            r"|DAC_READ_SEARCH))(?!NET_BIND_SERVICE$).+",
            bad_only=True,
        ),
    ],
    "k8s_seccomp_not_set": [
        *_pods(
            "security_context.seccomp_profile.type",
            "the pod may call every function of the kernel",
            'security_context {\n  seccomp_profile {\n    type = "RuntimeDefault"\n  }\n}',
            unsafe="Unconfined",
        ),
    ],
    "k8s_default_service_account": [
        *_pods(
            "service_account_name",
            "a right given to one pod of the namespace is given to all",
            "service_account_name = kubernetes_service_account.app.metadata[0].name",
            unsafe="default",
        ),
    ],
    "k8s_token_mounted": [
        *_pods(
            "automount_service_account_token",
            "the pod carries a token for the Kubernetes API that it may not need",
            "automount_service_account_token = false",
            unsafe="true",
        ),
        _off(
            ("kubernetes_service_account", "kubernetes_service_account_v1"),
            "automount_service_account_token",
            "every pod that uses this account carries a token for the Kubernetes API",
            "automount_service_account_token = false",
            unsafe="true",
        ),
    ],
    "k8s_default_namespace": [
        _off(
            _WITH_NAMESPACE,
            "metadata.namespace",
            "it lands beside everything else, where quotas and rights cannot tell teams apart",
            "namespace = kubernetes_namespace.app.metadata[0].name",
            unsafe="default",
        ),
    ],
    "k8s_node_port": [
        _bad(
            ("kubernetes_service", "kubernetes_service_v1"),
            "spec.type",
            "the service answers on every node, past the ingress and its rules",
            'type = "ClusterIP"',
            unsafe="NodePort",
        ),
    ],
    "k8s_host_port": [
        *_pods(
            "container.port.host_port",
            "the container answers on the address of its node, past every service and rule",
            "# remove host_port",
            unsafe=r"[1-9]\d*",
            bad_only=True,
        ),
    ],
    "k8s_cron_deadline_not_set": [
        _off(
            _VERSIONED["spec.job_template.spec.template.spec"],
            "spec.starting_deadline_seconds",
            "a run that could not start is started late, on top of the next one",
            "starting_deadline_seconds = 300",
            unsafe="",
        ),
    ],
    "k8s_host_directory_writable": [
        *_pods(
            "container.volume_mount.read_only",
            "the container can change the system of its node",
            "read_only = true",
            only_when={
                "mount_path": r"/(?:bin|boot|dev|etc|lib|lib64|proc|root|run|sbin|sys|usr|var)?"
                r"(?:/.*)?"
            },
            optional_blocks=("volume_mount",),
        ),
    ],
    "k8s_secret_in_environment": [
        *_pods(
            "container.env.value_from.secret_key_ref.key",
            "every process of the container and every crash report sees the secret; mount it as a "
            "file",
            "# mount the secret as a volume",
            unsafe=".+",
            bad_only=True,
        ),
    ],
    "k8s_ingress_without_tls": [
        _off(
            ("kubernetes_ingress", "kubernetes_ingress_v1"),
            "spec.tls.secret_name",
            "the application answers over plain HTTP",
            'tls {\n  secret_name = "application-tls"\n}',
            unsafe="",
        ),
    ],
    "k8s_default_account_granted": [
        _bad(
            (
                "kubernetes_role_binding",
                "kubernetes_role_binding_v1",
                "kubernetes_cluster_role_binding",
                "kubernetes_cluster_role_binding_v1",
            ),
            "subject.name",
            "every pod of the namespace that names no account receives these rights",
            'name = "application"',
            unsafe="default",
            only_when={"kind": "ServiceAccount"},
        ),
    ],
}

_AZURE["azure_services_admitted"] = [
    _bad(
        resource_types,
        last_address,
        "this range admits every machine hosted in Azure, those of other customers included",
        "# name the addresses that need access, or use a private endpoint",
        unsafe=r"0\.0\.0\.0",
        only_when={first_address: r"0\.0\.0\.0"},
    )
    for resource_types, first_address, last_address in (
        (
            (
                "azurerm_mssql_firewall_rule",
                "azurerm_mysql_firewall_rule",
                "azurerm_mysql_flexible_server_firewall_rule",
                "azurerm_postgresql_firewall_rule",
                "azurerm_postgresql_flexible_server_firewall_rule",
                "azurerm_mariadb_firewall_rule",
                "azurerm_synapse_firewall_rule",
            ),
            "start_ip_address",
            "end_ip_address",
        ),
    )
]

#: The settings of each rule. All its findings belong to Category.RECOMMENDED_SETTING.
RECOMMENDED_SETTINGS: dict[str, list[UnsafeSetting]] = {
    **_AWS,
    **_AZURE,
    **_GOOGLE,
    **_KUBERNETES,
}
