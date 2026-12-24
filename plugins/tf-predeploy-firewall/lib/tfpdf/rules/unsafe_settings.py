"""Settings whose value, or whose default, gives up a protection.

Each entry of the table names one argument, the values that are unsafe, and what happens when the
argument is not written. An absent argument is reported only when the provider's own default is
the unsafe choice. A value that is not known before plan is never reported.

Every rule here is experimental: it reports and never blocks.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field

from ..parser import Attribute, Kind, NestedBlock, Resource
from ..report.finding import Category, Finding, Severity
from ..schema import KnowledgeBase
from .base import FileInput
from .missing_protection import finding, managed, value


@dataclass(frozen=True, slots=True)
class UnsafeSetting:
    #: Resource types, or registry modules written as "module:terraform-aws-modules/vpc/aws".
    resource_types: tuple[str, ...]
    #: The argument, after the blocks that hold it: "site_config.ftps_state".
    path: str
    #: What the reader risks, ending the sentence that names the setting.
    consequence: str
    #: The line that fixes it.
    fix: str
    severity: Severity = Severity.MEDIUM
    #: The unsafe values, as a regular expression over the whole value. Empty when another rule
    #: already judges the written value.
    unsafe: str = ""
    #: The severity when the argument, or a block around it, is not written. None when the
    #: default is safe.
    absent: Severity | None = None
    #: The setting means something only when these arguments beside it match, such as the name of
    #: a database flag.
    only_when: dict[str, str] = field(default_factory=dict)
    #: The same, for arguments of the resource itself.
    only_when_resource: dict[str, str] = field(default_factory=dict)
    #: Blocks of the path that may be left out: a task without an EFS volume lacks nothing.
    optional_blocks: tuple[str, ...] = ()
    #: These arguments beside the setting, when written, already settle the question.
    unless_set: tuple[str, ...] = ()
    #: The resource is left out when one of its own arguments is written, or has this value.
    unless_resource_sets: tuple[str, ...] = ()
    unless_resource_value: dict[str, str] = field(default_factory=dict)


_AZURE_SINGLE_SERVERS = (
    "azurerm_mysql_server",
    "azurerm_postgresql_server",
    "azurerm_mariadb_server",
)
_AZURE_DATABASES = (
    *_AZURE_SINGLE_SERVERS,
    "azurerm_mssql_server",
    "azurerm_cosmosdb_account",
    "azurerm_redis_cache",
)
_AZURE_WEB_APPS = (
    "azurerm_app_service",
    "azurerm_app_service_slot",
    "azurerm_function_app",
    "azurerm_function_app_slot",
    "azurerm_linux_web_app",
    "azurerm_linux_web_app_slot",
    "azurerm_linux_function_app",
    "azurerm_linux_function_app_slot",
    "azurerm_windows_web_app",
    "azurerm_windows_web_app_slot",
    "azurerm_windows_function_app",
    "azurerm_windows_function_app_slot",
)
_GOOGLE_INSTANCES = (
    "google_compute_instance",
    "google_compute_instance_template",
    "google_compute_project_metadata",
)
_KUBERNETES_ROLES = (
    "kubernetes_role",
    "kubernetes_role_v1",
    "kubernetes_cluster_role",
    "kubernetes_cluster_role_v1",
)

_NOT_ENCRYPTED_IN_TRANSIT = [
    UnsafeSetting(
        (
            "azurerm_hdinsight_hadoop_cluster",
            "azurerm_hdinsight_spark_cluster",
            "azurerm_hdinsight_kafka_cluster",
        ),
        "tls_min_version",
        "the cluster accepts protocol versions that RFC 8996 deprecates",
        'tls_min_version = "1.2"',
        unsafe=r"1\.[01]",
    ),
    *(
        UnsafeSetting(
            ("azurerm_cdn_endpoint_custom_domain",),
            f"{block}.tls_version",
            "the site accepts protocol versions that RFC 8996 deprecates",
            'tls_version = "TLS12"',
            unsafe="None|TLS10",
        )
        for block in ("cdn_managed_https", "user_managed_https")
    ),
    UnsafeSetting(
        ("azurerm_mssql_server",),
        "minimum_tls_version",
        "the server accepts protocol versions that RFC 8996 deprecates",
        'minimum_tls_version = "1.2"',
        unsafe="Disabled",
    ),
    UnsafeSetting(
        ("azurerm_container_app",),
        "ingress.allow_insecure_connections",
        "the application also answers over plain HTTP",
        "allow_insecure_connections = false",
        unsafe="true",
    ),
    UnsafeSetting(
        ("google_cloudfunctions_function",),
        "https_trigger_security_level",
        "the function also answers over plain HTTP",
        'https_trigger_security_level = "SECURE_ALWAYS"',
        unsafe="SECURE_OPTIONAL",
    ),
    UnsafeSetting(
        _AZURE_SINGLE_SERVERS,
        "ssl_enforcement_enabled",
        "the server accepts connections that send the password and the data in clear",
        "ssl_enforcement_enabled = true",
        severity=Severity.HIGH,
        unsafe="false",
    ),
    UnsafeSetting(
        _AZURE_SINGLE_SERVERS,
        "ssl_minimal_tls_version_enforced",
        "the server accepts TLS versions that RFC 8996 deprecates",
        'ssl_minimal_tls_version_enforced = "TLS1_2"',
        unsafe="TLS1_0|TLS1_1|TLSEnforcementDisabled",
    ),
    UnsafeSetting(
        (
            "azurerm_mysql_flexible_server_configuration",
            "azurerm_postgresql_flexible_server_configuration",
        ),
        "value",
        "the server accepts connections that send the password and the data in clear",
        'value = "ON"',
        severity=Severity.HIGH,
        unsafe="(?i:off)",
        only_when={"name": "require_secure_transport"},
    ),
    UnsafeSetting(
        ("azurerm_redis_cache",),
        "non_ssl_port_enabled",
        "port 6379 answers without TLS, access key included",
        "non_ssl_port_enabled = false",
        unsafe="true",
    ),
    UnsafeSetting(
        ("azurerm_redis_cache",),
        "enable_non_ssl_port",
        "port 6379 answers without TLS, access key included",
        "enable_non_ssl_port = false",
        unsafe="true",
    ),
    UnsafeSetting(
        _AZURE_WEB_APPS,
        "site_config.ftps_state",
        "deployments may use plain FTP, which sends the publishing password in clear",
        'ftps_state = "Disabled"',
        unsafe="AllAllowed",
    ),
    UnsafeSetting(
        ("azurerm_storage_account",),
        "share_properties.smb.versions",
        "SMB 2.1 has no encryption, so files cross the network in clear",
        'versions = ["SMB3.1.1"]',
        unsafe=r"(?:.*,)?SMB2\.1(?:,.*)?",
    ),
    UnsafeSetting(
        ("aws_elasticsearch_domain", "aws_opensearch_domain"),
        "domain_endpoint_options.enforce_https",
        "the domain answers searches and writes over plain HTTP",
        "enforce_https = true",
        unsafe="false",
    ),
    UnsafeSetting(
        ("aws_msk_cluster",),
        "encryption_info.encryption_in_transit.client_broker",
        "clients may talk to the brokers in clear",
        'client_broker = "TLS"',
        unsafe="PLAINTEXT|TLS_PLAINTEXT",
    ),
    UnsafeSetting(
        ("aws_msk_cluster",),
        "encryption_info.encryption_in_transit.in_cluster",
        "the brokers replicate every message in clear",
        "in_cluster = true",
        severity=Severity.HIGH,
        unsafe="false",
    ),
    UnsafeSetting(
        ("aws_elasticache_replication_group",),
        "transit_encryption_enabled",
        "clients reach the cache in clear, and no AUTH token can be set",
        "transit_encryption_enabled = true",
        absent=Severity.MEDIUM,
        unless_resource_value={"engine": "valkey"},
        unless_resource_sets=("global_replication_group_id",),
    ),
    UnsafeSetting(
        ("aws_ecs_task_definition",),
        "volume.efs_volume_configuration.transit_encryption",
        "the task reads and writes the EFS volume in clear",
        'transit_encryption = "ENABLED"',
        unsafe="DISABLED",
        absent=Severity.MEDIUM,
        optional_blocks=("volume", "efs_volume_configuration"),
    ),
    UnsafeSetting(
        ("aws_cloudfront_distribution",),
        "viewer_certificate.minimum_protocol_version",
        "the distribution accepts protocol versions that RFC 8996 deprecates",
        'minimum_protocol_version = "TLSv1.2_2021"',
        unsafe=r"SSLv3|TLSv1|TLSv1_2016|TLSv1\.1_2016",
    ),
    UnsafeSetting(
        ("aws_load_balancer_policy",),
        "policy_attribute.value",
        "the load balancer accepts protocol versions that RFC 8996 deprecates",
        'value = "false"',
        unsafe="true",
        only_when={"name": r"Protocol-(?:SSLv[23]|TLSv1(?:\.1)?)"},
    ),
    UnsafeSetting(
        ("aws_load_balancer_policy",),
        "policy_attribute.value",
        "the load balancer accepts a cipher that can be broken, so a recorded session can be read",
        'value = "false"',
        unsafe="true",
        only_when={"name": r".*(?:RC4|ARCFOUR|DES|NULL|EXP|MD5|ADH|AECDH|(?i:anon)).*"},
    ),
    UnsafeSetting(
        ("aws_db_instance", "aws_rds_cluster_instance", "module:terraform-aws-modules/rds/aws"),
        "ca_cert_identifier",
        "that certificate authority has expired, so a client that verifies the server refuses "
        "to connect",
        'ca_cert_identifier = "rds-ca-rsa2048-g1"',
        unsafe="rds-ca-(?:2015|2019)",
    ),
]

#: The written value is judged by encryption_in_transit_disabled.
_ANSWERS_OVER_HTTP = [
    UnsafeSetting(
        _AZURE_WEB_APPS,
        "https_only",
        "the application also answers over plain HTTP",
        "https_only = true",
        absent=Severity.MEDIUM,
    ),
]

_NOT_ENCRYPTED_AT_REST = [
    UnsafeSetting(
        ("azurerm_synapse_sql_pool",),
        "data_encrypted",
        "the tables and their backups are stored in clear",
        "data_encrypted = true",
        unsafe="false",
        absent=Severity.MEDIUM,
    ),
    UnsafeSetting(
        (
            "aws_rds_global_cluster",
            "aws_docdb_global_cluster",
        ),
        "storage_encrypted",
        "the data of every region is stored in clear, and it cannot be turned on later",
        "storage_encrypted = true",
        unsafe="false",
        absent=Severity.MEDIUM,
        unless_resource_sets=("source_db_cluster_identifier",),
    ),
    UnsafeSetting(
        (
            "aws_ami_copy",
            "aws_ebs_snapshot_copy",
        ),
        "encrypted",
        "the copy is stored in clear unless its source or the account encrypts it",
        "encrypted = true",
        unsafe="false",
    ),
    UnsafeSetting(
        ("aws_ebs_encryption_by_default",),
        "enabled",
        "every new volume of the account is stored in clear unless it says otherwise",
        "enabled = true",
        unsafe="false",
    ),
    UnsafeSetting(
        ("aws_sqs_queue",),
        "sqs_managed_sse_enabled",
        "this turns off the encryption SQS applies by default",
        "sqs_managed_sse_enabled = true",
        unsafe="false",
        unless_set=("kms_master_key_id",),
    ),
    UnsafeSetting(
        ("azurerm_mssql_database",),
        "transparent_data_encryption_enabled",
        "the database files, backups and logs are stored in clear",
        "transparent_data_encryption_enabled = true",
        severity=Severity.HIGH,
        unsafe="false",
    ),
    UnsafeSetting(
        ("aws_workspaces_workspace",),
        "root_volume_encryption_enabled",
        "the system volume is stored in clear, and encrypting it later means a new workspace",
        "root_volume_encryption_enabled = true",
        unsafe="false",
        absent=Severity.MEDIUM,
    ),
    UnsafeSetting(
        ("aws_workspaces_workspace",),
        "user_volume_encryption_enabled",
        "the user's files are stored in clear, and encrypting them later means a new workspace",
        "user_volume_encryption_enabled = true",
        unsafe="false",
        absent=Severity.MEDIUM,
    ),
    UnsafeSetting(
        ("aws_elasticsearch_domain", "aws_opensearch_domain"),
        "encrypt_at_rest.enabled",
        "the indexes and their snapshots are stored in clear",
        "encrypt_at_rest {\n  enabled = true\n}",
        unsafe="false",
        absent=Severity.MEDIUM,
    ),
    UnsafeSetting(
        ("aws_dax_cluster",),
        "server_side_encryption.enabled",
        "the cached items are stored in clear, even when the DynamoDB table is encrypted",
        "server_side_encryption {\n  enabled = true\n}",
        unsafe="false",
        absent=Severity.MEDIUM,
    ),
    UnsafeSetting(
        ("aws_kinesis_stream",),
        "encryption_type",
        "the records are stored in clear",
        'encryption_type = "KMS"\nkms_key_id      = "alias/aws/kinesis"',
        unsafe="NONE",
        absent=Severity.LOW,
    ),
]

_REACHABLE_FROM_INTERNET = [
    UnsafeSetting(
        ("aws_storagegateway_nfs_file_share",),
        "client_list",
        "every machine that reaches the gateway can mount the files",
        'client_list = ["10.0.0.0/16"]',
        unsafe=r"(?:.*,)?0\.0\.0\.0/0(?:,.*)?",
    ),
    UnsafeSetting(
        ("aws_ssm_document",),
        "permissions.account_ids",
        "every AWS account can read the document, and any secret written in it",
        'account_ids = "482915637204"',
        severity=Severity.HIGH,
        unsafe="(?i:.*all.*)",
    ),
    UnsafeSetting(
        ("aws_lambda_layer_version_permission",),
        "principal",
        "every AWS account can download the layer",
        'principal       = "*"\norganization_id = "o-example"',
        unsafe=r"\*",
        unless_set=("organization_id",),
    ),
    UnsafeSetting(
        ("aws_emr_block_public_access_configuration",),
        "block_public_security_group_rules",
        "a cluster may be opened to the whole internet",
        "block_public_security_group_rules = true",
        unsafe="false",
    ),
    UnsafeSetting(
        ("google_bigquery_dataset",),
        "access.special_group",
        "anyone with a Google account, inside or outside the company, reads the tables",
        'group_by_email = "analysts@example.com"',
        severity=Severity.HIGH,
        unsafe="allAuthenticatedUsers",
    ),
    UnsafeSetting(
        ("google_bigquery_dataset_access",),
        "special_group",
        "anyone with a Google account, inside or outside the company, reads the tables",
        'group_by_email = "analysts@example.com"',
        severity=Severity.HIGH,
        unsafe="allAuthenticatedUsers",
    ),
    UnsafeSetting(
        ("google_bigquery_dataset",),
        "access.iam_member",
        "anyone on the internet reads the tables",
        'group_by_email = "analysts@example.com"',
        severity=Severity.HIGH,
        unsafe="allUsers|allAuthenticatedUsers",
    ),
    UnsafeSetting(
        ("google_bigquery_dataset_access",),
        "iam_member",
        "anyone on the internet reads the tables",
        'group_by_email = "analysts@example.com"',
        severity=Severity.HIGH,
        unsafe="allUsers|allAuthenticatedUsers",
    ),
    UnsafeSetting(
        ("aws_mwaa_environment",),
        "webserver_access_mode",
        "the Airflow interface answers the whole internet",
        'webserver_access_mode = "PRIVATE_ONLY"',
        unsafe="PUBLIC_ONLY",
    ),
    UnsafeSetting(
        ("azurerm_mssql_managed_instance",),
        "public_data_endpoint_enabled",
        "the database answers on a public address",
        "public_data_endpoint_enabled = false",
        unsafe="true",
    ),
    UnsafeSetting(
        ("azurerm_kubernetes_cluster",),
        "default_node_pool.node_public_ip_enabled",
        "every node gets a public address",
        "node_public_ip_enabled = false",
        unsafe="true",
    ),
    UnsafeSetting(
        ("azurerm_kubernetes_cluster_node_pool",),
        "node_public_ip_enabled",
        "every node gets a public address",
        "node_public_ip_enabled = false",
        unsafe="true",
    ),
    UnsafeSetting(
        ("azurerm_search_service",),
        "allowed_ips",
        "the firewall of the service admits every address",
        'allowed_ips = ["203.0.113.0/24"]',
        unsafe=r"(?:.*,)?0\.0\.0\.0/0(?:,.*)?",
    ),
    UnsafeSetting(
        ("aws_eks_node_group",),
        "remote_access.source_security_group_ids",
        "with an SSH key and no security group, AWS opens port 22 of the nodes to the internet",
        "source_security_group_ids = [aws_security_group.bastion.id]",
        absent=Severity.MEDIUM,
        optional_blocks=("remote_access",),
    ),
    UnsafeSetting(
        ("azurerm_storage_container",),
        "container_access_type",
        "anyone who knows or guesses an address downloads the blobs without signing in",
        'container_access_type = "private"',
        unsafe="blob|container",
    ),
    UnsafeSetting(
        _AZURE_DATABASES,
        "public_network_access_enabled",
        "the data store keeps a public endpoint, with only its firewall rules in front",
        "public_network_access_enabled = false",
        unsafe="true",
        absent=Severity.LOW,
        unless_resource_sets=("subnet_id",),
    ),
    UnsafeSetting(
        ("azurerm_key_vault", "azurerm_search_service", "azurerm_synapse_workspace"),
        "public_network_access_enabled",
        "the service keeps a public endpoint",
        "public_network_access_enabled = false",
        severity=Severity.LOW,
        unsafe="true",
    ),
    UnsafeSetting(
        ("azurerm_storage_account",),
        "network_rules.default_action",
        "every network may reach the account, and the listed ranges restrict nothing",
        'default_action = "Deny"',
        unsafe="Allow",
    ),
    UnsafeSetting(
        ("azurerm_storage_account_network_rules",),
        "default_action",
        "every network may reach the account, and the listed ranges restrict nothing",
        'default_action = "Deny"',
        unsafe="Allow",
    ),
    UnsafeSetting(
        ("azurerm_key_vault",),
        "network_acls.default_action",
        "every network may reach the vault, and the listed ranges restrict nothing",
        'default_action = "Deny"',
        unsafe="Allow",
    ),
    UnsafeSetting(
        ("azurerm_container_registry",),
        "anonymous_pull_enabled",
        "anyone can download every image without signing in",
        "anonymous_pull_enabled = false",
        severity=Severity.HIGH,
        unsafe="true",
    ),
    UnsafeSetting(
        (
            "aws_mq_broker",
            "aws_neptune_cluster_instance",
            "aws_redshiftserverless_workgroup",
        ),
        "publicly_accessible",
        "it gets a public address, with only its security group in front",
        "publicly_accessible = false",
        severity=Severity.HIGH,
        unsafe="true",
    ),
    UnsafeSetting(
        ("aws_msk_cluster",),
        "broker_node_group_info.connectivity_info.public_access.type",
        "the brokers get public addresses",
        'type = "DISABLED"',
        severity=Severity.HIGH,
        unsafe="SERVICE_PROVIDED_EIPS",
    ),
    UnsafeSetting(
        ("aws_sagemaker_notebook_instance",),
        "direct_internet_access",
        "code run in the notebook can send data anywhere, outside the control of the VPC",
        'direct_internet_access = "Disabled"',
        unsafe="Enabled",
        absent=Severity.LOW,
    ),
    UnsafeSetting(
        ("google_container_cluster",),
        "private_cluster_config.enable_private_nodes",
        "the nodes get public addresses",
        "private_cluster_config {\n  enable_private_nodes = true\n}",
        unsafe="false",
        absent=Severity.LOW,
    ),
    UnsafeSetting(
        ("google_compute_instance", "google_compute_instance_template"),
        "can_ip_forward",
        "the machine may send packets under another address, which only a router needs",
        "can_ip_forward = false",
        severity=Severity.LOW,
        unsafe="true",
    ),
    UnsafeSetting(
        ("azurerm_network_interface",),
        "ip_forwarding_enabled",
        "the machine may send packets under another address, which only a router needs",
        "ip_forwarding_enabled = false",
        severity=Severity.LOW,
        unsafe="true",
    ),
    UnsafeSetting(
        ("azurerm_network_interface",),
        "enable_ip_forwarding",
        "the machine may send packets under another address, which only a router needs",
        "enable_ip_forwarding = false",
        severity=Severity.LOW,
        unsafe="true",
    ),
]

_WEAK_SIGN_IN = [
    *(
        UnsafeSetting(
            ("azurerm_active_directory_domain_service",),
            f"security.{protocol}_enabled",
            "the domain accepts a protocol whose passwords can be recovered from the network",
            f"{protocol}_enabled = false",
            unsafe="true",
        )
        for protocol in ("ntlm_v1", "tls_v1", "kerberos_rc4_encryption")
    ),
    UnsafeSetting(
        ("azurerm_data_factory_linked_service_sftp",),
        "skip_host_key_validation",
        "another server can pose as this one and receive the password",
        "skip_host_key_validation = false",
        unsafe="true",
    ),
    UnsafeSetting(
        ("aws_storagegateway_smb_file_share",),
        "authentication",
        "everyone who knows the shared guest password reads the files",
        'authentication = "ActiveDirectory"',
        unsafe="GuestAccess",
    ),
    UnsafeSetting(
        ("aws_elasticache_user",),
        "no_password_required",
        "whoever reaches the cache signs in as this user",
        "no_password_required = false",
        unsafe="true",
    ),
    UnsafeSetting(
        ("google_compute_instance", "google_compute_instance_template"),
        "service_account.scopes",
        "it runs as the project's default account with every scope, so whoever controls the "
        "machine can often edit the whole project",
        "email = google_service_account.application.email",
        unsafe=r"(?:.*,)?(?:https://www\.googleapis\.com/auth/)?cloud-platform(?:,.*)?",
        unless_set=("email",),
    ),
    UnsafeSetting(
        ("module:terraform-aws-modules/lambda/aws",),
        "authorization_type",
        "anyone on the internet can invoke this function",
        'authorization_type = "AWS_IAM"',
        unsafe="NONE",
        absent=Severity.MEDIUM,
        only_when_resource={"create_lambda_function_url": "true"},
    ),
    UnsafeSetting(
        ("aws_s3_access_point",),
        "public_access_block_configuration.block_public_policy",
        "a policy or an ACL can open this access point to everyone",
        "block_public_policy = true",
        unsafe="false",
    ),
    UnsafeSetting(
        ("aws_s3_access_point",),
        "public_access_block_configuration.restrict_public_buckets",
        "a policy or an ACL can open this access point to everyone",
        "restrict_public_buckets = true",
        unsafe="false",
    ),
    UnsafeSetting(
        (
            "module:terraform-aws-modules/ec2-instance/aws",
            "module:terraform-aws-modules/autoscaling/aws",
        ),
        "metadata_options.http_tokens",
        "any request forgery in software on the machine can read the credentials of its role",
        'metadata_options = {\n  http_tokens = "required"\n}',
        unsafe="optional",
    ),
    UnsafeSetting(
        ("google_iam_workload_identity_pool_provider",),
        "attribute_condition",
        "every identity the provider knows is accepted, such as any GitHub repository",
        "attribute_condition = \"assertion.repository_owner == 'my-organization'\"",
        absent=Severity.MEDIUM,
        # An aws block names the one account it trusts.
        unless_resource_sets=("saml", "x509", "aws"),
    ),
    UnsafeSetting(
        ("azurerm_role_definition",),
        "permissions.actions",
        "the role is Owner under another name, and reviews of the Owner role miss it",
        'actions = ["Microsoft.Compute/virtualMachines/read"]',
        unsafe=r"(?:.*,)?\*(?:,.*)?",
    ),
    UnsafeSetting(
        ("azurerm_container_registry",),
        "admin_enabled",
        "one shared password can push and pull every image, and nothing says who used it",
        "admin_enabled = false",
        unsafe="true",
    ),
    UnsafeSetting(
        (
            "azurerm_linux_virtual_machine",
            "azurerm_linux_virtual_machine_scale_set",
        ),
        "disable_password_authentication",
        "SSH accepts a password, which can be guessed; a key cannot",
        "disable_password_authentication = true",
        unsafe="false",
    ),
    UnsafeSetting(
        ("azurerm_kubernetes_cluster",),
        "role_based_access_control_enabled",
        "everyone who can reach the cluster API with a credential is an administrator",
        "role_based_access_control_enabled = true",
        severity=Severity.HIGH,
        unsafe="false",
    ),
    UnsafeSetting(
        _GOOGLE_INSTANCES,
        "metadata.enable-oslogin",
        "SSH access follows keys kept in metadata instead of IAM, so it outlives the account",
        'enable-oslogin = "TRUE"',
        unsafe="(?i:false)",
    ),
    UnsafeSetting(
        _GOOGLE_INSTANCES,
        "metadata.serial-port-enable",
        "the serial console answers from any address, whatever the firewall says",
        'serial-port-enable = "FALSE"',
        unsafe="(?i:true)|1",
    ),
    UnsafeSetting(
        ("google_compute_project_metadata_item",),
        "value",
        "the serial console answers from any address, whatever the firewall says",
        'value = "FALSE"',
        unsafe="(?i:true)|1",
        only_when={"key": "serial-port-enable"},
    ),
    UnsafeSetting(
        ("google_compute_project_metadata_item",),
        "value",
        "SSH access follows keys kept in metadata instead of IAM, so it outlives the account",
        'value = "TRUE"',
        unsafe="(?i:false)",
        only_when={"key": "enable-oslogin"},
    ),
    UnsafeSetting(
        ("google_container_cluster",),
        "master_auth.client_certificate_config.issue_client_certificate",
        "the cluster issues a certificate that cannot be revoked, and Terraform keeps it in state",
        "issue_client_certificate = false",
        unsafe="true",
    ),
    UnsafeSetting(
        ("google_container_cluster", "google_container_node_pool"),
        "node_config.service_account",
        "the nodes run as the project's default account, which can often edit the whole project",
        "service_account = google_service_account.nodes.email",
        absent=Severity.LOW,
        optional_blocks=("node_config",),
    ),
    UnsafeSetting(
        ("aws_s3_bucket_acl",),
        "access_control_policy.grant.permission",
        "whoever receives this grant can rewrite the ACL, and so open the bucket to anyone",
        'permission = "READ"',
        severity=Severity.HIGH,
        unsafe="WRITE_ACP",
    ),
    UnsafeSetting(
        ("google_dns_managed_zone",),
        "dnssec_config.state",
        "nothing lets a client tell a forged answer for the domain from a real one",
        'state = "on"',
        severity=Severity.LOW,
        unsafe="off",
    ),
    UnsafeSetting(
        ("google_sql_database_instance",),
        "settings.database_flags.value",
        "the database accepts users that the server does not manage",
        'value = "off"',
        unsafe="on",
        only_when={"name": "contained database authentication"},
        only_when_resource={"database_version": "SQLSERVER_.*"},
    ),
    UnsafeSetting(
        ("google_sql_database_instance",),
        "settings.database_flags.value",
        "the owner of one database can read the others",
        'value = "off"',
        unsafe="on",
        only_when={"name": "cross db ownership chaining"},
        only_when_resource={"database_version": "SQLSERVER_.*"},
    ),
    UnsafeSetting(
        ("google_sql_database_instance",),
        "settings.database_flags.value",
        "a client can load files into the database, which SQL injection turns into a way in",
        'value = "off"',
        unsafe="on",
        only_when={"name": "local_infile"},
        only_when_resource={"database_version": "MYSQL_.*"},
    ),
    UnsafeSetting(
        ("aws_iam_account_password_policy",),
        "minimum_password_length",
        "short passwords can be guessed; the CIS benchmark asks for 14 characters",
        "minimum_password_length = 14",
        severity=Severity.LOW,
        unsafe=r"\d|1[0-3]",
    ),
    UnsafeSetting(
        _KUBERNETES_ROLES,
        "rule.resources",
        "whoever holds the role reads every secret in its scope, including the tokens of "
        "service accounts with more rights",
        'resource_names = ["<the secret it needs>"]',
        unsafe="(?:.*,)?secrets(?:,.*)?",
        only_when={"verbs": r"(?:.*,)?(?:get|list|watch|\*)(?:,.*)?"},
        unless_set=("resource_names",),
    ),
]

_NO_WAY_BACK = [
    UnsafeSetting(
        ("module:terraform-aws-modules/dynamodb-table/aws",),
        "point_in_time_recovery_enabled",
        "a mistaken write or delete cannot be undone",
        "point_in_time_recovery_enabled = true",
        unsafe="false",
    ),
    UnsafeSetting(
        ("aws_db_instance", "module:terraform-aws-modules/rds/aws"),
        "backup_retention_period",
        "the default is 0: automated backups are off and there is no point-in-time recovery",
        "backup_retention_period = 7",
        absent=Severity.MEDIUM,
        unless_resource_sets=("replicate_source_db", "snapshot_identifier"),
    ),
    UnsafeSetting(
        ("aws_elasticache_replication_group",),
        "snapshot_retention_limit",
        "the cache has no backup to restore from",
        "snapshot_retention_limit = 7",
        severity=Severity.LOW,
        unsafe="0",
        absent=Severity.LOW,
    ),
    UnsafeSetting(
        ("azurerm_key_vault",),
        "purge_protection_enabled",
        "a deleted key can be purged at once, and what it encrypted is then lost for good",
        "purge_protection_enabled = true",
        unsafe="false",
        absent=Severity.LOW,
    ),
    UnsafeSetting(
        ("azurerm_data_protection_backup_vault",),
        "soft_delete",
        "a deleted backup is gone at once, which is what ransomware looks for",
        'soft_delete = "On"',
        severity=Severity.HIGH,
        unsafe="(?i:off)",
    ),
    UnsafeSetting(
        ("azurerm_recovery_services_vault",),
        "soft_delete_enabled",
        "a deleted backup is gone at once, which is what ransomware looks for",
        "soft_delete_enabled = true",
        severity=Severity.HIGH,
        unsafe="false",
    ),
    UnsafeSetting(
        ("google_sql_database_instance",),
        "settings.backup_configuration.enabled",
        "the database has no automated backup to restore from",
        "backup_configuration {\n  enabled = true\n}",
        unsafe="false",
        absent=Severity.MEDIUM,
        optional_blocks=("settings",),
        unless_resource_sets=("master_instance_name",),
    ),
]

_INCOMPLETE_AUDIT = [
    UnsafeSetting(
        ("aws_cloudtrail",),
        "enable_log_file_validation",
        "nothing shows whether a log file was changed or deleted after it was written",
        "enable_log_file_validation = true",
        unsafe="false",
        absent=Severity.LOW,
    ),
    UnsafeSetting(
        ("aws_cloudtrail",),
        "is_multi_region_trail",
        "what happens in every other region leaves no trace",
        "is_multi_region_trail = true",
        unsafe="false",
        absent=Severity.LOW,
    ),
    UnsafeSetting(
        ("aws_guardduty_detector",),
        "enable",
        "threat detection is suspended for the whole region",
        "enable = true",
        severity=Severity.HIGH,
        unsafe="false",
    ),
    UnsafeSetting(
        ("google_container_cluster",),
        "logging_service",
        "the cluster keeps no log of its system components or workloads",
        'logging_service = "logging.googleapis.com/kubernetes"',
        unsafe="none",
    ),
]

#: The settings of each rule, and the category its findings belong to.
UNSAFE_SETTINGS: dict[str, tuple[Category, list[UnsafeSetting]]] = {
    "transit_encryption_not_enforced": (Category.ENCRYPTION_DISABLED, _NOT_ENCRYPTED_IN_TRANSIT),
    "azure_app_accepts_http": (Category.ENCRYPTION_DISABLED, _ANSWERS_OVER_HTTP),
    "stored_data_not_encrypted": (Category.ENCRYPTION_DISABLED, _NOT_ENCRYPTED_AT_REST),
    "public_network_access_allowed": (Category.PUBLIC_EXPOSURE, _REACHABLE_FROM_INTERNET),
    "weak_access_control": (Category.HARDENING_MISSING, _WEAK_SIGN_IN),
    "recovery_not_enabled": (Category.MISSING_LIFECYCLE, _NO_WAY_BACK),
    "audit_trail_incomplete": (Category.AUDIT_DISABLED, _INCOMPLETE_AUDIT),
}


class UnsafeSettingRule:
    """Report the settings of one rule of a table."""

    def __init__(self, rule_name: str, category: Category, settings: list[UnsafeSetting]) -> None:
        self.rule_name = rule_name
        self.category = category
        self.settings = settings

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for setting in self.settings:
            for resource in _judged_resources(file_input, setting):
                if _left_out(resource, setting):
                    continue
                for line, severity, written in _judge(resource, setting):
                    argument = setting.path
                    state = f"{argument} = {written}" if written else f"{argument} is not set"
                    findings.append(
                        finding(
                            file_input,
                            resource,
                            line,
                            self.rule_name,
                            self.category,
                            severity,
                            f"{state} on {resource.address()} — {setting.consequence}",
                            setting.fix,
                        )
                    )
        return findings


def _judged_resources(file_input: FileInput, setting: UnsafeSetting) -> Iterator[Resource]:
    """The resources of the setting's types, and the calls of the registry modules it names."""
    yield from managed(file_input, *setting.resource_types)
    for resource in file_input.head_resources:
        if resource.kind is Kind.MODULE:
            source = (value(resource, "source") or "").removeprefix("registry.terraform.io/")
            if f"module:{source}" in setting.resource_types:
                yield resource


def _all_match(holder: Resource | NestedBlock, patterns: dict[str, str]) -> bool:
    """Whether each argument has a known value its pattern accepts. An empty text stands for an
    argument that is not written."""
    for name, pattern in patterns.items():
        written = holder.attributes.get(name)
        if written is not None and not written.is_literal:
            return False
        if not re.fullmatch(pattern, written.raw_value if written is not None else ""):
            return False
    return True


def _left_out(resource: Resource, setting: UnsafeSetting) -> bool:
    if not _all_match(resource, setting.only_when_resource):
        return True
    written = {*resource.attributes, *(block.type for block in resource.blocks)}
    return not written.isdisjoint(setting.unless_resource_sets) or any(
        value(resource, name) == expected
        for name, expected in setting.unless_resource_value.items()
    )


def _judge(resource: Resource, setting: UnsafeSetting) -> Iterator[tuple[int, Severity, str]]:
    """The line, the severity and the written value of each place the setting is unsafe."""
    *blocks, argument = setting.path.split(".")
    holders: list[Resource | NestedBlock] = [resource]
    for name in blocks:
        children: list[Resource | NestedBlock] = []
        for holder in holders:
            found = _children(holder, name)
            if found is None:
                continue  # Generated or not known before plan: say nothing.
            if not found and setting.absent is not None and name not in setting.optional_blocks:
                yield _line(holder), setting.absent, ""
            children.extend(found)
        holders = children
    for holder in holders:
        if any(name in holder.attributes for name in setting.unless_set):
            continue
        if not _all_match(holder, setting.only_when):
            continue
        written = holder.attributes.get(argument)
        if written is None:
            missing = _children(holder, argument) == [] and not getattr(holder, "partial", False)
            if setting.absent is not None and missing:
                yield _line(holder), setting.absent, ""
        elif (
            setting.unsafe
            and written.is_literal
            and re.fullmatch(setting.unsafe, written.raw_value)
        ):
            yield written.range.start.line, setting.severity, _shown(written)


def _children(holder: Resource | NestedBlock, name: str) -> list[NestedBlock] | None:
    """The blocks of this name, written as blocks or as objects. None when a `dynamic` block or a
    value not known before plan may add others."""
    if any(block.type == "dynamic" and name in block.labels for block in holder.blocks):
        return None
    written = holder.attributes.get(name)
    if written is not None:
        return written.objects or None
    return [block for block in holder.blocks if block.type == name]


def _line(holder: Resource | NestedBlock) -> int:
    place = holder.def_range if isinstance(holder, Resource) else holder.range
    return place.start.line


def _shown(attribute: Attribute) -> str:
    text = attribute.raw_value
    return text if text in ("true", "false") or text.isdigit() else f'"{text}"'


# --- the S3 public access block -------------------------------------------

_S3_BLOCKS = (
    "block_public_acls",
    "block_public_policy",
    "ignore_public_acls",
    "restrict_public_buckets",
)


class S3PublicAccessBlockIncompleteRule:
    """A public access block that leaves some of its four protections off by not naming them."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for resource in managed(
            file_input, "aws_s3_bucket_public_access_block", "aws_s3_account_public_access_block"
        ):
            missing = [name for name in _S3_BLOCKS if name not in resource.attributes]
            off = list(missing)
            if resource.type == "aws_s3_account_public_access_block":
                # On a bucket, s3_public_access_block_disabled judges the written values.
                off += [name for name in _S3_BLOCKS if value(resource, name) == "false"]
            if not off:
                continue
            findings.append(
                finding(
                    file_input,
                    resource,
                    resource.def_range.start.line,
                    "s3_public_access_block_incomplete",
                    Category.PUBLIC_EXPOSURE,
                    Severity.MEDIUM,
                    f"{resource.address()} leaves {', '.join(off)} off, so an ACL or a policy can "
                    "make a bucket public"
                    + (" — an argument that is not written is false here" if missing else ""),
                    "\n".join(f"{name} = true" for name in off),
                )
            )
        return findings


__all__ = ["UNSAFE_SETTINGS", "S3PublicAccessBlockIncompleteRule", "UnsafeSettingRule"]
