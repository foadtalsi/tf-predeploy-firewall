"""Built-in rule definitions, messages, fixes, and category documentation.

match rules use declarative conditions; engine rules delegate to specialized
checks such as schema lookup or revision comparison. Predicates and fix actions
come from a fixed vocabulary. Python definitions are type-checked; external
packs remain YAML data and cannot execute Python.
"""

from __future__ import annotations

from .ruledef import CategoryDoc, Fix, Match, Pack, Rule

FORMAT_VERSION_DECLARED = 1

# Share credential-name exclusions so all affected rules stay consistent.
_CREDENTIAL_NAME_BODY = (
    r"^(?:.*_)?(password|passwd|passphrase|pwd|secret|secret_key|access_key|api_key|apikey"
    r"|token|private_key|client_secret|auth_token|connection_string)$"
)

CREDENTIAL_ATTRIBUTE_NAMES = "(?i)" + _CREDENTIAL_NAME_BODY

# Names the credential pattern catches that never hold a credential. EFS's creation_token
# and the client_token or idempotency_token of other APIs are idempotency keys: a caller
# picks a readable string so that a retried create does not create twice.
# page_token is a pagination cursor a list data source returns and is given back.
# Cloud Run's execution tokens are a suffix for the name of the execution they start.
# TS_KUBE_SECRET is the name of the Kubernetes secret where Tailscale keeps its state.
NOT_A_CREDENTIAL_DESPITE_NAME = (
    r"(?i)^(creation_token|client_token|idempotency_token|page_token"
    r"|start_execution_token|run_execution_token|(.*_)?(kube|k8s|kubernetes)_secret)$"
)

# Blocks whose `secret` argument is the NAME of a secret in a secret manager, the way Cloud
# Run and Cloud Functions are told where to read one: `secret_key_ref { secret = "db" }`.
# That is the recommended way to pass a secret, so reporting it would punish the fix.
SECRET_REFERENCE_BLOCKS = [
    "secret_key_ref",
    "secret_environment_variables",
    "secret_volumes",
    "secret",
]

# What makes a database a replica of another. AWS takes no final snapshot of a read replica, and
# its data is in the database it follows.
REPLICA_ARGUMENTS = ["replicate_source_db", "replication_source_identifier"]

# The kinds of block the credential rules read. Provider configuration blocks are among
# them because static keys written there are a leak like any other; no other built-in
# rule looks at a provider block.
CREDENTIAL_KINDS = ["resource", "data", "module", "provider"]

# Public attributes can contain high-entropy text without being secrets: keys, fingerprints, DNS
# records, policy statement IDs, certificates, and digests of content (an S3 object's etag is
# the MD5 of its body, a Lambda's source_code_hash the SHA-256 of its package). A JWKS holds the
# public keys that verify tokens, a reCAPTCHA site_key is sent to every browser, a MACsec ckn is
# the name of a key, and an rsa_encrypted_key can only be read by Google.
_PUBLIC_NAME_BODY = (
    r"^(?:.*_)?(public_key|public_cert_data|thumbprint|thumbprint_list|fingerprint|sid|records"
    r"|etag|hash|hashes|hash_value|checksum|digest|md5|sha1|sha256|sha512|certificate|certificates"
    r"|jwks|jwks_json|site_key|ckn|rsa_encrypted_key|rsa_encrypted_key_wo)$"
    # Dataplex names an aspect "project.location.aspect-type".
    r"|^aspect_key$"
)

# Value checks exclude names covered by hardcoded_credential and public attributes. Keep one
# leading regex case flag.
NOT_A_SECRET_BY_NAME = f"(?i)(?:{_CREDENTIAL_NAME_BODY})|(?:{_PUBLIC_NAME_BODY})"

# The names the entropy fallback measures. A statistic is evidence only where a secret is
# expected: measuring every attribute reported module sources, image digests and regular
# expressions. The exact credential names are left to hardcoded_credential, which reports any
# literal under them.
SECRET_LIKE_NAMES = r"(?i)(passw|secret|token|key|credential)"

# Names of an object's path in a bucket: `s3_file_key = "plugins/connector-4.1.14.zip"`.
OBJECT_PATH_NAMES = r"(^|_)(object|file|s3|bucket)_key$"

PLACEHOLDER_NAMES = (
    r"(?i)^(example|test|demo|foo|bar|my[-_]?bucket|my[-_]?app|sample|tmp|temp"
    r"|placeholder)([-_].*)?$"
)


# Names whose value is an identifier. Cloudflare identifies accounts, zones, rules, pools
# and most other objects by 32 hexadecimal characters, written in configuration as
# `zone_id = "023e105f4ecef8ad9ca31a8372d0c353"`: the shape of a hex secret, and public by
# definition. Only the hex rule leaves them out; a value in a recognised credential format
# is still reported under any name.
# Cloudflare also says identifier, tag (a zone's tag is its id) and connectorid, and lists
# identifiers under plural nouns: `zones`, `roles`, `allowed_idps`.
IDENTIFIER_NAMES = (
    r"(^|_)(ids?|identifiers?|tags?|pools?)$|[a-z]id$"
    r"|^(zones|roles|accounts|trusting_accounts|allowed_idps|custom_pages)$"
    # A commit is 40 hexadecimal characters, and a digest 32 to 128 of them. Both are written in
    # tags and image references to say what was deployed.
    r"|(^|_)(commit|sha|sha1|sha256|sha512|md5|revision|checksum|digest|fingerprint)$"
    # The name a Cloudflare rule keeps when it is edited, and the name of a DNS record that
    # proves a domain is yours.
    r"|^(ref|name)$"
)


# Every resource that carries a pod specification, in its unversioned and _v1 names.
K8S_POD_RESOURCE_TYPES = [
    "kubernetes_pod",
    "kubernetes_pod_v1",
    "kubernetes_deployment",
    "kubernetes_deployment_v1",
    "kubernetes_stateful_set",
    "kubernetes_stateful_set_v1",
    "kubernetes_daemonset",
    "kubernetes_daemon_set_v1",
    "kubernetes_job",
    "kubernetes_job_v1",
    "kubernetes_cron_job",
    "kubernetes_cron_job_v1",
    "kubernetes_replication_controller",
    "kubernetes_replication_controller_v1",
]


def credential_value_match(*, also_not_secret_names: str = "", **conditions: object) -> Match:
    """Build shared credential-value filters; callers add the specific credential format to
    recognize, and may name more attributes whose value is public by definition.
    """
    not_secret_names = NOT_A_SECRET_BY_NAME
    if also_not_secret_names:
        not_secret_names += f"|(?:{also_not_secret_names})"
    return Match(
        scope="any_attribute",
        kinds=CREDENTIAL_KINDS,
        literal=True,
        # Shorter strings provide insufficient evidence.
        min_length=16,
        # Avoid duplicate credential findings and exclude values that are public by definition.
        attr_name_not_matches=not_secret_names,
        # Inspect the whole value for public forms before searching credential-shaped
        # substrings.
        value_not_public=True,
        value_not_placeholder=True,
        **conditions,  # type: ignore[arg-type]
    )


# The rules of rules/recommended_settings.py and rules/recommended_wiring.py. All are low and
# experimental: none blocks.
_RECOMMENDED_SETTINGS = (
    "k8s_image_not_fixed_by_digest",
    "k8s_tiller_deployed",
    "bucket_logs_itself",
    "task_shares_its_start_role",
    "unfinished_uploads_kept",
    "machine_without_role",
    "copied_image_not_encrypted",
    "vpn_connections_not_logged",
    "vpn_uses_old_key_exchange",
    "resources_shared_outside_organization",
    "answers_without_strict_transport",
    "app_stops_when_idle",
    "registry_in_one_zone",
    "registry_keeps_untagged_images",
    "api_callable_without_subscription",
    "machine_may_take_public_address",
    "remote_sessions_shareable",
    "certificate_replaced_before_the_new_one",
    "emr_encryption_disabled",
    "beanstalk_updates_not_managed",
    "group_ignores_load_balancer_health",
    "security_group_rule_without_description",
    "web_acl_without_known_attacks",
    "images_never_removed",
    "search_domain_accepts_old_tls",
    "search_domain_in_one_zone",
    "search_domain_without_master_nodes",
    "api_payloads_logged",
    "transfer_server_accepts_old_ciphers",
    "domain_transfer_not_locked",
    "file_access_point_not_confined",
    "secret_rotated_too_slowly",
    "fargate_version_pinned",
    "user_pool_without_mfa",
    "user_pool_accepts_short_passwords",
    "bucket_deletes_without_mfa",
    "metadata_reachable_from_containers",
    "notebook_accepts_old_metadata_service",
    "warehouse_default_database_name",
    "database_on_default_port",
    "broker_in_one_zone",
    "broker_metrics_too_coarse",
    "stream_keeps_records_one_day",
    "web_acl_metrics_off",
    "connections_cut_on_removal",
    "target_group_in_clear",
    "aks_node_disks_in_clear",
    "aks_threats_not_watched",
    "configuration_store_can_be_purged",
    "disk_can_be_exported_from_internet",
    "app_admits_every_origin",
    "gateway_listens_without_tls",
    "storage_kept_in_one_datacenter",
    "storage_local_users_allowed",
    "storage_versioning_not_enabled",
    "machine_boots_unverified",
    "vault_uses_access_policies",
    "fabric_cluster_without_directory",
    "dns_queries_not_recorded",
    "dns_signed_with_old_algorithm",
    "gke_rights_not_given_to_groups",
    "pipeline_logs_disabled",
    "default_account_has_rights",
    "service_invocable_by_anyone",
    "azure_services_admitted",
    "google_account_key_created",
    "k8s_network_policy_admits_everyone",
    "gateway_endpoint_not_routed",
    "person_signs_in_with_password",
    "cloud_asset_inventory_off",
    "customer_managed_key_missing",
    "queue_without_customer_managed_key",
    "athena_results_not_encrypted",
    "build_artifacts_not_encrypted",
    "tracing_not_enabled",
    "function_without_dead_letter_queue",
    "api_client_certificate_missing",
    "api_compression_not_set",
    "api_cache_not_encrypted",
    "api_metrics_disabled",
    "instance_group_without_tags",
    "password_policy_too_weak",
    "password_reuse_allowed",
    "password_never_expires",
    "trail_not_sent_to_cloudwatch",
    "trail_without_object_events",
    "log_retention_not_set",
    "point_in_time_recovery_not_enabled",
    "detailed_monitoring_not_enabled",
    "container_insights_not_enabled",
    "task_network_mode_shared",
    "image_tag_mutable",
    "image_scan_not_enabled",
    "cluster_logs_not_enabled",
    "cluster_secrets_not_encrypted",
    "node_ssh_open_to_all_sources",
    "cache_without_backup",
    "cache_outside_vpc",
    "automatic_failover_not_enabled",
    "search_logs_disabled",
    "search_nodes_talk_in_clear",
    "load_balancer_logs_disabled",
    "invalid_headers_not_dropped",
    "load_balancer_deletion_allowed",
    "graph_database_iam_auth_disabled",
    "database_iam_auth_disabled",
    "database_logs_not_exported",
    "minor_upgrades_disabled",
    "database_deletion_protection_off",
    "snapshot_tags_not_copied",
    "database_backup_too_short",
    "notebook_root_access",
    "session_too_long",
    "stack_without_notifications",
    "stack_not_retained",
    "api_access_logs_disabled",
    "cors_admits_every_header",
    "instance_in_default_security_group",
    "alarm_tells_nobody",
    "flow_log_partial",
    "vpc_flow_logs_not_enabled_in_module",
    "public_subnets_in_module",
    "bucket_versioning_not_enabled_in_module",
    "termination_protection_off",
    "workflow_logs_disabled",
    "accelerator_flow_logs_disabled",
    "delivery_stream_not_encrypted",
    "transfer_server_public",
    "ecs_service_public_address",
    "build_runs_privileged",
    "app_http2_disabled",
    "app_without_managed_identity",
    "app_client_certificate_not_required",
    "app_authentication_disabled",
    "app_logs_disabled",
    "app_remote_debugging_enabled",
    "app_tls_version_not_latest",
    "app_runtime_outdated",
    "aks_policy_not_enabled",
    "aks_disks_without_own_key",
    "aks_public_api",
    "aks_local_accounts",
    "aks_network_policy_not_set",
    "aks_upgrades_not_automatic",
    "geo_redundant_backup_off",
    "infrastructure_encryption_off",
    "database_threat_detection_off",
    "security_alerts_disabled",
    "security_alerts_not_sent",
    "database_connection_logs_off",
    "log_retention_too_short",
    "flow_log_disabled",
    "vault_secret_without_type",
    "vault_content_never_expires",
    "vault_reachable_from_everywhere",
    "trusted_services_not_admitted",
    "storage_shared_keys_allowed",
    "storage_deleted_data_not_kept",
    "storage_weak_smb_encryption",
    "share_grants_every_permission",
    "machine_disk_not_encrypted_on_host",
    "machine_updates_not_automatic",
    "machine_without_managed_disk",
    "disk_without_own_key",
    "cache_without_identity",
    "cache_without_patch_schedule",
    "cosmos_reachable_from_everywhere",
    "local_authentication_enabled",
    "workspace_outside_managed_network",
    "vault_backups_not_immutable",
    "network_without_ddos_plan",
    "gateway_without_firewall",
    "firewall_only_detects",
    "azure_activity_alert_too_narrow",
    "gcs_versioning_not_enabled",
    "gcs_object_acls_allowed",
    "gcs_public_access_possible",
    "gke_release_channel_not_set",
    "gke_without_labels",
    "gke_alpha_features",
    "gke_dashboard_enabled",
    "gke_network_policy_disabled",
    "gke_shielded_nodes_disabled",
    "gke_workload_identity_off",
    "gke_node_maintenance_off",
    "gke_node_image_not_hardened",
    "gke_version_outdated",
    "subnet_flow_logs_off",
    "subnet_private_google_access_off",
    "network_with_automatic_subnets",
    "project_with_default_network",
    "kms_rotation_too_slow",
    "machine_accepts_project_keys",
    "machine_not_shielded",
    "sql_logs_incomplete",
    "sql_server_flag_unsafe",
    "redis_hardening_missing",
    "rights_given_to_one_person",
    "personal_account_has_rights",
    "audit_log_exempts_someone",
    "firewall_rule_opens_every_port",
    "k8s_no_resource_limits",
    "k8s_no_resource_requests",
    "k8s_no_liveness_probe",
    "k8s_no_readiness_probe",
    "k8s_image_not_pulled_again",
    "k8s_no_security_context",
    "k8s_may_run_as_root",
    "k8s_writable_root_filesystem",
    "k8s_capabilities_not_dropped",
    "k8s_capability_added",
    "k8s_seccomp_not_set",
    "k8s_default_service_account",
    "k8s_token_mounted",
    "k8s_default_namespace",
    "k8s_node_port",
    "k8s_host_port",
    "k8s_public_load_balancer",
    "k8s_cron_deadline_not_set",
    "k8s_host_directory_writable",
    "certificate_hidden_from_public_logs",
    "kms_key_disabled",
    "network_admits_unapproved_accounts",
    "identity_pool_admits_guests",
    "database_in_one_zone",
    "enhanced_monitoring_not_enabled",
    "performance_insights_not_enabled",
    "database_default_admin_name",
    "cross_zone_balancing_off",
    "request_smuggling_only_monitored",
    "warehouse_traffic_leaves_vpc",
    "search_domain_outside_vpc",
    "cache_without_password",
    "service_talks_in_clear",
    "glue_data_not_encrypted",
    "model_reaches_internet",
    "distribution_without_default_page",
    "config_records_partially",
    "workgroup_settings_optional",
    "broker_logs_not_enabled",
    "azure_service_public_endpoint",
    "defender_plan_off",
    "front_door_without_firewall",
    "azure_service_without_identity",
    "gateway_accepts_old_tls",
    "cdn_accepts_http",
    "automation_variable_in_clear",
    "data_explorer_disks_in_clear",
    "container_group_public",
    "app_without_health_check",
    "aks_http_routing_addon",
    "aks_secrets_not_rotated",
    "firewall_ignores_known_threats",
    "sql_server_without_directory_admin",
    "google_own_key_missing",
    "google_workers_with_public_address",
    "google_policy_accepts_old_tls",
    "function_open_to_every_network",
    "gke_without_alias_addresses",
    "gke_pod_traffic_not_visible",
    "gke_monitoring_disabled",
    "gke_images_not_verified",
    "firewall_rule_not_logged",
    "bucket_access_not_logged",
    "sql_in_one_zone",
    "backend_without_firewall",
    "backend_requests_not_logged",
    "k8s_secret_in_environment",
    "k8s_ingress_without_tls",
    "k8s_default_account_granted",
    "log_metric_without_alarm",
    "logging_metric_without_alert",
    "elastic_ip_not_attached",
    "security_group_not_used",
    "policy_attached_to_user",
    "machine_given_access_key",
    "anonymous_access_under_condition",
    "diagnostics_not_sent",
    "cluster_audit_log_not_sent",
    "default_vpc_used",
    "bucket_accepts_http",
    "storage_account_not_locked",
    "sql_server_threats_not_reported",
    "deleted_shares_not_kept",
    "organization_without_guardrails",
    "api_method_without_authorization",
    "k8s_role_can_take_over",
    "secret_not_rotated",
    "web_acl_not_logged",
    "dns_queries_not_logged",
    "default_security_group_not_closed",
    "subnet_without_security_group",
    "sql_server_not_audited",
    "k8s_namespace_without_network_policy",
    "unauthorized_calls_not_watched",
    "sign_in_without_mfa_not_watched",
    "root_use_not_watched",
    "iam_changes_not_watched",
    "trail_changes_not_watched",
    "failed_sign_ins_not_watched",
    "key_deletion_not_watched",
    "bucket_policy_changes_not_watched",
    "config_changes_not_watched",
    "security_group_changes_not_watched",
    "network_acl_changes_not_watched",
    "gateway_changes_not_watched",
    "route_changes_not_watched",
    "vpc_changes_not_watched",
    "organization_changes_not_watched",
    "project_owner_changes_not_watched",
    "audit_settings_changes_not_watched",
    "custom_role_changes_not_watched",
    "firewall_changes_not_watched",
    "network_route_changes_not_watched",
    "network_changes_not_watched",
    "bucket_rights_changes_not_watched",
    "sql_changes_not_watched",
)

RULES: list[Rule] = [
    # ---------------------------------------------------------------------
    # tutorial_pattern — values that look copied rather than chosen
    # ---------------------------------------------------------------------
    #
    # Matched by attribute NAME. Suffix-based rather than an exact list because
    # every provider grows its own vocabulary: azurerm alone has
    # administrator_login_password, admin_password and account_password, and a
    # per-provider list would always be one release behind. "key" is
    # deliberately not a bare suffix — public_key, partition_key and kms_key_id
    # are not secrets.
    Rule(
        id="hardcoded_credential",
        category="tutorial_pattern",
        severity="critical",
        message="{location}{attr_q} resolves to a hardcoded string literal{via}, not a secret reference — credentials must not be committed in plain text",
        suggestion=(
            'variable "{var}" {\n'
            "  type      = string\n"
            "  sensitive = true\n"
            "}\n"
            "\n"
            "# in {resource}:\n"
            "{attr} = var.{var}"
        ),
        match=Match(
            # any_attribute, not attribute: nested blocks carry credentials just as
            # often as the top level — service_principal { client_secret },
            # auth { password }, environment { variables { … } }.
            #
            # Top-level-only left a dead zone rather than merely a gap, because the
            # value-pattern group below deliberately skips attributes whose NAME
            # already matches (to avoid reporting the same line twice). A nested
            # `client_secret` was therefore excluded from the value checks for
            # having a credential name, and never checked by name for being nested.
            # A literal AWS key sitting in one was found by nothing at all.
            scope="any_attribute",
            kinds=CREDENTIAL_KINDS,
            attr_name_matches=CREDENTIAL_ATTRIBUTE_NAMES,
            attr_name_not_matches=NOT_A_CREDENTIAL_DESPITE_NAME,
            skip_when_inside_block_types=SECRET_REFERENCE_BLOCKS,
            # A google_secret_manager_secret_version's `secret` is the id of the secret it
            # adds a version to; the value itself is in secret_data.
            skip_resource_types=["google_secret_manager_secret_version"],
            literal=True,
            # Bools and empties are never credentials.
            # manage_master_user_password = true is the opposite of a leak.
            value_not_one_of=["", "true", "false"],
            # A one-to-three-character value under a credential name is a
            # placeholder or a test, not a leaked secret: no real credential
            # material fits in three characters, and reporting it at critical
            # severity is what gets a scanner switched off.
            min_length=4,
            # Nor is a value written to be replaced: password = "REPLACE ME".
            value_not_placeholder=True,
            # The name only says where a secret might be; the value must be able to hold
            # one. A unit of time, a setting word or the address of a secret in a secret
            # manager is not a credential: access_token = "minutes".
            predicate="could_be_a_secret",
        ),
        fix=Fix(
            action="replace_attr_line",
            lines=["{attr} = var.{var}"],
            note=(
                "This also needs the variable declared, and its value supplied outside the repository (TF_VAR_{var}, a tfvars file that isn't committed, or your secret manager):\n"
                "\n"
                "```hcl\n"
                'variable "{var}" {\n'
                "  type      = string\n"
                "  sensitive = true\n"
                "}\n"
                "```\n"
                "\n"
                "**The old value is still in this branch's git history — rotate it.**"
            ),
            # Withheld when the literal was reached through a variable default or a
            # local. The line under the finding then already reads
            # `password = var.db_password` and is correct; swapping it for another
            # variable reference would fix nothing while looking like it had.
            skip_when_resolved=True,
        ),
    ),
    # Matched by VALUE, whatever the attribute is called — a key pasted into
    # user_data or a PEM block in an arbitrary field.
    #
    # One group, evaluated in order, first match wins per attribute: a JWT must
    # be reported as a JWT and not as "a high-entropy string", and the entropy
    # fallback at the end must not fire a second time on something already
    # named. Cheapest and most specific shapes come first.
    Rule(
        id="credential_value_aws_access_key",
        category="tutorial_pattern",
        severity="critical",
        group="credential_value",
        label="AWS access key ID (AKIA…)",
        message="{location}{attr_q} value matches pattern: {label}{via} — remove from source and use a secret reference",
        match=credential_value_match(
            value_matches="AKIA[A-Z0-9]{16}",
            judge_written_text=True,
        ),
    ),
    Rule(
        id="credential_value_pem",
        category="tutorial_pattern",
        severity="critical",
        group="credential_value",
        label="PEM private key",
        message="{location}{attr_q} value matches pattern: {label}{via} — remove from source and use a secret reference",
        match=credential_value_match(
            value_matches="-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
            judge_written_text=True,
        ),
    ),
    Rule(
        id="credential_value_jwt",
        category="tutorial_pattern",
        severity="critical",
        group="credential_value",
        label="JWT token",
        message="{location}{attr_q} value matches pattern: {label}{via} — remove from source and use a secret reference",
        match=credential_value_match(
            value_matches="^ey[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+$",
        ),
    ),
    Rule(
        id="credential_value_github_token",
        category="tutorial_pattern",
        severity="critical",
        group="credential_value",
        label="GitHub personal access token",
        message="{location}{attr_q} value matches pattern: {label}{via} — remove from source and use a secret reference",
        match=credential_value_match(
            value_matches="^(ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82})$",
        ),
    ),
    # Tokens whose issuer gave them a recognizable prefix. The prefix is what makes them
    # certain, so they are looked for anywhere in the value, scripts included.
    Rule(
        id="credential_value_vendor_token",
        category="tutorial_pattern",
        severity="critical",
        maturity="experimental",
        group="credential_value",
        label="GitHub, Stripe, Slack, Google or GitLab API token",
        message="{location}{attr_q} value matches pattern: {label}{via} — remove from source and use a secret reference",
        match=credential_value_match(
            value_matches=(
                "\\b(?:sk|rk)_live_[0-9A-Za-z]{20,}"
                "|\\bgh[oprsu]_[0-9A-Za-z]{36}\\b"
                "|\\bgithub_pat_[0-9A-Za-z_]{82}\\b"
                "|\\bxox[abeprs]-[0-9A-Za-z-]{20,}"
                "|\\bAIza[0-9A-Za-z_-]{35}"
                "|\\bglpat-[0-9A-Za-z_-]{20,}"
            ),
            judge_written_text=True,
        ),
    ),
    # postgres://app:s3cret@db.internal/orders. The user part may be anything; the password is
    # written out, not interpolated, and the host is not the reader's own machine.
    Rule(
        id="credential_value_connection_url",
        category="tutorial_pattern",
        severity="critical",
        maturity="experimental",
        group="credential_value",
        label="connection URL with a password",
        message="{location}{attr_q} value matches pattern: {label}{via} — remove from source and use a secret reference",
        match=Match(
            scope="any_attribute",
            kinds=CREDENTIAL_KINDS,
            literal=True,
            min_length=16,
            value_not_placeholder=True,
            value_matches=(
                "(?i)\\b[a-z][a-z0-9+.-]{1,30}://[^\\s:/@\"']{1,128}:[^\\s:/@\"'$<{]{4,256}@"
                "(?!localhost\\b|127\\.0\\.0\\.1\\b)"
            ),
            judge_written_text=True,
        ),
    ),
    # `export DB_PASSWORD=...` in a start-up script. The instance's user data is readable by
    # everything running on it, and is stored in the state.
    Rule(
        id="credential_value_in_script",
        category="tutorial_pattern",
        severity="high",
        maturity="experimental",
        group="credential_value",
        label="password or token assigned in a script",
        message="{location}{attr_q} value matches pattern: {label}{via} — remove from source and read it from a secret manager when the script runs",
        match=credential_value_match(
            value_matches=(
                "(?m)^[ \\t]*(?:export[ \\t]+|set[ \\t]+)?[A-Z][A-Z0-9_]{0,60}"
                "(?:PASSWORD|PASSWD|SECRET|SECRET_KEY|TOKEN|API_KEY)="
                "(?:\"[^\"$\\s]{8,}\"|'[^'\\s]{8,}'|[^\"'$\\s`(]{8,})[ \\t]*$"
                # mysql takes the password right after -p, without a space.
                "|\\bmysql(?:dump|admin)?[ \\t][^\\n|;]*?[ \\t]-p[^\\s\"'$`(<-][^\\s\"'$`]{7,}"
            ),
            judge_written_text=True,
        ),
    ),
    # `curl https://… | bash`: whoever controls the address, or the network when it is http,
    # runs what they want with the rights of the machine or of the pipeline.
    Rule(
        id="downloaded_script_executed",
        category="tutorial_pattern",
        severity="medium",
        maturity="experimental",
        message="{location}{attr_q} downloads a script and runs it without checking it — whoever controls that address runs code here; download a fixed version and verify its checksum first",
        match=Match(
            scope="any_attribute",
            kinds=["resource", "data", "module"],
            value_matches=(
                "\\b(?:curl|wget)\\b[^\\n;&|]*\\|\\s*(?:sudo\\s+(?:-\\S+\\s+)*)?(?:/(?:usr/)?bin/)?(?:ba|z|da|k)?sh\\b"
                "|\\b(?:ba|z|da|k)?sh\\s+(?:-c\\s+)?[\"']?(?:<\\(|\\$\\()\\s*(?:curl|wget)\\b"
            ),
            judge_written_text=True,
        ),
    ),
    # 40 characters of base64. The character class alone matches any long run
    # of [a-z0-9/+], which an ordinary file path reaches easily — running this
    # scanner against its own repository reported a `local-exec` build command
    # as a leaked AWS key, at critical severity, on a 41-character path. That
    # is precisely the false positive that gets a scanner switched off.
    # Randomness is what separates the two, so the match is confirmed rather
    # than trusted.
    #
    # It searches for a 40-character run anywhere in the value, so it comes after the
    # formats that match a whole value: a PEM body, a JWT or a GitHub token contains such
    # a run, and must be named for what it is.
    Rule(
        id="credential_value_aws_secret_key",
        category="tutorial_pattern",
        severity="critical",
        group="credential_value",
        label="possible AWS secret key (40-char base64)",
        message="{location}{attr_q} value matches pattern: {label}{via} — remove from source and use a secret reference",
        match=credential_value_match(
            # Not next to a dot, a dash or an underscore: the 40 characters are then a piece of
            # a longer name, such as an Azure resource id holding a GUID. Nor the start of
            # exactly 43: that is 32 bytes in base64, such as an Ed25519 public key or the
            # proof that a domain is yours.
            value_matches=(
                "(?i)(?<![a-z0-9/+._-])[a-z0-9/+]{40}(?![._-])(?![a-z0-9/+]{3}=?(?![a-z0-9/+=]))"
            ),
            value_not_encoded_text=True,
            confirm="base64_secret",
        ),
    ),
    # The label claims entropy, so the check measures it: hex tops out at 4
    # bits per character, and a repetitive run like forty a's is a valid hex
    # string with none of it.
    Rule(
        id="credential_value_hex",
        category="tutorial_pattern",
        severity="critical",
        group="credential_value",
        label="high-entropy hex string (possible secret)",
        message="{location}{attr_q} value matches pattern: {label}{via} — remove from source and use a secret reference",
        match=credential_value_match(
            value_matches="^[0-9a-f]{32,}$",
            confirm="hex_entropy",
            also_not_secret_names=IDENTIFIER_NAMES,
        ),
    ),
    # Last in the group: no known format matched, so randomness itself is the
    # only signal left. High rather than critical — this is a statistical
    # accusation, not a recognised credential shape.
    Rule(
        id="credential_value_entropy",
        category="tutorial_pattern",
        severity="high",
        group="credential_value",
        message="{location}{attr_q} value is a high-entropy string ({bits} bits/char over {length} chars){via} — this is the statistical signature of a machine-generated secret; if it is one, move it out of source and rotate it",
        match=credential_value_match(
            attr_name_matches=SECRET_LIKE_NAMES,
            also_not_secret_names=OBJECT_PATH_NAMES,
            predicate="looks_like_secret",
        ),
    ),
    # PG_PASS and JWT_SIGNING_KEY name a credential in ways no provider argument does. Capitals are
    # how environment variables are written, and what keeps `encryption_key`, a KMS key's ARN on
    # many AWS resources, out. Last in the group, so a recognized format is named first.
    Rule(
        id="credential_in_environment",
        category="tutorial_pattern",
        severity="high",
        maturity="experimental",
        group="credential_value",
        message="{location}{attr_q} gives an environment variable named like a credential a value written in the source{via} — read it from a secret manager when the program starts",
        match=Match(
            scope="any_attribute",
            kinds=CREDENTIAL_KINDS,
            attr_name_matches=(
                "^(?:[A-Z0-9]+_)*(?:PASS|PGPASS|JWT_SIGNING|SIGNING_KEY|JWT_KEY|ENCRYPTION_KEY"
                "|SESSION_KEY|MASTER_KEY)$"
            ),
            literal=True,
            value_not_one_of=["", "true", "false"],
            min_length=6,
            value_not_public=True,
            value_not_placeholder=True,
            predicate="could_be_a_secret",
        ),
    ),
    # ---------------------------------------------------------------------
    Rule(
        id="open_cidr",
        category="tutorial_pattern",
        severity="high",
        message="{attr_q} includes 0.0.0.0/0 (open to the entire internet) — common tutorial copy-paste, narrow this range",
        match=Match(
            scope="attribute",
            # Outbound traffic and default routes to 0.0.0.0/0 are how almost every VPC is
            # built, not an opening to the internet: a route's destination, an egress rule, and
            # an egress network ACL entry are left out. The benchmark case
            # open-cidr-egress-and-routes holds them. A network ACL entry that denies
            # 0.0.0.0/0 closes the network.
            # The range of a network is not an opening either: value_refused_by_cloud says that
            # AWS refuses this one.
            skip_resource_types=[
                "aws_vpc_security_group_egress_rule",
                "aws_vpc",
                "aws_vpc_ipv4_cidr_block_association",
                "aws_subnet",
            ],
            skip_when_attribute_equals={
                "type": "egress",
                "egress": "true",
                "rule_action": "deny",
            },
            # Module inputs follow the same convention: `egress_cidr_blocks` on a
            # security-group module and `nat_gateway_destination_cidr_block` on a VPC module
            # are outbound settings and routes, not openings.
            attr_name_not_matches="(^|_)destination_|(^|_)egress_",
            attr_name_contains="cidr",
            literal=True,
            value_contains="0.0.0.0/0",
        ),
    ),
    # Ingress only. Allow-all egress is the default of every AWS security group, and a CIDR
    # inside some other nested block is far more likely to be a route table or a peering
    # range than a firewall hole.
    Rule(
        id="open_cidr_in_block",
        category="tutorial_pattern",
        severity="high",
        message='"{attr} (inside {block} block)" includes 0.0.0.0/0 (open to the entire internet) — common tutorial copy-paste, narrow this range',
        match=Match(
            scope="block_attribute",
            block_types=["ingress"],
            # AWS creates the default network ACL open in both directions, and leaves the
            # filtering to security groups: writing that down opens nothing.
            skip_resource_types=["aws_default_network_acl"],
            skip_when_block_attribute_equals={"action": "deny"},
            attr_name_contains="cidr",
            literal=True,
            value_contains="0.0.0.0/0",
        ),
    ),
    # ---------------------------------------------------------------------
    Rule(
        id="placeholder_resource_name",
        category="tutorial_pattern",
        severity="low",
        message="resource local name {name_q} looks like a tutorial placeholder, not a deliberate identifier",
        match=Match(
            scope="resource_name",
            name_matches=PLACEHOLDER_NAMES,
        ),
    ),
    Rule(
        id="placeholder_attribute_value",
        category="tutorial_pattern",
        severity="low",
        message="{attr} = {value_q} looks like a tutorial placeholder value",
        match=Match(
            scope="attribute",
            attr_names=["name", "bucket", "identifier", "name_prefix", "bucket_prefix"],
            literal=True,
            value_matches=PLACEHOLDER_NAMES,
            value_not_one_of=[""],
        ),
    ),
    # ---------------------------------------------------------------------
    # Compiled traversals. Each needs something no matcher expresses.
    # ---------------------------------------------------------------------
    #
    # Needs the provider's declared attribute surface, plus edit distance to
    # suggest what was meant. Severity is fixed; the message names the
    # near-miss it found.
    Rule(
        id="unknown_attribute",
        category="unknown_attribute",
        severity="high",
        engine="unknown_attribute",
    ),
    # Needs the base revision to compare against: a ForceNew attribute is only
    # a finding when its value actually changed. Severity varies with how
    # destructive replacing that resource type would be.
    Rule(
        id="force_new_change",
        category="force_new_change",
        severity="high",
        engine="force_new_change",
    ),
    # Needs the knowledge base's list of stateful types, and writes its fix by
    # editing HCL source in place.
    Rule(
        id="missing_lifecycle",
        category="missing_lifecycle",
        severity="medium",
        engine="missing_lifecycle",
    ),
    # Needs brace-matched scanning of raw source: terraform { required_providers
    # {} } is not a resource block and never reaches the resource model.
    Rule(
        id="unpinned_version",
        category="unpinned_version",
        severity="medium",
        engine="unpinned_version",
    ),
    # AI-generated Terraform bug & security detectors (Wave 1).
    Rule(
        id="nonsensitive_on_secret",
        category="tutorial_pattern",
        severity="critical",
        engine="nonsensitive_on_secret",
    ),
    Rule(
        id="rds_storage_not_encrypted",
        category="encryption_disabled",
        severity="high",
        engine="rds_storage_not_encrypted",
    ),
    Rule(
        id="sg_egress_dropped",
        category="tutorial_pattern",
        severity="high",
        engine="sg_egress_dropped",
    ),
    Rule(
        id="duplicate_sid_in_for_loop",
        category="permissive_iam",
        severity="high",
        engine="duplicate_sid_in_for_loop",
    ),
    Rule(
        id="secretsmanager_wildcard_without_dash",
        category="permissive_iam",
        severity="high",
        engine="secretsmanager_wildcard_without_dash",
    ),
    Rule(
        id="invalid_public_ecr_url",
        category="tutorial_pattern",
        severity="high",
        engine="invalid_public_ecr_url",
    ),
    Rule(
        id="container_image_latest_tag",
        category="unpinned_version",
        severity="medium",
        engine="container_image_latest_tag",
    ),
    Rule(
        id="unsafe_zero_index_on_conditional",
        category="tutorial_pattern",
        severity="high",
        engine="unsafe_zero_index_on_conditional",
    ),
    Rule(
        id="relative_file_path_without_path_module",
        category="tutorial_pattern",
        severity="medium",
        engine="relative_file_path_without_path_module",
    ),
    Rule(
        id="local_exec_db_or_secret",
        category="tutorial_pattern",
        severity="high",
        engine="local_exec_db_or_secret",
    ),
    # Cross-resource graph detectors (Wave 2).
    Rule(
        id="ecs_execution_role_missing_secrets_access",
        category="permissive_iam",
        severity="high",
        engine="ecs_execution_role_missing_secrets_access",
    ),
    Rule(
        id="ecs_secret_valuefrom_missing_json_key",
        category="tutorial_pattern",
        severity="high",
        engine="ecs_secret_valuefrom_missing_json_key",
    ),
    Rule(
        id="ecs_service_missing_listener_depends_on",
        category="tutorial_pattern",
        severity="high",
        engine="ecs_service_missing_listener_depends_on",
    ),
    Rule(
        id="kms_policy_hardcoded_role_arn",
        category="permissive_iam",
        severity="high",
        engine="kms_policy_hardcoded_role_arn",
    ),
    Rule(
        id="lb_listener_rule_unstable_priority",
        category="tutorial_pattern",
        severity="high",
        engine="lb_listener_rule_unstable_priority",
    ),
    Rule(
        id="s3_kms_missing_bucket_key",
        category="tutorial_pattern",
        severity="medium",
        engine="s3_kms_missing_bucket_key",
    ),
    Rule(
        id="nat_gateway_missing_igw_depends_on",
        category="tutorial_pattern",
        severity="medium",
        engine="nat_gateway_missing_igw_depends_on",
    ),
    # Schema-level constraint detectors (Wave 3).
    Rule(
        id="deprecated_attribute",
        category="tutorial_pattern",
        severity="high",
        engine="deprecated_attribute",
    ),
    Rule(
        id="conflicting_arguments",
        category="tutorial_pattern",
        severity="high",
        engine="conflicting_arguments",
    ),
    # Structural HCL, hallucinated resource, IAM/OIDC, API Gateway & retired-service detectors.
    Rule(
        id="hallucinated_resource_type",
        category="tutorial_pattern",
        severity="high",
        engine="hallucinated_resource_type",
    ),
    Rule(
        id="duplicate_block_declaration",
        category="tutorial_pattern",
        severity="high",
        engine="duplicate_block_declaration",
    ),
    Rule(
        id="dynamic_module_source",
        category="tutorial_pattern",
        severity="high",
        engine="dynamic_module_source",
    ),
    Rule(
        id="missing_local_module_path",
        category="tutorial_pattern",
        severity="high",
        engine="missing_local_module_path",
    ),
    Rule(
        id="invalid_cross_module_reference",
        category="tutorial_pattern",
        severity="high",
        engine="invalid_cross_module_reference",
    ),
    Rule(
        id="iam_policy_attachment_exclusive",
        category="permissive_iam",
        severity="high",
        engine="iam_policy_attachment_exclusive",
    ),
    Rule(
        id="iam_oidc_missing_condition",
        category="permissive_iam",
        severity="critical",
        engine="iam_oidc_missing_condition",
    ),
    Rule(
        id="iam_example_account_id",
        category="permissive_iam",
        severity="high",
        engine="iam_example_account_id",
    ),
    Rule(
        id="iam_unknown_aws_managed_policy",
        category="permissive_iam",
        severity="high",
        engine="iam_unknown_aws_managed_policy",
    ),
    Rule(
        id="api_gateway_no_auth",
        category="public_exposure",
        severity="high",
        engine="api_gateway_no_auth",
    ),
    Rule(
        id="api_gateway_timestamp_redeploy",
        category="tutorial_pattern",
        severity="medium",
        engine="api_gateway_timestamp_redeploy",
    ),
    Rule(
        id="deprecated_waf_classic",
        category="tutorial_pattern",
        severity="high",
        engine="deprecated_waf_classic",
    ),
    # Logical networking, S3 lifecycle, Aurora & AWS Backup detectors (Chantier C).
    Rule(
        id="route_table_duplicate_default_route",
        category="tutorial_pattern",
        severity="high",
        engine="route_table_duplicate_default_route",
    ),
    Rule(
        id="subnet_missing_route_table_association",
        category="tutorial_pattern",
        severity="medium",
        engine="subnet_missing_route_table_association",
    ),
    Rule(
        id="vpc_peering_overlapping_cidr",
        category="tutorial_pattern",
        severity="high",
        engine="vpc_peering_overlapping_cidr",
    ),
    Rule(
        id="s3_invalid_glacier_transition",
        category="tutorial_pattern",
        severity="high",
        engine="s3_invalid_glacier_transition",
    ),
    Rule(
        id="s3_versioning_not_enabled",
        category="missing_lifecycle",
        severity="medium",
        maturity="experimental",
        engine="s3_versioning_not_enabled",
    ),
    Rule(
        id="aurora_unsupported_instance_class",
        category="tutorial_pattern",
        severity="high",
        engine="aurora_unsupported_instance_class",
    ),
    Rule(
        id="backup_schedule_name_mismatch",
        category="tutorial_pattern",
        severity="medium",
        engine="backup_schedule_name_mismatch",
    ),
    # High-signal AWS API, lifecycle, exported-attribute & IAM guardrail detectors (Wave 4).
    Rule(
        id="invalid_aws_enum_or_type",
        category="tutorial_pattern",
        severity="high",
        engine="invalid_aws_enum_or_type",
    ),
    Rule(
        id="hallucinated_exported_attribute",
        category="unknown_attribute",
        severity="high",
        engine="hallucinated_exported_attribute",
    ),
    Rule(
        id="static_name_with_create_before_destroy",
        category="tutorial_pattern",
        severity="high",
        engine="static_name_with_create_before_destroy",
    ),
    Rule(
        id="vpc_endpoint_service_missing_type",
        category="tutorial_pattern",
        severity="high",
        engine="vpc_endpoint_service_missing_type",
    ),
    Rule(
        id="unsupported_resource_association",
        category="tutorial_pattern",
        severity="high",
        engine="unsupported_resource_association",
    ),
    Rule(
        id="s3_replication_missing_kms_criteria",
        category="tutorial_pattern",
        severity="high",
        engine="s3_replication_missing_kms_criteria",
    ),
    Rule(
        id="waf_cw_logging_missing_resource_policy",
        category="tutorial_pattern",
        severity="high",
        engine="waf_cw_logging_missing_resource_policy",
    ),
    Rule(
        id="unknown_count_expression",
        category="tutorial_pattern",
        severity="high",
        engine="unknown_count_expression",
    ),
    Rule(
        id="one_on_for_each_map_without_distinct",
        category="tutorial_pattern",
        severity="high",
        engine="one_on_for_each_map_without_distinct",
    ),
    Rule(
        id="hallucinated_iam_condition_or_sso_lockout",
        category="permissive_iam",
        severity="high",
        engine="hallucinated_iam_condition_or_sso_lockout",
    ),
    # AWS API constraints the provider schema does not express, wiring between services
    # that applies and then drops every event, and access wider than its surroundings intend.
    Rule(
        id="rds_static_parameter_applied_immediately",
        category="tutorial_pattern",
        severity="high",
        engine="rds_static_parameter_applied_immediately",
    ),
    Rule(
        id="s3_infrequent_access_transition_too_early",
        category="tutorial_pattern",
        severity="high",
        engine="s3_infrequent_access_transition_too_early",
    ),
    Rule(
        id="cloudfront_cache_key_with_caching_disabled",
        category="tutorial_pattern",
        severity="high",
        engine="cloudfront_cache_key_with_caching_disabled",
    ),
    Rule(
        id="cloudfront_origin_request_policy_authorization",
        category="tutorial_pattern",
        severity="high",
        engine="cloudfront_origin_request_policy_authorization",
    ),
    Rule(
        id="eventbridge_schedule_on_custom_bus",
        category="tutorial_pattern",
        severity="high",
        engine="eventbridge_schedule_on_custom_bus",
    ),
    Rule(
        id="sns_raw_delivery_unsupported_protocol",
        category="tutorial_pattern",
        severity="high",
        engine="sns_raw_delivery_unsupported_protocol",
    ),
    Rule(
        id="apigatewayv2_http_stage_execution_logging",
        category="tutorial_pattern",
        severity="high",
        engine="apigatewayv2_http_stage_execution_logging",
    ),
    Rule(
        id="cloudtrail_prefix_outside_bucket_policy",
        category="tutorial_pattern",
        severity="high",
        engine="cloudtrail_prefix_outside_bucket_policy",
    ),
    Rule(
        id="cognito_mfa_without_factor",
        category="tutorial_pattern",
        severity="high",
        engine="cognito_mfa_without_factor",
    ),
    Rule(
        id="kms_key_policy_missing_service_principal",
        category="tutorial_pattern",
        severity="high",
        engine="kms_key_policy_missing_service_principal",
    ),
    Rule(
        id="queue_or_topic_policy_missing_publisher",
        category="tutorial_pattern",
        severity="high",
        engine="queue_or_topic_policy_missing_publisher",
    ),
    Rule(
        id="lambda_missing_invoke_permission",
        category="tutorial_pattern",
        severity="high",
        engine="lambda_missing_invoke_permission",
    ),
    Rule(
        id="cloudfront_spa_error_page_masks_api",
        category="tutorial_pattern",
        severity="medium",
        engine="cloudfront_spa_error_page_masks_api",
    ),
    Rule(
        id="security_group_inline_and_standalone_rules",
        category="tutorial_pattern",
        severity="high",
        engine="security_group_inline_and_standalone_rules",
    ),
    Rule(
        id="iam_privilege_escalation_wildcard_roles",
        category="permissive_iam",
        severity="high",
        engine="iam_privilege_escalation_wildcard_roles",
    ),
    Rule(
        id="apigatewayv2_route_without_authorizer",
        category="public_exposure",
        severity="high",
        engine="apigatewayv2_route_without_authorizer",
    ),
    Rule(
        id="cognito_user_writable_privilege_attribute",
        category="permissive_iam",
        severity="high",
        engine="cognito_user_writable_privilege_attribute",
    ),
    Rule(
        id="cloudfront_origin_http_only",
        category="encryption_disabled",
        severity="high",
        engine="cloudfront_origin_http_only",
    ),
    Rule(
        id="iam_write_access_to_cloudtrail_bucket",
        category="audit_disabled",
        severity="high",
        engine="iam_write_access_to_cloudtrail_bucket",
    ),
    Rule(
        id="service_principal_without_source_condition",
        category="permissive_iam",
        severity="medium",
        engine="service_principal_without_source_condition",
    ),
    # Settings that apply cleanly and then expose data, lose evidence or break under production
    # load (aws_posture.py). New, so experimental: they report and never block.
    Rule(
        id="s3_cors_wildcard_origin_write",
        category="public_exposure",
        severity="medium",
        maturity="experimental",
        engine="s3_cors_wildcard_origin_write",
    ),
    Rule(
        id="ecs_exec_enabled",
        category="hardening_missing",
        severity="low",
        maturity="experimental",
        engine="ecs_exec_enabled",
    ),
    Rule(
        id="db_password_in_state",
        category="tutorial_pattern",
        severity="medium",
        maturity="experimental",
        engine="db_password_in_state",
    ),
    Rule(
        id="sns_topic_not_encrypted",
        category="encryption_disabled",
        severity="low",
        maturity="experimental",
        engine="sns_topic_not_encrypted",
    ),
    Rule(
        id="sns_aws_managed_key_unusable_by_publisher",
        category="tutorial_pattern",
        severity="medium",
        maturity="experimental",
        engine="sns_aws_managed_key_unusable_by_publisher",
    ),
    Rule(
        id="access_logging_missing",
        category="audit_disabled",
        severity="low",
        maturity="experimental",
        engine="access_logging_missing",
    ),
    Rule(
        id="waf_missing",
        category="public_exposure",
        severity="low",
        maturity="experimental",
        engine="waf_missing",
    ),
    Rule(
        id="subnet_public_ip_on_launch",
        category="public_exposure",
        severity="low",
        maturity="experimental",
        engine="subnet_public_ip_on_launch",
    ),
    Rule(
        id="ecs_container_not_hardened",
        category="hardening_missing",
        severity="low",
        maturity="experimental",
        engine="ecs_container_not_hardened",
    ),
    Rule(
        id="cognito_default_email_sender",
        category="tutorial_pattern",
        severity="medium",
        maturity="experimental",
        engine="cognito_default_email_sender",
    ),
    Rule(
        id="cognito_deletion_protection_off",
        category="missing_lifecycle",
        severity="low",
        maturity="experimental",
        engine="cognito_deletion_protection_off",
    ),
    Rule(
        id="lambda_sqs_missing_partial_batch_response",
        category="tutorial_pattern",
        severity="low",
        maturity="experimental",
        engine="lambda_sqs_missing_partial_batch_response",
    ),
    Rule(
        id="cloudfront_default_certificate",
        category="encryption_disabled",
        severity="low",
        maturity="experimental",
        engine="cloudfront_default_certificate",
    ),
    Rule(
        id="rds_iam_auth_disabled",
        category="hardening_missing",
        severity="low",
        maturity="experimental",
        engine="rds_iam_auth_disabled",
    ),
    # Needs per-type pricing and arithmetic against the base revision.
    # ---------------------------------------------------------------------
    # insecure_config — a guard someone explicitly switched off.
    #
    # Every rule below matches a value that is *written down*, never an
    # absence. That is the whole discipline of this group: `encrypted = false`
    # is a decision somebody made and a reviewer can be asked about, while a
    # missing `encrypted` is the provider default on hundreds of resource
    # types and flagging it would bury the real ones. Absence-based checks are
    # what generic posture scanners do, and they are why those scanners get
    # muted.
    #
    # Severity follows how certain the finding is, not how frightening the
    # subject sounds. `high` blocks at the default threshold, so it is reserved
    # for values with no good reason to exist; `medium` is for settings that
    # are wrong often enough to raise, and legitimate often enough that
    # stopping the merge would be wrong.
    # ---------------------------------------------------------------------
    #
    # Reachable from the internet. The single most-exploited misconfiguration
    # class there is, and one an LLM produces readily because
    # `publicly_accessible = true` is what makes a copy-pasted tutorial work
    # from a laptop.
    #
    # Scoped to the types where it means "on the public internet" rather than
    # "in a public subnet": these four attach a routable address to a data
    # store. High, not critical — a throwaway dev database is a real use, and
    # critical here is reserved for a credential that is definitely leaked.
    Rule(
        id="public_data_store",
        category="public_exposure",
        severity="high",
        message="{resource} sets publicly_accessible = true — this attaches a public IP and puts the data store on the internet, where only its security group stands between it and the world",
        suggestion=(
            "publicly_accessible = false\n"
            "\n"
            "# and reach it from inside the VPC instead — a bastion, VPN, or\n"
            "# SSM Session Manager port-forward."
        ),
        match=Match(
            scope="attribute",
            resource_types=[
                "aws_db_instance",
                "aws_rds_cluster_instance",
                "aws_redshift_cluster",
                "aws_dms_replication_instance",
            ],
            attr_names=["publicly_accessible"],
            literal=True,
            value_matches="^true$",
        ),
        # and reach it from inside the VPC instead — a bastion, VPN, or
        # SSM Session Manager port-forward.
        fix=Fix(
            action="replace_attr_line",
            lines=["publicly_accessible = false"],
        ),
    ),
    # Canned ACLs that grant to AllUsers or AuthenticatedUsers. A public bucket
    # is sometimes deliberate, which is why this is high rather than critical —
    # but the deliberate version is nearly always a static site, and the right
    # shape for that is CloudFront with an origin access identity, not an open
    # bucket that also answers to anyone who finds its name.
    #
    # "authenticated-read" is included and is the least obvious of the three:
    # it reads as a restriction, and it means every authenticated AWS user
    # anywhere, not every user of your account.
    Rule(
        id="public_acl",
        category="public_exposure",
        severity="high",
        message='{location}acl = {value_q} grants access outside this account — "public-read" and "public-read-write" are open to anyone on the internet, and "authenticated-read" is open to every AWS user everywhere, not just yours',
        match=Match(
            scope="any_attribute",
            attr_names=["acl"],
            literal=True,
            value_matches="^(public-read|public-read-write|authenticated-read)$",
        ),
    ),
    # aws_s3_bucket_public_access_block exists to make a bucket un-publishable
    # regardless of what any ACL or policy says. Setting one of its four
    # switches to false is the act of removing that backstop, and it is only
    # ever written deliberately: the resource's whole purpose is to be true.
    Rule(
        id="s3_public_access_block_disabled",
        category="public_exposure",
        severity="high",
        message="{attr} = false on {resource} — this resource exists to stop the bucket being made public by any future ACL or policy, and this switch removes that guarantee",
        match=Match(
            scope="attribute",
            resource_types=["aws_s3_bucket_public_access_block"],
            attr_names=[
                "block_public_acls",
                "block_public_policy",
                "ignore_public_acls",
                "restrict_public_buckets",
            ],
            literal=True,
            value_matches="^false$",
        ),
        fix=Fix(
            action="replace_attr_line",
            lines=["{attr} = true"],
        ),
    ),
    # IMDSv1. The instance metadata service hands out the role's temporary
    # credentials to anything that can make an HTTP request from the instance —
    # so any server-side request forgery in an application running there
    # becomes credential theft. IMDSv2 requires a PUT to get a token first,
    # which an SSRF cannot perform.
    #
    # Medium rather than high: some agents and older SDKs still speak v1 only,
    # so this is a "justify it" finding, not a "stop the merge" one.
    Rule(
        id="imds_v1_allowed",
        category="public_exposure",
        severity="medium",
        message='metadata_options.http_tokens = "optional" on {resource} allows IMDSv1 — any SSRF in software running on this instance can then read its IAM credentials from 169.254.169.254',
        suggestion=('metadata_options {\n  http_tokens = "required"\n}'),
        match=Match(
            scope="block_attribute",
            block_types=["metadata_options"],
            attr_names=["http_tokens"],
            literal=True,
            value_matches="^optional$",
            # Without the endpoint there is no metadata service to attack.
            skip_when_block_attribute_equals={"http_endpoint": "disabled"},
        ),
        fix=Fix(
            action="replace_attr_line",
            lines=['{attr} = "required"'],
        ),
    ),
    # ---------------------------------------------------------------------
    #
    # Encryption at rest, explicitly turned off. In every provider below the
    # attribute defaults to enabled or the resource is created unencrypted only
    # if asked — so `false` here is always a written decision.
    #
    # These cannot be fixed by flipping the flag on an existing resource: for
    # most of them encryption at rest is ForceNew, which is why the message
    # says so rather than offering a one-line fix that would quietly schedule a
    # replacement.
    Rule(
        id="encryption_at_rest_disabled",
        category="encryption_disabled",
        severity="high",
        message="{location}{attr} = false disables encryption at rest on {resource} — on most types this cannot be turned on later without replacing the resource, so it is decided here or not at all",
        match=Match(
            scope="any_attribute",
            attr_names=[
                "storage_encrypted",
                "encrypted",
                "at_rest_encryption_enabled",
                "encryption_enabled",
                "enable_encryption",
                # infrastructure_encryption_enabled is left out: it adds a second layer on top
                # of encryption that stays on, so `false` disables nothing at rest.
            ],
            literal=True,
            value_matches="^false$",
            # Local disks of the host: the argument does not exist there.
            skip_when_inside_block_types=["ephemeral_block_device"],
        ),
    ),
    # Encryption in transit, explicitly turned off. Distinct from the at-rest
    # group because the remediation and the exposure are different: this is
    # data readable by anything on the network path, and it is usually a
    # non-destructive flag to flip.
    Rule(
        id="encryption_in_transit_disabled",
        category="encryption_disabled",
        severity="high",
        message="{location}{attr} = false disables encryption in transit on {resource} — traffic to it is readable by anything on the network path between client and service",
        match=Match(
            scope="any_attribute",
            attr_names=[
                "transit_encryption_enabled",
                "encrypt_in_transit",
                "enable_https_traffic_only",
                # The name azurerm 4 and later use for enable_https_traffic_only.
                "https_traffic_only_enabled",
                "https_only",
            ],
            literal=True,
            value_matches="^false$",
        ),
        fix=Fix(
            action="replace_attr_line",
            lines=["{attr} = true"],
        ),
    ),
    # TLS 1.0 and 1.1 are deprecated by the IETF (RFC 8996), removed from the
    # PCI DSS accepted set, and refused by current browsers. A policy naming
    # them is nearly always a value copied from an old example rather than a
    # compatibility requirement someone measured.
    #
    # Medium: a genuinely old client population is a real constraint, and the
    # people who have one know they have one.
    Rule(
        id="weak_tls_policy",
        category="encryption_disabled",
        severity="medium",
        message="{location}{attr} = {value_q} permits TLS 1.0/1.1 on {resource} — both are deprecated by RFC 8996, outside the PCI DSS accepted set, and refused by current browsers",
        match=Match(
            scope="any_attribute",
            attr_names=[
                "ssl_policy",
                "security_policy",
                "min_tls_version",
                "minimum_tls_version",
                "tls_policy",
            ],
            literal=True,
            # TLS 1.0 or 1.1 named directly (TLS-1-1, TLS_1_0, TLS1_0, TLSv1), a TLS 1.3 policy
            # whose floor is 1.0 or 1.1 (ELBSecurityPolicy-TLS13-1-0-2021-06), and the two
            # undated ELB policies that accept TLS 1.0.
            value_matches=(
                "(?i)(TLS[-_]?1[._-]?[01]|TLS13-1-[01]-|TLSv1[._]?[01]?$|^1\\.[01]$"
                "|^ELBSecurityPolicy-(2015-05|2016-08)$)"
            ),
        ),
    ),
    # ---------------------------------------------------------------------
    #
    # An audit trail switched off. Unlike a missing log setting — which is a
    # default on most resource types and not worth reporting — writing
    # `enable_logging = false` on a trail is turning off the record of who did
    # what, on the resource whose only job is to keep it.
    #
    # Scoped by resource type on purpose. `enabled = false` appears on hundreds
    # of unrelated blocks, and matching the bare name would report a disabled
    # autoscaling schedule as a compliance failure.
    Rule(
        id="audit_logging_disabled",
        category="audit_disabled",
        severity="high",
        message="{attr} = false on {resource} disables the audit trail itself — this is the record used to answer what happened, and it is being switched off in configuration rather than by an attacker",
        match=Match(
            scope="attribute",
            resource_types=["aws_cloudtrail", "aws_flow_log", "azurerm_monitor_diagnostic_setting"],
            attr_names=["enable_logging", "enabled"],
            literal=True,
            value_matches="^false$",
        ),
        fix=Fix(
            action="replace_attr_line",
            lines=["{attr} = true"],
        ),
    ),
    # ---------------------------------------------------------------------
    #
    # skip_final_snapshot lives under missing_lifecycle rather than in its own
    # category because it is the same concern the reader already has docs for:
    # nothing stands between a destroy and permanent loss. prevent_destroy
    # refuses the destroy; a final snapshot survives it. A resource with
    # neither has no recovery path at all.
    #
    # Medium because throwaway environments legitimately set it, and because it
    # is only a loss when combined with an actual destroy.
    Rule(
        id="skip_final_snapshot",
        category="missing_lifecycle",
        severity="medium",
        message="skip_final_snapshot = true on {resource} — a destroy of this database keeps nothing, so recovery after a mistaken apply is impossible rather than slow",
        suggestion=(
            'skip_final_snapshot       = false\nfinal_snapshot_identifier = "{name}-final"'
        ),
        match=Match(
            scope="attribute",
            resource_types=[
                "aws_db_instance",
                "aws_rds_cluster",
                "aws_docdb_cluster",
                "aws_neptune_cluster",
                "aws_redshift_cluster",
            ],
            skip_when_attribute_set=REPLICA_ARGUMENTS,
            attr_names=["skip_final_snapshot"],
            literal=True,
            value_matches="^true$",
        ),
    ),
    # ---------------------------------------------------------------------
    #
    # IAM policy documents with a wildcard. Compiled rather than declarative
    # because the policy body is nearly always jsonencode({…}) — an expression,
    # not a literal, so no matcher can see inside it. See rule_iam_wildcard.go.
    Rule(
        id="iam_wildcard",
        category="permissive_iam",
        severity="high",
        engine="iam_wildcard",
    ),
    # The aws_iam_policy_document data source is the one policy form that IS
    # declarative: its statements are real HCL blocks, so `actions = ["*"]`
    # reaches the resource model as a literal and needs no compiled traversal.
    #
    # A single-element list flattens to its element, which is what makes the
    # anchored pattern below correct: it matches ["*"] and not
    # ["s3:*", "ec2:*"], where each element is a scoped wildcard and the
    # combination is ordinary least-privilege work in progress.
    Rule(
        id="iam_document_wildcard_action",
        category="permissive_iam",
        severity="high",
        message='statement in {resource} sets actions = ["*"] — every action in every AWS service, including the IAM calls that would let a holder grant itself anything else',
        suggestion='actions = ["s3:GetObject", "s3:PutObject"]',
        match=Match(
            scope="block_attribute",
            resource_types=["aws_iam_policy_document"],
            block_types=["statement"],
            # A deny of every action is a guardrail, not a grant.
            skip_when_block_attribute_equals={"effect": "Deny"},
            # With principals, it is the policy of one resource, and reaches that resource only.
            skip_when_block_contains=["principals"],
            skip_documents_that_grant_nothing=True,
            attr_names=["actions"],
            literal=True,
            value_matches="^\\*$",
        ),
    ),
    # Deliberately not paired with a resources = ["*"] rule. A wildcard
    # resource alone is unavoidable for the many actions whose API takes no
    # ARN — s3:ListAllMyBuckets, ec2:Describe*, most of iam:List* — so
    # reporting it would fire on a large share of correct policies. It is only
    # a finding next to a wildcard action, and that pair is caught above.
    Rule(
        id="iam_document_wildcard_principal",
        category="permissive_iam",
        severity="high",
        message='principals block in {resource} names identifiers = ["*"] — this grants the statement to every AWS account on earth, not to every principal in yours',
        match=Match(
            scope="block_attribute",
            resource_types=["aws_iam_policy_document"],
            block_types=["principals"],
            # Denying every principal is how DenyHTTP and deny-unencrypted-transport guardrails
            # are written, and a condition in the statement narrows who the wildcard is.
            skip_when_block_attribute_equals={"effect": "Deny"},
            skip_when_block_contains=["condition"],
            # A Deny to everyone outside a VPC endpoint or an organization, on the same
            # actions and resources, is what admits only those callers.
            skip_when_denied_to_other_callers=True,
            skip_documents_that_grant_nothing=True,
            attr_names=["identifiers"],
            literal=True,
            value_matches="^\\*$",
        ),
    ),
    Rule(
        id="s3_force_destroy",
        category="missing_lifecycle",
        severity="medium",
        message="force_destroy = true on {resource} allows a destroy to delete every object in the bucket — without it the destroy fails on a non-empty bucket, and that failure is the last thing standing between a mistaken apply and permanent loss",
        suggestion="force_destroy = false",
        match=Match(
            scope="attribute",
            resource_types=["aws_s3_bucket"],
            attr_names=["force_destroy"],
            literal=True,
            value_matches="^true$",
        ),
        fix=Fix(
            action="replace_attr_line",
            lines=["{attr} = false"],
        ),
    ),
    # ---------------------------------------------------------------------
    # Google Cloud. The AWS and Azure rules above match the names those providers use
    # (`cidr_blocks`, `publicly_accessible`, `acl`); Google spells the same decisions
    # differently. The same discipline holds: every rule matches a value written down,
    # never an absence.
    #
    # Experimental until their findings have been reviewed on real repositories, as every
    # new rule starts: they report and never block. The benchmark cases gcp-* hold their
    # positives and near misses.
    # ---------------------------------------------------------------------
    #
    # The GCP firewall rule. An ingress rule from 0.0.0.0/0 is the same tutorial
    # copy-paste as an open security group. A `deny` block turns the same range into a
    # guardrail, an egress rule names destinations rather than sources, and a disabled
    # rule opens nothing.
    Rule(
        id="open_source_ranges",
        category="tutorial_pattern",
        severity="high",
        message="{attr_q} includes 0.0.0.0/0 on {resource} — this firewall rule admits the whole internet; narrow it to the ranges that need access, or to 35.235.240.0/20 for SSH through IAP",
        match=Match(
            scope="attribute",
            resource_types=["google_compute_firewall"],
            skip_when_attribute_equals={"direction": "EGRESS", "disabled": "true"},
            skip_when_resource_contains=["deny"],
            attr_names=["source_ranges"],
            literal=True,
            value_contains="0.0.0.0/0",
        ),
    ),
    # Cloud SQL authorized networks and the GKE control plane's authorized networks. Both
    # exist to say who may connect; 0.0.0.0/0 there says everyone, and leaves the
    # database password or the cluster credentials as the only barrier.
    Rule(
        id="open_authorized_network",
        category="public_exposure",
        severity="high",
        maturity="validated",
        message='"{attr} (inside {block} block)" authorizes 0.0.0.0/0 on {resource} — every address on the internet may connect, and credentials become the only barrier; list the networks that need access, or use private IP',
        match=Match(
            scope="block_attribute",
            resource_types=["google_sql_database_instance", "google_container_cluster"],
            block_types=["authorized_networks", "cidr_blocks"],
            attr_names=["value", "cidr_block"],
            literal=True,
            value_contains="0.0.0.0/0",
        ),
    ),
    # allUsers is anyone on the internet, allAuthenticatedUsers anyone with a Google
    # account: neither is "everyone in the organisation". Matched on member and members
    # of every IAM resource, and of the google_iam_policy data source's bindings.
    #
    # Cloud Run services and Cloud Functions are left out: granting the invoker role to
    # allUsers is how a public HTTP endpoint is built, and the endpoint authenticates its
    # callers itself.
    Rule(
        id="public_iam_member",
        category="public_exposure",
        severity="high",
        message="{location}{attr} = {value_q} on {resource} grants the role to allUsers (anyone on the internet) or allAuthenticatedUsers (anyone with a Google account) — neither means your organisation",
        match=Match(
            scope="any_attribute",
            skip_resource_types=[
                "google_cloud_run_service_iam_binding",
                "google_cloud_run_service_iam_member",
                "google_cloud_run_service_iam_policy",
                "google_cloud_run_v2_service_iam_binding",
                "google_cloud_run_v2_service_iam_member",
                "google_cloud_run_v2_service_iam_policy",
                "google_cloudfunctions2_function_iam_binding",
                "google_cloudfunctions2_function_iam_member",
                "google_cloudfunctions2_function_iam_policy",
                "google_cloudfunctions_function_iam_binding",
                "google_cloudfunctions_function_iam_member",
                "google_cloudfunctions_function_iam_policy",
            ],
            attr_names=["member", "members"],
            literal=True,
            # A list renders comma-separated: match the principal as a whole element.
            value_matches="(^|,)(allUsers|allAuthenticatedUsers)(,|$)",
        ),
    ),
    # The Cloud Storage ACL forms of the same grant: a canned ACL, a ROLE:entity pair, or an
    # access-control entity. Uniform bucket-level access makes them inert, but a written ACL
    # still says what the author meant.
    Rule(
        id="public_gcs_acl",
        category="public_exposure",
        severity="high",
        maturity="validated",
        message="{attr} = {value_q} on {resource} opens the bucket or object to allUsers (anyone on the internet) or allAuthenticatedUsers (anyone with a Google account)",
        match=Match(
            scope="attribute",
            resource_types=[
                "google_storage_bucket_acl",
                "google_storage_object_acl",
                "google_storage_default_object_acl",
                "google_storage_bucket_access_control",
                "google_storage_object_access_control",
                "google_storage_default_object_access_control",
            ],
            attr_names=["predefined_acl", "role_entity", "entity"],
            literal=True,
            value_matches=(
                "^(publicRead|publicReadWrite|authenticatedRead)$"
                "|(^|[:,])(allUsers|allAuthenticatedUsers)(,|$)"
            ),
        ),
    ),
    # Basic roles. Owner and Editor grant nearly every permission in every service of the
    # project, folder or organisation. Google recommends against them; a predefined role
    # names what is actually needed. Medium: break-glass administrator groups are a real
    # use, and the people who have one know it.
    Rule(
        id="basic_role_granted",
        category="permissive_iam",
        severity="medium",
        maturity="validated",
        message="{location}role = {value_q} on {resource} is a basic role — it grants nearly every permission in every service; grant the predefined roles the member actually needs",
        match=Match(
            scope="any_attribute",
            resource_types=[
                "google_project_iam_member",
                "google_project_iam_binding",
                "google_folder_iam_member",
                "google_folder_iam_binding",
                "google_organization_iam_member",
                "google_organization_iam_binding",
                "google_iam_policy",
            ],
            attr_names=["role"],
            literal=True,
            value_matches="^roles/(owner|editor)$",
        ),
    ),
    # Legacy ABAC gives every identity in the cluster, service accounts and nodes
    # included, permissions that RBAC would refuse. It is off by default and has no
    # reason to be turned on in a new cluster.
    Rule(
        id="gke_legacy_abac",
        category="permissive_iam",
        severity="high",
        maturity="validated",
        message="enable_legacy_abac = true on {resource} — legacy ABAC grants broad permissions to every identity in the cluster, including its service accounts and nodes, and bypasses RBAC",
        match=Match(
            scope="attribute",
            resource_types=["google_container_cluster"],
            attr_names=["enable_legacy_abac"],
            literal=True,
            value_matches="^true$",
        ),
        fix=Fix(
            action="replace_attr_line",
            lines=["{attr} = false"],
        ),
    ),
    # deletion_protection is on by default for these data stores, so `false` is the
    # written decision to let a destroy through. Same concern as skip_final_snapshot:
    # nothing then stands between a mistaken apply and the data.
    Rule(
        id="deletion_protection_disabled",
        category="missing_lifecycle",
        severity="medium",
        message="deletion_protection = false on {resource} — the provider protects this data store by default, and this setting lets a destroy or a replacement delete it",
        match=Match(
            scope="attribute",
            resource_types=[
                "google_alloydb_cluster",
                "google_bigquery_table",
                "google_bigtable_instance",
                "google_spanner_database",
                "google_sql_database_instance",
            ],
            attr_names=["deletion_protection"],
            literal=True,
            value_matches="^false$",
        ),
        fix=Fix(
            action="replace_attr_line",
            lines=["{attr} = true"],
        ),
    ),
    # The Cloud Storage and BigQuery forms of s3_force_destroy.
    Rule(
        id="destroy_deletes_contents",
        category="missing_lifecycle",
        severity="medium",
        message="{attr} = true on {resource} lets a destroy delete everything it holds — without it the destroy fails on a non-empty bucket or dataset, and that failure is the last thing standing between a mistaken apply and permanent loss",
        match=Match(
            scope="attribute",
            resource_types=["google_storage_bucket", "google_bigquery_dataset"],
            attr_names=["force_destroy", "delete_contents_on_destroy"],
            literal=True,
            value_matches="^true$",
        ),
        fix=Fix(
            action="replace_attr_line",
            lines=["{attr} = false"],
        ),
    ),
    # ---------------------------------------------------------------------
    # Kubernetes, Helm and Cloudflare. Like the Google rules, each starts experimental and
    # matches a value written down. Kubernetes nests a pod's settings under spec.template.spec,
    # so the block rules match at any depth; Cloudflare v5 and Helm 3 write nested settings as
    # objects (`set = [{ ... }]`), which are read like blocks.
    # ---------------------------------------------------------------------
    Rule(
        id="k8s_privileged_container",
        category="permissive_iam",
        severity="high",
        maturity="validated",
        message="privileged = true in a security_context on {resource} — a privileged container has every capability and the host's devices, so a compromise of the container is a compromise of the node",
        match=Match(
            scope="block_attribute",
            block_types=["security_context"],
            attr_names=["privileged"],
            literal=True,
            value_matches="^true$",
        ),
        fix=Fix(action="replace_attr_line", lines=["{attr} = false"]),
    ),
    Rule(
        id="k8s_privilege_escalation_allowed",
        category="permissive_iam",
        severity="medium",
        maturity="validated",
        message="allow_privilege_escalation = true in a security_context on {resource} — a process in the container can gain more privileges than its parent, through setuid binaries or file capabilities",
        match=Match(
            scope="block_attribute",
            block_types=["security_context"],
            attr_names=["allow_privilege_escalation"],
            literal=True,
            value_matches="^true$",
        ),
        fix=Fix(action="replace_attr_line", lines=["{attr} = false"]),
    ),
    Rule(
        id="k8s_host_namespace",
        category="permissive_iam",
        severity="high",
        maturity="validated",
        message="{attr} = true on {resource} — the pod shares the node's network, process or IPC namespace, so it sees and reaches what every other pod on that node does",
        match=Match(
            scope="block_attribute",
            resource_types=K8S_POD_RESOURCE_TYPES,
            block_types=["spec"],
            attr_names=["host_network", "host_pid", "host_ipc"],
            literal=True,
            value_matches="^true$",
        ),
        fix=Fix(action="replace_attr_line", lines=["{attr} = false"]),
    ),
    Rule(
        id="k8s_host_path_volume",
        category="permissive_iam",
        severity="high",
        maturity="validated",
        message='{resource} mounts the node directory "{value}" through a host_path volume — a container that can write to the node\'s filesystem can usually take over the node',
        match=Match(
            scope="block_attribute",
            resource_types=K8S_POD_RESOURCE_TYPES,
            block_types=["host_path"],
            attr_names=["path"],
            literal=True,
            value_matches="^/",
        ),
    ),
    Rule(
        id="k8s_binding_to_everyone",
        category="permissive_iam",
        severity="critical",
        maturity="validated",
        message='{resource} binds a role to "{value}" — that group is every caller of the API server (system:authenticated is anyone with any valid credential), so the role\'s permissions are public',
        match=Match(
            scope="block_attribute",
            resource_types=[
                "kubernetes_role_binding",
                "kubernetes_role_binding_v1",
                "kubernetes_cluster_role_binding",
                "kubernetes_cluster_role_binding_v1",
            ],
            block_types=["subject"],
            attr_names=["name"],
            literal=True,
            value_matches="^system:(anonymous|unauthenticated|authenticated)$",
        ),
    ),
    Rule(
        id="k8s_rbac_wildcard",
        category="permissive_iam",
        severity="high",
        message='{attr} = ["*"] in a rule on {resource} — a wildcard grants every current and future {attr} of the API groups listed, including secrets and RBAC objects themselves',
        match=Match(
            scope="block_attribute",
            resource_types=[
                "kubernetes_role",
                "kubernetes_role_v1",
                "kubernetes_cluster_role",
                "kubernetes_cluster_role_v1",
            ],
            block_types=["rule"],
            attr_names=["verbs", "resources"],
            literal=True,
            value_matches="(^|,)\\*(,|$)",
        ),
    ),
    Rule(
        id="helm_repository_over_http",
        category="encryption_disabled",
        severity="medium",
        maturity="validated",
        message='repository = "{value}" on {resource} — the chart is downloaded over plain HTTP, so anyone on the path can replace what gets installed in the cluster',
        match=Match(
            scope="attribute",
            resource_types=["helm_release"],
            attr_names=["repository"],
            literal=True,
            value_matches="^http://",
        ),
    ),
    # A chart value set in `set` is written to the release, readable by anyone who can read
    # Helm's release secrets, and printed in plans. set_sensitive keeps it out of the plan,
    # and a reference keeps it out of the repository.
    Rule(
        id="helm_set_secret_literal",
        category="tutorial_pattern",
        severity="critical",
        maturity="validated",
        message="a set entry on {resource} writes a literal value into a chart setting named like a credential — credentials must not be committed in plain text; pass a reference through set_sensitive",
        match=Match(
            scope="block_attribute",
            resource_types=["helm_release"],
            block_types=["set"],
            attr_names=["value"],
            literal=True,
            min_length=1,
            value_not_placeholder=True,
            predicate="could_be_a_secret",
            only_when_block_attribute_matches={
                "name": "(?i)(passw(or)?d|secret|token|api[-_]?key|private[-_]?key|access[-_]?key)[^.]*$"
            },
        ),
    ),
    Rule(
        id="cloudflare_ssl_off_or_flexible",
        category="encryption_disabled",
        severity="high",
        maturity="validated",
        message='the zone\'s SSL mode is "{value}" on {resource} — Cloudflare then reaches the origin over plain HTTP, so traffic is unencrypted behind the edge while browsers show a padlock; use full or strict',
        match=Match(
            scope="attribute",
            resource_types=["cloudflare_zone_setting"],
            attr_names=["value"],
            literal=True,
            value_matches="^(off|flexible)$",
            only_when_attribute_matches={"setting_id": "^ssl$"},
        ),
    ),
    Rule(
        id="cloudflare_min_tls_below_1_2",
        category="encryption_disabled",
        severity="medium",
        maturity="validated",
        message="the zone accepts TLS {value} on {resource} — TLS 1.0 and 1.1 are deprecated and fail PCI DSS; set min_tls_version to 1.2",
        match=Match(
            scope="attribute",
            resource_types=["cloudflare_zone_setting"],
            attr_names=["value"],
            literal=True,
            value_matches="^1\\.[01]$",
            only_when_attribute_matches={"setting_id": "^min_tls_version$"},
        ),
    ),
    Rule(
        id="cloudflare_r2_public_dev_url",
        category="public_exposure",
        severity="high",
        maturity="validated",
        message="enabled = true on {resource} — the bucket is served on its public r2.dev URL, so every object in it can be downloaded by anyone who has the address",
        match=Match(
            scope="attribute",
            resource_types=["cloudflare_r2_managed_domain"],
            attr_names=["enabled"],
            literal=True,
            value_matches="^true$",
        ),
        fix=Fix(action="replace_attr_line", lines=["{attr} = false"]),
    ),
    Rule(
        id="cloudflare_access_bypass",
        category="public_exposure",
        severity="high",
        maturity="validated",
        message='decision = "bypass" on {resource} — requests the policy includes skip Cloudflare Access entirely, with no identity check and no log of who came in',
        match=Match(
            scope="any_attribute",
            resource_types=[
                "cloudflare_zero_trust_access_policy",
                "cloudflare_zero_trust_access_application",
            ],
            attr_names=["decision"],
            literal=True,
            value_matches="^bypass$",
        ),
    ),
    # ---------------------------------------------------------------------
    # Production hardening. Settings that a production review asks about and the rules above
    # did not cover: IPv6 openings, backups and recovery, key rotation, public endpoints and
    # unencrypted transport. Every rule matches a value written down, never an absence, and
    # every one starts experimental: it reports and never blocks until its findings have been
    # reviewed on real repositories. The benchmark case production-hardening holds them.
    # ---------------------------------------------------------------------
    # The IPv6 spelling of "the whole internet". A dual-stack security group that narrows its
    # IPv4 range and leaves ::/0 is as open as one that never narrowed anything.
    Rule(
        id="open_ipv6_cidr",
        category="tutorial_pattern",
        severity="high",
        maturity="experimental",
        message="{attr_q} includes ::/0 (open to the entire IPv6 internet) — narrow this range; an IPv6 opening is as reachable as 0.0.0.0/0",
        match=Match(
            scope="attribute",
            skip_resource_types=["aws_vpc_security_group_egress_rule"],
            skip_when_attribute_equals={
                "type": "egress",
                "egress": "true",
                "rule_action": "deny",
            },
            attr_name_not_matches="(^|_)destination_|(^|_)egress_",
            attr_name_contains="cidr",
            literal=True,
            value_contains="::/0",
        ),
    ),
    Rule(
        id="open_ipv6_cidr_in_block",
        category="tutorial_pattern",
        severity="high",
        maturity="experimental",
        message='"{attr} (inside {block} block)" includes ::/0 (open to the entire IPv6 internet) — narrow this range; an IPv6 opening is as reachable as 0.0.0.0/0',
        match=Match(
            scope="block_attribute",
            block_types=["ingress"],
            # AWS creates the default network ACL open in both directions, and leaves the
            # filtering to security groups: writing that down opens nothing.
            skip_resource_types=["aws_default_network_acl"],
            skip_when_block_attribute_equals={"action": "deny"},
            attr_name_contains="cidr",
            literal=True,
            value_contains="::/0",
        ),
    ),
    # A retention period of 0 turns automated backups off. Point-in-time recovery goes with
    # them, and so does the ability to create read replicas on most engines.
    Rule(
        id="backups_disabled",
        category="missing_lifecycle",
        severity="high",
        maturity="experimental",
        message="backup_retention_period = 0 on {resource} turns automated backups off — there is no point-in-time recovery, so a bad migration or a deleted table cannot be undone",
        match=Match(
            scope="attribute",
            resource_types=["aws_db_instance", "aws_rds_cluster"],
            skip_when_attribute_set=REPLICA_ARGUMENTS,
            attr_names=["backup_retention_period"],
            literal=True,
            value_matches="^0$",
        ),
    ),
    # Point-in-time recovery is off by default on DynamoDB, so only an explicit false is
    # reported: that is a written decision, not a default nobody looked at.
    Rule(
        id="point_in_time_recovery_disabled",
        category="missing_lifecycle",
        severity="medium",
        maturity="experimental",
        message="point_in_time_recovery is explicitly disabled on {resource} — without it a bad write or a deleted item can only be recovered from an on-demand backup, if one exists",
        match=Match(
            scope="block_attribute",
            resource_types=["aws_dynamodb_table"],
            block_types=["point_in_time_recovery"],
            attr_names=["enabled"],
            literal=True,
            value_matches="^false$",
        ),
    ),
    # Suspending versioning on a bucket that had it means the next overwrite or delete of an
    # object is permanent.
    Rule(
        id="s3_versioning_suspended",
        category="missing_lifecycle",
        severity="medium",
        maturity="experimental",
        message="versioning status = {value_q} on {resource} — overwritten and deleted objects are gone for good, including after a mistaken sync or a compromised key",
        match=Match(
            scope="block_attribute",
            resource_types=["aws_s3_bucket_versioning"],
            block_types=["versioning_configuration"],
            attr_names=["status"],
            literal=True,
            value_matches="^(Suspended|Disabled)$",
        ),
    ),
    Rule(
        id="kms_key_rotation_disabled",
        category="encryption_disabled",
        severity="medium",
        maturity="experimental",
        message="enable_key_rotation = false on {resource} — the same key material encrypts data for as long as the key exists; most compliance frameworks require yearly rotation",
        match=Match(
            scope="attribute",
            resource_types=["aws_kms_key", "module:terraform-aws-modules/kms/aws"],
            # Rotation exists only for symmetric keys, which is the default spec.
            skip_when_attribute_equals={"customer_master_key_spec": "RSA_2048"},
            attr_names=["enable_key_rotation"],
            literal=True,
            value_matches="^false$",
        ),
        fix=Fix(
            action="replace_attr_line",
            lines=["{attr} = true"],
        ),
    ),
    # A function URL with authorization NONE is a public HTTPS endpoint that runs code on
    # every request. Medium: webhooks receivers are a legitimate use, and they check a
    # signature in the code instead.
    Rule(
        id="lambda_url_unauthenticated",
        category="public_exposure",
        severity="medium",
        maturity="experimental",
        message='authorization_type = "NONE" on {resource} — anyone on the internet can invoke this function; use AWS_IAM, or make sure the code authenticates every request',
        match=Match(
            scope="attribute",
            resource_types=["aws_lambda_function_url"],
            attr_names=["authorization_type"],
            literal=True,
            value_matches="^NONE$",
        ),
    ),
    # The EKS API endpoint answering the whole internet: cluster credentials become the only
    # barrier in front of the Kubernetes API.
    Rule(
        id="eks_public_endpoint_open",
        category="public_exposure",
        severity="high",
        message="public_access_cidrs includes 0.0.0.0/0 on {resource} — the Kubernetes API answers the whole internet; list the networks that administer the cluster, or turn the public endpoint off",
        match=Match(
            scope="block_attribute",
            resource_types=["aws_eks_cluster"],
            block_types=["vpc_config"],
            skip_when_block_attribute_equals={"endpoint_public_access": "false"},
            attr_names=["public_access_cidrs"],
            literal=True,
            value_contains="0.0.0.0/0",
        ),
    ),
    Rule(
        id="cloudfront_allows_http",
        category="encryption_disabled",
        severity="medium",
        maturity="experimental",
        message='viewer_protocol_policy = "allow-all" in {block} on {resource} — viewers may use plain HTTP; use "redirect-to-https" or "https-only"',
        match=Match(
            scope="block_attribute",
            resource_types=[
                "aws_cloudfront_distribution",
                "module:terraform-aws-modules/cloudfront/aws",
            ],
            block_types=["default_cache_behavior", "ordered_cache_behavior"],
            attr_names=["viewer_protocol_policy"],
            literal=True,
            value_matches="^allow-all$",
        ),
    ),
    # Encryption settings written as nested blocks, which the attribute-name rule above does
    # not see: OpenSearch and Elasticsearch domains.
    Rule(
        id="encryption_block_disabled",
        category="encryption_disabled",
        severity="high",
        maturity="experimental",
        message="enabled = false inside {block} on {resource} disables that encryption — on these domains it cannot be enabled later without a blue/green replacement",
        match=Match(
            scope="block_attribute",
            resource_types=["aws_opensearch_domain", "aws_elasticsearch_domain"],
            block_types=["encrypt_at_rest", "node_to_node_encryption"],
            attr_names=["enabled"],
            literal=True,
            value_matches="^false$",
        ),
    ),
    # Anonymous read access to blobs, allowed at the account level. azurerm 3 named it
    # allow_nested_items_to_be_public; azurerm 2 named it allow_blob_public_access.
    Rule(
        id="azure_storage_public_blobs",
        category="public_exposure",
        severity="high",
        maturity="experimental",
        message="{attr} = true on {resource} lets any container in the account be made readable by anyone on the internet; set it to false and share through SAS tokens or private endpoints",
        match=Match(
            scope="attribute",
            resource_types=["azurerm_storage_account"],
            attr_names=["allow_nested_items_to_be_public", "allow_blob_public_access"],
            literal=True,
            value_matches="^true$",
        ),
        fix=Fix(
            action="replace_attr_line",
            lines=["{attr} = false"],
        ),
    ),
    Rule(
        id="cloud_sql_ssl_not_required",
        category="encryption_disabled",
        severity="medium",
        maturity="experimental",
        message='{location}{attr} = {value_q} on {resource} accepts unencrypted connections to the database; require SSL ("ENCRYPTED_ONLY" or "TRUSTED_CLIENT_CERTIFICATE_REQUIRED")',
        match=Match(
            scope="block_attribute",
            resource_types=["google_sql_database_instance"],
            block_types=["ip_configuration"],
            attr_names=["require_ssl", "ssl_mode"],
            literal=True,
            value_matches="^(false|ALLOW_UNENCRYPTED_AND_ENCRYPTED)$",
        ),
    ),
    # ---------------------------------------------------------------------
    # Plan-based. These read terraform's own JSON plan rather than source, so
    # they have no line to anchor to and no source to match against.
    # ---------------------------------------------------------------------
    Rule(
        id="confirmed_replace",
        category="confirmed_replace",
        severity="critical",
        engine="confirmed_replace",
    ),
    Rule(
        id="unexpected_drift",
        category="unexpected_drift",
        severity="medium",
        engine="unexpected_drift",
    ),
    Rule(
        id="large_blast_radius",
        category="large_blast_radius",
        severity="medium",
        engine="large_blast_radius",
    ),
    # ---------------------------------------------------------------------
    # What the scanner could not check. The engine and the file scanners
    # build these findings (rules/incomplete.py, rules/unresolved.py); the
    # definitions carry their severity, maturity and documentation.
    # ---------------------------------------------------------------------
    Rule(
        id="unparsable_file",
        category="incomplete_analysis",
        severity="high",
        engine="unparsable_file",
    ),
    Rule(
        id="unparsable_base_file",
        category="incomplete_analysis",
        severity="low",
        engine="unparsable_base_file",
    ),
    Rule(
        id="unreadable_file",
        category="incomplete_analysis",
        severity="high",
        engine="unreadable_file",
    ),
    Rule(
        id="schema_version_mismatch",
        category="incomplete_analysis",
        severity="high",
        engine="schema_version_mismatch",
    ),
    Rule(
        id="unsupported_file_format",
        category="incomplete_analysis",
        severity="high",
        engine="unsupported_file_format",
    ),
    # Experimental until the benchmark and real repositories show how often a module takes its
    # guards as variables: reported, never blocking.
    Rule(
        id="unresolved_guard_value",
        category="unresolved_value",
        severity="low",
        engine="unresolved_guard_value",
        maturity="experimental",
    ),
    # Deleting a block, renaming it or changing how it repeats destroys what its address held.
    # Needs both revisions of the whole directory, which only the engine has.
    Rule(
        id="stateful_resource_destroyed",
        category="force_new_change",
        severity="high",
        engine="stateful_resource_destroyed",
        maturity="stable",
    ),
    # Names that data sources, provider blocks and registry modules do not have.
    Rule(
        id="unknown_data_or_provider_argument",
        category="unknown_attribute",
        severity="high",
        engine="unknown_data_or_provider_argument",
        maturity="experimental",
    ),
    Rule(
        id="registry_module_mismatch",
        category="unknown_attribute",
        severity="high",
        engine="registry_module_mismatch",
        maturity="experimental",
    ),
    # A protection against deletion that was there before the change and no longer is.
    Rule(
        id="protection_removed",
        category="missing_lifecycle",
        severity="high",
        engine="protection_removed",
        maturity="experimental",
    ),
    # A stateful resource whose provider looks in another region or account than before.
    Rule(
        id="provider_location_changed",
        category="force_new_change",
        severity="high",
        engine="provider_location_changed",
        maturity="experimental",
    ),
    # ---------------------------------------------------------------------
    # Protections left off without a word, and grants written as an ARN. See
    # rules/missing_protection.py for what is deliberately not reported.
    # ---------------------------------------------------------------------
    # Azure's network security rules, standalone and inline. The severity follows the ports.
    Rule(
        id="azure_nsg_open_to_internet",
        category="public_exposure",
        severity="high",
        engine="azure_nsg_open_to_internet",
        maturity="experimental",
    ),
    # An AWS managed policy that hands over the account, attached by its ARN.
    Rule(
        id="administrator_access_granted",
        category="permissive_iam",
        severity="high",
        engine="administrator_access_granted",
        maturity="experimental",
    ),
    # s3:* on every resource is not Action "*", and still reads every bucket.
    Rule(
        id="iam_service_wildcard",
        category="permissive_iam",
        severity="medium",
        engine="iam_service_wildcard",
        maturity="experimental",
    ),
    # Volumes and data stores AWS creates unencrypted when nothing is written.
    Rule(
        id="encryption_not_enabled",
        category="encryption_disabled",
        severity="medium",
        engine="encryption_not_enabled",
        maturity="experimental",
    ),
    # The absent form of imds_v1_allowed.
    Rule(
        id="imds_v1_by_default",
        category="public_exposure",
        severity="medium",
        engine="imds_v1_by_default",
        maturity="experimental",
    ),
    # The absent form of kms_key_rotation_disabled.
    Rule(
        id="kms_key_rotation_not_enabled",
        category="encryption_disabled",
        severity="low",
        engine="kms_key_rotation_not_enabled",
        maturity="experimental",
    ),
    # The absent form of eks_public_endpoint_open.
    Rule(
        id="eks_public_endpoint_by_default",
        category="public_exposure",
        severity="medium",
        engine="eks_public_endpoint_by_default",
        maturity="experimental",
    ),
    # A public load balancer serving the application in clear.
    Rule(
        id="lb_listener_forwards_http",
        category="encryption_disabled",
        severity="medium",
        engine="lb_listener_forwards_http",
        maturity="experimental",
    ),
    # ---------------------------------------------------------------------
    # What `terraform validate` refuses, for a review that cannot run it.
    # ---------------------------------------------------------------------
    # A resource without an argument its provider requires.
    Rule(
        id="missing_required_argument",
        category="unknown_attribute",
        severity="high",
        engine="missing_required_argument",
        maturity="stable",
    ),
    # An exported attribute, such as arn, written as an argument.
    Rule(
        id="read_only_attribute_set",
        category="unknown_attribute",
        severity="high",
        engine="read_only_attribute_set",
        maturity="validated",
    ),
    # unknown_attribute reads arguments; this reads the blocks beside them.
    Rule(
        id="unknown_block",
        category="unknown_attribute",
        severity="high",
        engine="unknown_block",
        maturity="stable",
    ),
    # Text where the provider takes a number or a bool.
    Rule(
        id="invalid_argument_type",
        category="unknown_attribute",
        severity="high",
        engine="invalid_argument_type",
        maturity="validated",
    ),
    # The same resource, data source, module, output or local declared twice.
    Rule(
        id="unknown_resource_type",
        category="unknown_attribute",
        severity="high",
        engine="unknown_resource_type",
        maturity="experimental",
    ),
    Rule(
        id="invalid_variable_type",
        category="unknown_attribute",
        severity="high",
        engine="invalid_variable_type",
        maturity="experimental",
    ),
    Rule(
        id="provider_chosen_by_value",
        category="unknown_attribute",
        severity="high",
        engine="provider_chosen_by_value",
        maturity="experimental",
    ),
    Rule(
        id="attribute_misread",
        category="unknown_attribute",
        severity="high",
        engine="attribute_misread",
        maturity="experimental",
    ),
    Rule(
        id="module_argument_type",
        category="unknown_attribute",
        severity="high",
        engine="module_argument_type",
        maturity="experimental",
    ),
    Rule(
        id="combination_not_accepted",
        category="unknown_attribute",
        severity="high",
        engine="combination_not_accepted",
        maturity="experimental",
    ),
    Rule(
        id="function_argument_type",
        category="unknown_attribute",
        severity="high",
        engine="function_argument_type",
        maturity="experimental",
    ),
    Rule(
        id="expression_refused",
        category="unknown_attribute",
        severity="high",
        engine="expression_refused",
        maturity="experimental",
    ),
    Rule(
        id="invalid_version_constraint",
        category="unknown_attribute",
        severity="high",
        engine="invalid_version_constraint",
        maturity="experimental",
    ),
    Rule(
        id="terraform_block_refused",
        category="unknown_attribute",
        severity="high",
        engine="terraform_block_refused",
        maturity="experimental",
    ),
    Rule(
        id="known_after_apply",
        category="unknown_attribute",
        severity="high",
        engine="known_after_apply",
        maturity="experimental",
    ),
    Rule(
        id="default_refused_by_validation",
        category="unknown_attribute",
        severity="medium",
        engine="default_refused_by_validation",
        maturity="experimental",
    ),
    Rule(
        id="function_value_refused",
        category="unknown_attribute",
        severity="high",
        engine="function_value_refused",
        maturity="experimental",
    ),
    Rule(
        id="module_provider_refused",
        category="unknown_attribute",
        severity="high",
        engine="module_provider_refused",
        maturity="experimental",
    ),
    Rule(
        id="refused_at_apply",
        category="tutorial_pattern",
        severity="high",
        engine="refused_at_apply",
        maturity="experimental",
    ),
    Rule(
        id="linked_resources_refused",
        category="tutorial_pattern",
        severity="high",
        engine="linked_resources_refused",
        maturity="experimental",
    ),
    Rule(
        id="wrong_identifier",
        category="unknown_attribute",
        severity="high",
        engine="wrong_identifier",
        maturity="experimental",
    ),
    Rule(
        id="missing_file",
        category="unknown_attribute",
        severity="high",
        engine="missing_file",
        maturity="experimental",
    ),
    Rule(
        id="backend_refused",
        category="unknown_attribute",
        severity="high",
        engine="backend_refused",
        maturity="experimental",
    ),
    Rule(
        id="block_written_twice",
        category="unknown_attribute",
        severity="high",
        engine="block_written_twice",
        maturity="experimental",
    ),
    Rule(
        id="value_not_accepted",
        category="unknown_attribute",
        severity="high",
        engine="value_not_accepted",
        maturity="experimental",
    ),
    Rule(
        id="duplicate_declaration",
        category="tutorial_pattern",
        severity="high",
        engine="duplicate_declaration",
        maturity="stable",
    ),
    # var.x, local.x, a resource or one of its attributes that does not exist.
    Rule(
        id="undeclared_reference",
        category="unknown_attribute",
        severity="high",
        engine="undeclared_reference",
        maturity="stable",
    ),
    # Inputs and outputs that a module of the repository does not have.
    Rule(
        id="module_call_mismatch",
        category="unknown_attribute",
        severity="high",
        engine="module_call_mismatch",
        maturity="stable",
    ),
    # Expressions Terraform refuses.
    Rule(
        id="unknown_function_call",
        category="unknown_attribute",
        severity="high",
        engine="unknown_function_call",
        maturity="stable",
    ),
    Rule(
        id="dependency_cycle",
        category="unknown_attribute",
        severity="high",
        engine="dependency_cycle",
        maturity="validated",
    ),
    Rule(
        id="invalid_for_each_type",
        category="unknown_attribute",
        severity="high",
        engine="invalid_for_each_type",
        maturity="experimental",
    ),
    Rule(
        id="loop_value_outside_loop",
        category="unknown_attribute",
        severity="high",
        engine="loop_value_outside_loop",
        maturity="experimental",
    ),
    Rule(
        id="invalid_variable_default",
        category="unknown_attribute",
        severity="high",
        engine="invalid_variable_default",
        maturity="experimental",
    ),
    Rule(
        id="sensitive_output_not_marked",
        category="unknown_attribute",
        severity="high",
        engine="sensitive_output_not_marked",
        maturity="experimental",
    ),
    # References Terraform refuses, or that quietly name nothing.
    Rule(
        id="instance_key_mismatch",
        category="unknown_attribute",
        severity="high",
        engine="instance_key_mismatch",
        maturity="experimental",
    ),
    Rule(
        id="lifecycle_not_literal",
        category="unknown_attribute",
        severity="high",
        engine="lifecycle_not_literal",
        maturity="experimental",
    ),
    Rule(
        id="incomplete_block",
        category="unknown_attribute",
        severity="high",
        engine="incomplete_block",
        maturity="experimental",
    ),
    Rule(
        id="moved_to_nothing",
        category="unknown_attribute",
        severity="high",
        engine="moved_to_nothing",
        maturity="experimental",
    ),
    Rule(
        id="reference_in_quotes",
        category="unknown_attribute",
        severity="high",
        engine="reference_in_quotes",
        maturity="experimental",
    ),
    Rule(
        id="unknown_object_key",
        category="unknown_attribute",
        severity="high",
        engine="unknown_object_key",
        maturity="experimental",
    ),
    Rule(
        id="mistyped_value",
        category="tutorial_pattern",
        severity="medium",
        engine="mistyped_value",
        maturity="experimental",
    ),
    Rule(
        id="policy_resource_not_arn",
        category="unknown_attribute",
        severity="high",
        engine="policy_resource_not_arn",
        maturity="experimental",
    ),
    Rule(
        id="policy_document_malformed",
        category="unknown_attribute",
        severity="high",
        engine="policy_document_malformed",
        maturity="experimental",
    ),
    Rule(
        id="text_without_quotes",
        category="unknown_attribute",
        severity="high",
        engine="text_without_quotes",
        maturity="experimental",
    ),
    Rule(
        id="whole_resource_as_value",
        category="unknown_attribute",
        severity="high",
        engine="whole_resource_as_value",
        maturity="experimental",
    ),
    Rule(
        id="undeclared_provider",
        category="unknown_attribute",
        severity="high",
        engine="undeclared_provider",
        maturity="experimental",
    ),
    Rule(
        id="same_setting_twice",
        category="tutorial_pattern",
        severity="high",
        engine="same_setting_twice",
        maturity="experimental",
    ),
    Rule(
        id="empty_value_in_policy",
        category="tutorial_pattern",
        severity="medium",
        engine="empty_value_in_policy",
        maturity="experimental",
    ),
    # Values AWS refuses, some of them only once the apply has started.
    Rule(
        id="dynamodb_key_attribute_mismatch",
        category="tutorial_pattern",
        severity="high",
        engine="dynamodb_key_attribute_mismatch",
        maturity="experimental",
    ),
    Rule(
        id="subnet_range_conflict",
        category="tutorial_pattern",
        severity="high",
        engine="subnet_range_conflict",
        maturity="experimental",
    ),
    Rule(
        id="aws_limit_exceeded",
        category="tutorial_pattern",
        severity="high",
        engine="aws_limit_exceeded",
        maturity="experimental",
    ),
    # Access that works, applies without an error and answers strangers.
    Rule(
        id="iam_oidc_any_repository",
        category="permissive_iam",
        severity="high",
        engine="iam_oidc_any_repository",
        maturity="experimental",
    ),
    Rule(
        id="lambda_permission_for_anyone",
        category="public_exposure",
        severity="high",
        engine="lambda_permission_for_anyone",
        maturity="experimental",
    ),
    Rule(
        id="ecs_privileged_container",
        category="permissive_iam",
        severity="high",
        engine="ecs_privileged_container",
        maturity="experimental",
    ),
    Rule(
        id="azure_database_open_to_internet",
        category="public_exposure",
        severity="high",
        engine="azure_database_open_to_internet",
        maturity="experimental",
    ),
    Rule(
        id="azure_owner_role_granted",
        category="permissive_iam",
        severity="high",
        engine="azure_owner_role_granted",
        maturity="experimental",
    ),
    Rule(
        id="ssm_parameter_exposes_secret",
        category="tutorial_pattern",
        severity="high",
        engine="ssm_parameter_exposes_secret",
        maturity="experimental",
    ),
    Rule(
        id="image_or_snapshot_shared_with_everyone",
        category="public_exposure",
        severity="high",
        maturity="experimental",
        message='{attr} includes "all" on {resource} — every AWS account can copy it and read what is on its disk, credentials included; list the accounts that need it',
        match=Match(
            scope="attribute",
            resource_types=[
                "aws_ami_launch_permission",
                "aws_db_snapshot",
                "aws_db_snapshot_copy",
                "aws_db_cluster_snapshot",
                "aws_rds_cluster_snapshot_copy",
            ],
            attr_names=["group", "shared_accounts"],
            literal=True,
            value_matches="(^|,)all(,|$)",
        ),
    ),
    # A registry or Git module's files are not in the repository: only what is passed to it can
    # be judged. A local module's resources are judged themselves, with their callers' values.
    Rule(
        id="remote_module_made_public",
        category="public_exposure",
        severity="high",
        engine="remote_module_made_public",
        maturity="experimental",
    ),
    Rule(
        id="remote_module_data_loss",
        category="missing_lifecycle",
        severity="medium",
        engine="remote_module_data_loss",
        maturity="experimental",
    ),
    Rule(
        id="transit_encryption_not_enforced",
        category="encryption_disabled",
        severity="medium",
        engine="transit_encryption_not_enforced",
        maturity="experimental",
    ),
    Rule(
        id="azure_app_accepts_http",
        category="encryption_disabled",
        severity="medium",
        engine="azure_app_accepts_http",
        maturity="experimental",
    ),
    Rule(
        id="stored_data_not_encrypted",
        category="encryption_disabled",
        severity="medium",
        engine="stored_data_not_encrypted",
        maturity="experimental",
    ),
    Rule(
        id="credential_in_encoded_user_data",
        category="tutorial_pattern",
        severity="high",
        engine="credential_in_encoded_user_data",
        maturity="experimental",
    ),
    Rule(
        id="public_network_access_allowed",
        category="public_exposure",
        severity="medium",
        engine="public_network_access_allowed",
        maturity="experimental",
    ),
    Rule(
        id="weak_access_control",
        category="hardening_missing",
        severity="medium",
        engine="weak_access_control",
        maturity="experimental",
    ),
    Rule(
        id="recovery_not_enabled",
        category="missing_lifecycle",
        severity="medium",
        engine="recovery_not_enabled",
        maturity="experimental",
    ),
    Rule(
        id="audit_trail_incomplete",
        category="audit_disabled",
        severity="low",
        engine="audit_trail_incomplete",
        maturity="experimental",
    ),
    Rule(
        id="s3_public_access_block_incomplete",
        category="public_exposure",
        severity="medium",
        engine="s3_public_access_block_incomplete",
        maturity="experimental",
    ),
    Rule(
        id="machine_has_public_address",
        category="public_exposure",
        severity="low",
        engine="machine_has_public_address",
        maturity="experimental",
    ),
    Rule(
        id="cluster_api_open_to_internet",
        category="public_exposure",
        severity="medium",
        engine="cluster_api_open_to_internet",
        maturity="experimental",
    ),
    Rule(
        id="search_domain_open_to_everyone",
        category="public_exposure",
        severity="high",
        engine="search_domain_open_to_everyone",
        maturity="experimental",
    ),
    Rule(
        id="credential_in_loaded_file",
        category="tutorial_pattern",
        severity="high",
        engine="credential_in_loaded_file",
        maturity="experimental",
    ),
    Rule(
        id="ami_without_owner",
        category="tutorial_pattern",
        severity="high",
        engine="ami_without_owner",
        maturity="experimental",
    ),
    Rule(
        id="invalid_network_value",
        category="tutorial_pattern",
        severity="high",
        engine="invalid_network_value",
        maturity="experimental",
    ),
    Rule(
        id="lambda_runtime_retired",
        category="tutorial_pattern",
        severity="high",
        engine="lambda_runtime_retired",
        maturity="experimental",
    ),
    Rule(
        id="name_refused_by_cloud",
        category="tutorial_pattern",
        severity="high",
        engine="name_refused_by_cloud",
        maturity="validated",
    ),
    Rule(
        id="value_refused_by_cloud",
        category="tutorial_pattern",
        severity="high",
        engine="value_refused_by_cloud",
        maturity="validated",
    ),
    Rule(
        id="retired_engine_version",
        category="tutorial_pattern",
        severity="high",
        engine="retired_engine_version",
        maturity="experimental",
    ),
    Rule(
        id="ami_architecture_mismatch",
        category="tutorial_pattern",
        severity="high",
        engine="ami_architecture_mismatch",
        maturity="experimental",
    ),
    Rule(
        id="fargate_task_refused",
        category="tutorial_pattern",
        severity="high",
        engine="fargate_task_refused",
        maturity="validated",
    ),
    Rule(
        id="lambda_vpc_permission_missing",
        category="tutorial_pattern",
        severity="high",
        engine="lambda_vpc_permission_missing",
        maturity="experimental",
    ),
    Rule(
        id="k8s_workload_refused",
        category="tutorial_pattern",
        severity="high",
        engine="k8s_workload_refused",
        maturity="experimental",
    ),
    Rule(
        id="s3_object_action_on_bucket_arn",
        category="tutorial_pattern",
        severity="medium",
        engine="s3_object_action_on_bucket_arn",
        maturity="experimental",
    ),
    Rule(
        id="kms_key_policy_lockout",
        category="permissive_iam",
        severity="high",
        engine="kms_key_policy_lockout",
        maturity="experimental",
    ),
    Rule(
        id="google_project_policy_overwritten",
        category="permissive_iam",
        severity="medium",
        engine="google_project_policy_overwritten",
        maturity="experimental",
    ),
    Rule(
        id="settings_refused_together",
        category="tutorial_pattern",
        severity="high",
        engine="settings_refused_together",
        maturity="validated",
    ),
    Rule(
        id="s3_acl_without_ownership_controls",
        category="tutorial_pattern",
        severity="medium",
        engine="s3_acl_without_ownership_controls",
        maturity="experimental",
    ),
    Rule(
        id="nat_gateway_in_its_own_subnet",
        category="tutorial_pattern",
        severity="high",
        engine="nat_gateway_in_its_own_subnet",
        maturity="experimental",
    ),
    Rule(
        id="k8s_service_selects_nothing",
        category="tutorial_pattern",
        severity="high",
        engine="k8s_service_selects_nothing",
        maturity="experimental",
    ),
    Rule(
        id="iam_unknown_action",
        category="permissive_iam",
        severity="medium",
        engine="iam_unknown_action",
        maturity="validated",
    ),
    Rule(
        id="module_policy_open_to_everyone",
        category="public_exposure",
        severity="high",
        engine="module_policy_open_to_everyone",
        maturity="experimental",
    ),
    Rule(
        id="module_network_acl_open",
        category="public_exposure",
        severity="medium",
        engine="module_network_acl_open",
        maturity="experimental",
    ),
    Rule(
        id="k8s_default_account_is_admin",
        category="permissive_iam",
        severity="high",
        engine="k8s_default_account_is_admin",
        maturity="experimental",
    ),
    Rule(
        id="policy_principal_refused",
        category="tutorial_pattern",
        severity="high",
        engine="policy_principal_refused",
        maturity="experimental",
    ),
    Rule(
        id="k8s_label_refused",
        category="tutorial_pattern",
        severity="high",
        engine="k8s_label_refused",
        maturity="experimental",
    ),
    Rule(
        id="iam_identity_can_escalate",
        category="permissive_iam",
        severity="high",
        engine="iam_identity_can_escalate",
        maturity="experimental",
    ),
    Rule(
        id="iam_privilege_escalation_path",
        category="permissive_iam",
        severity="high",
        engine="iam_privilege_escalation_path",
        maturity="experimental",
    ),
    Rule(
        id="iam_reads_all_data",
        category="permissive_iam",
        severity="medium",
        engine="iam_reads_all_data",
        maturity="experimental",
    ),
    Rule(
        id="public_policy_condition_admits_everyone",
        category="public_exposure",
        severity="high",
        engine="public_policy_condition_admits_everyone",
        maturity="experimental",
    ),
    Rule(
        id="google_service_account_impersonation",
        category="permissive_iam",
        severity="high",
        maturity="experimental",
        message="role = {value_q} on {resource} covers every service account in the scope — its holder can act as any of them, the most powerful included; grant it on the one service account that needs it",
        match=Match(
            scope="any_attribute",
            resource_types=[
                "google_project_iam_member",
                "google_project_iam_binding",
                "google_folder_iam_member",
                "google_folder_iam_binding",
                "google_organization_iam_member",
                "google_organization_iam_binding",
            ],
            attr_names=["role"],
            literal=True,
            value_matches=(
                "^roles/iam\\.(serviceAccountTokenCreator|serviceAccountUser|serviceAccountAdmin"
                "|serviceAccountKeyAdmin|workloadIdentityUser)$"
            ),
        ),
    ),
    Rule(
        id="k8s_dangerous_capability",
        category="permissive_iam",
        severity="high",
        maturity="experimental",
        message="capabilities add = {value_q} on {resource} — with this capability a process in the container can usually take over the node; add only the one the program needs",
        match=Match(
            scope="block_attribute",
            resource_types=K8S_POD_RESOURCE_TYPES,
            block_types=["capabilities"],
            attr_names=["add"],
            literal=True,
            value_matches=(
                "(^|,)(CAP_)?(ALL|SYS_ADMIN|SYS_PTRACE|SYS_MODULE|SYS_RAWIO|NET_ADMIN|BPF"
                "|DAC_READ_SEARCH)(,|$)"
            ),
        ),
    ),
    Rule(
        id="k8s_unsafe_sysctl",
        category="permissive_iam",
        severity="medium",
        maturity="experimental",
        message="sysctl {value_q} on {resource} is not one Kubernetes isolates between pods — changing it can affect or crash the other pods of the node",
        match=Match(
            scope="block_attribute",
            resource_types=K8S_POD_RESOURCE_TYPES,
            block_types=["sysctl"],
            attr_names=["name"],
            literal=True,
            # The list Kubernetes calls safe.
            value_matches=(
                "^(?!(kernel\\.shm_rmid_forced|net\\.ipv4\\.(ip_local_port_range|tcp_syncookies"
                "|ping_group_range|ip_unprivileged_port_start|ip_local_reserved_ports"
                "|tcp_keepalive_time|tcp_fin_timeout|tcp_keepalive_intvl|tcp_keepalive_probes"
                "|tcp_rmem|tcp_wmem))$).+"
            ),
        ),
    ),
    Rule(
        id="k8s_pod_security_policy_allows_takeover",
        category="permissive_iam",
        severity="high",
        maturity="experimental",
        message="{attr} = {value_q} in the pod security policy {resource} — every pod admitted by it may then leave its container or reach the node",
        match=Match(
            scope="block_attribute",
            resource_types=[
                "kubernetes_pod_security_policy",
                "kubernetes_pod_security_policy_v1beta1",
            ],
            block_types=["spec"],
            attr_names=[
                "privileged",
                "allow_privilege_escalation",
                "host_network",
                "host_pid",
                "host_ipc",
                "allowed_proc_mount_types",
                "allowed_unsafe_sysctls",
            ],
            literal=True,
            value_matches="^true$|Unmasked|[a-z]+\\.|\\*",
        ),
    ),
    *(
        Rule(
            id=name,
            category="recommended_setting",
            severity="low",
            engine=name,
            maturity="experimental",
        )
        for name in _RECOMMENDED_SETTINGS
    ),
]


DOCS: list[CategoryDoc] = [
    CategoryDoc(
        category="unknown_attribute",
        title="Unknown/hallucinated attribute",
        full_description="An argument that the provider does not declare for this resource type. Terraform rejects it at plan time; the value of catching it here is that nobody waits for a plan to find out.",
        markdown=(
            "## What this means\n"
            "\n"
            "The argument isn't part of the resource type's schema in the provider version\n"
            "this scanner checked against. Terraform will reject it with\n"
            '`An argument named "…" is not expected here` — this finding is that\n'
            "error, delivered before CI spends a plan on it.\n"
            "\n"
            "Nested arguments are checked at every depth the schema describes: inside\n"
            "blocks, such as a container in a Kubernetes pod template\n"
            "(`spec.template.spec.container`), and inside object values, which is how\n"
            "Cloudflare v5 and Helm 3 write nested settings (`rules = [{ ... }]`). An\n"
            "unknown key in an object is the worse case: Terraform may drop it without an\n"
            "error, so `terraform validate` passes and the setting silently does nothing.\n"
            "Map values (`labels`, `data`, `tags`), dynamic blocks and objects with a\n"
            "computed key are not judged.\n"
            "\n"
            "The same check covers `data` sources, `provider` blocks\n"
            "(`unknown_data_or_provider_argument`) and the inputs and outputs of the most\n"
            "used public registry modules (`registry_module_mismatch`). A call without a\n"
            "`version`, or open to releases newer than this scanner knows, is reported only\n"
            "for a missing required input or a likely misspelling.\n"
            "\n"
            "Other findings here are errors `terraform validate` stops on: a function that\n"
            "does not exist, a missing required argument, an unknown block, a name that is\n"
            "not declared, an input a local module does not have, a dependency cycle.\n"
            "\n"
            "## Why it matters\n"
            "\n"
            "This is the most reliable signature of generated Terraform. A model asked for\n"
            "an argument that ought to exist will produce one that sounds exactly right,\n"
            "and it fails only once the plan runs — often after a reviewer has already\n"
            "approved the diff.\n"
            "\n"
            "## How to fix it\n"
            "\n"
            "Open the linked provider documentation for the resource type and compare the\n"
            "argument list. Usually it is one of:\n"
            "\n"
            "- a near-miss on a real argument name,\n"
            "- an argument that belongs in a nested block rather than at the top level,\n"
            "- an argument removed in a provider major version, such as Cloudflare v4\n"
            "  arguments (`account_id` and `zone` on `cloudflare_zone`, `value` on a DNS\n"
            "  record) in a configuration that installs Cloudflare v5. Pin the provider\n"
            "  version and the scanner drops these findings with a warning instead of\n"
            "  judging v4 code against the v5 schema.\n"
            "\n"
            "## If you disagree\n"
            "\n"
            "The argument surface is generated from the provider's own schema, so a false\n"
            "positive here means the scanner's rule pack is older than your provider.\n"
            "Suppress a single line with `# tf-firewall-ignore: unknown_attribute`,\n"
            "or the whole category with `ignore_rules` in the config."
        ),
    ),
    CategoryDoc(
        category="unpinned_version",
        title="Unpinned module or provider version",
        full_description="A module source or provider requirement with no version pin. The plan that was reviewed and the plan that runs later can differ with no commit in this repository to explain why.",
        markdown=(
            "## What this means\n"
            "\n"
            "A dependency floats instead of naming a version: a registry module with no\n"
            "`version`, a git source with no `?ref=`, or a `?ref=main`\n"
            "that points at a branch someone can push to. Or a provider in\n"
            "`required_providers` with no `version` constraint.\n"
            "\n"
            "## Why it matters\n"
            "\n"
            "Two distinct problems, and the second is the serious one:\n"
            "\n"
            "**Reproducibility.** The plan a reviewer approved and the plan that runs an\n"
            "hour later can differ, because a third party published a release or moved a\n"
            "branch. Nothing in this repository records that, so when the apply goes\n"
            "wrong there is no commit to look at.\n"
            "\n"
            "**Supply chain.** Whoever can push to that branch decides what Terraform\n"
            "runs against your cloud account, with your credentials. A pinned tag can\n"
            "still be moved; a commit SHA cannot.\n"
            "\n"
            "This rule sits next to the AI-hallucination checks for a reason: generated\n"
            'Terraform almost never writes a version constraint. A model asked for "a VPC\n'
            'module" emits a source and moves on.\n'
            "\n"
            "## How to fix it\n"
            "\n"
            "```hcl\n"
            'module "vpc" {\n'
            '  source  = "terraform-aws-modules/vpc/aws"\n'
            '  version = "~> 5.0"                          # registry: add version\n'
            "}\n"
            "\n"
            'module "internal" {\n'
            '  source = "git::https://github.com/org/mod.git?ref=v1.4.2"   # tag…\n'
            "}\n"
            "\n"
            'module "critical" {\n'
            '  source = "git::https://github.com/org/mod.git?ref=9f8a1c2"  # …or a SHA\n'
            "}\n"
            "\n"
            "terraform {\n"
            "  required_providers {\n"
            "    aws = {\n"
            '      source  = "hashicorp/aws"\n'
            '      version = "~> 6.0"\n'
            "    }\n"
            "  }\n"
            "}\n"
            "```\n"
            "\n"
            "A `.terraform.lock.hcl` committed alongside pins provider versions\n"
            "exactly, and is worth having regardless of the constraint above.\n"
            "\n"
            "## If you disagree\n"
            "\n"
            "A local module (`./modules/vpc`) is versioned by this repository's\n"
            "own history and is never flagged. If you deliberately track a branch — an\n"
            "internal module you also own, released continuously — suppress with\n"
            "`# tf-firewall-ignore: unpinned_version`, or the category with\n"
            "`ignore_rules`."
        ),
    ),
    CategoryDoc(
        category="tutorial_pattern",
        title="Tutorial-copy pattern",
        full_description="A value that looks copied from documentation rather than chosen: a credential written as a string literal, a CIDR open to the whole internet, or a placeholder name.",
        markdown=(
            "## What this means\n"
            "\n"
            "The value matches a pattern that is normal in a tutorial and wrong in a real\n"
            "repository — a hardcoded credential, `0.0.0.0/0`, or a placeholder\n"
            "name like `example` or `test`.\n"
            "\n"
            "## Why it matters\n"
            "\n"
            "A credential committed to a repository is disclosed to everyone with read\n"
            "access and stays in git history after it is removed. An ingress rule open to\n"
            "`0.0.0.0/0` is reachable from the entire internet, which is only ever\n"
            "deliberate for a small number of ports.\n"
            "\n"
            "## How to fix it\n"
            "\n"
            "**Credentials:** move the value out of the repository — a variable supplied by\n"
            "your secret manager, or the provider's own managed-secret support (for RDS,\n"
            "`manage_master_user_password = true` removes the need for a password\n"
            "in configuration at all). **Then rotate the old value**: removing it from the\n"
            "file does not remove it from history.\n"
            "\n"
            "**Open CIDRs:** narrow to the ranges that actually need access. If a public\n"
            "listener is the intent, that is what a suppression comment is for. The IPv6\n"
            "form, `::/0`, is reported the same way.\n"
            "\n"
            "The severity follows the ports the rule opens, when they are written as\n"
            "literals: **critical** for every port or for an administration or database\n"
            "port (22, 3389, 3306, 5432, 6379, 27017…), **medium** when only port 80 or 443\n"
            "is open, **low** for ICMP alone. The finding says why its severity moved.\n"
            "\n"
            "**Google Cloud firewall rules** (`source_ranges`): the same. For SSH and RDP,\n"
            "allow only `35.235.240.0/20` and connect through Identity-Aware Proxy. A\n"
            "rule with a `deny` block, an `EGRESS` rule and a disabled rule are not\n"
            "reported.\n"
            "\n"
            "**Helm releases**: a chart value named like a credential (`auth.password`,\n"
            "`adminPassword`, `secretKey`) set to a literal in a `set` entry is reported.\n"
            "Pass it through `set_sensitive` with a value from a variable or a secret\n"
            "store, which also keeps it out of the plan output.\n"
            "\n"
            "**Downloaded scripts** (`downloaded_script_executed`): `curl ... | bash` in a\n"
            "provisioner or a startup script runs whatever the site serves that day.\n"
            "Download the file, check its checksum, then run it.\n"
            "\n"
            "## What this deliberately does not report\n"
            "\n"
            "A value written to be replaced: one in angle brackets (`<YOUR_API_KEY>`),\n"
            "one made only of `*`, or one containing `dummy`, `example`, `placeholder`,\n"
            "`replace`, `changeme`, `changeit`, `not-a-real`, `your`, `insert`,\n"
            "`redacted`, `todo`, `fake`, `sample` or `xxxx` — `REPLACE ME`, the AWS\n"
            "documentation keys. It is a stand-in for a secret, not a secret. A weak\n"
            "password written in full, such as `password123`, is still reported.\n"
            "\n"
            "A high-entropy value in an attribute whose name does not announce a secret.\n"
            "Randomness alone is measured only under names containing `passw`, `secret`,\n"
            "`token`, `key` or `credential`; elsewhere it reports module sources, image\n"
            "digests and regular expressions. Known formats — an AWS key, a PEM block, a\n"
            "JWT, a GitHub token — are still recognized in any attribute.\n"
            "\n"
            "## If you disagree\n"
            "\n"
            "Suppress one line with `# tf-firewall-ignore: tutorial_pattern`. A\n"
            "deliberately public load balancer is a legitimate reason; a credential is\n"
            "essentially never one."
        ),
    ),
    CategoryDoc(
        category="force_new_change",
        title="ForceNew change on stateful resource",
        full_description="A changed argument that the provider marks ForceNew, meaning apply will destroy and recreate the resource rather than update it in place.",
        markdown=(
            "## What this means\n"
            "\n"
            "The provider marks this argument `ForceNew`: it cannot be changed on\n"
            "an existing resource. Applying this diff destroys the resource and creates a\n"
            "replacement.\n"
            "\n"
            "Two other changes have the same effect without touching an argument of the\n"
            "resource:\n"
            "\n"
            "- `stateful_resource_destroyed`: the resource, the `module` block that holds it,\n"
            "  or some of its `count` or `for_each` instances are gone. A rename without a\n"
            "  `moved` block is one of these. Add `moved`, or a `removed` block when the\n"
            "  resource should live on outside Terraform.\n"
            "- `provider_location_changed`: the region, project or subscription of the\n"
            "  provider changed, or the resource uses another provider alias. Terraform then\n"
            "  looks for the resource where it does not exist.\n"
            "\n"
            "## Why it matters\n"
            "\n"
            "On a stateful resource this is data loss and downtime, and it does not look\n"
            "like either in the diff — a one-line change to a name or an availability zone\n"
            "reads as trivial. This is the finding that most often catches something a\n"
            "human review missed.\n"
            "\n"
            "## How to fix it\n"
            "\n"
            "Decide deliberately, then make the decision visible:\n"
            "\n"
            "- If replacement is intended, say so in the PR description, and check whether\n"
            "  a snapshot or backup exists first.\n"
            "- If it is not, revert the argument and reach the goal another way — many\n"
            "  resources have an in-place equivalent (renaming an RDS instance's\n"
            "  `identifier` is in-place; changing its `availability_zone`\n"
            "  is not).\n"
            "- Run `terraform plan` and read the `# forces replacement`\n"
            "  annotations. Supplying the plan JSON to this action upgrades this heuristic\n"
            "  finding into a confirmed one.\n"
            "\n"
            "## If you disagree\n"
            "\n"
            "Nothing is wrong with a deliberate replacement — the finding exists so that it\n"
            "is deliberate. Suppress with `# tf-firewall-ignore: force_new_change`\n"
            "once you have decided."
        ),
    ),
    CategoryDoc(
        category="missing_lifecycle",
        title="Missing prevent_destroy",
        full_description="A stateful resource with no lifecycle { prevent_destroy = true } guard, leaving it exposed to accidental deletion by an apply.",
        markdown=(
            "## What this means\n"
            "\n"
            "This resource type holds data that cannot be recreated from configuration —\n"
            "a database, a volume, a bucket — and carries no\n"
            "`lifecycle { prevent_destroy = true }` block.\n"
            "\n"
            "## Why it matters\n"
            "\n"
            "`prevent_destroy` makes Terraform refuse to plan a destroy of the\n"
            "resource at all. Without it, the only thing standing between a mistaken\n"
            "`terraform destroy`, a removed block, or a ForceNew change and the\n"
            "loss of production data is somebody reading the plan output carefully.\n"
            "\n"
            "## How to fix it\n"
            "\n"
            "```hcl\n"
            'resource "aws_db_instance" "prod" {\n'
            "  # …\n"
            "\n"
            "  lifecycle {\n"
            "    prevent_destroy = true\n"
            "  }\n"
            "}\n"
            "```\n"
            "\n"
            "This scanner posts that as an applicable suggestion on the PR where it can.\n"
            "\n"
            "Note that `prevent_destroy` blocks the plan rather than warning about\n"
            "it: intentionally destroying the resource later means removing the guard in\n"
            "its own commit, which is the point — it makes the deletion an explicit,\n"
            "reviewable act.\n"
            "\n"
            "On Google Cloud, `deletion_protection = false` on a Cloud SQL instance, a\n"
            "BigQuery table, a Spanner database, a Bigtable instance or an AlloyDB\n"
            "cluster turns off a protection the provider enables by default: remove the\n"
            "line. `force_destroy = true` on a bucket and\n"
            "`delete_contents_on_destroy = true` on a BigQuery dataset let a destroy\n"
            "empty them: set them to `false`.\n"
            "\n"
            "Recovery settings belong here too. `backup_retention_period = 0` on an RDS\n"
            "instance or cluster turns automated backups off; set it to at least 7.\n"
            "`point_in_time_recovery { enabled = false }` on a DynamoDB table and a\n"
            "versioning status of `Suspended` on a bucket make the next bad write\n"
            "permanent; enable them.\n"
            "\n"
            "A resource that already sets `deletion_protection = true` (or\n"
            "`termination_protection`, `disable_api_termination`) is reported at **low**:\n"
            "the provider refuses the delete, and `prevent_destroy` only adds a plan-time\n"
            "refusal. In a directory named `prod`, `production` or `prd`, the findings of\n"
            "this category rise one level.\n"
            "\n"
            "`protection_removed` reports a change that takes away `prevent_destroy` or a\n"
            "deletion protection the resource had before. The apply itself destroys nothing;\n"
            "the next one can.\n"
            "\n"
            "## If you disagree\n"
            "\n"
            "Ephemeral environments are the real exception. Scope the exemption to them\n"
            "with an `ignore_paths` entry rather than turning the rule off\n"
            "everywhere."
        ),
    ),
    CategoryDoc(
        category="confirmed_replace",
        title="Confirmed destroy/replace (from terraform plan)",
        full_description="terraform plan confirms this apply destroys or replaces a stateful resource. Not a heuristic — Terraform's own diff says so.",
        markdown=(
            "## What this means\n"
            "\n"
            "This comes from the plan JSON you supplied, not from reading the `.tf`\n"
            "files: Terraform's own diff engine reports this resource as `delete`\n"
            "or `replace`.\n"
            "\n"
            "## Why it matters\n"
            "\n"
            "There is no ambiguity left to argue about. If the resource holds data, this\n"
            "apply loses it.\n"
            "\n"
            "## How to fix it\n"
            "\n"
            "Confirm a backup or snapshot exists, then decide whether the replacement is\n"
            "what you meant. If it isn't, `terraform plan` output names the\n"
            "attribute forcing it — the fix is to change that attribute back.\n"
            "\n"
            "A `lifecycle { prevent_destroy = true }` guard would have turned this\n"
            "into a plan-time refusal instead of an approved PR.\n"
            "\n"
            "## If you disagree\n"
            "\n"
            "A deliberate replacement of a resource that holds nothing you need is\n"
            "legitimate. Suppress with `# tf-firewall-ignore: confirmed_replace`\n"
            "after checking, not before."
        ),
    ),
    CategoryDoc(
        category="unexpected_drift",
        title="Unexpected drift (from terraform plan)",
        full_description="terraform plan changes a sensitive attribute that this PR's own .tf diff never touched — the change comes from somewhere else.",
        markdown=(
            "## What this means\n"
            "\n"
            "The plan modifies an attribute that nothing in this PR's Terraform diff\n"
            "touches. The change originates elsewhere: a module version bump, a provider\n"
            "upgrade, a variable's value, or infrastructure that was modified outside\n"
            "Terraform.\n"
            "\n"
            "## Why it matters\n"
            "\n"
            "It is the change nobody is reviewing. The diff on screen doesn't contain it,\n"
            "so the reviewer's attention is on a different set of lines entirely.\n"
            "\n"
            "## How to fix it\n"
            "\n"
            "Work out where it comes from before applying:\n"
            "\n"
            "- `terraform plan` shows the before and after values.\n"
            "- If the resource was changed by hand in the console, the plan is about to\n"
            "  revert that change.\n"
            "- If a module or provider upgrade caused it, read that release's changelog.\n"
            "\n"
            "## If you disagree\n"
            "\n"
            "Expected drift after a provider upgrade is common — suppress it for that PR\n"
            "with `# tf-firewall-ignore: unexpected_drift` rather than adding\n"
            "`unexpected_drift` to `ignore_rules` permanently, which\n"
            "turns off the only rule that watches changes nobody is reviewing."
        ),
    ),
    CategoryDoc(
        category="large_blast_radius",
        title="Large blast radius (from terraform plan)",
        full_description="The plan destroys or replaces an unusually large number of resources at once.",
        markdown=(
            "## What this means\n"
            "\n"
            "The count of destroy and replace actions in this plan is above the configured\n"
            "threshold (`plan_blast_radius_threshold`, default 10).\n"
            "\n"
            "## Why it matters\n"
            "\n"
            "Large replacements are usually a symptom rather than an intent — a renamed\n"
            "module, a changed `for_each` key, a moved resource — and they are\n"
            "exactly the plans people approve without reading to the end.\n"
            "\n"
            "## How to fix it\n"
            "\n"
            "Check whether the resources are being **moved** rather than replaced. If they\n"
            "are, `moved` blocks (or `terraform state mv`) preserve them\n"
            "and reduce the plan to nothing. If the replacement is real, consider splitting\n"
            "the change into several applies.\n"
            "\n"
            "## If you disagree\n"
            "\n"
            "Tearing down a whole environment is a legitimate large plan. Raise\n"
            "`plan_blast_radius_threshold` for a repo where that is routine."
        ),
    ),
    CategoryDoc(
        category="public_exposure",
        title="Reachable from the internet",
        full_description="A setting that places a resource, or the data in it, on the public internet — an explicit value, not an omitted default.",
        markdown=(
            "## What this means\n"
            "\n"
            "Something in this resource was set to a value that makes it reachable from\n"
            "outside your network: a database given a public address, a bucket ACL that\n"
            "grants to everyone, a public-access block switched off, or an instance left\n"
            "answering the older metadata service.\n"
            "\n"
            "Each of these is an attribute somebody typed. This category never reports a\n"
            "missing setting — an absent `publicly_accessible` is the safe default on\n"
            "every type here, and flagging defaults is how a scanner gets muted.\n"
            "\n"
            "## Why it matters\n"
            "\n"
            "Public exposure is the shortest path there is between a configuration\n"
            "mistake and a breach, and it needs no other bug to be exploitable. A\n"
            "publicly-addressable database is protected by nothing but its security\n"
            "group; a `public-read` bucket is protected by nothing at all. The IMDSv1\n"
            "case is one step longer and just as well-trodden: any server-side request\n"
            "forgery in software on the instance can read the instance role's temporary\n"
            "credentials from 169.254.169.254, which is the shape of the 2019 Capital One\n"
            "breach.\n"
            "\n"
            "## How to fix it\n"
            "\n"
            "- `publicly_accessible = true` → set it to `false` and reach the database\n"
            "  from inside the VPC: a bastion, a VPN, or an SSM Session Manager\n"
            "  port-forward.\n"
            '- `acl = "public-read"` → serve the objects through CloudFront with an\n'
            "  origin access identity, and leave the bucket private. Note that\n"
            "  `authenticated-read` means every AWS user anywhere, not every user of\n"
            "  your account.\n"
            "- `block_public_*  = false` → set them back to `true`. This resource exists\n"
            "  to make the bucket un-publishable regardless of any future ACL or policy;\n"
            "  with a switch off, that guarantee is gone.\n"
            '- `http_tokens = "optional"` → `"required"`. IMDSv2 needs a PUT to obtain a\n'
            "  token first, which an SSRF cannot perform.\n"
            '- `member = "allUsers"` or `"allAuthenticatedUsers"` on a Google Cloud IAM\n'
            "  resource, or the same principals in a Cloud Storage ACL → grant a group or\n"
            "  a service account instead. `allAuthenticatedUsers` means anyone with a\n"
            "  Google account, not your organisation. Invoker grants on Cloud Run services\n"
            "  and Cloud Functions are not reported: that is how a public endpoint is\n"
            "  built.\n"
            "- `0.0.0.0/0` in a Cloud SQL `authorized_networks` or a GKE\n"
            "  `master_authorized_networks_config` → list the networks that need access,\n"
            "  or use private IP and a private control-plane endpoint.\n"
            '- `public_access_cidrs = ["0.0.0.0/0"]` on an EKS cluster with a public\n'
            "  endpoint → list the administration networks, or set\n"
            "  `endpoint_public_access = false`.\n"
            '- `authorization_type = "NONE"` on a Lambda function URL → `AWS_IAM`, unless\n'
            "  the function authenticates each request itself (a webhook checking a\n"
            "  signature).\n"
            "- `allow_nested_items_to_be_public = true` on an Azure storage account → `false`;\n"
            "  share through SAS tokens or private endpoints.\n"
            "- `enabled = true` on `cloudflare_r2_managed_domain` → `false`; serve public\n"
            "  objects through a custom domain (`cloudflare_r2_custom_domain`) with\n"
            "  caching and access rules, or through presigned URLs.\n"
            "- `decision = bypass` in a Cloudflare Access policy → `allow`, with an include\n"
            "  rule naming who gets in, or a service token for machines. Bypass skips\n"
            "  authentication and logging entirely.\n"
            "\n"
            "## If you disagree\n"
            "\n"
            "A deliberately public bucket or a throwaway database is a real thing to\n"
            "have. Suppress the single line with `# tf-firewall-ignore: public_exposure`,\n"
            "which keeps the decision next to the code that made it, or the whole\n"
            "category with `ignore_rules` in the config."
        ),
    ),
    CategoryDoc(
        category="encryption_disabled",
        title="Encryption switched off",
        full_description="Encryption at rest or in transit explicitly disabled, or a TLS policy that still permits TLS 1.0/1.1.",
        markdown=(
            "## What this means\n"
            "\n"
            "An attribute that turns encryption on was set to `false`, or a TLS policy\n"
            "names a protocol version that is no longer considered secure.\n"
            "\n"
            "As with everything in this group, only written values are reported. A\n"
            "resource with no `encrypted` attribute at all is not a finding here.\n"
            "\n"
            "## Why it matters\n"
            "\n"
            "Encryption at rest is the control that makes a stolen disk, a leaked\n"
            "snapshot or a mis-shared backup a non-event rather than a disclosure. On\n"
            "most resource types it is also **ForceNew**: it cannot be turned on later\n"
            "without replacing the resource and moving the data, so it is decided in the\n"
            "commit that creates it or not at all. That is the reason this is worth\n"
            "stopping a merge for and a missing tag is not.\n"
            "\n"
            "Encryption in transit is what stops anything on the network path reading the\n"
            "traffic — inside a VPC that includes any other compromised workload in it.\n"
            "\n"
            "TLS 1.0 and 1.1 are deprecated by RFC 8996, outside the PCI DSS accepted\n"
            "set, and refused by current browsers. A policy naming them is nearly always\n"
            "a value copied from an old example rather than a compatibility requirement\n"
            "somebody measured.\n"
            "\n"
            "## How to fix it\n"
            "\n"
            "Set the flag to `true`. If the resource already exists, check the plan\n"
            "before applying: for at-rest encryption on most types, Terraform will show a\n"
            "replacement, and the data has to be migrated deliberately rather than by\n"
            "letting the apply do it.\n"
            "\n"
            "For a TLS policy, move to the current recommended set — on an AWS load\n"
            "balancer that is `ELBSecurityPolicy-TLS13-1-2-2021-06` or later.\n"
            "\n"
            "The same goes for encryption written as a block (`encrypt_at_rest`,\n"
            "`node_to_node_encryption` on OpenSearch), for `viewer_protocol_policy =\n"
            '"allow-all"` on CloudFront (use `redirect-to-https`), for a Cloud SQL\n'
            "`ssl_mode` that accepts unencrypted connections (use `ENCRYPTED_ONLY`), and for\n"
            "`enable_key_rotation = false` on a symmetric KMS key (set it to `true`).\n"
            "\n"
            "On Cloudflare, set the zone's `ssl` setting to `strict` (or `full` until the\n"
            "origin has a certificate Cloudflare trusts, such as an Origin CA one), and\n"
            "`min_tls_version` to `1.2`. A Helm chart repository served over `http://`\n"
            "should move to `https://` or an `oci://` registry.\n"
            "\n"
            "## If you disagree\n"
            "\n"
            "A genuinely old client population is a real constraint, and the teams that\n"
            "have one know they have one. `# tf-firewall-ignore: encryption_disabled` on\n"
            "the line, or `ignore_rules` for the category."
        ),
    ),
    CategoryDoc(
        category="permissive_iam",
        title="Wildcard IAM policy",
        full_description="An IAM policy document granting every action, or granting to every principal with no condition narrowing it.",
        markdown=(
            "## What this means\n"
            "\n"
            'A policy attached to this resource contains `Action: "*"` — every action in\n'
            'every AWS service — or names `Principal: "*"` with no `Condition` limiting\n'
            "who that is.\n"
            "\n"
            "A policy written as `jsonencode({ … })`, a heredoc or a JSON string is\n"
            "evaluated and judged statement by statement. One that depends on a variable\n"
            "cannot be evaluated, and is read as text instead.\n"
            "\n"
            "## Why it matters\n"
            "\n"
            '`Action: "*"` with `Resource: "*"` is administrator access. It includes the\n'
            "IAM actions, which means a holder can grant itself anything it was not\n"
            "already given — so the blast radius of any compromise of that role is the\n"
            "whole account, and no later tightening of other policies constrains it.\n"
            "\n"
            '`Principal: "*"` on a resource policy means every AWS account on earth, not\n'
            "every principal in yours. It is the difference between an internal bucket\n"
            "and a public one, written in a place people rarely re-read.\n"
            "\n"
            "Both are what a language model produces when it does not know the exact\n"
            "action names, because a wildcard is the answer that always works.\n"
            "\n"
            "## How to fix it\n"
            "\n"
            "Name the actions the workload actually performs and the resources it\n"
            "performs them on:\n"
            "\n"
            "```hcl\n"
            'Action   = ["s3:GetObject", "s3:PutObject"]\n'
            'Resource = ["${aws_s3_bucket.data.arn}/*"]\n'
            "```\n"
            "\n"
            "If a public principal is genuinely wanted, narrow it with a condition —\n"
            "`aws:PrincipalOrgID` for org-wide access, `aws:SourceArn` for a specific\n"
            "service:\n"
            "\n"
            "```hcl\n"
            "Condition = {\n"
            '  StringEquals = { "aws:PrincipalOrgID" = "o-example" }\n'
            "}\n"
            "```\n"
            "\n"
            "A role that GitHub Actions assumes needs a condition on\n"
            "`token.actions.githubusercontent.com:sub` naming the owner and the repository:\n"
            "`repo:acme/infrastructure:*`. Checking the audience alone, or accepting\n"
            "`repo:*`, lets a workflow in anyone's repository assume it.\n"
            "\n"
            "On Azure, grant the role the work needs on the resource group it works in.\n"
            "`Owner` and `User Access Administrator` on a subscription let their holder\n"
            "grant every other role.\n"
            "\n"
            "On Google Cloud, replace `roles/owner` and `roles/editor` with the predefined\n"
            "roles the member needs, and keep `enable_legacy_abac` off: RBAC is what\n"
            "authorizes requests in a current GKE cluster.\n"
            "\n"
            "On Kubernetes, the same reasoning applies inside the cluster. Name the verbs\n"
            "and resources a role needs instead of `*`; never bind a role to\n"
            "`system:anonymous`, `system:unauthenticated` or `system:authenticated`; and\n"
            "keep pods unprivileged: `privileged = false`,\n"
            "`allow_privilege_escalation = false`, no `host_network`, `host_pid` or\n"
            "`host_ipc`, and a `persistent_volume_claim` or `empty_dir` volume rather than\n"
            "a `host_path` one.\n"
            "\n"
            "## What this deliberately does not report\n"
            "\n"
            '`Resource: "*"` on its own. A large family of actions takes no resource ARN\n'
            "at all — `s3:ListAllMyBuckets`, `ec2:Describe*`, most of `iam:List*` — so a\n"
            "rule that flagged it would fire on a large share of correct policies. It is\n"
            "reported only alongside a wildcard action, where the pair means\n"
            "administrator.\n"
            "\n"
            "A `Deny` statement. Denying every action or every principal is a guardrail —\n"
            "`DenyHTTP`, deny-unencrypted-transport — and grants nothing.\n"
            "\n"
            'A `Principal: "*"` in a statement that carries a `Condition`. That is the\n'
            "org-wide pattern and it is correct. A condition narrows only its own\n"
            "statement; a policy read as text, whose statements cannot be told apart, is\n"
            "silent on the principal as soon as any condition appears.\n"
            "\n"
            "## If you disagree\n"
            "\n"
            "A break-glass role or a deliberately public read policy is legitimate.\n"
            "`# tf-firewall-ignore: permissive_iam`, or `ignore_rules` for the category."
        ),
    ),
    CategoryDoc(
        category="audit_disabled",
        title="Audit logging switched off",
        full_description="A trail or diagnostic setting whose logging is explicitly disabled — the record of what happened, turned off in configuration.",
        markdown=(
            "## What this means\n"
            "\n"
            "A resource whose only job is to keep a record has `enable_logging = false`\n"
            "or `enabled = false`.\n"
            "\n"
            "Scoped tightly by resource type on purpose. `enabled = false` appears on\n"
            "hundreds of unrelated blocks, and matching the bare attribute name would\n"
            "report a paused autoscaling schedule as a compliance failure.\n"
            "\n"
            "## Why it matters\n"
            "\n"
            "An audit trail is the only thing that can answer what happened, after the\n"
            "fact, when it matters. Its value is entirely retrospective: it has to have\n"
            "been running *before* the incident, so a trail switched off today is a\n"
            "question that becomes unanswerable for every day it stays off. Unlike most\n"
            "findings, this one cannot be fixed retroactively.\n"
            "\n"
            "It is also, in most regulated frameworks, a control that is asserted rather\n"
            "than checked — SOC 2, PCI DSS and ISO 27001 all assume the log exists.\n"
            "\n"
            "## How to fix it\n"
            "\n"
            "Set it back to `true`. If the trail is disabled because it is noisy or\n"
            "expensive, the usual answers are an event selector that narrows what is\n"
            "recorded, or a lifecycle policy on the destination bucket — both keep the\n"
            "record while reducing what it costs.\n"
            "\n"
            "## If you disagree\n"
            "\n"
            "A trail deliberately parked in a sandbox account is reasonable.\n"
            "`# tf-firewall-ignore: audit_disabled` on the line, or `ignore_rules` for\n"
            "the category."
        ),
    ),
    CategoryDoc(
        category="incomplete_analysis",
        title="File not analysed",
        full_description="A changed file the scanner could not read, so no rule ran on it — a syntax error, a construct this parser rejects, or a format it does not analyse.",
        markdown=(
            "## What this means\n"
            "\n"
            "The scanner could not analyse this file, or part of it:\n"
            "\n"
            "- `unparsable_file` (high): the file does not parse. No rule ran on it.\n"
            "- `unparsable_base_file` (low): the new version was checked, but the\n"
            "  previous one does not parse, so changes that force a replacement were not\n"
            "  detected.\n"
            "- `unreadable_file` (high): a changed file whose content could not be read,\n"
            "  such as a symbolic link pointing outside the repository. It is medium for\n"
            "  a link to a file that is not in the repository, which hides nothing.\n"
            "- `schema_version_mismatch` (high, or medium): the provider version in use,\n"
            "  read from `required_providers`, a `provider` block and\n"
            "  `.terraform.lock.hcl`, is not the one the schema describes, so\n"
            "  unknown-argument and ForceNew findings were not reported. It is high when\n"
            "  the change under review sets that version, which would otherwise switch the\n"
            "  checks off, and medium when the version was already there. List the\n"
            "  provider under `accept_provider_version_mismatch` in the configuration to\n"
            "  accept it.\n"
            "- `unsupported_file_format` (high): a `.tf.json` or `.tofu.json` file that is\n"
            "  valid JSON but not a Terraform configuration, or that has a comment or a\n"
            "  heredoc inside a `${...}` expression. Every other file in JSON syntax is\n"
            "  checked by the same rules as HCL.\n"
            "\n"
            "## Why it matters\n"
            "\n"
            "A file nobody checked is not a file without risk. If an unreadable file were\n"
            "simply skipped, one syntax error — or one construct this parser does not\n"
            "handle — would hide every other problem in it, and the scan would still\n"
            "pass. A file that does not parse blocks at the default threshold: if\n"
            "Terraform rejects it too, nothing is lost; if Terraform accepts it, the\n"
            "scanner has a parser defect, and blocking is what makes it visible.\n"
            "\n"
            "## How to fix it\n"
            "\n"
            "Run `terraform validate`. If it reports the same error, fix the syntax. If\n"
            "Terraform accepts the file, please open an issue with the smallest snippet\n"
            "that reproduces the error: it is a defect in this scanner.\n"
            "\n"
            "## If you disagree\n"
            "\n"
            "Exclude generated or vendored files with `ignore_paths:`, scoped to\n"
            "`incomplete_analysis` so the other categories still apply to them, or put\n"
            "`# tf-firewall-ignore: incomplete_analysis` on the reported line. Avoid\n"
            "`ignore_rules` for this category: it would let every unreadable file pass."
        ),
    ),
    CategoryDoc(
        category="unresolved_value",
        title="Setting not evaluated",
        full_description="A security setting whose value depends on something the scanner cannot resolve, so the rule that judges it did not run.",
        markdown=(
            "## What this means\n"
            "\n"
            "A setting that a guard rule judges — `publicly_accessible`,\n"
            "`storage_encrypted`, `skip_final_snapshot`, `force_destroy` and the like —\n"
            "is an expression the scanner cannot evaluate, typically a variable with no\n"
            "default. The finding names the rules that did not run.\n"
            "\n"
            "## Why it matters\n"
            "\n"
            "Guard rules only judge values that were written down, because guessing at an\n"
            "expression produces false positives. Their silence on an unresolved value\n"
            'means "not checked", not "safe": the risky value can still arrive from a\n'
            "named `-var-file`, the command line, or the caller of a module published\n"
            "elsewhere. This rule is experimental: it is reported and never blocks.\n"
            "\n"
            "## How to fix it\n"
            "\n"
            "Give the variable a safe default, or add a `validation` block that rejects\n"
            "the unsafe value, so the risk is ruled out where the variable is declared.\n"
            "The scanner reads variable defaults, locals, `terraform.tfvars` and\n"
            "`*.auto.tfvars` in a root module, and the arguments of a `module` block that\n"
            "calls a directory of the same repository. It does not read a file passed with\n"
            "`-var-file`, which only the command line names.\n"
            "\n"
            "## If you disagree\n"
            "\n"
            "A reusable module whose callers own every setting will report these on each\n"
            "change. Exclude its directory with `ignore_paths:` scoped to\n"
            "`unresolved_value`, or add the category to `ignore_rules`."
        ),
    ),
    CategoryDoc(
        category="hardening_missing",
        title="Hardening not enabled",
        full_description="A hardening the service offers is left off: a database that accepts only passwords, a shell into running containers, or containers running as root with a writable file system.",
        markdown=(
            "## What this means\n"
            "\n"
            "The resource works, but a protection the service provides for free is not\n"
            "switched on:\n"
            "\n"
            "- `rds_iam_auth_disabled`: a MySQL, MariaDB or PostgreSQL database without\n"
            "  `iam_database_authentication_enabled = true`, so every client logs in with a\n"
            "  long-lived password.\n"
            "- `ecs_exec_enabled`: an ECS service with `enable_execute_command = true`, which\n"
            "  gives an interactive shell in its containers to anyone allowed\n"
            "  `ecs:ExecuteCommand`.\n"
            "- `ecs_container_not_hardened`: an inline container definition without\n"
            "  `readonlyRootFilesystem = true` or without a non-root `user`.\n"
            "\n"
            "## Why it matters\n"
            "\n"
            "None of these opens anything on its own. Each one decides how far an attacker\n"
            "goes once something else has failed: a leaked database password stays valid\n"
            "until someone rotates it, a stolen role with `ecs:ExecuteCommand` reads every\n"
            "secret in the container's environment, and code injected into a root container\n"
            "with a writable file system can rewrite the application. Generated Terraform\n"
            "leaves all three at their defaults. The rules are experimental: they are\n"
            "reported at `low` and never block.\n"
            "\n"
            "## How to fix it\n"
            "\n"
            "```hcl\n"
            'resource "aws_db_instance" "db" {\n'
            "  iam_database_authentication_enabled = true  # then grant rds-db:connect\n"
            "}\n"
            "\n"
            'resource "aws_ecs_service" "api" {\n'
            "  enable_execute_command = false  # turn on per incident\n"
            "}\n"
            "\n"
            "# in each container definition\n"
            "readonlyRootFilesystem = true\n"
            'user                   = "1000:1000"\n'
            "```\n"
            "\n"
            "## If you disagree\n"
            "\n"
            "A team that relies on ECS Exec for debugging, or whose image cannot run read-only\n"
            "yet, can put `# tf-firewall-ignore: hardening_missing` on the line, or add the\n"
            "category to `ignore_rules`."
        ),
    ),
    CategoryDoc(
        category="recommended_setting",
        title="Recommended setting not enabled",
        full_description="A setting that the CIS benchmarks or the provider recommend is left off. Nothing is broken or open because of it alone.",
        markdown=(
            "## What this means\n"
            "\n"
            "The configuration works, and nothing is exposed by this setting alone. A security\n"
            "review or a compliance audit would still ask for it: logs that are not kept, a key\n"
            "that is not yours, a probe or a limit that a Kubernetes container lacks, an alarm\n"
            "that nobody receives.\n"
            "\n"
            "## Why it matters\n"
            "\n"
            "Each setting decides how fast a mistake or an intrusion is noticed, and how far it\n"
            "goes. They are easy to add while the resource is being written and easily forgotten\n"
            "afterwards. The rules are always `low` and experimental: they never block a merge,\n"
            "and the pull request comment folds them away under the findings that need an answer.\n"
            "\n"
            "## How to fix it\n"
            "\n"
            "Every finding names the argument and suggests the lines to add.\n"
            "\n"
            "## If you disagree\n"
            "\n"
            "Turn the whole category off in `.github/tf-firewall.yml`:\n"
            "\n"
            "```yaml\n"
            "ignore_rules:\n"
            "  - recommended_setting\n"
            "```\n"
            "\n"
            "or put `# tf-firewall-ignore: recommended_setting` on one line."
        ),
    ),
]


def build() -> Pack:
    """Build and validate the pack using the same indexing checks as external YAML packs."""
    pack = Pack(version=FORMAT_VERSION_DECLARED, rules=RULES, docs=DOCS)
    pack.index()
    return pack
