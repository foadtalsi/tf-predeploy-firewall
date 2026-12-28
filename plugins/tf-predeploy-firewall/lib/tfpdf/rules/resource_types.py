"""Resource types of providers other than AWS: does the provider have this one?

The names come from the provider's own schema (`schema/signatures.py`). AWS types are checked by
`hallucinated_resource_type`, which has its own table.
"""

from __future__ import annotations

from .. import providerversion
from ..hcl.ast import Body
from ..report.finding import Finding, Severity
from ..schema import KnowledgeBase, signatures
from .base import FileInput
from .expression_validity import address_of, refused_finding
from .known_aws import closest_known
from .signature_checks import advice_for_unknown_data_source
from .structure_and_security import guidance_for_unknown_type
from .validity import may_be_installed, parse_body, provider_reference_of

#: Types a provider removed or never had, and the one that does the same work today.
SUCCESSORS = {
    "azurerm_app_service": "azurerm_linux_web_app",
    "azurerm_app_service_environment": "azurerm_app_service_environment_v3",
    "azurerm_app_service_plan": "azurerm_service_plan",
    "azurerm_app_service_slot": "azurerm_linux_web_app_slot",
    "azurerm_cosmosdb_mongodb": "azurerm_cosmosdb_mongo_database",
    "azurerm_eventhub_namespace_authorization": "azurerm_eventhub_namespace_authorization_rule",
    "azurerm_function_app": "azurerm_linux_function_app",
    "azurerm_function_app_slot": "azurerm_linux_function_app_slot",
    "azurerm_key_vault_policy": "azurerm_key_vault_access_policy",
    "azurerm_kubernetes_cluster_nodepool": "azurerm_kubernetes_cluster_node_pool",
    "azurerm_mariadb_database": "azurerm_mysql_flexible_database",
    "azurerm_mariadb_server": "azurerm_mysql_flexible_server",
    "azurerm_monitor_action_rule_action_group": "azurerm_monitor_alert_processing_rule_action_group",
    "azurerm_monitor_action_rule_suppression": "azurerm_monitor_alert_processing_rule_suppression",
    "azurerm_mysql_configuration": "azurerm_mysql_flexible_server_configuration",
    "azurerm_mysql_database": "azurerm_mysql_flexible_database",
    "azurerm_mysql_firewall_rule": "azurerm_mysql_flexible_server_firewall_rule",
    "azurerm_mysql_server": "azurerm_mysql_flexible_server",
    "azurerm_network_packet_capture": "azurerm_virtual_machine_packet_capture",
    "azurerm_policy_assignment": "azurerm_subscription_policy_assignment",
    "azurerm_postgresql_configuration": "azurerm_postgresql_flexible_server_configuration",
    "azurerm_postgresql_database": "azurerm_postgresql_flexible_server_database",
    "azurerm_postgresql_firewall_rule": "azurerm_postgresql_flexible_server_firewall_rule",
    "azurerm_postgresql_server": "azurerm_postgresql_flexible_server",
    "azurerm_security_center_auto_provisioning": "azurerm_security_center_setting",
    "azurerm_servicebus_namespace_network_rule_set": "azurerm_servicebus_namespace",
    "azurerm_sql_database": "azurerm_mssql_database",
    "azurerm_sql_elasticpool": "azurerm_mssql_elasticpool",
    "azurerm_sql_failover_group": "azurerm_mssql_failover_group",
    "azurerm_sql_firewall_rule": "azurerm_mssql_firewall_rule",
    "azurerm_sql_managed_instance": "azurerm_mssql_managed_instance",
    "azurerm_sql_server": "azurerm_mssql_server",
    "azurerm_sql_virtual_network_rule": "azurerm_mssql_virtual_network_rule",
    "azurerm_storage_encryption": "azurerm_storage_account_customer_managed_key",
    "azurerm_template_deployment": "azurerm_resource_group_template_deployment",
    "azurerm_vm_extension": "azurerm_virtual_machine_extension",
    "cloudflare_access_application": "cloudflare_zero_trust_access_application",
    "cloudflare_access_ca_certificate": "cloudflare_zero_trust_access_short_lived_certificate",
    "cloudflare_access_custom_page": "cloudflare_zero_trust_access_custom_page",
    "cloudflare_access_group": "cloudflare_zero_trust_access_group",
    "cloudflare_access_identity_provider": "cloudflare_zero_trust_access_identity_provider",
    "cloudflare_access_mutual_tls_certificate": "cloudflare_zero_trust_access_mtls_certificate",
    "cloudflare_access_organization": "cloudflare_zero_trust_organization",
    "cloudflare_access_policy": "cloudflare_zero_trust_access_policy",
    "cloudflare_access_service_token": "cloudflare_zero_trust_access_service_token",
    "cloudflare_access_tag": "cloudflare_zero_trust_access_tag",
    "cloudflare_argo": "cloudflare_argo_smart_routing",
    "cloudflare_argo_tunnel": "cloudflare_zero_trust_tunnel_cloudflared",
    "cloudflare_device_posture_integration": "cloudflare_zero_trust_device_posture_integration",
    "cloudflare_device_posture_rule": "cloudflare_zero_trust_device_posture_rule",
    "cloudflare_gre_tunnel": "cloudflare_magic_wan_gre_tunnel",
    "cloudflare_ipsec_tunnel": "cloudflare_magic_wan_ipsec_tunnel",
    "cloudflare_record": "cloudflare_dns_record",
    "cloudflare_static_route": "cloudflare_magic_wan_static_route",
    "cloudflare_teams_account": "cloudflare_zero_trust_gateway_settings",
    "cloudflare_teams_list": "cloudflare_zero_trust_list",
    "cloudflare_teams_location": "cloudflare_zero_trust_dns_location",
    "cloudflare_teams_rule": "cloudflare_zero_trust_gateway_policy",
    "cloudflare_tunnel": "cloudflare_zero_trust_tunnel_cloudflared",
    "cloudflare_tunnel_config": "cloudflare_zero_trust_tunnel_cloudflared_config",
    "cloudflare_tunnel_route": "cloudflare_zero_trust_tunnel_cloudflared_route",
    "cloudflare_tunnel_virtual_network": "cloudflare_zero_trust_tunnel_cloudflared_virtual_network",
    "cloudflare_worker_cron_trigger": "cloudflare_workers_cron_trigger",
    "cloudflare_worker_domain": "cloudflare_workers_custom_domain",
    "cloudflare_worker_route": "cloudflare_workers_route",
    "cloudflare_worker_script": "cloudflare_workers_script",
    "cloudflare_worker_secret": "cloudflare_workers_script",
    "cloudflare_workers_domain": "cloudflare_workers_custom_domain",
    "cloudflare_workers_secret": "cloudflare_workers_script",
    "cloudflare_zone_settings_override": "cloudflare_zone_setting",
    "google_cloud_function": "google_cloudfunctions2_function",
    "google_cloudsql_instance": "google_sql_database_instance",
    "google_compute_instance_iam": "google_compute_instance_iam_member",
    "google_compute_subnet": "google_compute_subnetwork",
    "google_compute_vpc": "google_compute_network",
    "google_gke_cluster": "google_container_cluster",
    "google_kms_cryptokey": "google_kms_crypto_key",
    "google_kms_keyring": "google_kms_key_ring",
    "google_notebooks_instance": "google_workbench_instance",
    "google_notebooks_runtime": "google_workbench_instance",
    "google_project_services": "google_project_service",
    "google_secret_manager": "google_secret_manager_secret",
    "google_sql_instance": "google_sql_database_instance",
    "google_storage_bucket_iam": "google_storage_bucket_iam_member",
    "google_vpc": "google_compute_network",
    "google_vpc_network": "google_compute_network",
    "kubernetes_hpa": "kubernetes_horizontal_pod_autoscaler_v2",
    "kubernetes_ingress_v2": "kubernetes_ingress_v1",
}

#: `google_sql_instance_v2`, `azurerm_subnets_policy`: an invented name often extends a real one by
#: this many characters at most.
_LONGEST_INVENTED_ENDING = 9


class UnknownResourceTypeRule:
    """`cloudflare_record`, which version 5 of the provider calls `cloudflare_dns_record`."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        body = parse_body(file_input.path, file_input.head_source)
        findings: list[Finding] = []
        for block in body.blocks_of_type("resource") if body is not None else []:
            if len(block.labels) != 2:
                continue
            type_ = block.labels[0]
            provider = providerversion.schema_provider_of(type_, provider_reference_of(block))
            known = signatures.resource_types(provider)
            version = signatures.provider_version(provider)
            if not known:
                is_a_variant = provider != providerversion.provider_of(type_)
                corrected = "" if is_a_variant else _with_a_known_provider(type_)
                if corrected:
                    findings.append(
                        refused_finding(
                            file_input,
                            block.def_range().start.line,
                            "unknown_resource_type",
                            address_of(block),
                            f"no provider has the resource type {type_}, did you mean {corrected}? "
                            "— terraform init fails",
                        )
                    )
                continue
            if type_ in known:
                continue
            if not may_be_installed(provider, version, file_input.provider_constraints):
                continue
            if provider == "aws" and guidance_for_unknown_type(type_):
                continue  # hallucinated_resource_type reports it.
            advice = _advice(type_, known, set(signatures.data_sources(provider)))
            shown_version = f"{provider} {version}" if version else provider
            finding = refused_finding(
                file_input,
                block.def_range().start.line,
                "unknown_resource_type",
                address_of(block),
                f"{shown_version} has no resource type {type_}"
                + (
                    f": {advice} — terraform validate refuses it"
                    if advice
                    else ". Check the name, unless a more recent version of the provider added it"
                ),
            )
            if not advice:
                finding.severity = Severity.MEDIUM
            findings.append(finding)
        return [*findings, *_unknown_data_sources(file_input, body, knowledge_base)]


def _unknown_data_sources(
    file_input: FileInput, body: Body | None, knowledge_base: KnowledgeBase | None
) -> list[Finding]:
    """The data sources unknown_data_or_provider_argument has no advice for."""
    findings = []
    for block in body.blocks_of_type("data") if body is not None else []:
        if len(block.labels) != 2:
            continue
        type_ = block.labels[0]
        provider = providerversion.schema_provider_of(type_, provider_reference_of(block))
        known = signatures.data_sources(provider)
        version = signatures.provider_version(provider)
        if (
            not known
            or type_ in known
            or advice_for_unknown_data_source(type_, known, knowledge_base)
            or not may_be_installed(provider, version, file_input.provider_constraints)
        ):
            continue
        finding = refused_finding(
            file_input,
            block.def_range().start.line,
            "unknown_resource_type",
            address_of(block),
            f"{provider} {version} has no data source {type_}. Check the name, unless a more "
            "recent version of the provider added it",
        )
        finding.severity = Severity.MEDIUM
        findings.append(finding)
    return findings


def _with_a_known_provider(type_: str) -> str:
    """`cloudflare_zone` for `cloduflare_zone`, or "" when the name may be right."""
    provider, _, rest = type_.partition("_")
    if len(provider) < 5:
        return ""  # Short names of real providers resemble each other.
    for known in ("azurerm", "azuread", "cloudflare", "google", "kubernetes", "random"):
        corrected = f"{known}_{rest}"
        if closest_known(provider, {known}, 2) and corrected in signatures.resource_types(known):
            return corrected
    return ""


def _advice(type_: str, known: frozenset[str], data_types: set[str]) -> str:
    """What to write instead, or "" when the type may belong to a more recent provider."""
    if type_ in SUCCESSORS:
        return f"use {SUCCESSORS[type_]}"
    if type_ in data_types:
        return f'it is a data source, declare data "{type_}"'
    closest = closest_known(type_, known, 3)
    if closest:
        return f"did you mean {closest}?"
    for real in sorted(known, key=len, reverse=True):
        if type_.startswith(f"{real}_") and len(type_) - len(real) <= _LONGEST_INVENTED_ENDING:
            return f"did you mean {real}?"
    return ""
