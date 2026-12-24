"""Settings of AWS resources, passed through the public terraform-aws-modules.

A call to such a module shows only its arguments, and most of them keep the name of the provider
argument they set. This table says which resource each module creates and which arguments it
renames, so that a rule on the resource also reads the calls. Only written values are judged: the
defaults of these modules are not those of the provider, and are often safer.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field, replace

from .unsafe_settings import UnsafeSetting


@dataclass(frozen=True, slots=True)
class RegistryModule:
    #: The resources whose settings the module takes as arguments.
    resource_types: tuple[str, ...]
    #: The path of a setting on the resource -> its paths on the module, when they differ.
    renamed: dict[str, tuple[str, ...]] = field(default_factory=dict)


REGISTRY_MODULES = {
    "terraform-aws-modules/alb/aws": RegistryModule(("aws_lb",)),
    "terraform-aws-modules/cloudfront/aws": RegistryModule(("aws_cloudfront_distribution",)),
    "terraform-aws-modules/cloudwatch/aws//modules/log-group": RegistryModule(
        ("aws_cloudwatch_log_group",)
    ),
    "terraform-aws-modules/dynamodb-table/aws": RegistryModule(("aws_dynamodb_table",)),
    "terraform-aws-modules/ecr/aws": RegistryModule(
        ("aws_ecr_repository",),
        {
            "image_tag_mutability": ("repository_image_tag_mutability",),
            "image_scanning_configuration.scan_on_push": ("repository_image_scan_on_push",),
        },
    ),
    "terraform-aws-modules/elasticache/aws": RegistryModule(("aws_elasticache_replication_group",)),
    "terraform-aws-modules/iam/aws//modules/iam-account": RegistryModule(
        ("aws_iam_account_password_policy",)
    ),
    "terraform-aws-modules/kms/aws": RegistryModule(("aws_kms_key",)),
    "terraform-aws-modules/lambda/aws": RegistryModule(
        ("aws_lambda_function",), {"tracing_config.mode": ("tracing_mode",)}
    ),
    "terraform-aws-modules/msk-kafka-cluster/aws": RegistryModule(
        ("aws_msk_cluster",),
        {
            "encryption_info.encryption_in_transit.client_broker": (
                "encryption_in_transit_client_broker",
            ),
            "encryption_info.encryption_in_transit.in_cluster": (
                "encryption_in_transit_in_cluster",
            ),
            "broker_node_group_info.connectivity_info.public_access.type": (
                "broker_node_connectivity_info.public_access.type",
            ),
            "logging_info.broker_logs.cloudwatch_logs.enabled": ("cloudwatch_logs_enabled",),
        },
    ),
    "terraform-aws-modules/opensearch/aws": RegistryModule(("aws_opensearch_domain",)),
    "terraform-aws-modules/rds-aurora/aws": RegistryModule(
        ("aws_rds_cluster", "aws_rds_cluster_instance"),
        {
            "performance_insights_enabled": (
                "performance_insights_enabled",
                "cluster_performance_insights_enabled",
            ),
            "monitoring_interval": ("monitoring_interval", "cluster_monitoring_interval"),
            "ca_cert_identifier": ("ca_cert_identifier", "cluster_ca_cert_identifier"),
        },
    ),
    "terraform-aws-modules/rds/aws": RegistryModule(("aws_db_instance",)),
    "terraform-aws-modules/redshift/aws": RegistryModule(("aws_redshift_cluster",)),
    "terraform-aws-modules/sqs/aws": RegistryModule(("aws_sqs_queue",)),
}


def settings_of_registry_modules(settings: list[UnsafeSetting]) -> Iterator[UnsafeSetting]:
    """The same settings, as the arguments of the modules that create these resources."""
    judged = {(name, setting.path) for setting in settings for name in setting.resource_types}
    for setting in settings:
        for source, module in REGISTRY_MODULES.items():
            if not setting.unsafe or not set(module.resource_types) & set(setting.resource_types):
                continue
            for path in module.renamed.get(setting.path, (setting.path,)):
                if (f"module:{source}", path) in judged:
                    continue  # The table has an entry of its own for this module.
                argument = setting.path.rpartition(".")[2]
                yield replace(
                    setting,
                    resource_types=(f"module:{source}",),
                    path=path,
                    fix=setting.fix.replace(argument, path.rpartition(".")[2]),
                    absent=None,
                )


__all__ = ["REGISTRY_MODULES", "RegistryModule", "settings_of_registry_modules"]
