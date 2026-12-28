"""Connect rule-pack definitions to executable detectors."""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache

from .. import ruledef
from ..parser import Attribute
from ..report.finding import Category
from ..ruledef import Pack, RulePackError
from ..ruledef import Rule as RuleSpec
from ..ruledef.rules import NOT_A_CREDENTIAL_DESPITE_NAME
from .ai_patterns import (
    ContainerImageLatestTagRule,
    DuplicateSidInForLoopRule,
    InvalidPublicEcrUrlRule,
    LocalExecDbOrSecretRule,
    OneOnForEachMapWithoutDistinctRule,
    RdsStorageNotEncryptedRule,
    RelativeFilePathRule,
    SecretsManagerWildcardRule,
    SgEgressDroppedRule,
    UnknownCountExpressionRule,
    UnsafeZeroIndexOnConditionalRule,
)
from .argument_checks import (
    BlockWrittenTwiceRule,
    CombinationNotAcceptedRule,
    FunctionArgumentTypeRule,
    InvalidArgumentTypeRule,
    MissingRequiredArgumentRule,
    ModuleArgumentTypeRule,
    UnknownBlockRule,
    ValueNotAcceptedRule,
)
from .attribute_reads import AttributeMisreadRule, SensitiveOutputNotMarkedRule
from .aws_access import (
    Apigatewayv2RouteWithoutAuthorizerRule,
    CloudfrontOriginHttpOnlyRule,
    CognitoUserWritablePrivilegeAttributeRule,
    IamPrivilegeEscalationWildcardRolesRule,
    IamWriteAccessToCloudtrailBucketRule,
    ServicePrincipalWithoutSourceConditionRule,
)
from .aws_api_constraints import (
    Apigatewayv2HttpStageExecutionLoggingRule,
    CloudfrontCacheKeyWithCachingDisabledRule,
    CloudfrontOriginRequestPolicyAuthorizationRule,
    CloudtrailPrefixOutsideBucketPolicyRule,
    CognitoMfaWithoutFactorRule,
    EventbridgeScheduleOnCustomBusRule,
    RdsStaticParameterAppliedImmediatelyRule,
    S3InfrequentAccessTransitionTooEarlyRule,
    SnsRawDeliveryUnsupportedProtocolRule,
)
from .aws_posture import (
    AccessLoggingMissingRule,
    CloudfrontDefaultCertificateRule,
    CognitoDefaultEmailSenderRule,
    CognitoDeletionProtectionOffRule,
    DbPasswordInStateRule,
    EcsContainerNotHardenedRule,
    EcsExecEnabledRule,
    LambdaSqsMissingPartialBatchResponseRule,
    RdsIamAuthDisabledRule,
    S3CorsWildcardOriginWriteRule,
    SnsTopicEncryptionRule,
    SubnetPublicIpOnLaunchRule,
    WafMissingRule,
)
from .aws_refusals import (
    AwsLimitExceededRule,
    DynamodbKeyAttributeMismatchRule,
    InvalidNetworkValueRule,
    LambdaRuntimeRetiredRule,
    SubnetRangeConflictRule,
)
from .aws_wiring import (
    CloudfrontSpaErrorPageMasksApiRule,
    KmsKeyPolicyMissingServicePrincipalRule,
    LambdaMissingInvokePermissionRule,
    QueueOrTopicPolicyMissingPublisherRule,
    SecurityGroupInlineAndStandaloneRulesRule,
)
from .backends import BackendRefusedRule
from .base import Options, Rule, RuleSet
from .cross_resource import (
    EcsExecutionRoleMissingSecretsRule,
    EcsSecretValueFromJsonRule,
    EcsServiceMissingListenerDependsOnRule,
    KmsPolicyHardcodedRoleArnRule,
    LbListenerRuleUnstablePriorityRule,
    NatGatewayMissingIgwDependsOnRule,
    S3KmsMissingBucketKeyRule,
    S3ReplicationMissingKmsCriteriaRule,
    UnsupportedResourceAssociationRule,
    WafCwLoggingMissingResourcePolicyRule,
)
from .declarative import DeclarativeRule
from .destroyed import StatefulResourceDestroyedRule
from .detectors import (
    ForceNewChangeRule,
    IAMWildcardRule,
    MissingLifecycleRule,
    UnknownAttributeRule,
    UnpinnedVersionRule,
)
from .encoded_user_data import CredentialInEncodedUserDataRule
from .expression_operands import ExpressionRefusedRule
from .expression_validity import (
    DependencyCycleRule,
    InvalidForEachTypeRule,
    InvalidVariableDefaultRule,
    InvalidVariableTypeRule,
    LoopValueOutsideLoopRule,
    UnknownFunctionCallRule,
)
from .function_values import DefaultRefusedByValidationRule, FunctionValueRefusedRule
from .iam_reach import (
    IamIdentityCanEscalateRule,
    IamPrivilegeEscalationPathRule,
    IamReadsAllDataRule,
    PublicPolicyConditionRule,
)
from .known_after_apply import KnownAfterApplyRule
from .linked_resources import LinkedResourcesRefusedRule
from .loaded_files import CredentialInLoadedFileRule
from .logic_checks import (
    AuroraUnsupportedInstanceClassRule,
    BackupScheduleNameMismatchRule,
    RouteTableDuplicateDefaultRouteRule,
    S3InvalidGlacierTransitionRule,
    S3VersioningNotEnabledRule,
    StaticNameCreateBeforeDestroyRule,
    SubnetMissingRouteTableAssociationRule,
    VpcEndpointServiceMissingTypeRule,
    VpcPeeringOverlappingCidrRule,
)
from .machine_images import AmiArchitectureMismatchRule, AmiWithoutOwnerRule
from .missing_files import MissingFileRule
from .missing_protection import (
    AdministratorAccessGrantedRule,
    AzureOpenIngressRule,
    EksPublicEndpointByDefaultRule,
    EncryptionNotEnabledRule,
    IamServiceWildcardRule,
    ImdsV1ByDefaultRule,
    KmsKeyRotationNotEnabledRule,
    LoadBalancerForwardsHttpRule,
)
from .module_providers import ModuleProviderRefusedRule
from .nonsensitive import NonsensitiveSecretRule
from .open_access import (
    AzureDatabaseOpenToInternetRule,
    AzureOwnerRoleGrantedRule,
    EcsPrivilegedContainerRule,
    IamOidcAnyRepositoryRule,
    K8sDefaultAccountIsAdminRule,
    LambdaPermissionForAnyoneRule,
    ModuleNetworkAclOpenRule,
    ModulePolicyOpenToEveryoneRule,
)
from .policy_documents import (
    EmptyValueInPolicyRule,
    PolicyDocumentMalformedRule,
    PolicyResourceNotArnRule,
)
from .predicates import CONFIRM_PREDICATES, VALUE_PREDICATES, known_predicates
from .public_endpoints import (
    ClusterApiOpenToInternetRule,
    MachineHasPublicAddressRule,
    SearchDomainOpenToEveryoneRule,
)
from .recommended_settings import RECOMMENDED_SETTINGS
from .recommended_wiring import RECOMMENDED_WIRING, RecommendedWiringRule
from .refused_at_apply import RefusedAtApplyRule
from .refused_references import (
    IncompleteBlockRule,
    InstanceKeyMismatchRule,
    LifecycleNotLiteralRule,
    MistypedValueRule,
    MovedToNothingRule,
    ProviderChosenByValueRule,
    ReferenceInQuotesRule,
    TextWithoutQuotesRule,
    UndeclaredProviderRule,
    UnknownObjectKeyRule,
    WholeResourceAsValueRule,
)
from .refused_values import (
    NameRefusedByCloudRule,
    RetiredEngineVersionRule,
    ValueRefusedByCloudRule,
)
from .refused_wiring import (
    FargateTaskRefusedRule,
    GoogleProjectPolicyOverwrittenRule,
    K8sLabelRefusedRule,
    K8sWorkloadRefusedRule,
    KmsKeyPolicyLockoutRule,
    LambdaVpcPermissionMissingRule,
    PolicyPrincipalRefusedRule,
    S3ObjectActionOnBucketArnRule,
    SameSettingTwiceRule,
)
from .registry_settings import settings_of_registry_modules
from .remote_module import RemoteModuleDataLossRule, RemoteModuleMadePublicRule
from .resource_types import UnknownResourceTypeRule
from .schema_constraints import (
    ConflictingArgumentsRule,
    DeprecatedAttributeRule,
    HallucinatedExportedAttributeRule,
    InvalidAwsEnumOrTypeRule,
)
from .settings_together import (
    K8sServiceSelectsNothingRule,
    NatGatewayInItsOwnSubnetRule,
    S3AclWithoutOwnershipControlsRule,
    SettingsRefusedTogetherRule,
)
from .signature_checks import RegistryModuleMismatchRule, UnknownDataOrProviderArgumentRule
from .ssm_secret import SsmParameterExposesSecretRule
from .structure_and_security import (
    ApiGatewayNoAuthRule,
    ApiGatewayTimestampRedeployRule,
    DeprecatedWafClassicRule,
    DuplicateBlockDeclarationRule,
    DynamicModuleSourceRule,
    HallucinatedIamConditionOrSsoLockoutRule,
    HallucinatedResourceTypeRule,
    IamExampleAccountIdRule,
    IamOidcMissingConditionRule,
    IamPolicyAttachmentExclusiveRule,
    IamUnknownAwsManagedPolicyRule,
    InvalidCrossModuleReferenceRule,
    MissingLocalModulePathRule,
)
from .terraform_blocks import InvalidVersionConstraintRule, TerraformBlockRefusedRule
from .unknown_iam_actions import IamUnknownActionRule
from .unresolved import UnresolvedGuardRule, guard_rules
from .unsafe_settings import (
    UNSAFE_SETTINGS,
    S3PublicAccessBlockIncompleteRule,
    UnsafeSettingRule,
)
from .validity import (
    DuplicateDeclarationRule,
    ModuleCallMismatchRule,
    ReadOnlyAttributeRule,
    UndeclaredReferenceRule,
)
from .weakened import ProtectionRemovedRule, ProviderLocationChangedRule
from .wrong_identifiers import WrongIdentifierRule

#: The rules this build reaches for by name. The .tfvars and terragrunt
#: scanners judge a value by exactly the same standard as a resource attribute,
#: and they do it by reading these definitions rather than by re-declaring the
#: patterns — two divergent definitions of "looks like a secret" would be a bug
#: waiting to happen.
REQUIRED_IDS = ("hardcoded_credential", "open_cidr", "credential_value_entropy")

CREDENTIAL_VALUE_GROUP = "credential_value"


class BrokenBuildError(RuntimeError):
    """An unusable built-in pack. Stop rather than report success without running rules."""


@dataclass(slots=True, frozen=True)
class _PackRefs:
    pack: Pack
    credential_name: re.Pattern[str] | None
    credential_values: tuple[RuleSpec, ...]
    open_cidr: str


def builtin_pack_source() -> bytes:
    """Return the built-in pack as YAML."""
    return ruledef.builtin_yaml()


@lru_cache(maxsize=1)
def _load_builtin() -> _PackRefs:
    try:
        pack = ruledef.builtin()
        pack.require_ids(*REQUIRED_IDS)
        _validate_predicates(pack)
        if not pack.group(CREDENTIAL_VALUE_GROUP):
            raise RulePackError(f"rule pack defines no {CREDENTIAL_VALUE_GROUP!r} group")
    except (RulePackError, OSError) as exc:
        raise BrokenBuildError(f"tf-predeploy-firewall: {exc}") from exc

    credential = pack.by_id("hardcoded_credential")
    open_cidr = pack.by_id("open_cidr")
    assert credential is not None and credential.match is not None  # require_ids
    assert open_cidr is not None and open_cidr.match is not None

    values = tuple(
        rule
        for rule in pack.group(CREDENTIAL_VALUE_GROUP)
        if rule.match and rule.match.value_re is not None
    )

    return _PackRefs(
        pack=pack,
        credential_name=credential.match.attr_name_re,
        credential_values=values,
        open_cidr=open_cidr.match.value_contains,
    )


def builtin_pack() -> Pack:
    """Return the pack shipped with this version."""
    return _load_builtin().pack


def _validate_predicates(p: Pack) -> None:
    """Reject predicates unsupported by this scanner version."""
    confirm, value = known_predicates()
    for rule in p.rules:
        if rule.match is None:
            continue
        if rule.match.confirm and rule.match.confirm not in CONFIRM_PREDICATES:
            raise RulePackError(
                f"rule {rule.id!r} names unknown confirm predicate {rule.match.confirm!r} "
                f"(available: {', '.join(confirm)})"
            )
        if rule.match.predicate and rule.match.predicate not in VALUE_PREDICATES:
            raise RulePackError(
                f"rule {rule.id!r} names unknown predicate {rule.match.predicate!r} "
                f"(available: {', '.join(value)})"
            )


@dataclass(slots=True, frozen=True)
class _BuiltRule:
    """An executable rule paired with its declaration for metadata-based filtering."""

    rule: Rule
    #: The definition, or a group's first member.
    spec: RuleSpec


def _build_rules(p: Pack) -> list[_BuiltRule]:
    out: list[_BuiltRule] = []
    emitted: set[str] = set()

    for spec in p.rules:
        if spec.group:
            if spec.group in emitted:
                continue  # the whole group was emitted with its first member
            emitted.add(spec.group)
            group = p.group(spec.group)
            first = group[0]
            assert first.match is not None  # index() rejects a non-declarative member
            out.append(
                _BuiltRule(rule=DeclarativeRule(specs=group, scope=first.match.scope), spec=first)
            )
        elif spec.match is not None:
            out.append(
                _BuiltRule(rule=DeclarativeRule(specs=[spec], scope=spec.match.scope), spec=spec)
            )
        elif spec.engine == "unresolved_guard_value":
            # The one engine built from other rules: it reports what the guard rules of this
            # same pack could not evaluate.
            out.append(_BuiltRule(rule=UnresolvedGuardRule(spec, guard_rules(p)), spec=spec))
        else:
            rule = _compiled_engine(spec)
            if rule is not None:
                out.append(_BuiltRule(rule=rule, spec=spec))
    return out


def from_pack(p: Pack) -> list[Rule]:
    """Build rules in pack order, combining declarative alternatives into first-match groups."""
    return [b.rule for b in _build_rules(p)]


def default_rules(opts: Options | None = None) -> list[Rule]:
    """Return the built-in rules in pack order."""
    return from_pack(builtin_pack())


def rules_for_category(p: Pack, category: str) -> Rule:
    """Combine every rule in a category into one detector."""
    out = RuleSet(b.rule for b in _build_rules(p) if b.spec.category == category)
    if not out:
        raise RulePackError(f"pack defines no runnable rules for category {category!r}")
    return out


def _compiled_engine(spec: RuleSpec) -> Rule | None:
    """Build a static detector, returning None for plan rules and disabled rules."""
    engine = spec.engine
    if engine == "unknown_attribute":
        return UnknownAttributeRule()
    if engine == "force_new_change":
        return ForceNewChangeRule()
    if engine == "missing_lifecycle":
        return MissingLifecycleRule()
    if engine == "unpinned_version":
        return UnpinnedVersionRule()
    if engine == "iam_wildcard":
        return IAMWildcardRule()
    if engine == "nonsensitive_on_secret":
        return NonsensitiveSecretRule()
    if engine == "rds_storage_not_encrypted":
        return RdsStorageNotEncryptedRule()
    if engine == "sg_egress_dropped":
        return SgEgressDroppedRule()
    if engine == "duplicate_sid_in_for_loop":
        return DuplicateSidInForLoopRule()
    if engine == "secretsmanager_wildcard_without_dash":
        return SecretsManagerWildcardRule()
    if engine == "invalid_public_ecr_url":
        return InvalidPublicEcrUrlRule()
    if engine == "container_image_latest_tag":
        return ContainerImageLatestTagRule()
    if engine == "unsafe_zero_index_on_conditional":
        return UnsafeZeroIndexOnConditionalRule()
    if engine == "relative_file_path_without_path_module":
        return RelativeFilePathRule()
    if engine == "local_exec_db_or_secret":
        return LocalExecDbOrSecretRule()
    if engine == "ecs_execution_role_missing_secrets_access":
        return EcsExecutionRoleMissingSecretsRule()
    if engine == "ecs_secret_valuefrom_missing_json_key":
        return EcsSecretValueFromJsonRule()
    if engine == "ecs_service_missing_listener_depends_on":
        return EcsServiceMissingListenerDependsOnRule()
    if engine == "kms_policy_hardcoded_role_arn":
        return KmsPolicyHardcodedRoleArnRule()
    if engine == "lb_listener_rule_unstable_priority":
        return LbListenerRuleUnstablePriorityRule()
    if engine == "s3_kms_missing_bucket_key":
        return S3KmsMissingBucketKeyRule()
    if engine == "nat_gateway_missing_igw_depends_on":
        return NatGatewayMissingIgwDependsOnRule()
    if engine == "deprecated_attribute":
        return DeprecatedAttributeRule()
    if engine == "conflicting_arguments":
        return ConflictingArgumentsRule()
    if engine == "hallucinated_resource_type":
        return HallucinatedResourceTypeRule()
    if engine == "duplicate_block_declaration":
        return DuplicateBlockDeclarationRule()
    if engine == "dynamic_module_source":
        return DynamicModuleSourceRule()
    if engine == "missing_local_module_path":
        return MissingLocalModulePathRule()
    if engine == "invalid_cross_module_reference":
        return InvalidCrossModuleReferenceRule()
    if engine == "iam_policy_attachment_exclusive":
        return IamPolicyAttachmentExclusiveRule()
    if engine == "iam_oidc_missing_condition":
        return IamOidcMissingConditionRule()
    if engine == "iam_example_account_id":
        return IamExampleAccountIdRule()
    if engine == "iam_unknown_aws_managed_policy":
        return IamUnknownAwsManagedPolicyRule()
    if engine == "api_gateway_no_auth":
        return ApiGatewayNoAuthRule()
    if engine == "api_gateway_timestamp_redeploy":
        return ApiGatewayTimestampRedeployRule()
    if engine == "deprecated_waf_classic":
        return DeprecatedWafClassicRule()
    if engine == "route_table_duplicate_default_route":
        return RouteTableDuplicateDefaultRouteRule()
    if engine == "subnet_missing_route_table_association":
        return SubnetMissingRouteTableAssociationRule()
    if engine == "vpc_peering_overlapping_cidr":
        return VpcPeeringOverlappingCidrRule()
    if engine == "s3_invalid_glacier_transition":
        return S3InvalidGlacierTransitionRule()
    if engine == "s3_versioning_not_enabled":
        return S3VersioningNotEnabledRule()
    if engine == "aurora_unsupported_instance_class":
        return AuroraUnsupportedInstanceClassRule()
    if engine == "backup_schedule_name_mismatch":
        return BackupScheduleNameMismatchRule()
    if engine == "invalid_aws_enum_or_type":
        return InvalidAwsEnumOrTypeRule()
    if engine == "hallucinated_exported_attribute":
        return HallucinatedExportedAttributeRule()
    if engine == "static_name_with_create_before_destroy":
        return StaticNameCreateBeforeDestroyRule()
    if engine == "vpc_endpoint_service_missing_type":
        return VpcEndpointServiceMissingTypeRule()
    if engine == "unsupported_resource_association":
        return UnsupportedResourceAssociationRule()
    if engine == "s3_replication_missing_kms_criteria":
        return S3ReplicationMissingKmsCriteriaRule()
    if engine == "waf_cw_logging_missing_resource_policy":
        return WafCwLoggingMissingResourcePolicyRule()
    if engine == "unknown_count_expression":
        return UnknownCountExpressionRule()
    if engine == "one_on_for_each_map_without_distinct":
        return OneOnForEachMapWithoutDistinctRule()
    if engine == "hallucinated_iam_condition_or_sso_lockout":
        return HallucinatedIamConditionOrSsoLockoutRule()
    if engine == "rds_static_parameter_applied_immediately":
        return RdsStaticParameterAppliedImmediatelyRule()
    if engine == "s3_infrequent_access_transition_too_early":
        return S3InfrequentAccessTransitionTooEarlyRule()
    if engine == "cloudfront_cache_key_with_caching_disabled":
        return CloudfrontCacheKeyWithCachingDisabledRule()
    if engine == "cloudfront_origin_request_policy_authorization":
        return CloudfrontOriginRequestPolicyAuthorizationRule()
    if engine == "eventbridge_schedule_on_custom_bus":
        return EventbridgeScheduleOnCustomBusRule()
    if engine == "sns_raw_delivery_unsupported_protocol":
        return SnsRawDeliveryUnsupportedProtocolRule()
    if engine == "apigatewayv2_http_stage_execution_logging":
        return Apigatewayv2HttpStageExecutionLoggingRule()
    if engine == "cloudtrail_prefix_outside_bucket_policy":
        return CloudtrailPrefixOutsideBucketPolicyRule()
    if engine == "cognito_mfa_without_factor":
        return CognitoMfaWithoutFactorRule()
    if engine == "kms_key_policy_missing_service_principal":
        return KmsKeyPolicyMissingServicePrincipalRule()
    if engine == "queue_or_topic_policy_missing_publisher":
        return QueueOrTopicPolicyMissingPublisherRule()
    if engine == "lambda_missing_invoke_permission":
        return LambdaMissingInvokePermissionRule()
    if engine == "cloudfront_spa_error_page_masks_api":
        return CloudfrontSpaErrorPageMasksApiRule()
    if engine == "security_group_inline_and_standalone_rules":
        return SecurityGroupInlineAndStandaloneRulesRule()
    if engine == "iam_privilege_escalation_wildcard_roles":
        return IamPrivilegeEscalationWildcardRolesRule()
    if engine == "apigatewayv2_route_without_authorizer":
        return Apigatewayv2RouteWithoutAuthorizerRule()
    if engine == "cognito_user_writable_privilege_attribute":
        return CognitoUserWritablePrivilegeAttributeRule()
    if engine == "cloudfront_origin_http_only":
        return CloudfrontOriginHttpOnlyRule()
    if engine == "iam_write_access_to_cloudtrail_bucket":
        return IamWriteAccessToCloudtrailBucketRule()
    if engine == "service_principal_without_source_condition":
        return ServicePrincipalWithoutSourceConditionRule()
    if engine == "s3_cors_wildcard_origin_write":
        return S3CorsWildcardOriginWriteRule()
    if engine == "ecs_exec_enabled":
        return EcsExecEnabledRule()
    if engine == "db_password_in_state":
        return DbPasswordInStateRule()
    if engine == "sns_topic_not_encrypted":
        return SnsTopicEncryptionRule()
    if engine == "access_logging_missing":
        return AccessLoggingMissingRule()
    if engine == "waf_missing":
        return WafMissingRule()
    if engine == "subnet_public_ip_on_launch":
        return SubnetPublicIpOnLaunchRule()
    if engine == "ecs_container_not_hardened":
        return EcsContainerNotHardenedRule()
    if engine == "cognito_default_email_sender":
        return CognitoDefaultEmailSenderRule()
    if engine == "cognito_deletion_protection_off":
        return CognitoDeletionProtectionOffRule()
    if engine == "lambda_sqs_missing_partial_batch_response":
        return LambdaSqsMissingPartialBatchResponseRule()
    if engine == "cloudfront_default_certificate":
        return CloudfrontDefaultCertificateRule()
    if engine == "rds_iam_auth_disabled":
        return RdsIamAuthDisabledRule()
    if engine == "azure_nsg_open_to_internet":
        return AzureOpenIngressRule()
    if engine == "administrator_access_granted":
        return AdministratorAccessGrantedRule()
    if engine == "iam_service_wildcard":
        return IamServiceWildcardRule()
    if engine in UNSAFE_SETTINGS or engine in RECOMMENDED_SETTINGS:
        category, settings = UNSAFE_SETTINGS.get(engine) or (
            Category.RECOMMENDED_SETTING,
            RECOMMENDED_SETTINGS[engine],
        )
        return UnsafeSettingRule(
            engine, category, [*settings, *settings_of_registry_modules(settings)]
        )
    if engine in RECOMMENDED_WIRING:
        return RecommendedWiringRule(engine)
    if engine == "s3_public_access_block_incomplete":
        return S3PublicAccessBlockIncompleteRule()
    if engine == "module_policy_open_to_everyone":
        return ModulePolicyOpenToEveryoneRule()
    if engine == "module_network_acl_open":
        return ModuleNetworkAclOpenRule()
    if engine == "k8s_default_account_is_admin":
        return K8sDefaultAccountIsAdminRule()
    if engine == "policy_principal_refused":
        return PolicyPrincipalRefusedRule()
    if engine == "k8s_label_refused":
        return K8sLabelRefusedRule()
    if engine == "iam_identity_can_escalate":
        return IamIdentityCanEscalateRule()
    if engine == "iam_privilege_escalation_path":
        return IamPrivilegeEscalationPathRule()
    if engine == "iam_reads_all_data":
        return IamReadsAllDataRule()
    if engine == "public_policy_condition_admits_everyone":
        return PublicPolicyConditionRule()
    if engine == "machine_has_public_address":
        return MachineHasPublicAddressRule()
    if engine == "cluster_api_open_to_internet":
        return ClusterApiOpenToInternetRule()
    if engine == "search_domain_open_to_everyone":
        return SearchDomainOpenToEveryoneRule()
    if engine == "credential_in_loaded_file":
        return CredentialInLoadedFileRule()
    if engine == "ami_without_owner":
        return AmiWithoutOwnerRule()
    if engine == "invalid_network_value":
        return InvalidNetworkValueRule()
    if engine == "lambda_runtime_retired":
        return LambdaRuntimeRetiredRule()
    if engine == "name_refused_by_cloud":
        return NameRefusedByCloudRule()
    if engine == "value_refused_by_cloud":
        return ValueRefusedByCloudRule()
    if engine == "retired_engine_version":
        return RetiredEngineVersionRule()
    if engine == "ami_architecture_mismatch":
        return AmiArchitectureMismatchRule()
    if engine == "fargate_task_refused":
        return FargateTaskRefusedRule()
    if engine == "lambda_vpc_permission_missing":
        return LambdaVpcPermissionMissingRule()
    if engine == "k8s_workload_refused":
        return K8sWorkloadRefusedRule()
    if engine == "s3_object_action_on_bucket_arn":
        return S3ObjectActionOnBucketArnRule()
    if engine == "kms_key_policy_lockout":
        return KmsKeyPolicyLockoutRule()
    if engine == "google_project_policy_overwritten":
        return GoogleProjectPolicyOverwrittenRule()
    if engine == "settings_refused_together":
        return SettingsRefusedTogetherRule()
    if engine == "s3_acl_without_ownership_controls":
        return S3AclWithoutOwnershipControlsRule()
    if engine == "nat_gateway_in_its_own_subnet":
        return NatGatewayInItsOwnSubnetRule()
    if engine == "k8s_service_selects_nothing":
        return K8sServiceSelectsNothingRule()
    if engine == "iam_unknown_action":
        return IamUnknownActionRule()
    if engine == "credential_in_encoded_user_data":
        return CredentialInEncodedUserDataRule()
    if engine == "encryption_not_enabled":
        return EncryptionNotEnabledRule()
    if engine == "iam_oidc_any_repository":
        return IamOidcAnyRepositoryRule()
    if engine == "lambda_permission_for_anyone":
        return LambdaPermissionForAnyoneRule()
    if engine == "ecs_privileged_container":
        return EcsPrivilegedContainerRule()
    if engine == "azure_database_open_to_internet":
        return AzureDatabaseOpenToInternetRule()
    if engine == "azure_owner_role_granted":
        return AzureOwnerRoleGrantedRule()
    if engine == "ssm_parameter_exposes_secret":
        return SsmParameterExposesSecretRule()
    if engine == "unknown_function_call":
        return UnknownFunctionCallRule()
    if engine == "dependency_cycle":
        return DependencyCycleRule()
    if engine == "invalid_for_each_type":
        return InvalidForEachTypeRule()
    if engine == "loop_value_outside_loop":
        return LoopValueOutsideLoopRule()
    if engine == "invalid_variable_default":
        return InvalidVariableDefaultRule()
    if engine == "sensitive_output_not_marked":
        return SensitiveOutputNotMarkedRule()
    if engine == "instance_key_mismatch":
        return InstanceKeyMismatchRule()
    if engine == "lifecycle_not_literal":
        return LifecycleNotLiteralRule()
    if engine == "incomplete_block":
        return IncompleteBlockRule()
    if engine == "moved_to_nothing":
        return MovedToNothingRule()
    if engine == "reference_in_quotes":
        return ReferenceInQuotesRule()
    if engine == "unknown_object_key":
        return UnknownObjectKeyRule()
    if engine == "mistyped_value":
        return MistypedValueRule()
    if engine == "policy_resource_not_arn":
        return PolicyResourceNotArnRule()
    if engine == "policy_document_malformed":
        return PolicyDocumentMalformedRule()
    if engine == "text_without_quotes":
        return TextWithoutQuotesRule()
    if engine == "whole_resource_as_value":
        return WholeResourceAsValueRule()
    if engine == "undeclared_provider":
        return UndeclaredProviderRule()
    if engine == "same_setting_twice":
        return SameSettingTwiceRule()
    if engine == "empty_value_in_policy":
        return EmptyValueInPolicyRule()
    if engine == "dynamodb_key_attribute_mismatch":
        return DynamodbKeyAttributeMismatchRule()
    if engine == "subnet_range_conflict":
        return SubnetRangeConflictRule()
    if engine == "aws_limit_exceeded":
        return AwsLimitExceededRule()
    if engine == "remote_module_made_public":
        return RemoteModuleMadePublicRule()
    if engine == "remote_module_data_loss":
        return RemoteModuleDataLossRule()
    if engine == "imds_v1_by_default":
        return ImdsV1ByDefaultRule()
    if engine == "kms_key_rotation_not_enabled":
        return KmsKeyRotationNotEnabledRule()
    if engine == "eks_public_endpoint_by_default":
        return EksPublicEndpointByDefaultRule()
    if engine == "lb_listener_forwards_http":
        return LoadBalancerForwardsHttpRule()
    if engine == "missing_required_argument":
        return MissingRequiredArgumentRule()
    if engine == "read_only_attribute_set":
        return ReadOnlyAttributeRule()
    if engine == "unknown_block":
        return UnknownBlockRule()
    if engine == "invalid_argument_type":
        return InvalidArgumentTypeRule()
    if engine == "unknown_resource_type":
        return UnknownResourceTypeRule()
    if engine == "invalid_variable_type":
        return InvalidVariableTypeRule()
    if engine == "provider_chosen_by_value":
        return ProviderChosenByValueRule()
    if engine == "attribute_misread":
        return AttributeMisreadRule()
    if engine == "module_argument_type":
        return ModuleArgumentTypeRule()
    if engine == "combination_not_accepted":
        return CombinationNotAcceptedRule()
    if engine == "function_argument_type":
        return FunctionArgumentTypeRule()
    if engine == "expression_refused":
        return ExpressionRefusedRule()
    if engine == "invalid_version_constraint":
        return InvalidVersionConstraintRule()
    if engine == "terraform_block_refused":
        return TerraformBlockRefusedRule()
    if engine == "known_after_apply":
        return KnownAfterApplyRule()
    if engine == "default_refused_by_validation":
        return DefaultRefusedByValidationRule()
    if engine == "function_value_refused":
        return FunctionValueRefusedRule()
    if engine == "refused_at_apply":
        return RefusedAtApplyRule()
    if engine == "linked_resources_refused":
        return LinkedResourcesRefusedRule()
    if engine == "wrong_identifier":
        return WrongIdentifierRule()
    if engine == "module_provider_refused":
        return ModuleProviderRefusedRule()
    if engine == "missing_file":
        return MissingFileRule()
    if engine == "backend_refused":
        return BackendRefusedRule()
    if engine == "block_written_twice":
        return BlockWrittenTwiceRule()
    if engine == "value_not_accepted":
        return ValueNotAcceptedRule()
    if engine == "duplicate_declaration":
        return DuplicateDeclarationRule()
    if engine == "undeclared_reference":
        return UndeclaredReferenceRule()
    if engine == "module_call_mismatch":
        return ModuleCallMismatchRule()
    if engine == "stateful_resource_destroyed":
        return StatefulResourceDestroyedRule()
    if engine == "unknown_data_or_provider_argument":
        return UnknownDataOrProviderArgumentRule()
    if engine == "registry_module_mismatch":
        return RegistryModuleMismatchRule()
    if engine == "protection_removed":
        return ProtectionRemovedRule()
    if engine == "provider_location_changed":
        return ProviderLocationChangedRule()
    if engine == "sns_aws_managed_key_unusable_by_publisher":
        # Reported by SnsTopicEncryptionRule, which reads both settings of a topic at once.
        return None

    # Plan rules run from the plan, and the file-level rules from the engine and the file
    # scanners, which build those findings themselves.
    if engine in (
        "confirmed_replace",
        "unexpected_drift",
        "large_blast_radius",
        "unparsable_file",
        "unparsable_base_file",
        "unreadable_file",
        "schema_version_mismatch",
        "unsupported_file_format",
    ):
        return None

    raise RulePackError(f"rule {spec.id!r} names unknown engine {spec.engine!r}")


# --- the shared value vocabulary -----------------------------------------


def is_credential_attr_name(name: str) -> bool:
    """Check whether an attribute name suggests credentials, such as password, api_key, or token."""
    pattern = _load_builtin().credential_name
    if re.search(NOT_A_CREDENTIAL_DESPITE_NAME, name):
        return False
    return pattern is not None and pattern.search(name) is not None


def match_credential_value_pattern(name: str, value: str) -> tuple[str, bool]:
    """Match the value given to a name against known credential formats, under the conditions the
    rules set for a resource argument. Return (pattern label, True), or ("", False).
    """
    from .declarative import matches_attr

    attribute = Attribute(name=name, raw_value=value, is_literal=True)

    for spec in _load_builtin().credential_values:
        matcher = spec.match
        assert matcher is not None  # filtered at load
        if matches_attr(matcher, name, attribute)[1]:
            return spec.label, True
    return "", False


def recognized_credential_in_text(text: str) -> RuleSpec | None:
    """The rule for a credential format that is certain wherever it is written: a key with its
    issuer's prefix, or a URL with a password. Formats that need the argument's name to mean
    anything, such as a run of hexadecimal, are left out."""
    from .declarative import is_placeholder

    for spec in _load_builtin().credential_values:
        matcher = spec.match
        assert matcher is not None and matcher.value_re is not None  # filtered at load
        if (
            matcher.judge_written_text
            and len(text) >= matcher.min_length
            and matcher.value_re.search(text)
            and not is_placeholder(matcher, text)
        ):
            return spec
    return None


def is_secret_like_attr_name(name: str) -> bool:
    """Check whether a name is one the entropy fallback measures, read from its rule definition."""
    entropy = _load_builtin().pack.by_id("credential_value_entropy")
    assert entropy is not None and entropy.match is not None
    pattern = entropy.match.attr_name_re
    return pattern is not None and pattern.search(name) is not None


def is_open_cidr(value: str) -> bool:
    """Check whether a value matches the pack's unrestricted CIDR pattern."""
    return value == _load_builtin().open_cidr
