"""Where a state is kept: the `backend` block, and the `config` of terraform_remote_state."""

from __future__ import annotations

from collections.abc import Iterator

from .. import hcl
from ..hcl.ast import Block, Expression, ObjectConsExpr
from ..hcl.exprutil import expr_as_keyword
from ..report.finding import Finding
from ..schema import KnowledgeBase
from .base import FileInput
from .expression_validity import address_of, refused_finding
from .known_aws import closest_known
from .validity import parse_body

#: Read from Terraform 1.14.3, which was given each of these names.
_ARGUMENTS: dict[str, frozenset[str]] = {
    "azurerm": frozenset(
        {
            *("access_key", "ado_pipeline_service_connection_id", "client_certificate"),
            *("client_certificate_password", "client_certificate_path", "client_id"),
            *("client_id_file_path", "client_secret", "client_secret_file_path", "container_name"),
            *("endpoint", "environment", "key", "lookup_blob_endpoint", "metadata_host"),
            *("msi_endpoint", "oidc_request_token", "oidc_request_url", "oidc_token"),
            *("oidc_token_file_path", "resource_group_name", "sas_token", "snapshot"),
            *("storage_account_name", "subscription_id", "tenant_id", "use_aks_workload_identity"),
            *("use_azuread_auth", "use_cli", "use_msi", "use_oidc"),
        }
    ),
    "gcs": frozenset(
        {
            *("access_token", "bucket", "credentials", "encryption_key"),
            *("impersonate_service_account", "impersonate_service_account_delegates"),
            *("kms_encryption_key", "prefix", "storage_custom_endpoint"),
        }
    ),
    "local": frozenset({"path", "workspace_dir"}),
    "remote": frozenset({"hostname", "organization", "token", "workspaces"}),
    "s3": frozenset(
        {
            *("access_key", "acl", "allowed_account_ids", "assume_role"),
            *("assume_role_with_web_identity", "bucket", "custom_ca_bundle", "dynamodb_endpoint"),
            *("dynamodb_table", "ec2_metadata_service_endpoint"),
            *("ec2_metadata_service_endpoint_mode", "encrypt", "endpoint", "endpoints"),
            *("forbidden_account_ids", "force_path_style", "http_proxy", "https_proxy"),
            *("iam_endpoint", "insecure", "key", "kms_key_id", "max_retries", "no_proxy"),
            *("profile", "region", "retry_mode", "secret_key", "shared_config_files"),
            *("shared_credentials_file", "shared_credentials_files", "skip_credentials_validation"),
            *("skip_metadata_api_check", "skip_region_validation", "skip_requesting_account_id"),
            *("skip_s3_checksum", "sse_customer_key", "sts_endpoint", "sts_region", "token"),
            *("use_dualstack_endpoint", "use_fips_endpoint", "use_lockfile", "use_path_style"),
            "workspace_key_prefix",
        }
    ),
}
#: Arguments an earlier or a later version of Terraform takes, so never a mistyped name.
_OF_OTHER_VERSIONS = frozenset(
    {
        *("external_id", "lock_table", "role_arn", "session_name", "assume_role_policy"),
        *("assume_role_policy_arns", "assume_role_tags", "path", "project"),
    }
)
_REQUIRED = {
    "azurerm": ("storage_account_name", "container_name", "key"),
    "gcs": ("bucket",),
    "remote": ("organization",),
    "s3": ("bucket", "key"),
}
_OTHER_TYPES = ("consul", "cos", "http", "kubernetes", "oci", "oss", "pg")


class BackendRefusedRule:
    """`backend "S3"`, `buckt = "states"`, and a remote state that does not say which file to read.

    A `backend` block is never reported for what it leaves out: `terraform init -backend-config`
    gives the rest.
    """

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        body = parse_body(file_input.path, file_input.head_source)
        # OpenTofu does take a variable in a backend.
        if body is None or ".tofu" in file_input.path:
            return []
        findings = []
        for block in body.blocks:
            for line, problem in _problems_of(block):
                findings.append(
                    refused_finding(file_input, line, "backend_refused", address_of(block), problem)
                )
        return findings


def _problems_of(block: Block) -> Iterator[tuple[int, str]]:
    if block.type == "terraform":
        for backend in block.body.blocks_of_type("backend"):
            for name, attribute in backend.body.attributes.items():
                if attribute.expr.variables():
                    yield (
                        attribute.src_range.start.line,
                        f"{name} of the backend refers to a value, and Terraform reads it before "
                        "any has one: write it in full, or give it with -backend-config — "
                        "terraform init fails",
                    )
            if len(backend.labels) == 1:
                written = {
                    name: attribute.src_range.start.line
                    for name, attribute in backend.body.attributes.items()
                }
                for line, problem in _mistyped(
                    backend.labels[0], backend.type_range.start.line, written
                ):
                    yield line, f"{problem} — terraform init fails"
        return
    if block.type != "data" or block.labels[:1] != ["terraform_remote_state"]:
        return
    chosen = block.body.attributes.get("backend")
    if chosen is None:
        return
    line = chosen.src_range.start.line
    value, diagnostics = chosen.expr.value(None)
    if diagnostics.has_errors() or value.is_null() or value.type is not hcl.STRING:
        return
    type_ = value.as_string()
    config = block.body.attributes.get("config")
    names = _names_of(config.expr) if config is not None else {}
    if names is None:
        return
    mistyped = list(_mistyped(type_, line, names))
    yield from ((at, f"{problem} — terraform validate refuses it") for at, problem in mistyped)
    missing = [name for name in _REQUIRED.get(type_, ()) if name not in names]
    if missing and not mistyped:
        listed = " and ".join(f'"{name}"' for name in missing)
        yield (
            line,
            f"the config of {address_of(block)} does not set {listed}, which a state kept in "
            f"{type_} needs — terraform validate refuses it",
        )


def _names_of(config: Expression) -> dict[str, int] | None:
    """The names an object sets, with their line. None when they are not all written there."""
    if not isinstance(config, ObjectConsExpr):
        return None
    names = {}
    for item in config.items:
        name = expr_as_keyword(item.key)
        if not name:
            value, diagnostics = item.key.value(None)
            if diagnostics.has_errors() or value.is_null() or value.type is not hcl.STRING:
                return None
            name = value.as_string()
        names[name] = item.value_expr.range.start.line
    return names


def _mistyped(type_: str, line: int, names: dict[str, int]) -> Iterator[tuple[int, str]]:
    known = {*_ARGUMENTS, *_OTHER_TYPES}
    if type_ not in known:
        closest = type_.lower() if type_.lower() in known else closest_known(type_, known, 1)
        if closest:
            yield line, f'Terraform has no backend "{type_}", did you mean "{closest}"?'
        return
    arguments = _ARGUMENTS.get(type_, frozenset())
    for name, at in names.items():
        if name in arguments or name in _OF_OTHER_VERSIONS:
            continue
        closest = closest_known(name, set(arguments), 2)
        if closest:
            yield at, f'the {type_} backend has no argument "{name}", did you mean "{closest}"?'


__all__ = ["BackendRefusedRule"]
