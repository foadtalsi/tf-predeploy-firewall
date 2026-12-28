"""Schema-level constraint detectors: deprecated/removed arguments and ConflictsWith pairs.

Combines optional metadata from loaded provider schema packs (`deprecated_top_level` and
`conflicts_with`) with a curated built-in table of high-impact provider constraints that
AI coding agents frequently violate because of outdated training examples.
"""

from __future__ import annotations

import re

from .. import hcl, providerversion
from ..configfile import is_configuration
from ..hcl.ast import (
    ConditionalExpr,
    Expression,
    FunctionCallExpr,
    LiteralValueExpr,
    ParenthesesExpr,
    ScopeTraversalExpr,
)
from ..parser import Attribute, Kind, Resource
from ..report.finding import Category, Finding, Severity
from ..schema import KnowledgeBase
from .base import FileInput

#: Resource type -> {argument_or_block_name: replacement_guidance}
_BUILTIN_DEPRECATED: dict[str, dict[str, str]] = {
    "aws_iam_role": {
        "inline_policy": (
            "deprecated in AWS provider v5 — use standalone `aws_iam_role_policy` resources instead"
        ),
        "managed_policy_arns": (
            "deprecated in AWS provider v5 — use standalone "
            "`aws_iam_role_policy_attachment` resources instead"
        ),
    },
    "aws_s3_bucket": {
        "acl": "deprecated in AWS provider v4 — use `aws_s3_bucket_acl` instead",
        "versioning": ("deprecated in AWS provider v4 — use `aws_s3_bucket_versioning` instead"),
        "server_side_encryption_configuration": (
            "deprecated in AWS provider v4 — use "
            "`aws_s3_bucket_server_side_encryption_configuration` instead"
        ),
        "logging": "deprecated in AWS provider v4 — use `aws_s3_bucket_logging` instead",
        "lifecycle_rule": (
            "deprecated in AWS provider v4 — use `aws_s3_bucket_lifecycle_configuration` instead"
        ),
        "cors_rule": (
            "deprecated in AWS provider v4 — use `aws_s3_bucket_cors_configuration` instead"
        ),
        "website": (
            "deprecated in AWS provider v4 — use `aws_s3_bucket_website_configuration` instead"
        ),
        "policy": "deprecated in AWS provider v4 — use `aws_s3_bucket_policy` instead",
    },
    "aws_eip": {
        "vpc": 'deprecated in AWS provider v5 and removed in v6 — use `domain = "vpc"` instead',
    },
    "aws_db_instance": {
        "name": "removed in AWS provider v5 — use `db_name` instead",
    },
    "aws_s3_bucket_object": {
        "bucket": "resource `aws_s3_bucket_object` is deprecated — use `aws_s3_object` instead",
    },
    "aws_redshift_cluster": {
        "logging": ("removed in AWS provider v5.0 — use standalone `aws_redshift_logging` instead"),
        "performance_insights_enabled": (
            "not a valid argument of `aws_redshift_cluster` "
            "(Performance Insights is supported on RDS/Aurora, not Redshift)"
        ),
    },
    "aws_guardduty_detector": {
        "datasources": (
            "deprecated in AWS provider v5 — use `aws_guardduty_detector_feature` resources instead"
        ),
    },
    "aws_kinesis_stream": {
        "retention_period_hours": (
            "not a valid argument of `aws_kinesis_stream` — use `retention_period` instead"
        ),
    },
}

_DEPRECATED_SINCE_RE = re.compile(r"AWS provider v(\d+)")
_REMOVED_SINCE_RE = re.compile(r"removed in (?:AWS provider )?v(\d+)")

#: Resource type -> list of mutually exclusive argument groups (setting 2+ in one group fails validate).
_BUILTIN_CONFLICTS: dict[str, tuple[tuple[str, ...], ...]] = {
    "aws_db_instance": (
        ("manage_master_user_password", "password"),
        ("identifier", "identifier_prefix"),
        # final_snapshot_identifier and skip_final_snapshot are not a ConflictsWith pair in the
        # provider schema: both may be set, and the identifier is simply unused when the
        # snapshot is skipped. Listing them here blocked every `skip_final_snapshot =
        # local.is_non_prod` written next to an identifier, which `terraform validate` accepts.
    ),
    "aws_rds_cluster": (
        ("manage_master_user_password", "master_password"),
        ("cluster_identifier", "cluster_identifier_prefix"),
    ),
    "aws_s3_bucket": (("bucket", "bucket_prefix"),),
    "aws_iam_role": (("name", "name_prefix"),),
    "aws_iam_policy": (("name", "name_prefix"),),
    "aws_security_group": (("name", "name_prefix"),),
    "aws_lb_target_group": (("name", "name_prefix"),),
    "aws_launch_template": (("name", "name_prefix"),),
    "aws_secretsmanager_secret": (("name", "name_prefix"),),
    "aws_ecs_service": (("launch_type", "capacity_provider_strategy"),),
    "aws_autoscaling_group": (("availability_zones", "vpc_zone_identifier"),),
    "aws_security_group_rule": (("cidr_blocks", "source_security_group_id", "self"),),
    "aws_route": (
        (
            "gateway_id",
            "nat_gateway_id",
            "network_interface_id",
            "vpc_peering_connection_id",
            "transit_gateway_id",
        ),
    ),
    "aws_instance": (("subnet_id", "network_interface"),),
}


def is_a_known_conflict(type_: str, name: str, other: str) -> bool:
    return any(name in group and other in group for group in _BUILTIN_CONFLICTS.get(type_, ()))


def _present_names(res: Resource) -> dict[str, int]:
    """Return {attr_or_block_name: 1-based line} for all top-level arguments and blocks."""
    present: dict[str, int] = {}
    for name, attr in res.attributes.items():
        present[name] = attr.range.start.line or res.def_range.start.line
    for block in res.blocks:
        line = block.range.start.line or res.def_range.start.line
        if block.type == "dynamic" and block.labels:
            present.setdefault(block.labels[0], line)
        else:
            present.setdefault(block.type, line)
    return present


_NULL_TERNARY_RE = re.compile(r"\?[^:]*\bnull\b|\?[^:]+:\s*null\b")


def _attr_rhs(source: bytes, attr: Attribute | None) -> str:
    if attr is None:
        return ""
    if source:
        span = source[attr.range.start.byte : attr.range.end.byte].decode("utf-8", errors="replace")
        _, sep, rhs = span.partition("=")
        if sep:
            return rhs.strip()
    return (attr.raw_value or "").strip()


def _may_be_absent(attribute: Attribute | None, optional_variables: frozenset[str]) -> bool:
    """Whether an argument can turn out null, which is the same as not writing it.

    True for a value that evaluates to null or to an empty text, and for one passed through
    from `each.value` or `try(..., null)` that is not known.
    """
    if attribute is None:
        return False
    if attribute.is_literal:
        return attribute.raw_value == "" and not attribute.elements and not attribute.objects
    return _may_be_null(attribute.expression, optional_variables)


def _may_be_null(expression: Expression | None, optional_variables: frozenset[str]) -> bool:
    if isinstance(expression, ParenthesesExpr):
        return _may_be_null(expression.wrapped, optional_variables)
    if isinstance(expression, LiteralValueExpr):
        return expression.value_.is_null()
    if isinstance(expression, FunctionCallExpr):
        return expression.name in ("try", "lookup")
    if isinstance(expression, ConditionalExpr):
        return _may_be_null(expression.true_result, optional_variables) or _may_be_null(
            expression.false_result, optional_variables
        )
    if not isinstance(expression, ScopeTraversalExpr):
        return False
    traversal = expression.traversal
    return traversal.root_name == "each" or (
        traversal.root_name == "var"
        and len(traversal) == 2
        and traversal.render() in optional_variables
    )


def _optional_variables(file_input: FileInput) -> frozenset[str]:
    """The module's variables that are null unless the caller sets them, as `var.name`."""
    names: set[str] = set()
    for path, source in file_input.module_sources.items():
        if not is_configuration(path):
            continue
        file, diagnostics = hcl.parse_config(source, path)
        if diagnostics.has_errors():
            continue
        for block in file.body.blocks_of_type("variable"):
            default = block.body.attributes.get("default")
            if (
                block.labels
                and default is not None
                and isinstance(default.expr, LiteralValueExpr)
                and default.expr.value_.is_null()
            ):
                names.add(f"var.{block.labels[0]}")
    return frozenset(names)


def _is_null_guarded_pair(
    source: bytes, res: Resource, hit: list[str], optional_variables: frozenset[str]
) -> bool:
    """Return True when conflicting attributes are mutually excluded via `null` ternaries.

    In Terraform, setting an argument to `null` is identical to omitting it. Patterns like:
      manage_master_user_password = var.master_password == null ? true : null
      master_password             = var.master_password
    or two complementary `cond ? val : null` / `cond ? null : val` expressions are valid.
    """
    rhs_by_name = {n: _attr_rhs(source, res.attributes.get(n)) for n in hit}
    # Drop any attribute set to `null`, or whose value may be `null`: a reusable module passes
    # every argument through and leaves the unused ones null.
    active = [
        n
        for n, rhs in rhs_by_name.items()
        if rhs != "null" and not _may_be_absent(res.attributes.get(n), optional_variables)
    ]
    if len(active) < 2:
        return True
    if len(active) == 2:
        a, b = active
        rhs_a, rhs_b = rhs_by_name[a], rhs_by_name[b]
        # A `dynamic` block that goes through a variable may generate nothing.
        generated = {
            block.labels[0] for block in res.blocks if block.type == "dynamic" and block.labels
        }
        a_null_tern = a in generated or bool(_NULL_TERNARY_RE.search(rhs_a))
        b_null_tern = b in generated or bool(_NULL_TERNARY_RE.search(rhs_b))
        # Both are ternary expressions with a `null` branch.
        if a_null_tern and b_null_tern:
            return True
        # One is a `null`-branch ternary referencing the other's expression
        # (e.g. `var.master_password == null ? true : null` paired with `var.master_password`).
        if a_null_tern and rhs_b and rhs_b in rhs_a:
            return True
        if b_null_tern and rhs_a and rhs_a in rhs_b:
            return True
    return False


def _deprecated_in_the_pinned_version(
    guidance_by_name: dict[str, str], constraint: str
) -> dict[str, str]:
    """Leave out the arguments deprecated only by a version the module cannot install:
    `vpc = true` on aws_eip is right under `~> 4.60` and deprecated from v5 on."""
    applicable: dict[str, str] = {}
    for name, guidance in guidance_by_name.items():
        since = _DEPRECATED_SINCE_RE.search(guidance)
        if since is None or providerversion.allows_major_or_later(constraint, int(since.group(1))):
            applicable[name] = guidance
    return applicable


def _deprecation_severity(guidance: str, constraint: str) -> Severity:
    """High for an argument the provider refuses, medium for one it still accepts."""
    if guidance.startswith("not a valid argument"):
        return Severity.HIGH
    removed = _REMOVED_SINCE_RE.search(guidance)
    if removed is not None and providerversion.allows_major_or_later(
        constraint, int(removed.group(1))
    ):
        return Severity.HIGH
    return Severity.MEDIUM


def _describes_the_pinned_version(
    knowledge_base: KnowledgeBase, file_input: FileInput, resource: Resource
) -> bool:
    """Whether the module can install the provider version the schema pack describes."""
    provider = providerversion.schema_provider_of(resource.type, resource.provider_reference)
    versions = {pack.name: pack.version for pack in knowledge_base.coverage().providers}
    version = versions.get(provider, "")
    constraint = file_input.provider_constraints.get(provider, "")
    return not version or providerversion.allows(constraint, version)


class DeprecatedAttributeRule:
    """Detect deprecated or removed provider arguments and nested blocks."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        aws_constraint = file_input.provider_constraints.get("aws", "")
        for res in file_input.head_resources:
            if res.kind != Kind.RESOURCE:
                continue
            deprecated_map = _deprecated_in_the_pinned_version(
                _BUILTIN_DEPRECATED.get(res.type, {}), aws_constraint
            )
            if knowledge_base is not None and _describes_the_pinned_version(
                knowledge_base, file_input, res
            ):
                pack_dep = knowledge_base.deprecated_attributes(res.type, res.provider_reference)
                if pack_dep:
                    deprecated_map.update(pack_dep)
            if not deprecated_map:
                continue
            present = _present_names(res)
            addr = res.address()
            for name, line in present.items():
                guidance = deprecated_map.get(name)
                if guidance is None:
                    continue
                findings.append(
                    Finding(
                        file=file_input.path,
                        line=line,
                        category=Category.TUTORIAL_PATTERN,
                        rule_name="deprecated_attribute",
                        severity=_deprecation_severity(guidance, aws_constraint),
                        resource=addr,
                        message=f"{addr}.{name} is {guidance}",
                        suggestion=f"Migrate `{name}`: {guidance}.",
                    )
                )
        return findings


class ConflictingArgumentsRule:
    """Detect mutually exclusive (`ConflictsWith`) provider arguments set on the same resource."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for res in file_input.head_resources:
            if res.kind != Kind.RESOURCE:
                continue
            groups: list[tuple[str, ...]] = list(_BUILTIN_CONFLICTS.get(res.type, ()))
            if knowledge_base is not None:
                pack_conflicts = knowledge_base.conflicting_attributes(
                    res.type, res.provider_reference
                )
                for pack_group in pack_conflicts:
                    t = tuple(pack_group)
                    if t not in groups:
                        groups.append(t)
            if not groups:
                continue
            present = _present_names(res)
            addr = res.address()
            for group in groups:
                hit = [name for name in group if name in present]
                if len(hit) < 2:
                    continue
                # Special case: attributes mutually excluded via `null` or `null`-branch ternaries.
                if _is_null_guarded_pair(
                    file_input.head_source, res, hit, _optional_variables(file_input)
                ):
                    continue
                first_line = min(present[n] for n in hit)
                joined = " and ".join(f"`{n}`" for n in hit)
                findings.append(
                    Finding(
                        file=file_input.path,
                        line=first_line,
                        category=Category.TUTORIAL_PATTERN,
                        rule_name="conflicting_arguments",
                        severity=Severity.HIGH,
                        resource=addr,
                        message=(
                            f"{addr} sets mutually exclusive arguments {joined} (ConflictsWith in "
                            "the provider schema) — terraform validate / apply will reject this "
                            "configuration"
                        ),
                        suggestion=f"Remove one of {joined} so only a single conflicting argument is set.",
                    )
                )
        return findings


# --- 3. invalid_aws_enum_or_type ------------------------------------------

_VALID_EKS_ACCESS_ENTRY_TYPES = frozenset(
    {
        "STANDARD",
        "EC2",  # The nodes of EKS Auto Mode.
        "EC2_LINUX",
        "EC2_WINDOWS",
        "FARGATE_LINUX",
        "HYBRID_LINUX",
        "HYPERPOD_LINUX",
    }
)
_VALID_DX_PRIVATE_VIF_MTUS = frozenset({"1500", "9001"})

#: Engines the AWS provider accepts on a classic RDS instance. `custom-*`
#: covers the RDS Custom variants (custom-oracle-ee, custom-sqlserver-*).
_VALID_RDS_INSTANCE_ENGINES = frozenset(
    {
        "mysql",
        "postgres",
        "mariadb",
        "oracle-se1",
        "oracle-se2",
        "oracle-se",
        "oracle-ee",
        "oracle-ee-cdb",
        "oracle-se2-cdb",
        "db2-ae",
        "db2-ce",
        "db2-se",
        "sqlserver-dev-ee",
        "sqlserver-ee",
        "sqlserver-se",
        "sqlserver-ex",
        "sqlserver-web",
    }
)

#: Engines the AWS provider accepts on an Aurora/RDS cluster.
_VALID_RDS_CLUSTER_ENGINES = frozenset(
    {
        "aurora-mysql",
        "aurora-postgresql",
        "aurora",
        "mysql",
        "postgres",
        "neptune",
    }
)

#: The newest generation of each series of RDS instance classes, read on 2026-12-23:
#: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Concepts.DBInstanceClass.Types.html
#: A class of that generation or a later one is never reported: AWS launches them faster than this
#: list is updated.
_NEWEST_RDS_GENERATION = {"c": 6, "m": 9, "r": 9, "t": 4, "x": 2, "z": 1}
#: Every class of the generations before the newest one.
_OLDER_RDS_CLASS_FAMILIES = frozenset(
    {
        *("m1", "m2", "m3", "m4", "m5", "m5d", "m6g", "m6gd", "m6i", "m6id", "m6idn", "m6in"),
        *("m7g", "m7i", "m8a", "m8g", "m8gd", "m8i", "m8id"),
        *("r3", "r4", "r5", "r5b", "r5d", "r5n", "r6g", "r6gd", "r6i", "r6id", "r6idn", "r6in"),
        *("r7g", "r7gd", "r7i", "r8a", "r8g", "r8gd", "r8i", "r8id"),
        *("t1", "t2", "t3", "x1", "x1e"),
    }
)
#: db.r6g.large, db.r8g.metal-24xl, and db.r5.large.tpc1.mem2x for Oracle.
_RDS_CLASS_RE = re.compile(
    r"db\.(?P<family>(?P<series>[a-z]+)(?P<generation>\d+)[a-z]*)"
    r"\.(?:nano|micro|small|medium|large|\d*xlarge|metal(?:-\d+xl)?)"
    r"(?:\.tpc\d\.mem\d+x)?"
)
_VAR_BOOL_DEFAULT_RE = re.compile(
    r'variable\s+"?([^"\s{]+)"?\s*\{[^}]*\btype\s*=\s*bool\b[^}]*\}', re.DOTALL
)
_VAR_DEFAULT_NUM_RE = re.compile(
    r'variable\s+"?([^"\s{]+)"?\s*\{[^}]*\bdefault\s*=\s*(\d+)\b[^}]*\}', re.DOTALL
)
_VAR_LOCAL_CACHE_DEFAULT_RE = re.compile(
    r'cache_type\s*=\s*(?:"LOCAL"|optional\s*\(\s*string\s*,\s*"LOCAL"\s*\))'
)


def _is_rds_instance_class(written: str) -> bool:
    if written == "db.serverless":
        return True
    found = _RDS_CLASS_RE.fullmatch(written)
    if found is None:
        return False
    newest = _NEWEST_RDS_GENERATION.get(found["series"])
    if newest is None:
        return False
    return int(found["generation"]) >= newest or found["family"] in _OLDER_RDS_CLASS_FAMILIES


def _module_source_blob(file_input: FileInput) -> str:
    parts: list[str] = []
    if file_input.module_sources:
        for src in file_input.module_sources.values():
            parts.append(src.decode("utf-8", errors="replace"))
    elif file_input.head_source:
        parts.append(file_input.head_source.decode("utf-8", errors="replace"))
    return "\n".join(parts)


class InvalidAwsEnumOrTypeRule:
    """Detect invalid AWS provider argument types, enums, and required nested siblings."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        module_blob = _module_source_blob(file_input)
        bool_vars = set(_VAR_BOOL_DEFAULT_RE.findall(module_blob))
        num_var_defaults = dict(_VAR_DEFAULT_NUM_RE.findall(module_blob))

        for res in file_input.head_resources:
            if res.kind != Kind.RESOURCE:
                continue
            addr = res.address()

            # 1. aws_eks_access_entry.type must be one of AWS's valid entry types (not "EC2").
            if res.type == "aws_eks_access_entry":
                type_attr = res.attributes.get("type")
                if (
                    type_attr is not None
                    and type_attr.is_literal
                    and type_attr.raw_value not in _VALID_EKS_ACCESS_ENTRY_TYPES
                ):
                    findings.append(
                        Finding(
                            file=file_input.path,
                            line=type_attr.range.start.line or res.def_range.start.line,
                            category=Category.TUTORIAL_PATTERN,
                            rule_name="invalid_aws_enum_or_type",
                            severity=Severity.HIGH,
                            resource=addr,
                            message=(
                                f'{addr} sets type = "{type_attr.raw_value}", which AWS EKS '
                                f"rejects — valid values are {sorted(_VALID_EKS_ACCESS_ENTRY_TYPES)}"
                            ),
                            suggestion='Use `type = "EC2_LINUX"` for Linux worker nodes or `"STANDARD"` for IAM principals.',
                        )
                    )

            # 2. aws_cognito_user_pool.deletion_protection expects "ACTIVE"/"INACTIVE", not bool.
            elif res.type == "aws_cognito_user_pool":
                dp_attr = res.attributes.get("deletion_protection")
                if dp_attr is not None:
                    rhs = _attr_rhs(file_input.head_source, dp_attr)
                    is_bool_lit = dp_attr.is_literal and dp_attr.raw_value in ("true", "false")
                    is_bool_var = rhs.startswith("var.") and rhs[4:] in bool_vars
                    if is_bool_lit or is_bool_var:
                        findings.append(
                            Finding(
                                file=file_input.path,
                                line=dp_attr.range.start.line or res.def_range.start.line,
                                category=Category.TUTORIAL_PATTERN,
                                rule_name="invalid_aws_enum_or_type",
                                severity=Severity.HIGH,
                                resource=addr,
                                message=(
                                    f"{addr} passes a boolean to `deletion_protection` — "
                                    'aws_cognito_user_pool requires string `"ACTIVE"` or `"INACTIVE"`'
                                ),
                                suggestion='Set `deletion_protection = var.deletion_protection ? "ACTIVE" : "INACTIVE"`.',
                            )
                        )

            # 3. aws_dx_private_virtual_interface.mtu only accepts 1500 or 9001 (8500 is Transit VIF).
            elif res.type == "aws_dx_private_virtual_interface":
                mtu_attr = res.attributes.get("mtu")
                if mtu_attr is not None:
                    rhs = _attr_rhs(file_input.head_source, mtu_attr)
                    mtu_val = (
                        mtu_attr.raw_value
                        if mtu_attr.is_literal
                        else (num_var_defaults.get(rhs[4:]) if rhs.startswith("var.") else None)
                    )
                    if mtu_val is not None and mtu_val not in _VALID_DX_PRIVATE_VIF_MTUS:
                        findings.append(
                            Finding(
                                file=file_input.path,
                                line=mtu_attr.range.start.line or res.def_range.start.line,
                                category=Category.TUTORIAL_PATTERN,
                                rule_name="invalid_aws_enum_or_type",
                                severity=Severity.HIGH,
                                resource=addr,
                                message=(
                                    f"{addr} resolves `mtu` to {mtu_val}, which AWS rejects for "
                                    "Private Virtual Interfaces (only 1500 or 9001 are valid; 8500 "
                                    "is only valid on Transit VIFs)"
                                ),
                                suggestion="Use `mtu = 1500` or `mtu = 9001` for `aws_dx_private_virtual_interface`.",
                            )
                        )

            # 4. aws_msk_cluster: `tls` is not a valid attribute inside encryption_in_transit.
            elif res.type == "aws_msk_cluster":
                for block in res.blocks:
                    if block.type != "encryption_info":
                        continue
                    for sub in block.blocks:
                        if sub.type == "encryption_in_transit" and "tls" in sub.attributes:
                            tls_attr = sub.attributes["tls"]
                            findings.append(
                                Finding(
                                    file=file_input.path,
                                    line=tls_attr.range.start.line or sub.range.start.line,
                                    category=Category.UNKNOWN_ATTRIBUTE,
                                    rule_name="invalid_aws_enum_or_type",
                                    severity=Severity.HIGH,
                                    resource=addr,
                                    message=(
                                        f'{addr} sets unknown attribute "tls" inside '
                                        "`encryption_info.encryption_in_transit` — only "
                                        "`client_broker` and `in_cluster` are valid"
                                    ),
                                    suggestion='Remove `tls` and use `client_broker = "TLS"` and `in_cluster = true`.',
                                )
                            )

            # 5. aws_codebuild_project: cache { type = "LOCAL" } requires `modes`.
            elif res.type == "aws_codebuild_project":
                for block in res.blocks:
                    if block.type != "cache":
                        continue
                    if "modes" in block.attributes:
                        continue
                    type_attr = block.attributes.get("type")
                    if type_attr is None:
                        continue
                    rhs = _attr_rhs(file_input.head_source, type_attr)
                    is_local = (type_attr.is_literal and type_attr.raw_value == "LOCAL") or (
                        "cache_type" in rhs
                        and bool(_VAR_LOCAL_CACHE_DEFAULT_RE.search(module_blob))
                    )
                    if is_local:
                        findings.append(
                            Finding(
                                file=file_input.path,
                                line=block.range.start.line or res.def_range.start.line,
                                category=Category.TUTORIAL_PATTERN,
                                rule_name="invalid_aws_enum_or_type",
                                severity=Severity.HIGH,
                                resource=addr,
                                message=(
                                    f'{addr} configures `cache` with `type = "LOCAL"` without '
                                    "`modes` — AWS CodeBuild rejects LOCAL cache unless at least "
                                    "one local cache mode is specified"
                                ),
                                suggestion='Add `modes = ["LOCAL_DOCKER_LAYER_CACHE", "LOCAL_SOURCE_CACHE"]` when `type = "LOCAL"`.',
                            )
                        )

            # 6. RDS engine names: an invented engine fails at apply time.
            if res.type in ("aws_db_instance", "aws_rds_cluster"):
                engine_attr = res.attributes.get("engine")
                if engine_attr is not None and engine_attr.is_literal and engine_attr.raw_value:
                    engine = engine_attr.raw_value
                    valid = (
                        _VALID_RDS_INSTANCE_ENGINES
                        if res.type == "aws_db_instance"
                        else _VALID_RDS_CLUSTER_ENGINES
                    )
                    if engine not in valid and not engine.startswith("custom-"):
                        findings.append(
                            Finding(
                                file=file_input.path,
                                line=engine_attr.range.start.line or res.def_range.start.line,
                                category=Category.TUTORIAL_PATTERN,
                                rule_name="invalid_aws_enum_or_type",
                                severity=Severity.HIGH,
                                resource=addr,
                                message=(
                                    f'{addr} sets engine = "{engine}", which is not a valid '
                                    f"engine for {res.type} — valid values are "
                                    f"{sorted(valid)} and the `custom-*` RDS Custom variants"
                                ),
                                suggestion=(
                                    "Use a documented engine (e.g. `postgres`, `mysql`, "
                                    "`aurora-postgresql`) — verify against the provider docs."
                                ),
                            )
                        )

            # 7. RDS/Aurora instance classes: family and size must both exist.
            if res.type in ("aws_db_instance", "aws_rds_cluster_instance"):
                cls_attr = res.attributes.get("instance_class")
                if cls_attr is not None and cls_attr.is_literal and cls_attr.raw_value:
                    cls = cls_attr.raw_value
                    if not _is_rds_instance_class(cls):
                        findings.append(
                            Finding(
                                file=file_input.path,
                                line=cls_attr.range.start.line or res.def_range.start.line,
                                category=Category.TUTORIAL_PATTERN,
                                rule_name="invalid_aws_enum_or_type",
                                severity=Severity.HIGH,
                                resource=addr,
                                message=(
                                    f'{addr} sets instance_class = "{cls}", which is not a '
                                    "valid RDS/Aurora instance class — the apply fails with "
                                    "InvalidDBInstanceClass"
                                ),
                                suggestion=(
                                    "Use a documented class such as `db.t3.micro`, "
                                    "`db.t4g.medium`, or a `db.r6g.*` class."
                                ),
                            )
                        )

        return findings


# --- 4. hallucinated_exported_attribute -----------------------------------

#: (regex matching invalid exported attribute reference, message, suggestion)
_HALLUCINATED_EXPORTED_ATTRS: tuple[tuple[re.Pattern[str], str, str], ...] = (
    (
        re.compile(
            r"\b(aws_apigatewayv2_domain_name\.[a-zA-Z0-9_-]+(?:\[[^\]]+\])?\.domain_name_configuration(?:\[[^\]]+\])?)\.target\b"
        ),
        "attribute `.target` does not exist on `aws_apigatewayv2_domain_name.domain_name_configuration` — use `.target_domain_name`",
        "Replace `.target` with `.target_domain_name`.",
    ),
    (
        re.compile(
            r"\b(aws_securityhub_standards_subscription\.[a-zA-Z0-9_-]+(?:\[[^\]]+\])?)\.arn\b"
        ),
        "`aws_securityhub_standards_subscription` does not export `.arn` — use `.id` (which is the subscription ARN)",
        "Replace `.arn` with `.id`.",
    ),
    (
        re.compile(
            r"\b(aws_prometheus_rule_group_namespace\.[a-zA-Z0-9_-]+(?:\[[^\]]+\])?)\.arn\b"
        ),
        "`aws_prometheus_rule_group_namespace` does not export `.arn` — use `.id`",
        "Replace `.arn` with `.id`.",
    ),
    (
        re.compile(
            r"\b(aws_api_gateway_rest_api\.[a-zA-Z0-9_-]+(?:\[[^\]]+\])?)\.execute_api_url\b"
        ),
        "`aws_api_gateway_rest_api` does not export `.execute_api_url` — use `aws_api_gateway_stage.<name>.invoke_url`",
        "Use `aws_api_gateway_stage.<name>.invoke_url` instead.",
    ),
    (
        re.compile(r"\b(aws_sqs_queue\.[a-zA-Z0-9_-]+(?:\[[^\]]+\])?)\.queue_url\b"),
        "`aws_sqs_queue` does not export `.queue_url` — use `.url`",
        "Replace `.queue_url` with `.url`.",
    ),
    (
        re.compile(r"\b(aws_rds_cluster\.[a-zA-Z0-9_-]+(?:\[[^\]]+\])?)\.writer_endpoint\b"),
        "`aws_rds_cluster` does not export `.writer_endpoint` — use `.endpoint`",
        "Replace `.writer_endpoint` with `.endpoint`.",
    ),
    (
        re.compile(r"\b(aws_s3_bucket\.[a-zA-Z0-9_-]+(?:\[[^\]]+\])?)\.name\b"),
        "`aws_s3_bucket` does not export `.name` — use `.bucket` or `.id`",
        "Replace `.name` with `.bucket`.",
    ),
)

_FOR_ALIAS_ATTR_RE: tuple[tuple[str, str, str, str], ...] = (
    (
        "aws_securityhub_standards_subscription",
        "arn",
        "`aws_securityhub_standards_subscription` does not export `.arn` — use `.id`",
        "Replace `.arn` with `.id`.",
    ),
    (
        "aws_prometheus_rule_group_namespace",
        "arn",
        "`aws_prometheus_rule_group_namespace` does not export `.arn` — use `.id`",
        "Replace `.arn` with `.id`.",
    ),
)

_FOR_LOOP_RE = re.compile(
    r"\bfor\s+(?:[a-zA-Z0-9_]+\s*,\s*)?([a-zA-Z0-9_]+)\s+in\s+((?:aws_[a-z0-9_]+)\.[a-zA-Z0-9_-]+)\s*:"
)


class HallucinatedExportedAttributeRule:
    """Detect references to non-existent exported attributes on AWS resources (e.g. in outputs.tf)."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        if not file_input.head_source:
            return []
        text = file_input.head_source.decode("utf-8", errors="replace")
        findings: list[Finding] = []
        reported: set[tuple[int, str]] = set()

        for pattern, msg, suggestion in _HALLUCINATED_EXPORTED_ATTRS:
            for match in pattern.finditer(text):
                line = text.count("\n", 0, match.start()) + 1
                ref = match.group(1)
                key = (line, ref)
                if key in reported:
                    continue
                reported.add(key)
                findings.append(
                    Finding(
                        file=file_input.path,
                        line=line,
                        category=Category.UNKNOWN_ATTRIBUTE,
                        rule_name="hallucinated_exported_attribute",
                        severity=Severity.HIGH,
                        resource=ref,
                        message=f"{ref}: {msg}",
                        suggestion=suggestion,
                    )
                )

        # Also catch `for k, v in aws_<type>.<name> : ... => v.<bad_attr>` expressions.
        for loop_match in _FOR_LOOP_RE.finditer(text):
            val_var = loop_match.group(1)
            res_addr = loop_match.group(2)
            res_type = res_addr.split(".", 1)[0]
            # Inspect the remainder of the for-expression (up to closing `}` or `]`).
            tail_start = loop_match.end()
            tail = text[tail_start : tail_start + 240]
            for bad_type, bad_attr, msg, suggestion in _FOR_ALIAS_ATTR_RE:
                if res_type != bad_type:
                    continue
                attr_match = re.search(rf"\b{re.escape(val_var)}\.{bad_attr}\b", tail)
                if attr_match is None:
                    continue
                abs_pos = tail_start + attr_match.start()
                line = text.count("\n", 0, abs_pos) + 1
                key = (line, res_addr)
                if key in reported:
                    continue
                reported.add(key)
                findings.append(
                    Finding(
                        file=file_input.path,
                        line=line,
                        category=Category.UNKNOWN_ATTRIBUTE,
                        rule_name="hallucinated_exported_attribute",
                        severity=Severity.HIGH,
                        resource=res_addr,
                        message=f"{res_addr} (via `{val_var}.{bad_attr}`): {msg}",
                        suggestion=suggestion,
                    )
                )

        return findings
