"""Structural HCL, hallucinated resource, IAM/OIDC, API Gateway, and retired-service detectors.

These rules catch the highest-impact structural, security, and provider hallucination errors
produced by AI coding agents when writing multi-module Terraform configurations.
"""

from __future__ import annotations

import re
from pathlib import Path

from ..parser import Kind, Resource
from ..report.finding import Category, Finding, Severity
from ..schema import KnowledgeBase
from .ai_patterns import _line_of_offset, _resource_at_line, _strip_comments
from .aws_graph import ModuleGraph
from .base import FileInput
from .cross_resource import _attr_text, _module_context
from .known_aws import (
    AWS_TYPE_ALIASES,
    DATA_ONLY_AWS_TYPES,
    KNOWN_AWS_MANAGED_POLICIES,
    KNOWN_AWS_RESOURCE_TYPES,
    closest_known,
)
from .localtext import with_locals_written_out, written_locals
from .validity import parse_body

# --- 1. hallucinated_resource_type ----------------------------------------

#: Non-existent or data-source-only AWS resource types frequently hallucinated by LLMs.
_HALLUCINATED_RESOURCE_TYPES: dict[str, str] = {
    "aws_alarm": "use `aws_cloudwatch_metric_alarm`",
    "aws_eventbridge_rule": "use `aws_cloudwatch_event_rule`",
    "aws_eventbridge_target": "use `aws_cloudwatch_event_target`",
    "aws_codepipeline_source_action": "define stages/actions inline inside `aws_codepipeline`",
    "aws_codepipeline_build_action": "define stages/actions inline inside `aws_codepipeline`",
    "aws_codepipeline_deploy_action": "define stages/actions inline inside `aws_codepipeline`",
    "aws_codepipeline_artifact_type": "use `artifact_store` inside `aws_codepipeline`",
    "aws_route53_zone_web_acl_association": (
        "Route 53 zones do not attach WAF ACLs; use `aws_wafv2_web_acl_association` on ALB/API GW/CloudFront"
    ),
    "aws_dynamodb_table_artifact": "does not exist — use `aws_backup_plan` / `aws_backup_selection`",
    "aws_mks_configuration_revision": "typo (`mks` vs `msk`) — use `aws_msk_configuration`",
    "aws_subnet_group": "use `aws_db_subnet_group` or `aws_elasticache_subnet_group`",
    "aws_eks_cluster_auth": 'is a data source only — declare `data "aws_eks_cluster_auth"` instead of `resource`',
    "aws_iam_policy_document": 'is a data source only — declare `data "aws_iam_policy_document"` instead of `resource`',
    "aws_caller_identity": 'is a data source only — declare `data "aws_caller_identity"` instead of `resource`',
    "aws_availability_zones": 'is a data source only — declare `data "aws_availability_zones"` instead of `resource`',
    "aws_s3_bucket_encryption": "use `aws_s3_bucket_server_side_encryption_configuration`",
    "aws_rds_instance": "use `aws_db_instance`",
    "aws_ec2_instance": "use `aws_instance`",
    "aws_lambda": "use `aws_lambda_function`",
    "aws_waf_web_acl_rule": "define rules inline inside `aws_wafv2_web_acl`",
}

_HALLUCINATED_REF_RE = re.compile(
    r"\b("
    + "|".join(re.escape(k) for k in ("aws_mks_configuration_revision",))
    + r")\.[a-zA-Z0-9_-]+"
)


def _resembling_known_type(unknown: str) -> str | None:
    """A documented type `unknown` closely resembles, or None.

    Only called for `aws_*` types absent from the documented referential, so a
    provider release newer than the snapshot cannot produce a finding unless the
    new type also looks like a typo or an affixed variant of a known one.
    """
    suggestion = closest_known(unknown, KNOWN_AWS_RESOURCE_TYPES, 3)
    if suggestion is not None:
        return suggestion
    # An affixed variant of a known type: `aws_s3_bucket_secure`,
    # `aws_db_instance_v2`. Real new types rarely extend a known name by a few
    # characters, while invented ones do it constantly.
    affixed = [
        known
        for known in KNOWN_AWS_RESOURCE_TYPES
        if (unknown.startswith(known + "_") and len(unknown) - len(known) <= 9)
        or (known.startswith(unknown + "_") and len(known) - len(unknown) <= 10)
    ]
    return min(affixed, key=lambda known: (abs(len(known) - len(unknown)), known), default=None)


def guidance_for_unknown_type(res_type: str) -> str | None:
    """Explain an undocumented `aws_*` type, or None when it looks genuine.

    Types the provider documents are never questioned. A type documented only
    as a data source is an AI error when used as a managed resource. Retired
    service families (WAF Classic) are owned by their own rule. Anything else
    is reported only when it resembles a documented type, so an
    unfamiliar-but-real type stays silent.
    """
    if res_type in KNOWN_AWS_RESOURCE_TYPES or res_type in AWS_TYPE_ALIASES:
        return None
    if res_type in DATA_ONLY_AWS_TYPES:
        return 'is a data source only — declare `data "' + res_type + '"` instead of `resource`'
    if res_type.startswith(("aws_waf_", "aws_wafregional_")):
        # Retired, not hallucinated: deprecated_waf_classic reports these.
        return None
    resembling = _resembling_known_type(res_type)
    if resembling is None:
        return None
    return (
        f"is not a documented AWS provider type — did you mean `{resembling}`? "
        "verify against the provider docs"
    )


class HallucinatedResourceTypeRule:
    """Detect non-existent or data-only AWS resource types frequently hallucinated by LLMs."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        reported: set[tuple[int, str]] = set()
        for res in file_input.head_resources:
            if res.kind != Kind.RESOURCE:
                continue
            guidance = _HALLUCINATED_RESOURCE_TYPES.get(res.type)
            if guidance is None and res.type.startswith("aws_"):
                guidance = guidance_for_unknown_type(res.type)
            if guidance is None:
                continue
            addr = res.address()
            key = (res.def_range.start.line, res.type)
            reported.add(key)
            findings.append(
                Finding(
                    file=file_input.path,
                    line=res.def_range.start.line,
                    category=Category.TUTORIAL_PATTERN,
                    rule_name="hallucinated_resource_type",
                    severity=Severity.HIGH,
                    resource=addr,
                    message=(
                        f'Resource type "{res.type}" does not exist in the Terraform AWS provider '
                        f"({guidance})"
                    ),
                    suggestion=f"Replace `{res.type}`: {guidance}.",
                )
            )

        # Also catch hallucinated references like `aws_mks_configuration_revision.primary.revision`.
        if file_input.head_source:
            cleaned = "\n".join(
                _strip_comments(file_input.head_source.decode("utf-8", errors="replace"))
            )
            for match in _HALLUCINATED_REF_RE.finditer(cleaned):
                rtype = match.group(1)
                line = _line_of_offset(cleaned, match.start())
                if (line, rtype) in reported:
                    continue
                guidance = _HALLUCINATED_RESOURCE_TYPES[rtype]
                findings.append(
                    Finding(
                        file=file_input.path,
                        line=line,
                        category=Category.TUTORIAL_PATTERN,
                        rule_name="hallucinated_resource_type",
                        severity=Severity.HIGH,
                        resource=_resource_at_line(file_input.head_resources, line)
                        or file_input.path,
                        message=(f'Reference to non-existent resource type "{rtype}" ({guidance})'),
                        suggestion=f"Replace `{rtype}`: {guidance}.",
                    )
                )
        return findings


# --- 2. duplicate_block_declaration ---------------------------------------

_VARIABLE_BLOCK_RE = re.compile(r'^\s*variable\s+"?([^"\s{]+)"?\s*\{', re.MULTILINE)


def _backend_lines(path: str, source: bytes) -> list[int]:
    """The line of each `backend` block. Read from the parsed file: without quotes, the text
    `backend name {` is also how Varnish configurations inside a heredoc start."""
    body = parse_body(path, source)
    if body is None:
        return []
    return [
        backend.type_range.start.line
        for terraform in body.blocks_of_type("terraform")
        for backend in terraform.body.blocks_of_type("backend")
    ]


class DuplicateBlockDeclarationRule:
    """Detect duplicate `backend` or `variable` declarations across a module directory."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        if not file_input.head_source:
            return []
        _, sources = _module_context(file_input)
        findings: list[Finding] = []

        # Collect backend and variable declarations across all sibling .tf files (deterministic order).
        backend_locs: list[tuple[str, int]] = []
        var_locs: dict[str, list[tuple[str, int]]] = {}
        for path, raw in sorted(sources.items()):
            backend_locs.extend((path, line) for line in _backend_lines(path, raw))
            if b"variable" not in raw:
                continue
            cleaned = "\n".join(_strip_comments(raw.decode("utf-8", errors="replace")))
            for m in _VARIABLE_BLOCK_RE.finditer(cleaned):
                var_locs.setdefault(m.group(1), []).append(
                    (path, _line_of_offset(cleaned, m.start()))
                )

        if len(backend_locs) > 1:
            first_path, first_line = backend_locs[0]
            for path, line in backend_locs[1:]:
                if path != file_input.path:
                    continue
                findings.append(
                    Finding(
                        file=file_input.path,
                        line=line,
                        category=Category.TUTORIAL_PATTERN,
                        rule_name="duplicate_block_declaration",
                        severity=Severity.HIGH,
                        resource="terraform.backend",
                        message=(
                            f"Duplicate terraform backend block (already declared at "
                            f"{first_path}:{first_line}) — Terraform allows at most one backend "
                            "per module"
                        ),
                        suggestion="Keep a single backend block in backend.tf and remove duplicates.",
                    )
                )

        for var_name, locs in sorted(var_locs.items()):
            if len(locs) <= 1:
                continue
            first_path, first_line = locs[0]
            for path, line in locs[1:]:
                if path != file_input.path:
                    continue
                findings.append(
                    Finding(
                        file=file_input.path,
                        line=line,
                        category=Category.TUTORIAL_PATTERN,
                        rule_name="duplicate_block_declaration",
                        severity=Severity.HIGH,
                        resource=f"var.{var_name}",
                        message=(
                            f'Duplicate variable "{var_name}" (already declared at '
                            f"{first_path}:{first_line}) — terraform validate will fail"
                        ),
                        suggestion=f'Keep a single `variable "{var_name}"` declaration per module.',
                    )
                )

        return findings


# --- 3. dynamic_module_source ---------------------------------------------


class DynamicModuleSourceRule:
    """Detect `module` blocks whose `source` contains an interpolation (`${...}`)."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        _, sources = _module_context(file_input)
        findings: list[Finding] = []
        for res in file_input.head_resources:
            if res.kind != Kind.MODULE:
                continue
            src = res.attributes.get("source")
            if src is None:
                continue
            src_text = _attr_text(sources, res, src)
            if "${" not in src_text:
                continue
            addr = res.address()
            findings.append(
                Finding(
                    file=file_input.path,
                    line=src.range.start.line or res.def_range.start.line,
                    category=Category.TUTORIAL_PATTERN,
                    rule_name="dynamic_module_source",
                    severity=Severity.HIGH,
                    resource=addr,
                    message=(
                        f"{addr} uses a dynamic interpolation in `source` ({src_text.strip()}) — "
                        "Terraform requires module sources to be static string literals evaluated "
                        "during terraform init"
                    ),
                    suggestion="Use a static module source path (e.g. separate env root directories).",
                )
            )
        return findings


# --- 4. missing_local_module_path -----------------------------------------


class MissingLocalModulePathRule:
    """Detect local `module` `source` paths (`./...` or `../...`) that do not exist on disk."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        if not file_input.repo_dir:
            return []
        base_dir = (Path(file_input.repo_dir) / Path(file_input.path).parent).resolve()
        repo_root = Path(file_input.repo_dir).resolve()
        findings: list[Finding] = []
        for res in file_input.head_resources:
            if res.kind != Kind.MODULE:
                continue
            src = res.attributes.get("source")
            if src is None or not src.is_literal:
                continue
            val = src.raw_value
            if val.startswith(("/Users/", "/home/")) and not Path(val).is_dir():
                findings.append(
                    Finding(
                        file=file_input.path,
                        line=src.range.start.line or res.def_range.start.line,
                        category=Category.TUTORIAL_PATTERN,
                        rule_name="missing_local_module_path",
                        severity=Severity.HIGH,
                        resource=res.address(),
                        message=(
                            f'{res.address()} reads its module from "{val}", a folder of one '
                            "person's computer — terraform init fails everywhere else"
                        ),
                        suggestion="Name the module by its path in the repository or by its URL.",
                    )
                )
                continue
            if not (val.startswith("./") or val.startswith("../")):
                continue
            if "${" in val or ".terraform" in Path(val).parts:
                continue  # `terraform init` writes what is under .terraform.
            target = (base_dir / val).resolve()
            # Stay inside repo_root when checking existence.
            try:
                target.relative_to(repo_root)
            except ValueError:
                continue
            if target.is_dir():
                continue
            addr = res.address()
            findings.append(
                Finding(
                    file=file_input.path,
                    line=src.range.start.line or res.def_range.start.line,
                    category=Category.TUTORIAL_PATTERN,
                    rule_name="missing_local_module_path",
                    severity=Severity.HIGH,
                    resource=addr,
                    message=(
                        f'{addr} references local module path "{val}", which does not exist '
                        f"relative to {Path(file_input.path).parent or '.'} — terraform init will fail"
                    ),
                    suggestion="Fix the relative path (e.g. `../../modules/...`).",
                )
            )
        return findings


# --- 5. invalid_cross_module_reference ------------------------------------

# Not after a dot: `gitlab_project.modules.id` reads a resource named "modules".
_PLURAL_MODULES_REF_RE = re.compile(r"(?<!\.)\bmodules\.([a-zA-Z0-9_-]+)\.([a-zA-Z0-9_-]+)")


class InvalidCrossModuleReferenceRule:
    """Detect `modules.<name>.<attr>` typos (Terraform uses singular `module.<name>.<output>`)."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        if not file_input.head_source:
            return []
        cleaned = "\n".join(
            _strip_comments(file_input.head_source.decode("utf-8", errors="replace"))
        )
        findings: list[Finding] = []
        for match in _PLURAL_MODULES_REF_RE.finditer(cleaned):
            # Ignore inside double-quoted strings (e.g. a path like "modules.foo.bar").
            line_start = cleaned.rfind("\n", 0, match.start()) + 1
            prefix = cleaned[line_start : match.start()]
            if prefix.count('"') % 2 == 1:
                continue
            line = _line_of_offset(cleaned, match.start())
            findings.append(
                Finding(
                    file=file_input.path,
                    line=line,
                    category=Category.TUTORIAL_PATTERN,
                    rule_name="invalid_cross_module_reference",
                    severity=Severity.HIGH,
                    resource=_resource_at_line(file_input.head_resources, line) or file_input.path,
                    message=(
                        f"`{match.group(0)}` uses plural `modules.` — Terraform has no `modules` "
                        "namespace; pass values into child modules via input variables or use "
                        f"singular `module.{match.group(1)}.{match.group(2)}`"
                    ),
                    suggestion=f"Declare an input variable or use `module.{match.group(1)}.{match.group(2)}`.",
                )
            )
        return findings


# --- 6. iam_policy_attachment_exclusive -----------------------------------


_OWN_POLICY_RE = re.compile(r"(?<![\w.])aws_iam_policy\.([\w-]+)")


def _attaches_its_own_policy(graph: ModuleGraph, attachment: Resource) -> bool:
    """Whether the policy is created by this module and attached nowhere else in it: there is then
    nothing to detach, until someone attaches the policy elsewhere."""
    policy_arn = attachment.attributes.get("policy_arn")
    if policy_arn is None:
        return False
    policies = set(_OWN_POLICY_RE.findall(graph.value_text(attachment, policy_arn)))
    if len(policies) != 1:
        return False
    attached_elsewhere = {
        name
        for resource in graph.resources
        if resource.address() != attachment.address() and "policy_arn" in resource.attributes
        for name in _OWN_POLICY_RE.findall(
            graph.value_text(resource, resource.attributes["policy_arn"])
        )
    }
    return policies.isdisjoint(attached_elsewhere)


class IamPolicyAttachmentExclusiveRule:
    """Detect `aws_iam_policy_attachment` which exclusively manages a policy account-wide."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        graph = ModuleGraph(file_input)
        for res in file_input.head_resources:
            if res.kind != Kind.RESOURCE or res.type != "aws_iam_policy_attachment":
                continue
            addr = res.address()
            attached_here_only = _attaches_its_own_policy(graph, res)
            findings.append(
                Finding(
                    file=file_input.path,
                    line=res.def_range.start.line,
                    category=Category.PERMISSIVE_IAM,
                    rule_name="iam_policy_attachment_exclusive",
                    severity=Severity.MEDIUM if attached_here_only else Severity.HIGH,
                    resource=addr,
                    message=(
                        f"{addr} uses `aws_iam_policy_attachment`, which takes exclusive ownership "
                        "of the policy across the entire AWS account and detaches it from every "
                        "other role, user, or environment on apply"
                    ),
                    suggestion=(
                        "Use `aws_iam_role_policy_attachment`, `aws_iam_user_policy_attachment`, "
                        "or `aws_iam_group_policy_attachment` instead."
                    ),
                )
            )
        return findings


# --- 7. iam_oidc_missing_condition ----------------------------------------

_FEDERATED_OIDC_RE = re.compile(
    r'"?Federated"?\s*[:=]\s*"([^"]*(?:oidc-provider/|token\.actions\.githubusercontent\.com|cognito-identity\.amazonaws\.com)[^"]*)"',
    re.IGNORECASE,
)


class IamOidcMissingConditionRule:
    """Detect IAM OIDC/Federated trust policies with no `Condition` restricting `sub`/`aud`."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        _, sources = _module_context(file_input)
        locals_by_name = written_locals(sources)
        findings: list[Finding] = []
        for res in file_input.head_resources:
            if res.kind != Kind.RESOURCE or res.type != "aws_iam_role":
                continue
            trust = res.attributes.get("assume_role_policy")
            if trust is None:
                continue
            trust_text = with_locals_written_out(_attr_text(sources, res, trust), locals_by_name)
            match = _FEDERATED_OIDC_RE.search(trust_text)
            if match is None:
                continue
            if re.search(r'"?\bCondition"?\s*[:=]', trust_text, re.IGNORECASE):
                continue
            addr = res.address()
            findings.append(
                Finding(
                    file=file_input.path,
                    line=trust.range.start.line or res.def_range.start.line,
                    category=Category.PERMISSIVE_IAM,
                    rule_name="iam_oidc_missing_condition",
                    severity=Severity.CRITICAL,
                    resource=addr,
                    message=(
                        f"{addr} trusts federated OIDC provider `{match.group(1)}` with no "
                        "`Condition` block — any identity from that provider can assume this role"
                    ),
                    suggestion=(
                        "Add a `Condition` restricting `:sub` and `:aud` (e.g. StringEquals / "
                        "StringLike on the expected repository, branch, or service account)."
                    ),
                )
            )
        return findings


# --- 8. iam_example_account_id --------------------------------------------

_EXAMPLE_ACCOUNT_ID_RE = re.compile(
    r'(?:arn:aws[a-z-]*:iam::|"|\b)(111122223333|444455556666)(?::|"|\b)'
)


class IamExampleAccountIdRule:
    """Detect AWS documentation placeholder account IDs (`111122223333`, `444455556666`)."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        if not file_input.head_source:
            return []
        cleaned = "\n".join(
            _strip_comments(file_input.head_source.decode("utf-8", errors="replace"))
        )
        findings: list[Finding] = []
        reported: set[tuple[str, str]] = set()
        for match in _EXAMPLE_ACCOUNT_ID_RE.finditer(cleaned):
            acct = match.group(1)
            line = _line_of_offset(cleaned, match.start(1))
            resource = _resource_at_line(file_input.head_resources, line) or file_input.path
            if (resource, acct) in reported:
                continue  # A policy names the same account in several places.
            reported.add((resource, acct))
            findings.append(
                Finding(
                    file=file_input.path,
                    line=line,
                    category=Category.PERMISSIVE_IAM,
                    rule_name="iam_example_account_id",
                    severity=Severity.HIGH,
                    resource=resource,
                    message=(
                        f'AWS documentation placeholder account ID "{acct}" is hardcoded — '
                        "trusting or targeting a dummy account ID is a copy-paste / AI bug"
                    ),
                    suggestion="Use `data.aws_caller_identity.current.account_id` or a required variable.",
                )
            )
        return findings


# --- 9. iam_unknown_aws_managed_policy ------------------------------------

#: Frequently hallucinated AWS managed policy names -> real AWS managed policy name.
#: Every key must be a name the provider never ships: a wrong entry here would
#: flag a real policy, while a missing entry only means "no finding".
_HALLUCINATED_AWS_MANAGED_POLICIES: dict[str, str] = {
    "AmazonEKNodePolicy": "AmazonEKSWorkerNodePolicy",
    "AmazonEKSNodePolicy": "AmazonEKSWorkerNodePolicy",
    "AmazonEKSClusterAdminPolicy": "AmazonEKSClusterPolicy",
    "AmazonECSTaskExecutionPolicy": "service-role/AmazonECSTaskExecutionRolePolicy",
    "AmazonECSTaskExecutionRolePolicy": "service-role/AmazonECSTaskExecutionRolePolicy",
    "AmazonS3ReadOnly": "AmazonS3ReadOnlyAccess",
    "AmazonS3Full": "AmazonS3FullAccess",
    "AmazonEC2Full": "AmazonEC2FullAccess",
    "AWSLambdaExecutionRole": "service-role/AWSLambdaBasicExecutionRole",
    "AWSLambdaBasicExecutionRole": "service-role/AWSLambdaBasicExecutionRole",
    "AmazonECSFullAccess": "AmazonECS_FullAccess",
    "CloudWatchLogsFull": "CloudWatchLogsFullAccess",
}

_AWS_MANAGED_POLICY_RE = re.compile(
    r"arn:aws[a-z-]*:iam::aws:policy/(?:service-role/)?([a-zA-Z0-9_+=,.@-]+)"
)


class IamUnknownAwsManagedPolicyRule:
    """Detect hallucinated AWS managed policy ARNs (e.g. `AmazonEKNodePolicy`)."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        if not file_input.head_source:
            return []
        cleaned = "\n".join(
            _strip_comments(file_input.head_source.decode("utf-8", errors="replace"))
        )
        findings: list[Finding] = []
        for match in _AWS_MANAGED_POLICY_RE.finditer(cleaned):
            pol_name = match.group(1)
            # `service-role/` is part of the real ARN for service-linked role
            # policies: a documented name used with its prefix is correct, not
            # a hallucination missing it.
            if (
                "service-role/" in match.group(0)
                and f"service-role/{pol_name}" in KNOWN_AWS_MANAGED_POLICIES
            ):
                continue
            real = _HALLUCINATED_AWS_MANAGED_POLICIES.get(pol_name)
            if real is None and pol_name not in KNOWN_AWS_MANAGED_POLICIES:
                # Not a documented policy and not a known hallucination: suggest
                # only within a typo distance, so an unfamiliar-but-real policy
                # stays silent.
                real = closest_known(pol_name, KNOWN_AWS_MANAGED_POLICIES, 2)
            if real is None:
                continue
            line = _line_of_offset(cleaned, match.start())
            findings.append(
                Finding(
                    file=file_input.path,
                    line=line,
                    category=Category.PERMISSIVE_IAM,
                    rule_name="iam_unknown_aws_managed_policy",
                    severity=Severity.HIGH,
                    resource=_resource_at_line(file_input.head_resources, line) or file_input.path,
                    message=(
                        f'AWS managed policy "{match.group(0)}" does not exist — '
                        f'did you mean "arn:aws:iam::aws:policy/{real}"?'
                    ),
                    suggestion=f'Replace with "arn:aws:iam::aws:policy/{real}".',
                )
            )
        return findings


# --- 10. api_gateway_no_auth ----------------------------------------------

_MUTATING_HTTP_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE", "ANY"})


class ApiGatewayNoAuthRule:
    """Detect `aws_api_gateway_method` with `authorization = "NONE"` on mutating HTTP methods."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for res in file_input.head_resources:
            if res.kind != Kind.RESOURCE or res.type != "aws_api_gateway_method":
                continue
            auth = res.attributes.get("authorization")
            method = res.attributes.get("http_method")
            if auth is None or auth.raw_value.upper() != "NONE":
                continue
            if method is None or method.raw_value.upper() not in _MUTATING_HTTP_METHODS:
                continue
            addr = res.address()
            findings.append(
                Finding(
                    file=file_input.path,
                    line=auth.range.start.line or res.def_range.start.line,
                    category=Category.PUBLIC_EXPOSURE,
                    rule_name="api_gateway_no_auth",
                    severity=Severity.HIGH,
                    resource=addr,
                    message=(
                        f"{addr} exposes HTTP {method.raw_value.upper()} with authorization = "
                        '"NONE" — mutating API endpoints should require IAM, Cognito, or a '
                        "custom authorizer"
                    ),
                    suggestion='Set `authorization = "AWS_IAM"`, `"COGNITO_USER_POOLS"`, or `"CUSTOM"` with an `authorizer_id`.',
                )
            )
        return findings


# --- 11. api_gateway_timestamp_redeploy -----------------------------------


class ApiGatewayTimestampRedeployRule:
    """Detect `timestamp()` in `aws_api_gateway_deployment.triggers` (recreates on every apply)."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        _, sources = _module_context(file_input)
        findings: list[Finding] = []
        for res in file_input.head_resources:
            if res.kind != Kind.RESOURCE or res.type != "aws_api_gateway_deployment":
                continue
            triggers = res.attributes.get("triggers")
            if triggers is None:
                continue
            trig_text = _attr_text(sources, res, triggers)
            if "timestamp(" not in trig_text:
                continue
            addr = res.address()
            findings.append(
                Finding(
                    file=file_input.path,
                    line=triggers.range.start.line or res.def_range.start.line,
                    category=Category.TUTORIAL_PATTERN,
                    rule_name="api_gateway_timestamp_redeploy",
                    severity=Severity.MEDIUM,
                    resource=addr,
                    message=(
                        f"{addr} uses `timestamp()` in `triggers` — Terraform will destroy and "
                        "recreate the API Gateway deployment on every single apply, causing "
                        "perpetual drift"
                    ),
                    suggestion="Hash the API definition resources instead: `sha1(jsonencode([...]))`.",
                )
            )
        return findings


# --- 12. deprecated_waf_classic -------------------------------------------


class DeprecatedWafClassicRule:
    """Detect retired AWS WAF Classic resources (`aws_waf_*`, `aws_wafregional_*`)."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for res in file_input.head_resources:
            if res.kind != Kind.RESOURCE:
                continue
            if not (res.type.startswith("aws_waf_") or res.type.startswith("aws_wafregional_")):
                continue
            addr = res.address()
            findings.append(
                Finding(
                    file=file_input.path,
                    line=res.def_range.start.line,
                    category=Category.TUTORIAL_PATTERN,
                    rule_name="deprecated_waf_classic",
                    severity=Severity.HIGH,
                    resource=addr,
                    message=(
                        f"{addr} uses AWS WAF Classic (`{res.type}`), which AWS retired on "
                        "September 30, 2025 — migrate to AWS WAFv2 (`aws_wafv2_*`)"
                    ),
                    suggestion="Replace with the equivalent `aws_wafv2_*` resource.",
                )
            )
        return findings


# --- 13. hallucinated_iam_condition_or_sso_lockout ------------------------

_HALLUCINATED_S3_PAB_KEY_RE = re.compile(r'"(s3:PublicAccessBlockConfiguration\.[A-Za-z0-9_]+)"')
_SSO_MFA_LOCKOUT_RE = re.compile(
    r'BoolIfExists\s*=\s*\{[^}]*"aws:MultiFactorAuthPresent"\s*=\s*"false"',
    re.DOTALL,
)
_EC2_IMAGE_ACCOUNT_ARN_RE = re.compile(
    r"arn:\$\{[^}]+\}:ec2:\$\{[^}]+\}:\$\{[^}]*account_id[^}]*\}:image/\*"
)


class HallucinatedIamConditionOrSsoLockoutRule:
    """Detect hallucinated IAM condition keys, SSO MFA lockouts, and broken EC2 AMI ARNs."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        if not file_input.head_source:
            return []
        text = file_input.head_source.decode("utf-8", errors="replace")
        findings: list[Finding] = []

        # 1. Hallucinated S3 PublicAccessBlock condition keys (silent no-op in SCPs / policies).
        for m in _HALLUCINATED_S3_PAB_KEY_RE.finditer(text):
            line = text.count("\n", 0, m.start()) + 1
            key_name = m.group(1)
            findings.append(
                Finding(
                    file=file_input.path,
                    line=line,
                    category=Category.PERMISSIVE_IAM,
                    rule_name="hallucinated_iam_condition_or_sso_lockout",
                    severity=Severity.HIGH,
                    resource=file_input.path,
                    message=(
                        f'IAM condition key "{key_name}" does not exist in AWS S3 — '
                        "the Deny statement evaluates to false and silently never blocks disabling Public Access Block"
                    ),
                    suggestion="Deny `s3:PutAccountPublicAccessBlock` and `s3:PutBucketPublicAccessBlock` directly (scoped via `aws:PrincipalArn` for break-glass exceptions).",
                )
            )

        # 2. `BoolIfExists { "aws:MultiFactorAuthPresent" = "false" }` in SSO permission sets locks out all SSO users.
        if "permission_set" in text or "ssoadmin" in text:
            for m in _SSO_MFA_LOCKOUT_RE.finditer(text):
                line = text.count("\n", 0, m.start()) + 1
                findings.append(
                    Finding(
                        file=file_input.path,
                        line=line,
                        category=Category.PERMISSIVE_IAM,
                        rule_name="hallucinated_iam_condition_or_sso_lockout",
                        severity=Severity.HIGH,
                        resource=file_input.path,
                        message=(
                            '`BoolIfExists: { "aws:MultiFactorAuthPresent" = "false" }` in an '
                            "IAM Identity Center (SSO) permission set locks out all SSO users — "
                            "federated SSO sessions do not populate `aws:MultiFactorAuthPresent`"
                        ),
                        suggestion="Enforce MFA in IAM Identity Center / your IdP instead of using `aws:MultiFactorAuthPresent` in SSO inline policies.",
                    )
                )

        # 3. `arn:...:ec2:<region>:<account_id>:image/*` blocks AWS-owned public AMIs (`::image/*`).
        for m in _EC2_IMAGE_ACCOUNT_ARN_RE.finditer(text):
            line = text.count("\n", 0, m.start()) + 1
            findings.append(
                Finding(
                    file=file_input.path,
                    line=line,
                    category=Category.PERMISSIVE_IAM,
                    rule_name="hallucinated_iam_condition_or_sso_lockout",
                    severity=Severity.MEDIUM,
                    resource=file_input.path,
                    message=(
                        f'IAM resource ARN "{m.group(0)}" includes an account ID on `image/*` — '
                        "AWS-owned/EKS-optimized AMIs have an empty account field (`::image/*`), "
                        "so EC2/Karpenter launches using AWS AMIs will fail with UnauthorizedOperation"
                    ),
                    suggestion="Use `arn:${local.partition}:ec2:${local.region}::image/*` (empty account segment) for AWS-owned AMIs.",
                )
            )

        return findings
