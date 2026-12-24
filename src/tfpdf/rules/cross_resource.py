"""Cross-resource graph detectors for Terraform modules.

These rules inspect relationships between sibling resources in the same Terraform module
directory (for example, an ECS task definition in compute.tf referencing an IAM execution
role in security.tf and a Secrets Manager secret version in database.tf).
"""

from __future__ import annotations

import re
from functools import lru_cache

from ..parser import Attribute, Kind, Resource
from ..report.finding import Category, Finding, Severity
from ..schema import KnowledgeBase
from .base import FileInput
from .known_aws import KNOWN_AWS_MANAGED_POLICIES, closest_known


@lru_cache(maxsize=4096)
def _without_comments(text: str) -> str:
    """Blank HCL comments outside string literals, preserving every byte offset.

    Comments are not code: these slices are searched for references, actions
    and ARNs, and comment text must neither grant access nor reference
    resources. String literals (including URLs) are left intact. Each character
    is replaced in place so parser byte offsets stay valid on the result.
    """
    out: list[str] = []
    i = 0
    n = len(text)
    in_str = False
    in_block_comment = False
    while i < n:
        ch = text[i]
        if in_block_comment:
            end = text.find("*/", i)
            if end == -1:
                out.extend(" " if c not in "\r\n" else c for c in text[i:])
                break
            for c in text[i : end + 2]:
                out.append(" " if c not in "\r\n" else c)
            i = end + 2
            in_block_comment = False
            continue
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
        elif ch == "#" or (ch == "/" and i + 1 < n and text[i + 1] == "/"):
            while i < n and text[i] not in "\r\n":
                out.append(" ")
                i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            in_block_comment = True
            out.append("  ")
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _module_context(file_input: FileInput) -> tuple[list[Resource], dict[str, bytes]]:
    """Return all parsed resources and raw sources in the module, falling back to this file."""
    resources = file_input.module_resources or file_input.head_resources
    sources = file_input.module_sources or (
        {file_input.path: file_input.head_source} if file_input.head_source else {}
    )
    return resources, sources


def _attr_text(sources: dict[str, bytes], res: Resource, attr: Attribute) -> str:
    raw = sources.get(res.file, b"")
    start = attr.range.start.byte
    end = attr.range.end.byte
    if raw and 0 <= start < end <= len(raw):
        return _without_comments(raw[start:end].decode("utf-8", errors="replace"))
    return attr.raw_value


def _resource_text(sources: dict[str, bytes], res: Resource) -> str:
    """Return the raw HCL text of a resource block (from def_range.start to next top-level block)."""
    raw = sources.get(res.file, b"")
    if not raw:
        return ""
    text = _without_comments(raw.decode("utf-8", errors="replace"))
    start = res.def_range.start.byte
    if not (0 <= start < len(text)):
        return ""
    # Walk braces starting at the first '{' after the header.
    brace_start = text.find("{", start)
    if brace_start == -1:
        return ""
    depth = 0
    in_str = False
    i = brace_start
    n = len(text)
    while i < n:
        ch = text[i]
        if in_str:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start : i + 1]
        i += 1
    return text[start:]


# --- 1. ecs_execution_role_missing_secrets_access -------------------------

_ECS_SECRETS_BLOCK_RE = re.compile(r'"?secrets"?\s*[:=]\s*\[', re.IGNORECASE)
_IAM_ROLE_REF_RE = re.compile(r"\baws_iam_role\.([a-zA-Z0-9_-]+)\b")
_SECRETS_ACTION_RE = re.compile(
    r"secretsmanager:(?:GetSecretValue|Get\*|\*)|ssm:(?:GetParameters|GetParameter|Get\*|\*)",
    re.IGNORECASE,
)
#: AWS managed policies that include secretsmanager:GetSecretValue.
_MANAGED_POLICIES_READING_SECRETS = ("SecretsManagerReadWrite", "AdministratorAccess")
#: A policy written elsewhere in the module and pulled in by reference: the `.json` of an
#: aws_iam_policy_document data source, or the ARN of a customer managed aws_iam_policy.
_POLICY_REFERENCE_RE = re.compile(
    r"\b(data\.aws_iam_policy_document|aws_iam_policy)\.([a-zA-Z0-9_-]+)\b"
)


def _role_reference_re(role_name: str) -> re.Pattern[str]:
    """Match a reference to exactly this role, not to a role whose name merely starts with it."""
    return re.compile(r"\baws_iam_role\." + re.escape(role_name) + r"(?![a-zA-Z0-9_-])")


def _policy_text_with_references(
    text: str,
    resources: list[Resource],
    sources: dict[str, bytes],
    visited: set[str] | None = None,
) -> str:
    """Return `text` followed by the text of every policy it references, recursively.

    A role policy is rarely written inline: `policy = data.aws_iam_policy_document.x.json` is the
    canonical form, and a policy document can itself merge others through
    `source_policy_documents`. Following those references is what lets the statements be read.
    """
    visited = visited if visited is not None else set()
    parts = [text]
    for match in _POLICY_REFERENCE_RE.finditer(text):
        address = f"{match.group(1)}.{match.group(2)}"
        if address in visited:
            continue
        visited.add(address)
        kind = Kind.DATA if match.group(1).startswith("data.") else Kind.RESOURCE
        policy_type = match.group(1).removeprefix("data.")
        for res in resources:
            if res.kind == kind and res.type == policy_type and res.name == match.group(2):
                parts.append(
                    _policy_text_with_references(
                        _resource_text(sources, res), resources, sources, visited
                    )
                )
    return "\n".join(parts)


def _grants_secrets_read(text: str) -> bool:
    return bool(_SECRETS_ACTION_RE.search(text)) or any(
        name in text for name in _MANAGED_POLICIES_READING_SECRETS
    )


def _role_grants_secrets_access(
    role_name: str,
    resources: list[Resource],
    sources: dict[str, bytes],
) -> bool:
    """Check whether `aws_iam_role.<role_name>` has any inline or attached policy allowing secrets
    read."""
    return _grants_secrets_read(role_policy_text(role_name, resources, sources))


def role_policy_text(role_name: str, resources: list[Resource], sources: dict[str, bytes]) -> str:
    """The text of every policy of `aws_iam_role.<role_name>`: inline in the role, through
    aws_iam_role_policy, aws_iam_role_policy_attachment or aws_iam_policy_attachment, written
    literally, with jsonencode(), or in an aws_iam_policy_document the policy references.
    """
    parts: list[str] = []
    role_reference = _role_reference_re(role_name)

    for res in resources:
        if res.kind != Kind.RESOURCE:
            continue
        if res.type == "aws_iam_role" and res.name == role_name:
            # inline_policy blocks and managed_policy_arns live in the role itself.
            text = _resource_text(sources, res)
        elif res.type in ("aws_iam_role_policy", "aws_iam_role_policy_attachment"):
            role_attr = res.attributes.get("role")
            if role_attr is None or not role_reference.search(_attr_text(sources, res, role_attr)):
                continue
            text = _resource_text(sources, res)
        elif res.type == "aws_iam_policy_attachment":
            roles_attr = res.attributes.get("roles")
            if roles_attr is None or not role_reference.search(
                _attr_text(sources, res, roles_attr)
            ):
                continue
            text = _resource_text(sources, res)
        else:
            continue
        parts.append(_policy_text_with_references(text, resources, sources))
    return "\n".join(parts)


class EcsExecutionRoleMissingSecretsRule:
    """Detect ECS task definitions injecting secrets whose execution role cannot read them."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        resources, sources = _module_context(file_input)
        known_roles = {
            res.name
            for res in resources
            if res.kind == Kind.RESOURCE and res.type == "aws_iam_role"
        }
        findings: list[Finding] = []
        for res in file_input.head_resources:
            if res.kind != Kind.RESOURCE or res.type != "aws_ecs_task_definition":
                continue
            cdef = res.attributes.get("container_definitions")
            exec_role = res.attributes.get("execution_role_arn")
            if cdef is None or exec_role is None:
                continue
            cdef_text = _attr_text(sources, res, cdef)
            if not _ECS_SECRETS_BLOCK_RE.search(cdef_text):
                continue
            role_match = _IAM_ROLE_REF_RE.search(_attr_text(sources, res, exec_role))
            if role_match is None:
                continue
            role_name = role_match.group(1)
            # Only judge when the role is defined in this module (avoid false positives on external roles).
            if role_name not in known_roles:
                continue
            if _role_grants_secrets_access(role_name, resources, sources):
                continue
            addr = res.address()
            findings.append(
                Finding(
                    file=file_input.path,
                    line=exec_role.range.start.line or res.def_range.start.line,
                    category=Category.PERMISSIVE_IAM,
                    rule_name="ecs_execution_role_missing_secrets_access",
                    severity=Severity.HIGH,
                    resource=addr,
                    message=(
                        f"{addr} injects container secrets, but aws_iam_role.{role_name} does not "
                        "grant secretsmanager:GetSecretValue (or ssm:GetParameters) — "
                        "AmazonECSTaskExecutionRolePolicy does not include it, so ECS tasks will "
                        "fail at startup"
                    ),
                    suggestion=(
                        f"Attach an aws_iam_role_policy to aws_iam_role.{role_name} granting "
                        "secretsmanager:GetSecretValue (and kms:Decrypt if CMK-encrypted)."
                    ),
                )
            )
        return findings


# --- 2. ecs_secret_valuefrom_missing_json_key -----------------------------

_VALUE_FROM_SECRET_ARN_RE = re.compile(
    r'"?valueFrom"?\s*[:=]\s*aws_secretsmanager_secret\.([a-zA-Z0-9_-]+)(?:\[[^\]]+\])?\.arn\b'
)
_SECRET_ID_REF_RE = re.compile(r"\baws_secretsmanager_secret\.([a-zA-Z0-9_-]+)\b")


class EcsSecretValueFromJsonRule:
    """Detect ECS `valueFrom = aws_secretsmanager_secret.x.arn` when the secret holds a JSON object."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        resources, sources = _module_context(file_input)
        json_secrets: set[str] = set()
        for res in resources:
            if res.kind != Kind.RESOURCE or res.type != "aws_secretsmanager_secret_version":
                continue
            sid = res.attributes.get("secret_id")
            sstr = res.attributes.get("secret_string")
            if sid is None or sstr is None:
                continue
            sstr_text = _attr_text(sources, res, sstr)
            if "jsonencode(" in sstr_text:
                m = _SECRET_ID_REF_RE.search(_attr_text(sources, res, sid))
                if m:
                    json_secrets.add(m.group(1))

        if not json_secrets:
            return []

        findings: list[Finding] = []
        for res in file_input.head_resources:
            if res.kind != Kind.RESOURCE or res.type != "aws_ecs_task_definition":
                continue
            cdef = res.attributes.get("container_definitions")
            if cdef is None:
                continue
            cdef_text = _attr_text(sources, res, cdef)
            for match in _VALUE_FROM_SECRET_ARN_RE.finditer(cdef_text):
                secret_name = match.group(1)
                if secret_name not in json_secrets:
                    continue
                line = cdef.range.start.line + cdef_text.count("\n", 0, match.start())
                addr = res.address()
                findings.append(
                    Finding(
                        file=file_input.path,
                        line=line,
                        category=Category.TUTORIAL_PATTERN,
                        rule_name="ecs_secret_valuefrom_missing_json_key",
                        severity=Severity.HIGH,
                        resource=addr,
                        message=(
                            f"{addr} passes aws_secretsmanager_secret.{secret_name}.arn directly "
                            "in valueFrom, but its secret_string is a JSON object (jsonencode) — "
                            "the container will receive the entire JSON payload instead of a single field"
                        ),
                        suggestion=(
                            f'Append the JSON key selector, e.g. "${{aws_secretsmanager_secret.{secret_name}.arn}}:password::".'
                        ),
                    )
                )
        return findings


# --- 3. ecs_service_missing_listener_depends_on ---------------------------

_TG_REF_RE = re.compile(r"\baws_lb_target_group\.([a-zA-Z0-9_-]+)\b")


class EcsServiceMissingListenerDependsOnRule:
    """Detect `aws_ecs_service` with `load_balancer` missing `depends_on` on the ALB listener/rule."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        resources, sources = _module_context(file_input)
        tgs_attached_via_listener: set[str] = set()
        for res in resources:
            if res.kind != Kind.RESOURCE or res.type not in (
                "aws_lb_listener",
                "aws_lb_listener_rule",
            ):
                continue
            for m in _TG_REF_RE.finditer(_resource_text(sources, res)):
                tgs_attached_via_listener.add(m.group(1))

        if not tgs_attached_via_listener:
            return []

        findings: list[Finding] = []
        for res in file_input.head_resources:
            if res.kind != Kind.RESOURCE or res.type != "aws_ecs_service":
                continue
            lb_blocks = [b for b in res.blocks if b.type == "load_balancer"]
            if not lb_blocks:
                continue
            depends_attr = res.attributes.get("depends_on")
            depends_text = _attr_text(sources, res, depends_attr) if depends_attr else ""
            if "aws_lb_listener" in depends_text:
                continue
            # Check if any load_balancer target_group_arn points to a TG wired via a listener in this module.
            matched_tg = ""
            for lb in lb_blocks:
                tg_attr = lb.attributes.get("target_group_arn")
                if tg_attr is None:
                    continue
                tg_match = _TG_REF_RE.search(_attr_text(sources, res, tg_attr))
                if tg_match and tg_match.group(1) in tgs_attached_via_listener:
                    matched_tg = tg_match.group(1)
                    break
            if not matched_tg:
                continue
            addr = res.address()
            findings.append(
                Finding(
                    file=file_input.path,
                    line=res.def_range.start.line,
                    category=Category.TUTORIAL_PATTERN,
                    rule_name="ecs_service_missing_listener_depends_on",
                    severity=Severity.HIGH,
                    resource=addr,
                    message=(
                        f"{addr} attaches to aws_lb_target_group.{matched_tg} without depends_on "
                        "on the aws_lb_listener / aws_lb_listener_rule — terraform apply can fail "
                        'with "target group does not have an associated load balancer"'
                    ),
                    suggestion="Add `depends_on = [aws_lb_listener.<name>]` (or `aws_lb_listener_rule.<name>`).",
                )
            )
        return findings


# --- 4. kms_policy_hardcoded_role_arn -------------------------------------

_HARDCODED_ROLE_ARN_RE = re.compile(r'"arn:aws[a-z-]*:iam::[^"]*:role/[^"]+"')


class KmsPolicyHardcodedRoleArnRule:
    """Detect hardcoded IAM role ARN strings inside `aws_kms_key.policy` (hidden KMS↔IAM race)."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        resources, sources = _module_context(file_input)
        has_module_iam_role = any(
            res.kind == Kind.RESOURCE and res.type == "aws_iam_role" for res in resources
        )
        if not has_module_iam_role:
            return []

        findings: list[Finding] = []
        for res in file_input.head_resources:
            if res.kind != Kind.RESOURCE or res.type != "aws_kms_key":
                continue
            policy_attr = res.attributes.get("policy")
            if policy_attr is None:
                continue
            policy_text = _attr_text(sources, res, policy_attr)
            match = _HARDCODED_ROLE_ARN_RE.search(policy_text)
            if match is None:
                continue
            line = policy_attr.range.start.line + policy_text.count("\n", 0, match.start())
            addr = res.address()
            findings.append(
                Finding(
                    file=file_input.path,
                    line=line,
                    category=Category.PERMISSIVE_IAM,
                    rule_name="kms_policy_hardcoded_role_arn",
                    severity=Severity.HIGH,
                    resource=addr,
                    message=(
                        f"{addr} references an IAM role by hardcoded ARN string ({match.group(0)}) "
                        "instead of aws_iam_role.<name>.arn — Terraform may create the KMS key "
                        "before the role exists, causing KMS to reject the policy with "
                        "MalformedPolicyDocument"
                    ),
                    suggestion=(
                        "Reference `aws_iam_role.<name>.arn` directly, or delegate key permissions "
                        "via IAM policies + account root in the KMS key policy."
                    ),
                )
            )
        return findings


# --- 5. lb_listener_rule_unstable_priority --------------------------------


class LbListenerRuleUnstablePriorityRule:
    """Detect `aws_lb_listener_rule` priorities computed with `index(...)`."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        _, sources = _module_context(file_input)
        findings: list[Finding] = []
        for res in file_input.head_resources:
            if res.kind != Kind.RESOURCE or res.type != "aws_lb_listener_rule":
                continue
            prio = res.attributes.get("priority")
            if prio is None:
                continue
            prio_text = _attr_text(sources, res, prio)
            if "index(" not in prio_text:
                continue
            addr = res.address()
            findings.append(
                Finding(
                    file=file_input.path,
                    line=prio.range.start.line or res.def_range.start.line,
                    category=Category.TUTORIAL_PATTERN,
                    rule_name="lb_listener_rule_unstable_priority",
                    severity=Severity.HIGH,
                    resource=addr,
                    message=(
                        f"{addr} computes priority using index() — inserting or removing any "
                        "item shifts subsequent rule priorities, causing PriorityInUse collisions "
                        "on terraform apply"
                    ),
                    suggestion="Assign each rule a stable explicit priority number in your config/map.",
                )
            )
        return findings


# --- 6. s3_kms_missing_bucket_key -----------------------------------------


class S3KmsMissingBucketKeyRule:
    """Detect S3 KMS encryption configuration without `bucket_key_enabled = true`."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        _, sources = _module_context(file_input)
        findings: list[Finding] = []
        for res in file_input.head_resources:
            if (
                res.kind != Kind.RESOURCE
                or res.type != "aws_s3_bucket_server_side_encryption_configuration"
            ):
                continue
            text = _resource_text(sources, res)
            if '"aws:kms"' not in text and '"aws:kms:dsse"' not in text:
                continue
            bke_match = re.search(r"\bbucket_key_enabled\s*=\s*([^\n#]+)", text)
            if bke_match is not None and bke_match.group(1).strip() != "false":
                continue
            addr = res.address()
            findings.append(
                Finding(
                    file=file_input.path,
                    line=res.def_range.start.line,
                    category=Category.TUTORIAL_PATTERN,
                    rule_name="s3_kms_missing_bucket_key",
                    severity=Severity.MEDIUM,
                    resource=addr,
                    message=(
                        f"{addr} uses aws:kms encryption without bucket_key_enabled = true — "
                        "every S3 GET/PUT triggers a separate KMS API call, inflating KMS costs "
                        "by up to 99%"
                    ),
                    suggestion="Add `bucket_key_enabled = true` inside the `rule` block.",
                )
            )
        return findings


# --- 7. eip_nat_missing_igw_depends_on ------------------------------------


class NatGatewayMissingIgwDependsOnRule:
    """Detect `aws_nat_gateway` without `depends_on` on the module's `aws_internet_gateway`."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        resources, sources = _module_context(file_input)
        has_igw = any(
            res.kind == Kind.RESOURCE and res.type == "aws_internet_gateway" for res in resources
        )
        if not has_igw:
            return []

        findings: list[Finding] = []
        for res in file_input.head_resources:
            if res.kind != Kind.RESOURCE or res.type != "aws_nat_gateway":
                continue
            # Private NAT gateways do not require an Internet Gateway.
            conn = res.attributes.get("connectivity_type")
            if conn is not None and conn.raw_value == "private":
                continue
            depends_attr = res.attributes.get("depends_on")
            depends_text = _attr_text(sources, res, depends_attr) if depends_attr else ""
            if "aws_internet_gateway" in depends_text:
                continue
            addr = res.address()
            findings.append(
                Finding(
                    file=file_input.path,
                    line=res.def_range.start.line,
                    category=Category.TUTORIAL_PATTERN,
                    rule_name="nat_gateway_missing_igw_depends_on",
                    severity=Severity.MEDIUM,
                    resource=addr,
                    message=(
                        f"{addr} does not declare depends_on = [aws_internet_gateway.<name>] — "
                        "AWS requires the Internet Gateway to be attached before creating or "
                        "destroying a public NAT Gateway"
                    ),
                    suggestion="Add `depends_on = [aws_internet_gateway.<name>]` to the aws_nat_gateway block.",
                )
            )
        return findings


# --- 8. unsupported_resource_association ----------------------------------

_KNOWN_EKS_ACCESS_POLICIES = frozenset(
    {
        "AmazonEKSAdminPolicy",
        "AmazonEKSAdminViewPolicy",
        "AmazonEKSClusterAdminPolicy",
        "AmazonEKSEditPolicy",
        "AmazonEKSViewPolicy",
        "AmazonEKSAutoNodePolicy",
        "AmazonEKSACKPolicy",
        "AmazonEKSArgoCDClusterPolicy",
        "AmazonEKSArgoCDPolicy",
        "AmazonEKSBlockStorageClusterPolicy",
        "AmazonEKSBlockStoragePolicy",
        "AmazonEKSClusterInsightsPolicy",
        "AmazonEKSComputeClusterPolicy",
        "AmazonEKSComputePolicy",
        "AmazonEKSHybridPolicy",
        "AmazonEKSKROPolicy",
        "AmazonEKSLoadBalancingClusterPolicy",
        "AmazonEKSLoadBalancingPolicy",
        "AmazonEKSNetworkingClusterPolicy",
        "AmazonEKSNetworkingPolicy",
        "AmazonEKSPodIdentityPolicy",
        "AmazonEKSSecretAdminPolicy",
        "AmazonEKSSecretReaderPolicy",
        "AmazonEMRContainersJobExecutionPolicy",
    }
)
#: Names that sound right and that AWS does not have.
_INVENTED_EKS_ACCESS_POLICIES = frozenset(
    {
        "AmazonEKSDeveloperPolicy",
        "AmazonEKSReadOnlyPolicy",
        "AmazonEKSReadPolicy",
        "AmazonEKSViewerPolicy",
    }
)
_EKS_ACCESS_POLICY_ARN_RE = re.compile(r"eks::aws:cluster-access-policy/([A-Za-z0-9_-]+)")


def _is_not_an_access_policy(name: str) -> bool:
    """Whether the name is invented, misspelled or that of an IAM policy. AWS adds access policies,
    so any other name may be a new one."""
    if name in _KNOWN_EKS_ACCESS_POLICIES:
        return False
    return (
        name in _INVENTED_EKS_ACCESS_POLICIES
        or name in KNOWN_AWS_MANAGED_POLICIES
        or closest_known(name, _KNOWN_EKS_ACCESS_POLICIES, 2) is not None
    )


class UnsupportedResourceAssociationRule:
    """Detect AWS resource associations that the AWS API unconditionally rejects."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        resources, sources = _module_context(file_input)
        findings: list[Finding] = []

        http_api_names = {
            r.name
            for r in resources
            if r.kind == Kind.RESOURCE
            and r.type == "aws_apigatewayv2_api"
            and (proto := r.attributes.get("protocol_type")) is not None
            and proto.raw_value == "HTTP"
        }
        non_standard_eks_entries = {
            r.name: t.raw_value
            for r in resources
            if r.kind == Kind.RESOURCE
            and r.type == "aws_eks_access_entry"
            and (t := r.attributes.get("type")) is not None
            and t.is_literal
            and t.raw_value not in ("STANDARD", "EC2")
        }
        has_tgw_vpn = any(
            r.kind == Kind.RESOURCE
            and r.type == "aws_vpn_connection"
            and "transit_gateway_id" in r.attributes
            for r in resources
        )

        for res in file_input.head_resources:
            if res.kind != Kind.RESOURCE:
                continue
            addr = res.address()

            # 1. WAFv2 cannot be associated with API Gateway v2 HTTP APIs.
            if res.type == "aws_wafv2_web_acl_association" and http_api_names:
                res_arn_attr = res.attributes.get("resource_arn")
                if res_arn_attr is not None and "aws_apigatewayv2_stage" in _attr_text(
                    sources, res, res_arn_attr
                ):
                    findings.append(
                        Finding(
                            file=file_input.path,
                            line=res.def_range.start.line,
                            category=Category.TUTORIAL_PATTERN,
                            rule_name="unsupported_resource_association",
                            severity=Severity.HIGH,
                            resource=addr,
                            message=(
                                f"{addr} associates a WAFv2 Web ACL with an API Gateway v2 HTTP API "
                                "stage — AWS WAFv2 only supports REST APIs (v1), ALB, CloudFront, "
                                "AppSync, and Cognito"
                            ),
                            suggestion="Put CloudFront (with WAFv2) in front of the HTTP API, or switch to API Gateway REST API (v1).",
                        )
                    )

            # 2. EKS access policy association on non-STANDARD entry or with hallucinated policy ARN.
            elif res.type == "aws_eks_access_policy_association":
                pol_attr = res.attributes.get("policy_arn")
                if pol_attr is not None:
                    pol_text = _attr_text(sources, res, pol_attr)
                    m = _EKS_ACCESS_POLICY_ARN_RE.search(pol_text)
                    if m and _is_not_an_access_policy(m.group(1)):
                        findings.append(
                            Finding(
                                file=file_input.path,
                                line=pol_attr.range.start.line or res.def_range.start.line,
                                category=Category.TUTORIAL_PATTERN,
                                rule_name="unsupported_resource_association",
                                severity=Severity.HIGH,
                                resource=addr,
                                message=(
                                    f'{addr} references unknown EKS cluster access policy "{m.group(1)}" — '
                                    "IAM managed policies (like AmazonEKSWorkerNodePolicy) are not EKS access policies"
                                ),
                                suggestion="Remove this association for EC2 node entries (AWS grants node permissions automatically) or use a valid EKS cluster access policy.",
                            )
                        )
                princ_attr = res.attributes.get("principal_arn")
                if princ_attr is not None and non_standard_eks_entries:
                    princ_text = _attr_text(sources, res, princ_attr)
                    for entry_name, entry_type in non_standard_eks_entries.items():
                        if f"aws_eks_access_entry.{entry_name}" in princ_text:
                            findings.append(
                                Finding(
                                    file=file_input.path,
                                    line=res.def_range.start.line,
                                    category=Category.TUTORIAL_PATTERN,
                                    rule_name="unsupported_resource_association",
                                    severity=Severity.HIGH,
                                    resource=addr,
                                    message=(
                                        f"{addr} associates an EKS access policy with "
                                        f"`aws_eks_access_entry.{entry_name}` (type `{entry_type}`) — "
                                        "AWS EKS forbids associating cluster access policies with non-STANDARD access entries"
                                    ),
                                    suggestion="Remove `aws_eks_access_policy_association` for node/Fargate access entries.",
                                )
                            )

            # 3. aws_vpn_connection_route is unsupported on Transit Gateway VPNs.
            elif res.type == "aws_vpn_connection_route" and has_tgw_vpn:
                fe_attr = res.attributes.get("for_each")
                cnt_attr = res.attributes.get("count")
                guard_text = (
                    (_attr_text(sources, res, fe_attr) if fe_attr else "")
                    + " "
                    + (_attr_text(sources, res, cnt_attr) if cnt_attr else "")
                )
                if "transit_gateway_id" not in guard_text:
                    findings.append(
                        Finding(
                            file=file_input.path,
                            line=res.def_range.start.line,
                            category=Category.TUTORIAL_PATTERN,
                            rule_name="unsupported_resource_association",
                            severity=Severity.HIGH,
                            resource=addr,
                            message=(
                                f"{addr} creates `aws_vpn_connection_route` in a module that "
                                "supports Transit Gateway VPNs without guarding `transit_gateway_id == null` — "
                                "AWS rejects CreateVpnConnectionRoute on Transit Gateway VPN connections"
                            ),
                            suggestion="Guard with `var.transit_gateway_id == null` and manage static routes on the TGW route table instead.",
                        )
                    )

        return findings


# --- 9. s3_replication_missing_kms_criteria -------------------------------


class S3ReplicationMissingKmsCriteriaRule:
    """Detect S3 replication configs with KMS encryption but no `source_selection_criteria`."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        _, sources = _module_context(file_input)
        module_blob = "\n".join(s.decode("utf-8", errors="replace") for s in sources.values())
        uses_source_kms = "kms:Decrypt" in module_blob or "source_kms_key" in module_blob
        findings: list[Finding] = []
        for res in file_input.head_resources:
            if res.kind != Kind.RESOURCE or res.type != "aws_s3_bucket_replication_configuration":
                continue
            text = _resource_text(sources, res)
            if "replica_kms_key_id" not in text and not uses_source_kms:
                continue
            if "sse_kms_encrypted_objects" in text:
                continue
            addr = res.address()
            findings.append(
                Finding(
                    file=file_input.path,
                    line=res.def_range.start.line,
                    category=Category.TUTORIAL_PATTERN,
                    rule_name="s3_replication_missing_kms_criteria",
                    severity=Severity.HIGH,
                    resource=addr,
                    message=(
                        f"{addr} replicates KMS-encrypted buckets without "
                        '`source_selection_criteria { sse_kms_encrypted_objects { status = "Enabled" } }` — '
                        "AWS S3 silently skips replicating all SSE-KMS encrypted objects"
                    ),
                    suggestion='Add `source_selection_criteria { sse_kms_encrypted_objects { status = "Enabled" } }` inside each `rule` block.',
                )
            )
        return findings


# --- 10. waf_cw_logging_missing_resource_policy ---------------------------
#
# The rule keeps its historical id, but it no longer reports a missing
# `aws_cloudwatch_log_resource_policy`: WAF writes that resource policy itself when logging is
# enabled by a caller allowed `logs:PutResourcePolicy`, so its absence is how most working
# configurations look. What does make the apply fail every time is a destination log group
# whose name does not start with `aws-waf-logs-`, the prefix WAF requires.

_WAF_LOG_GROUP_REFERENCE_RE = re.compile(r"\baws_cloudwatch_log_group\.([A-Za-z0-9_-]+)\b")
_WAF_LOG_GROUP_PREFIX = "aws-waf-logs-"


def _literal_name_prefix(name_text: str) -> str | None:
    """Return the part of a quoted name written before any interpolation, or None when the
    name is not a quoted string (a variable, a function call)."""
    _, separator, expression = name_text.partition("=")
    expression = expression.strip() if separator else name_text.strip()
    if not expression.startswith('"'):
        return None
    body = expression[1:]
    end = len(body)
    for marker in ("${", '"'):
        position = body.find(marker)
        if position != -1:
            end = min(end, position)
    return body[:end]


class WafCwLoggingMissingResourcePolicyRule:
    """Detect WAFv2 logging to a CloudWatch log group whose name lacks the `aws-waf-logs-`
    prefix, which WAF rejects."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        resources, sources = _module_context(file_input)
        log_groups = {
            r.name: r
            for r in resources
            if r.kind == Kind.RESOURCE and r.type == "aws_cloudwatch_log_group"
        }
        findings: list[Finding] = []
        for res in file_input.head_resources:
            if res.kind != Kind.RESOURCE or res.type != "aws_wafv2_web_acl_logging_configuration":
                continue
            destination = res.attributes.get("log_destination_configs")
            if destination is None:
                continue
            for match in _WAF_LOG_GROUP_REFERENCE_RE.finditer(
                _attr_text(sources, res, destination)
            ):
                log_group = log_groups.get(match.group(1))
                if log_group is None:
                    continue
                name_attribute = log_group.attributes.get("name")
                if name_attribute is None:
                    continue  # name_prefix or a generated name: not checked
                prefix = _literal_name_prefix(_attr_text(sources, log_group, name_attribute))
                if prefix is None:
                    continue
                written = prefix if prefix else "(an interpolation)"
                if prefix.startswith(_WAF_LOG_GROUP_PREFIX):
                    continue
                if len(prefix) < len(_WAF_LOG_GROUP_PREFIX) and _WAF_LOG_GROUP_PREFIX.startswith(
                    prefix
                ):
                    continue  # the interpolation may complete the prefix
                addr = res.address()
                findings.append(
                    Finding(
                        file=file_input.path,
                        line=destination.range.start.line or res.def_range.start.line,
                        category=Category.TUTORIAL_PATTERN,
                        rule_name="waf_cw_logging_missing_resource_policy",
                        severity=Severity.HIGH,
                        resource=addr,
                        message=(
                            f"{addr} sends WAF logs to {log_group.address()}, whose name starts "
                            f'with "{written}" — WAF only accepts CloudWatch log groups named '
                            '"aws-waf-logs-…", so the apply fails with WAFInvalidParameterException'
                        ),
                        suggestion=(
                            f'Rename {log_group.address()} to "aws-waf-logs-<name>" (renaming '
                            "replaces the log group)."
                        ),
                    )
                )
        return findings
