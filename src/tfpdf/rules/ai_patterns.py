"""Detectors for common Terraform bugs and security mistakes produced by AI coding agents.

Each detector is small, deterministic, and operates solely on the parsed resource model and
raw HCL source of a file (no Terraform binary or cloud credentials required).
"""

from __future__ import annotations

import re

from ..parser import Attribute, Kind, Resource
from ..report.finding import Category, Finding, Severity
from ..schema import KnowledgeBase
from .base import FileInput

# --- Helpers --------------------------------------------------------------


def _strip_comments(source: str) -> list[str]:
    """Return 1-indexed lines (as a 0-indexed list) with HCL comments blanked out,
    preserving line count so regex match line numbers stay exact."""
    out: list[str] = []
    in_block_comment = False
    for raw_line in source.splitlines():
        line = raw_line
        result: list[str] = []
        i = 0
        in_str = False
        n = len(line)
        while i < n:
            if in_block_comment:
                end = line.find("*/", i)
                if end == -1:
                    result.append(" " * (n - i))
                    break
                result.append(" " * (end + 2 - i))
                i = end + 2
                in_block_comment = False
                continue
            ch = line[i]
            if in_str:
                result.append(ch)
                if ch == "\\" and i + 1 < n:
                    result.append(line[i + 1])
                    i += 2
                    continue
                if ch == '"':
                    in_str = False
                i += 1
                continue
            if ch == '"':
                in_str = True
                result.append(ch)
                i += 1
            elif ch == "#" or (ch == "/" and i + 1 < n and line[i + 1] == "/"):
                result.append(" " * (n - i))
                break
            elif ch == "/" and i + 1 < n and line[i + 1] == "*":
                in_block_comment = True
                result.append("  ")
                i += 2
            else:
                result.append(ch)
                i += 1
        out.append("".join(result))
    return out


def _resource_at_line(resources: list[Resource], line: int) -> str:
    """Best-effort resource address enclosing a 1-based line number."""
    best = ""
    best_line = -1
    for res in resources:
        res_line = res.def_range.start.line
        if res_line <= line and res_line > best_line:
            best = res.address()
            best_line = res_line
    return best


def _attr_source(head_source: bytes, attr: Attribute) -> str:
    """Return the raw HCL text for an attribute from head_source, falling back to raw_value."""
    start = attr.range.start.byte
    end = attr.range.end.byte
    if head_source and 0 <= start < end <= len(head_source):
        return head_source[start:end].decode("utf-8", errors="replace")
    return attr.raw_value


def _line_of_offset(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


# --- 1. nonsensitive_on_secret --------------------------------------------

_NONSENSITIVE_SECRET_RE = re.compile(
    r"\bnonsensitive\s*\(\s*([^)]*(?:"
    r"random_password|aws_secretsmanager_secret_version|aws_ssm_parameter|tls_private_key"
    r"|password|passwd|secret|private_key|api_key|auth_token|client_secret"
    r")[^)]*)\)",
    re.IGNORECASE,
)


class NonsensitiveSecretRule:
    """Detect `nonsensitive(...)` applied to a secret or password expression."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        if not file_input.head_source:
            return []
        cleaned = "\n".join(
            _strip_comments(file_input.head_source.decode("utf-8", errors="replace"))
        )
        findings: list[Finding] = []
        for match in _NONSENSITIVE_SECRET_RE.finditer(cleaned):
            line = _line_of_offset(cleaned, match.start())
            expr = match.group(1).strip()
            findings.append(
                Finding(
                    file=file_input.path,
                    line=line,
                    category=Category.TUTORIAL_PATTERN,
                    rule_name="nonsensitive_on_secret",
                    severity=Severity.CRITICAL,
                    resource=_resource_at_line(file_input.head_resources, line) or file_input.path,
                    message=(
                        f"nonsensitive({expr}) strips Terraform's sensitivity marker from a "
                        "secret, printing it in clear text in terraform plan output and CI logs"
                    ),
                    suggestion=(
                        "Remove nonsensitive() and keep the value sensitive, or fetch the secret "
                        "directly at runtime from Secrets Manager / SSM."
                    ),
                )
            )
        return findings


# --- 2. rds_storage_not_encrypted -----------------------------------------

_RDS_TYPES = frozenset({"aws_db_instance", "aws_rds_cluster"})


class RdsStorageNotEncryptedRule:
    """Detect RDS instances/clusters without explicit `storage_encrypted = true`."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for res in file_input.head_resources:
            if res.kind != Kind.RESOURCE or res.type not in _RDS_TYPES:
                continue
            # If storage_encrypted is explicitly set, existing encryption_disabled rules judge it.
            if "storage_encrypted" in res.attributes:
                continue
            # Restoring from an encrypted snapshot or providing a KMS key implies encryption.
            if "snapshot_identifier" in res.attributes or "kms_key_id" in res.attributes:
                continue
            addr = res.address()
            findings.append(
                Finding(
                    file=file_input.path,
                    line=res.def_range.start.line,
                    category=Category.ENCRYPTION_DISABLED,
                    rule_name="rds_storage_not_encrypted",
                    severity=Severity.HIGH,
                    resource=addr,
                    message=(
                        f"{addr} omits storage_encrypted (AWS defaults to false) — "
                        "the database will be unencrypted, and enabling encryption later is "
                        "ForceNew (destroys and recreates the database)"
                    ),
                    suggestion="Add `storage_encrypted = true` (and optionally `kms_key_id`) before first apply.",
                )
            )
        return findings


# --- 3. sg_egress_dropped -------------------------------------------------

_SG_LOCKDOWN_HINT_RE = re.compile(
    r"(?:^|[^a-z0-9])(default|lockdown|deny|isolated|no[-_]?egress|db|rds|database|postgres|mysql|redis)(?:$|[^a-z0-9])",
    re.IGNORECASE,
)


class SgEgressDroppedRule:
    """Detect `aws_security_group` with ingress rules but no egress rule."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        # Collect SG names that have a standalone egress rule in the same file.
        sgs_with_standalone_egress: set[str] = set()
        for res in file_input.head_resources:
            if res.kind != Kind.RESOURCE:
                continue
            if res.type == "aws_vpc_security_group_egress_rule":
                sg_attr = res.attributes.get("security_group_id")
                if sg_attr is not None:
                    sgs_with_standalone_egress.add(_attr_source(file_input.head_source, sg_attr))
            elif res.type == "aws_security_group_rule":
                type_attr = res.attributes.get("type")
                sg_attr = res.attributes.get("security_group_id")
                if (
                    type_attr is not None
                    and type_attr.raw_value == "egress"
                    and sg_attr is not None
                ):
                    sgs_with_standalone_egress.add(_attr_source(file_input.head_source, sg_attr))

        findings: list[Finding] = []
        for res in file_input.head_resources:
            if res.kind != Kind.RESOURCE or res.type != "aws_security_group":
                continue
            has_egress = any(b.type == "egress" for b in res.blocks)
            if has_egress:
                continue
            has_ingress = any(b.type == "ingress" for b in res.blocks)
            if not has_ingress:
                continue
            # Skip if a standalone egress rule in this file targets this security group.
            ref_prefix = f"aws_security_group.{res.name}"
            if any(ref_prefix in raw for raw in sgs_with_standalone_egress):
                continue
            # Skip intentionally isolated / lockdown / DB security groups by resource name, name attr, or description.
            name_attr = res.attributes.get("name")
            name_text = name_attr.raw_value if name_attr and name_attr.is_literal else ""
            desc_attr = res.attributes.get("description")
            desc_text = desc_attr.raw_value if desc_attr and desc_attr.is_literal else ""
            if (
                _SG_LOCKDOWN_HINT_RE.search(res.name)
                or _SG_LOCKDOWN_HINT_RE.search(name_text)
                or _SG_LOCKDOWN_HINT_RE.search(desc_text)
            ):
                continue
            addr = res.address()
            findings.append(
                Finding(
                    file=file_input.path,
                    line=res.def_range.start.line,
                    category=Category.TUTORIAL_PATTERN,
                    rule_name="sg_egress_dropped",
                    severity=Severity.HIGH,
                    resource=addr,
                    message=(
                        f"{addr} defines ingress rules but no egress rule — Terraform "
                        "removes AWS's default allow-all egress rule, blocking outbound traffic "
                        "(ECR, Secrets Manager, RDS, S3, CloudWatch)"
                    ),
                    suggestion=(
                        "Add an explicit `egress` block or `aws_vpc_security_group_egress_rule` "
                        "for required outbound destinations."
                    ),
                )
            )
        return findings


# --- 4. duplicate_sid_in_for_loop -----------------------------------------

_FOR_STATIC_SID_RE = re.compile(
    r"\[\s*for\s+[a-zA-Z0-9_,\s]+\s+in\s+[^:]+:\s*\{[^{}]*?\bSid\s*=\s*\"([^\"$]+)\"",
    re.DOTALL,
)


class DuplicateSidInForLoopRule:
    """Detect a static `Sid` literal inside a Terraform `for` expression generating IAM/KMS statements."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        if not file_input.head_source:
            return []
        cleaned = "\n".join(
            _strip_comments(file_input.head_source.decode("utf-8", errors="replace"))
        )
        findings: list[Finding] = []
        for match in _FOR_STATIC_SID_RE.finditer(cleaned):
            sid = match.group(1)
            line = _line_of_offset(cleaned, match.start(1))
            findings.append(
                Finding(
                    file=file_input.path,
                    line=line,
                    category=Category.PERMISSIVE_IAM,
                    rule_name="duplicate_sid_in_for_loop",
                    severity=Severity.HIGH,
                    resource=_resource_at_line(file_input.head_resources, line) or file_input.path,
                    message=(
                        f'Static Sid "{sid}" inside a for-expression produces duplicate '
                        "Statement IDs whenever the collection has 2+ items, causing AWS IAM/KMS "
                        "to reject the policy with MalformedPolicyDocument"
                    ),
                    suggestion=(
                        f'Interpolate the loop variable into Sid (e.g. Sid = "{sid}${{title(id)}}") '
                        "or omit Sid."
                    ),
                )
            )
        return findings


# --- 5. secretsmanager_wildcard_without_dash ------------------------------

_SECRETSMANAGER_WILDCARD_RE = re.compile(
    r"arn:aws[a-z-]*:secretsmanager:[^\"\s]+:secret:([^\"\s]*?)\*"
)


class SecretsManagerWildcardRule:
    """Detect Secrets Manager ARN wildcards missing the trailing `-` before `*`."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        if not file_input.head_source:
            return []
        cleaned = "\n".join(
            _strip_comments(file_input.head_source.decode("utf-8", errors="replace"))
        )
        findings: list[Finding] = []
        for match in _SECRETSMANAGER_WILDCARD_RE.finditer(cleaned):
            prefix = match.group(1)
            # `secret:*` (empty prefix) or `secret:app/*` (directory) or `secret:foo-*` (proper suffix)
            if not prefix or prefix.endswith("-") or prefix.endswith("/"):
                continue
            line = _line_of_offset(cleaned, match.start())
            findings.append(
                Finding(
                    file=file_input.path,
                    line=line,
                    category=Category.PERMISSIVE_IAM,
                    rule_name="secretsmanager_wildcard_without_dash",
                    severity=Severity.HIGH,
                    resource=_resource_at_line(file_input.head_resources, line) or file_input.path,
                    message=(
                        f'Secrets Manager ARN wildcard "{match.group(0)}" lacks "-" before "*" — '
                        "AWS appends a 6-character suffix (-XXXXXX) to secret ARNs, so omitting "
                        "the dash also matches sibling secrets sharing the same prefix"
                    ),
                    suggestion=f'Use "{match.group(0)[:-1]}-*" instead of "{match.group(0)}".',
                )
            )
        return findings


# --- 6. invalid_public_ecr_url --------------------------------------------

_INVALID_PUBLIC_ECR_RE = re.compile(
    r"public\.ecr\.[a-z]{2}-[a-z]+-\d\.amazonaws\.com", re.IGNORECASE
)


class InvalidPublicEcrUrlRule:
    """Detect hallucinated regional AWS Public ECR URLs (`public.ecr.<region>.amazonaws.com`)."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        if not file_input.head_source:
            return []
        cleaned = "\n".join(
            _strip_comments(file_input.head_source.decode("utf-8", errors="replace"))
        )
        findings: list[Finding] = []
        for match in _INVALID_PUBLIC_ECR_RE.finditer(cleaned):
            line = _line_of_offset(cleaned, match.start())
            findings.append(
                Finding(
                    file=file_input.path,
                    line=line,
                    category=Category.TUTORIAL_PATTERN,
                    rule_name="invalid_public_ecr_url",
                    severity=Severity.HIGH,
                    resource=_resource_at_line(file_input.head_resources, line) or file_input.path,
                    message=(
                        f'"{match.group(0)}" is not a valid AWS ECR hostname — AWS Public ECR '
                        "is global (public.ecr.aws/<alias>/<repo>), while private ECR is "
                        "<account>.dkr.ecr.<region>.amazonaws.com"
                    ),
                    suggestion="Replace with public.ecr.aws/<alias>/<repo> or your private ECR URI.",
                )
            )
        return findings


# --- 7. container_image_latest_tag ----------------------------------------

_IMAGE_LATEST_RE = re.compile(
    r'(?:"?image"?\s*[:=]\s*|default\s*=\s*)"([^"\s]+:latest)"',
    re.IGNORECASE,
)


class ContainerImageLatestTagRule:
    """Detect container image references pinned to `:latest`."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        if not file_input.head_source:
            return []
        cleaned = "\n".join(
            _strip_comments(file_input.head_source.decode("utf-8", errors="replace"))
        )
        findings: list[Finding] = []
        for match in _IMAGE_LATEST_RE.finditer(cleaned):
            image = match.group(1)
            # For `default = "...:latest"`, make sure it looks like a container image (contains / or registry)
            # or is inside a variable/block mentioning image.
            line = _line_of_offset(cleaned, match.start(1))
            if "/" not in image and not match.group(0).lstrip().lower().startswith(
                ("image", '"image"')
            ):
                continue
            findings.append(
                Finding(
                    file=file_input.path,
                    line=line,
                    category=Category.UNPINNED_VERSION,
                    rule_name="container_image_latest_tag",
                    severity=Severity.MEDIUM,
                    resource=_resource_at_line(file_input.head_resources, line) or file_input.path,
                    message=(
                        f'Container image "{image}" uses the mutable ":latest" tag — '
                        "deployments are not reproducible and rollbacks cannot target a known digest"
                    ),
                    suggestion="Pin the container image to an immutable version tag or SHA-256 digest (@sha256:...).",
                )
            )
        return findings


# --- 8. unsafe_zero_index_on_conditional ----------------------------------

_OUTPUT_BLOCK_RE = re.compile(r'\boutput\s+"([^"]+)"\s*\{([^}]*)\}', re.DOTALL)
_RESOURCE_ZERO_INDEX_RE = re.compile(
    r"\b((?:aws|azurerm|google|kubernetes|helm|cloudflare)_[a-z0-9_]+\.[a-zA-Z0-9_-]+)\[0\]"
)


class UnsafeZeroIndexOnConditionalRule:
    """Detect unguarded `[0]` indexing on conditional (`count = ... ? 1 : 0`) resources or in outputs."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        if not file_input.head_source:
            return []
        cleaned = "\n".join(
            _strip_comments(file_input.head_source.decode("utf-8", errors="replace"))
        )
        lines = cleaned.splitlines()
        findings: list[Finding] = []
        reported: set[tuple[int, str]] = set()

        # 1. Output blocks indexing [0] without try()/one()/ternary guard.
        # Run before resource scan so output lines are attributed to `output.<name>`
        # rather than the preceding resource block.
        for out_match in _OUTPUT_BLOCK_RE.finditer(cleaned):
            out_name = out_match.group(1)
            body = out_match.group(2)
            body_offset = out_match.start(2)
            for idx_match in _RESOURCE_ZERO_INDEX_RE.finditer(body):
                addr = idx_match.group(1)
                abs_offset = body_offset + idx_match.start()
                line = _line_of_offset(cleaned, abs_offset)
                line_text = lines[line - 1]
                if "?" in line_text or "try(" in line_text or "one(" in line_text:
                    continue
                key = (line, addr)
                if key in reported:
                    continue
                reported.add(key)
                findings.append(
                    Finding(
                        file=file_input.path,
                        line=line,
                        category=Category.TUTORIAL_PATTERN,
                        rule_name="unsafe_zero_index_on_conditional",
                        severity=Severity.HIGH,
                        resource=f"output.{out_name}",
                        message=(
                            f"output.{out_name} indexes {addr}[0] without try()/one() or a "
                            "condition — it will crash whenever the resource has count = 0"
                        ),
                        suggestion=f"Use try({addr}[0]..., null) or one({addr}[*]...).",
                    )
                )

        # 2. Resources in this file that declare a conditional count.
        conditional_addrs: set[str] = set()
        enclosing_conditional: set[str] = set()
        for res in file_input.head_resources:
            if res.kind != Kind.RESOURCE:
                continue
            count_attr = res.attributes.get("count")
            if count_attr is not None:
                count_src = _attr_source(file_input.head_source, count_attr)
                if "?" in count_src or "length(" in count_src:
                    conditional_addrs.add(res.address())
                    enclosing_conditional.add(res.address())

        for match in _RESOURCE_ZERO_INDEX_RE.finditer(cleaned):
            addr = match.group(1)
            if addr not in conditional_addrs:
                continue
            line = _line_of_offset(cleaned, match.start())
            key = (line, addr)
            if key in reported:
                continue
            enclosing = _resource_at_line(file_input.head_resources, line)
            # A resource that itself has a conditional count (e.g. s3_bucket_versioning
            # paired with s3_bucket.shared[0]) is gated by its own count.
            if enclosing in enclosing_conditional:
                continue
            line_text = lines[line - 1]
            if "?" in line_text or "try(" in line_text or "one(" in line_text:
                continue
            reported.add(key)
            findings.append(
                Finding(
                    file=file_input.path,
                    line=line,
                    category=Category.TUTORIAL_PATTERN,
                    rule_name="unsafe_zero_index_on_conditional",
                    severity=Severity.HIGH,
                    resource=enclosing or addr,
                    message=(
                        f"{addr}[0] indexes a conditional resource without a guard — "
                        "terraform plan/apply will fail with an index-out-of-range error whenever count is 0"
                    ),
                    suggestion=f"Wrap with try({addr}[0]..., null) or one({addr}[*]...).",
                )
            )

        return findings


# --- 9. relative_file_path_without_path_module ----------------------------

_FILE_FUNC_RE = re.compile(r'\b(file|templatefile|fileset)\s*\(\s*"([^"]+)"')


class RelativeFilePathRule:
    """Detect `file()`/`templatefile()`/`fileset()` calls with relative paths missing `${path.module}`."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        if not file_input.head_source:
            return []
        cleaned = "\n".join(
            _strip_comments(file_input.head_source.decode("utf-8", errors="replace"))
        )
        findings: list[Finding] = []
        for match in _FILE_FUNC_RE.finditer(cleaned):
            func, path_arg = match.group(1), match.group(2)
            if (
                path_arg.startswith("/")
                or path_arg.startswith("${path.")
                or "${path.module}" in path_arg
                or "${path.root}" in path_arg
                or "${path.cwd}" in path_arg
            ):
                continue
            line = _line_of_offset(cleaned, match.start())
            findings.append(
                Finding(
                    file=file_input.path,
                    line=line,
                    category=Category.TUTORIAL_PATTERN,
                    rule_name="relative_file_path_without_path_module",
                    severity=Severity.MEDIUM,
                    resource=_resource_at_line(file_input.head_resources, line) or file_input.path,
                    message=(
                        f'{func}("{path_arg}") uses a bare relative path — it breaks when this '
                        "configuration is invoked as a module or from another working directory"
                    ),
                    suggestion=f'Prefix with "${{path.module}}/{path_arg}".',
                )
            )
        return findings


# --- 10. local_exec_db_or_secret ------------------------------------------

_LOCAL_EXEC_RISKY_RE = re.compile(
    r"\b(psql|mysql|mongosh|sqlcmd)\b|WITH\s+PASSWORD\b|\$(?:PGPASSWORD|[A-Z_]*PASSWORD|[A-Z_]*SECRET)",
    re.IGNORECASE,
)


class LocalExecDbOrSecretRule:
    """Detect `local-exec` provisioners running DB clients or interpolating passwords in shell."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for res in file_input.head_resources:
            if res.kind != Kind.RESOURCE:
                continue
            for block in res.blocks:
                if block.type != "provisioner" or "local-exec" not in block.labels:
                    continue
                cmd_attr = block.attributes.get("command")
                if cmd_attr is None:
                    continue
                cmd_text = _attr_source(file_input.head_source, cmd_attr)
                if not _LOCAL_EXEC_RISKY_RE.search(cmd_text):
                    continue
                addr = res.address()
                findings.append(
                    Finding(
                        file=file_input.path,
                        line=block.range.start.line or res.def_range.start.line,
                        category=Category.TUTORIAL_PATTERN,
                        rule_name="local_exec_db_or_secret",
                        severity=Severity.HIGH,
                        resource=addr,
                        message=(
                            f"{addr} runs a database CLI or interpolates a secret inside a "
                            "local-exec shell provisioner — private databases are unreachable from "
                            "CI runners, SQL shell interpolation is fragile/unsafe, and secrets "
                            "risk leaking via process arguments or logs"
                        ),
                        suggestion=(
                            "Move database provisioning / schema migrations out of Terraform "
                            "local-exec into a dedicated job inside the VPC (e.g. ECS task or Lambda)."
                        ),
                    )
                )
        return findings
