"""Detectors for common Terraform bugs and security mistakes produced by AI coding agents.

Each detector is small, deterministic, and operates solely on the parsed resource model and
raw HCL source of a file (no Terraform binary or cloud credentials required).
"""

from __future__ import annotations

import functools
import re

from .. import hcl
from ..hcl import EvalContext, Expression
from ..hcl.ast import ConditionalExpr, ParenthesesExpr, ScopeTraversalExpr
from ..parser import Attribute, Kind, Resource
from ..report.finding import Category, Finding, Severity
from ..ruledef.rules import REPLICA_ARGUMENTS
from ..schema import KnowledgeBase
from .base import FileInput
from .declarative import is_certainly_set
from .guards import conditions_of_reads
from .validity import parse_body

# --- Helpers --------------------------------------------------------------


def _strip_comments(source: str) -> list[str]:
    """Return 1-indexed lines (as a 0-indexed list) with HCL comments blanked out,
    preserving line count so regex match line numbers stay exact."""
    return list(_lines_without_comments(source))


@functools.lru_cache(maxsize=256)
def _lines_without_comments(source: str) -> tuple[str, ...]:
    """Kept per content: many rules read the same file this way."""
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
    return tuple(out)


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
            # A replica takes the encryption of the database it follows, which is judged itself.
            if any(is_certainly_set(res.attributes.get(name)) for name in REPLICA_ARGUMENTS):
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
    r'(?:"?(?P<name>[A-Za-z0-9_]*image)"?\s*[:=]\s*|default\s*=\s*)"(?P<image>[^"\s]+:latest)"',
    re.IGNORECASE,
)
_TOP_LEVEL_BLOCK_RE = re.compile(r"^([a-z_]+)\b[^\n]*\{[ \t]*$", re.MULTILINE)
_COMPARISON_OPERATORS = ("==", "!=")


def _enclosing_top_level_block(text: str, offset: int) -> str:
    """Return the keyword of the top-level block (`locals`, `variable`, ...) around an offset."""
    keyword = ""
    for match in _TOP_LEVEL_BLOCK_RE.finditer(text, 0, offset):
        keyword = match.group(1)
    return keyword


def _local_deploys_its_value(local_name: str, module_texts: list[str]) -> bool:
    """Tell whether `local.<name>` is used anywhere other than as one side of a comparison.

    A local holding a placeholder image that is only compared against (`var.image ==
    local.placeholder_image`) never reaches a task definition, so its tag deploys nothing.
    """
    reference = re.compile(r"\blocal\." + re.escape(local_name) + r"\b")
    for text in module_texts:
        for match in reference.finditer(text):
            before = text[max(0, match.start() - 4) : match.start()].rstrip()
            after = text[match.end() : match.end() + 4].lstrip()
            if before.endswith(_COMPARISON_OPERATORS) or after.startswith(_COMPARISON_OPERATORS):
                continue
            return True
    return False


class ContainerImageLatestTagRule:
    """Detect container image references pinned to `:latest`, once per value.

    A `:latest` image held by a variable default is reported on that default. The same image
    written again in a local is not reported a second time, and a local that is only compared
    against is not reported at all.
    """

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        if b":latest" not in file_input.head_source.lower():
            return []
        cleaned = "\n".join(
            _strip_comments(file_input.head_source.decode("utf-8", errors="replace"))
        )
        module_texts = [
            "\n".join(_strip_comments(source.decode("utf-8", errors="replace")))
            for source in (
                file_input.module_sources or {file_input.path: file_input.head_source}
            ).values()
        ]
        images_in_variable_defaults = {
            match.group("image")
            for text in module_texts
            for match in _IMAGE_LATEST_RE.finditer(text)
            if _enclosing_top_level_block(text, match.start()) == "variable"
        }
        findings: list[Finding] = []
        for match in _IMAGE_LATEST_RE.finditer(cleaned):
            image = match.group("image")
            name = match.group("name") or ""
            # For `default = "...:latest"`, make sure it looks like a container image (contains / or registry)
            # or is inside a variable/block mentioning image.
            line = _line_of_offset(cleaned, match.start("image"))
            if "/" not in image and not name:
                continue
            if _enclosing_top_level_block(cleaned, match.start()) == "locals":
                if image in images_in_variable_defaults:
                    continue  # reported once, on the variable default
                if not _local_deploys_its_value(name, module_texts):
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

_OUTPUT_BLOCK_RE = re.compile(r'\boutput\s+"?([^"\s{]+)"?\s*\{([^}]*)\}', re.DOTALL)
_RESOURCE_ZERO_INDEX_RE = re.compile(
    r"\b((?:aws|azurerm|google|kubernetes|helm|cloudflare)_[a-z0-9_]+\.[a-zA-Z0-9_-]+)\[0\]"
)


def _counts_in_module(file_input: FileInput) -> dict[str, Expression]:
    """The `count` of each resource of the module, by address."""
    counts: dict[str, Expression] = {}
    sources = file_input.module_sources or {file_input.path: file_input.head_source}
    for path, source in sources.items():
        body = parse_body(path, source)
        for block in body.blocks_of_type("resource") if body is not None else []:
            count = block.body.attributes.get("count")
            if count is not None and len(block.labels) == 2:
                counts[".".join(block.labels)] = count.expr
    return counts


def _can_be_zero(count: Expression, scope: EvalContext | None) -> bool:
    """Whether a count is zero, or has a branch that is: `var.create ? 1 : 0`. A count taken
    from a list or a number that is not known, `length(var.zones)`, is not a switch."""
    if isinstance(count, ParenthesesExpr):
        return _can_be_zero(count.wrapped, scope)
    if isinstance(count, ConditionalExpr):
        return _can_be_zero(count.true_result, scope) or _can_be_zero(count.false_result, scope)
    if isinstance(count, ScopeTraversalExpr) and count.traversal.root_name == "local":
        name = count.traversal.render().removeprefix("local.")
        local_expression = getattr(scope, "local_expressions", {}).get(name)
        if local_expression is not None:
            return _can_be_zero(local_expression, scope)
    value, diagnostics = count.value(scope)
    return (
        not diagnostics.has_errors()
        and value.type is hcl.NUMBER
        and value.is_wholly_known()
        and not value.is_null()
        and value.as_decimal() == 0
    )


_GUARDED_VALUE_RE = re.compile(r"\bvalue\s*=\s*(?:try|one|can)\(")


class UnsafeZeroIndexOnConditionalRule:
    """Detect unguarded `[0]` indexing on resources whose count can be zero (`... ? 1 : 0`)."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        if not file_input.head_source:
            return []
        cleaned = "\n".join(
            _strip_comments(file_input.head_source.decode("utf-8", errors="replace"))
        )
        lines = cleaned.splitlines()
        findings: list[Finding] = []
        reported: set[tuple[int, str]] = set()
        never_empty = {
            address
            for address, count in _counts_in_module(file_input).items()
            if not _can_be_zero(count, file_input.scope)
        }

        # 1. Output blocks indexing [0] without try()/one()/ternary guard.
        # Run before resource scan so output lines are attributed to `output.<name>`
        # rather than the preceding resource block.
        for out_match in _OUTPUT_BLOCK_RE.finditer(cleaned):
            out_name = out_match.group(1)
            body = out_match.group(2)
            body_offset = out_match.start(2)
            for idx_match in _RESOURCE_ZERO_INDEX_RE.finditer(body):
                addr = idx_match.group(1)
                if addr in never_empty:
                    continue
                abs_offset = body_offset + idx_match.start()
                line = _line_of_offset(cleaned, abs_offset)
                line_text = lines[line - 1]
                if "?" in line_text or "try(" in line_text or "one(" in line_text:
                    continue
                if _GUARDED_VALUE_RE.search(body, 0, idx_match.start()):
                    continue  # The guard opens on an earlier line.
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

        # 2. Resources in this file that declare a conditional count, with their guard condition.
        conditional_guards: dict[str, str] = {}
        resources_by_addr: dict[str, Resource] = {}
        local_texts = _local_texts(file_input)
        for res in file_input.head_resources:
            addr = res.address()
            resources_by_addr[addr] = res
            if res.kind != Kind.RESOURCE:
                continue
            count_attr = res.attributes.get("count")
            if count_attr is not None and addr not in never_empty:
                count_src = _attr_source(file_input.head_source, count_attr)
                conditional_guards[addr] = _extract_guard_condition(count_src)

        for match in _RESOURCE_ZERO_INDEX_RE.finditer(cleaned):
            addr = match.group(1)
            if addr not in conditional_guards:
                continue
            target_cond = conditional_guards[addr]
            line = _line_of_offset(cleaned, match.start())
            key = (line, addr)
            if key in reported:
                continue
            enclosing_addr = _resource_at_line(file_input.head_resources, line)
            enclosing_res = resources_by_addr.get(enclosing_addr) if enclosing_addr else None
            if enclosing_res is not None and (
                _is_guarded_by_enclosing(file_input.head_source, enclosing_res, line, target_cond)
                or _repeats_under(
                    file_input.head_source,
                    enclosing_res,
                    _argument_text(file_input.head_source, enclosing_res, line) or lines[line - 1],
                    target_cond,
                    local_texts,
                    conditions_of_reads(file_input.head_source, file_input.path, addr, line),
                )
                or _repeats_over(file_input.head_source, enclosing_res, addr)
            ):
                continue
            line_text = lines[line - 1]
            if "try(" in line_text or "one(" in line_text:
                continue
            if "?" in line_text and _ternary_guards_target(line_text, addr, target_cond):
                continue
            reported.add(key)
            findings.append(
                Finding(
                    file=file_input.path,
                    line=line,
                    category=Category.TUTORIAL_PATTERN,
                    rule_name="unsafe_zero_index_on_conditional",
                    severity=Severity.HIGH,
                    resource=enclosing_addr or addr,
                    message=(
                        f"{addr}[0] indexes a conditional resource without a guard — "
                        "terraform plan/apply will fail with an index-out-of-range error whenever count is 0"
                    ),
                    suggestion=f"Wrap with try({addr}[0]..., null) or one({addr}[*]...).",
                )
            )

        return findings


_LEN_GT_ZERO_RE = re.compile(r"^length\s*\(\s*([^)]+?)\s*\)\s*(?:>|!=)\s*0$")


def _strip_assignment(expr: str) -> str:
    """Strip leading `<attr> = ` from a full attribute slice."""
    norm = " ".join(expr.split())
    if "=" in norm:
        lhs, _, rhs = norm.partition("=")
        if (
            not lhs.endswith(("!", "<", ">"))
            and not rhs.startswith("=")
            and re.fullmatch(r"[a-zA-Z0-9_-]+\s*", lhs)
        ):
            return rhs.strip()
    return norm


def _norm_expr(expr: str) -> str:
    return " ".join(_strip_assignment(expr).split()).strip("()")


def _extract_guard_condition(expr: str) -> str:
    """Extract the boolean predicate from `cond ? non_empty : empty` (or the whole expr)."""
    norm = _norm_expr(expr)
    if "?" in norm:
        return _norm_expr(norm.split("?", 1)[0])
    return norm


def _condition_implies(caller_expr: str, target_cond: str) -> bool:
    """Return True if `caller_expr` (from count/for_each) guarantees `target_cond` holds."""
    if not caller_expr or not target_cond:
        return False
    caller_norm = _norm_expr(caller_expr)
    target_norm = _norm_expr(target_cond)
    # 1. Exact or conjunctive match on ternary predicate (`cond ? ... : ...`).
    if "?" in caller_norm:
        caller_cond = _extract_guard_condition(caller_norm)
        if caller_cond == target_norm:
            return True
        # e.g., `var.create && var.share_resource` implies `var.create`.
        conjuncts = [_norm_expr(part) for part in caller_cond.split("&&")]
        if target_norm in conjuncts:
            return True
    # 2. Target is `length(X) > 0` and caller iterates `for_each = X` (or `toset(X)`).
    len_match = _LEN_GT_ZERO_RE.match(target_norm)
    if len_match:
        collection = _norm_expr(len_match.group(1))
        if caller_norm == collection or caller_norm == f"toset({collection})":
            return True
    # 3. Direct equality (e.g. both use `length(var.x)`).
    return caller_norm == target_norm


_LOCAL_REFERENCE_RE = re.compile(r"\blocal\.([A-Za-z0-9_-]+)")
_MAX_LOCAL_EXPANSIONS = 5


def _local_texts(file_input: FileInput) -> dict[str, str]:
    """Each local's expression as written, by name."""
    expressions = getattr(file_input.scope, "local_expressions", {})
    texts: dict[str, str] = {}
    for name, expression in expressions.items():
        source = file_input.module_sources.get(expression.range.filename, file_input.head_source)
        texts[name] = _norm_expr(
            source[expression.range.start.byte : expression.range.end.byte].decode(
                "utf-8", errors="replace"
            )
        )
    return texts


def _expanded(expression: str, local_texts: dict[str, str]) -> str:
    """An expression followed by those of the locals it reads, so that a condition kept in a
    local is seen."""
    text = expression
    for _ in range(_MAX_LOCAL_EXPANSIONS):
        names = set(_LOCAL_REFERENCE_RE.findall(text))
        added = [local_texts.pop(name) for name in sorted(names) if name in local_texts]
        if not added:
            break
        text = " ; ".join([text, *added])
    return text


def _argument_text(source: bytes, res: Resource, line: int) -> str:
    """The whole argument written around a line, which can start many lines above it."""
    for attribute in res.attributes.values():
        if attribute.range.start.line <= line <= attribute.range.end.line:
            return attribute.range.slice(source).decode("utf-8", errors="replace")
    return ""


def _repeats_over(source: bytes, res: Resource, addr: str) -> bool:
    """Whether a block has one instance per instance of the target, or none when the target has
    none: `count = length(aws_eip.nat)`, `for_each = aws_eip.nat`."""
    repetition = res.attributes.get("count") or res.attributes.get("for_each")
    if repetition is None:
        return False
    target = re.escape(addr)
    count = rf"length\(\s*{target}(?:(?:\[\*\]|\.\*)[\w.]*)?\s*\)"
    written = _strip_assignment(_attr_source(source, repetition))
    return bool(
        re.fullmatch(rf"{count}|{target}|{count} (?:>|!=) 0 \? .+ : 0", written)
        or re.match(rf"\{{ ?for [\w, ]+ in {target} :", written)
    )


def _repeats_under(
    source: bytes,
    res: Resource,
    argument: str,
    target_cond: str,
    local_texts: dict[str, str],
    conditions_by_read: list[list[str]],
) -> bool:
    """Whether the block that reads `addr[0]` is itself repeated under the target's condition:
    `count = local.create_subnets ? 3 : 0` where `create_subnets = var.create && ...`, or
    `for_each = { for k, v in var.rules : k => v if local.create_group }`. A condition on the
    argument itself counts too, and so do those of the conditionals and `dynamic` blocks around
    each read."""
    if not target_cond:
        return False
    repetition = res.attributes.get("count") or res.attributes.get("for_each")
    guards = _norm_expr(_attr_source(source, repetition)) if repetition is not None else ""
    if "?" in argument:
        guards += " ; " + _norm_expr(argument.partition("=")[2].split("?", 1)[0])
    return all(
        _guarantees(
            _expanded(" ; ".join([guards, *conditions]), dict(local_texts)),
            target_cond,
            local_texts,
            0,
        )
        for conditions in conditions_by_read or [[]]
    )


def _guarantees(guards: str, condition: str, local_texts: dict[str, str], depth: int) -> bool:
    """Whether every part of a condition is written in the guards, directly or through the local
    that holds it."""
    for part in condition.split("&&"):
        wanted = _norm_expr(part).strip("() ")
        if _mentions(guards, wanted):
            continue
        name = wanted.removeprefix("local.")
        written = local_texts.get(name) if name != wanted else None
        if written is None or depth >= _MAX_LOCAL_EXPANSIONS:
            return False
        if not _guarantees(guards, written, local_texts, depth + 1):
            return False
    return True


def _mentions(expression: str, condition: str) -> bool:
    """Whether a condition is written in an expression, other than negated."""
    return bool(
        condition and re.search(rf"(?<![\w.!-]){re.escape(condition)}(?![\w-])", expression)
    )


def _is_guarded_by_enclosing(source: bytes, res: Resource, line: int, target_cond: str) -> bool:
    """Return True if `res`'s count, for_each, or an enclosing dynamic block guards `target_cond`."""
    count_attr = res.attributes.get("count")
    if count_attr is not None and _condition_implies(_attr_source(source, count_attr), target_cond):
        return True
    for_each_attr = res.attributes.get("for_each")
    if for_each_attr is not None and _condition_implies(
        _attr_source(source, for_each_attr), target_cond
    ):
        return True
    # Check enclosing `dynamic` blocks (recursively).
    # Note: `block.range` covers the block header line, so check whether `line`
    # appears inside any attribute (or nested block) under the `dynamic` block.
    stack = list(res.blocks)
    while stack:
        block = stack.pop()
        if block.type == "dynamic":
            dyn_fe = block.attributes.get("for_each")
            if (
                dyn_fe is not None
                and _block_contains_line(block, line)
                and _condition_implies(_attr_source(source, dyn_fe), target_cond)
            ):
                return True
        stack.extend(block.blocks)
    return False


def _block_contains_line(block: object, line: int) -> bool:
    """Return True if `line` falls within any attribute or nested block of `block`."""
    from ..parser import NestedBlock

    assert isinstance(block, NestedBlock)
    if block.range.start.line <= line <= block.range.end.line:
        return True
    for attr in block.attributes.values():
        if attr.range.start.line <= line <= attr.range.end.line:
            return True
    return any(_block_contains_line(child, line) for child in block.blocks)


def _ternary_guards_target(line_text: str, addr: str, target_cond: str) -> bool:
    """Return True if an inline ternary on `line_text` actually guards `addr[0]`."""
    cond_part = _norm_expr(line_text.split("?", 1)[0])
    if addr in cond_part:
        return True
    if target_cond and (target_cond in cond_part or cond_part in target_cond):
        return True
    # Negated form: target has `x == null ? 1 : 0` and line has `x != null ? x : addr[0]`
    if target_cond.endswith("== null"):
        base = target_cond[: -len("== null")].strip()
        if f"{base} != null" in cond_part:
            return True
    if target_cond.endswith("!= null"):
        base = target_cond[: -len("!= null")].strip()
        if f"{base} == null" in cond_part:
            return True
    return False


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


# --- 11. unknown_count_expression -----------------------------------------

_LOCAL_ASSIGN_RE = re.compile(r"^\s*([a-zA-Z0-9_-]+)\s*=\s*(.+)$", re.MULTILINE)
_MANAGED_RES_ATTR_RE = re.compile(
    r"\b((?:aws|azurerm|google|kubernetes|helm|cloudflare)_[a-z0-9_]+\.[a-zA-Z0-9_-]+)(?:\[[^\]]+\])?\.(?:id|arn)\b"
)
#: Any attribute access on a managed resource, except through a data source
#: (data reads usually resolve at plan time; flagging those would be noise).
_MANAGED_ANY_ATTR_RE = re.compile(
    r"(?<!data\.)\b((?:aws|azurerm|google|kubernetes|helm|cloudflare)_[a-z0-9_]+\.[a-zA-Z0-9_-]+)(?:\[[^\]]+\])?\.([a-zA-Z0-9_-]+)\b"
)

#: Pure-output attributes: never valid inputs, so always unknown until apply
#: when the resource is created. Kept conservative on purpose: an attribute
#: that is sometimes configured (availability_zone, port, tags) is NOT listed,
#: because a literally configured value is known at plan time.
_UNKNOWN_AT_PLAN_ATTRS = frozenset(
    {
        "address",
        "addresses",
        "bucket_domain_name",
        "bucket_regional_domain_name",
        "canonical_hosted_zone_id",
        "cluster_endpoint",
        "console_url",
        "dns_name",
        "endpoint",
        "endpoints",
        "execution_arn",
        "fqdn",
        "hosted_zone_id",
        "invoke_arn",
        "invoke_url",
        "network_interface_id",
        "primary_network_interface_id",
        "private_dns",
        "private_ip",
        "public_dns",
        "public_ip",
        "reader_endpoint",
        "self_link",
        "state",
        "status",
        "url",
        "writer_endpoint",
    }
)
#: How many instances a resource has: `length(aws_subnet.private)`, `length(aws_subnet.private[*].id)`
#: or `length(aws_subnet.private.*.id)`. Terraform knows it while planning, whatever the values of
#: the instances are. When the resource's own `count` is unknown, the plan fails there.
_INSTANCE_COUNT_RE = re.compile(
    r"\blength\s*\(\s*(?:aws|azurerm|google|kubernetes|helm|cloudflare)_[a-z0-9_]+\.[a-zA-Z0-9_-]+"
    r"(?:(?:\[\*\]|\.\*)[a-zA-Z0-9_.-]*)?\s*\)"
)
_LOCAL_REF_RE = re.compile(r"\blocal\.([a-zA-Z0-9_-]+)\b")


class UnknownCountExpressionRule:
    """Detect `count` expressions that depend on values unknown at plan time.

    `.id`/`.arn` references are unknown by construction. Anything else on a
    managed resource is flagged only when provably unknown: an attribute the
    target resource does not set literally in this module. The number of
    instances of a resource is known while planning. References through `data.`
    sources and attributes set literally in configuration stay silent.
    """

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        if not file_input.head_source:
            return []
        text = "\n".join(_strip_comments(file_input.head_source.decode("utf-8", errors="replace")))
        # Collect locals whose value references an unknown-at-plan resource value.
        unknown_locals: dict[str, str] = {}
        for block_match in re.finditer(r"\blocals\s*\{([^}]*)\}", text, re.DOTALL):
            for assign in _LOCAL_ASSIGN_RE.finditer(block_match.group(1)):
                local_name, rhs = assign.group(1), assign.group(2)
                tainted = _unknown_value_in(rhs)
                if tainted is not None:
                    unknown_locals[local_name] = tainted

        findings: list[Finding] = []
        for res in file_input.head_resources:
            if res.kind != Kind.RESOURCE:
                continue
            count_attr = res.attributes.get("count")
            if count_attr is None:
                continue
            count_src = _attr_source(file_input.head_source, count_attr)
            culprit: str | None = _unknown_value_in(count_src)
            if culprit is None:
                for loc_m in _LOCAL_REF_RE.finditer(count_src):
                    if loc_m.group(1) in unknown_locals:
                        culprit = f"local.{loc_m.group(1)} ({unknown_locals[loc_m.group(1)]})"
                        break
            if culprit is None:
                continue
            addr = res.address()
            findings.append(
                Finding(
                    file=file_input.path,
                    line=count_attr.range.start.line or res.def_range.start.line,
                    category=Category.TUTORIAL_PATTERN,
                    rule_name="unknown_count_expression",
                    severity=Severity.HIGH,
                    resource=addr,
                    message=(
                        f"{addr} derives `count` from `{culprit}`, which depends on a resource "
                        "attribute unknown until apply — `terraform plan` will fail with "
                        "`Invalid count argument`"
                    ),
                    suggestion="Compute `count` purely from input variables (e.g. `var.create_gateway || var.dx_gateway_id != null`).",
                )
            )
        return findings


def _unknown_value_in(expr: str) -> str | None:
    """The first unknown-at-plan resource value `expr` depends on, or None."""
    expr = _INSTANCE_COUNT_RE.sub("0", expr)
    # `.id`/`.arn` are unknown by construction, wherever they appear.
    direct = _MANAGED_RES_ATTR_RE.search(expr)
    if direct:
        return direct.group(0)
    # Pure-output attributes on a managed resource: never plan-known.
    for match in _MANAGED_ANY_ATTR_RE.finditer(expr):
        if match.group(2) in _UNKNOWN_AT_PLAN_ATTRS:
            return match.group(0)
    return None


# --- 12. one_on_for_each_map_without_distinct -----------------------------

_ONE_VALUES_FOR_RE = re.compile(
    r"\bone\s*\(\s*values\s*\(\s*\{\s*for\s+[^}]+\bin\s+((?:aws|azurerm|google|kubernetes|helm|cloudflare)_[a-z0-9_]+\.[a-zA-Z0-9_-]+)\s*:",
    re.DOTALL,
)


class OneOnForEachMapWithoutDistinctRule:
    """Detect `one(values({ for ... in <for_each_res> : ... }))` without `distinct(...)`."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        if not file_input.head_source:
            return []
        cleaned = "\n".join(
            _strip_comments(file_input.head_source.decode("utf-8", errors="replace"))
        )
        findings: list[Finding] = []
        for match in _ONE_VALUES_FOR_RE.finditer(cleaned):
            line = _line_of_offset(cleaned, match.start())
            res_addr = match.group(1)
            findings.append(
                Finding(
                    file=file_input.path,
                    line=line,
                    category=Category.TUTORIAL_PATTERN,
                    rule_name="one_on_for_each_map_without_distinct",
                    severity=Severity.HIGH,
                    resource=res_addr,
                    message=(
                        f"`one(values({{ for ... in {res_addr} }}))` crashes whenever {res_addr} "
                        "has 2 or more instances — `one()` requires at most 1 element"
                    ),
                    suggestion="Wrap with `distinct(...)`: `one(distinct(values({ ... })))`.",
                )
            )
        return findings
