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
from .aws_graph import ModuleGraph
from .base import FileInput
from .declarative import is_certainly_set
from .guards import Guards, says_it_exists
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


#: Where databases, caches and shared file systems listen. They answer, and call nobody.
_DATA_STORE_PORTS = frozenset(
    {"1433", "1521", "2049", "3306", "5432", "5439", "6379", "9042", "11211", "27017"}
)


def _receives_only_data_store_traffic(group: Resource) -> bool:
    ports = [block.attributes.get("from_port") for block in group.blocks if block.type == "ingress"]
    return all(port is not None and port.raw_value in _DATA_STORE_PORTS for port in ports)


#: `additional_security_group_ids = [aws_security_group.scraping.id]`: the module that receives the
#: group has one of its own, which lets traffic out.
_ADDITIONAL_GROUPS_RE = re.compile(r"\badditional_security_groups?(?:_ids)?\s*=")


def _is_added_to_other_groups(file_input: FileInput, group: Resource) -> bool:
    """Whether the group is passed to a module as an additional one."""
    for module in file_input.head_resources:
        if module.kind != Kind.MODULE:
            continue
        for attribute in module.attributes.values():
            text = _attr_source(file_input.head_source, attribute)
            if _ADDITIONAL_GROUPS_RE.match(text) and re.search(
                rf"\baws_security_group\.{re.escape(group.name)}\b", text
            ):
                return True
    return False


def _is_the_group_of_an_endpoint(file_input: FileInput, group: Resource) -> bool:
    """Whether the group protects an interface endpoint, which answers and calls nobody."""
    reference = re.compile(rf"\baws_security_group\.{re.escape(group.name)}\b")
    graph = ModuleGraph(file_input)
    return any(
        reference.search(graph.attribute_text(endpoint, groups))
        for endpoint in graph.managed("aws_vpc_endpoint")
        if (groups := endpoint.attributes.get("security_group_ids")) is not None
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
            if not has_ingress or _receives_only_data_store_traffic(res):
                continue
            if _is_added_to_other_groups(file_input, res):
                continue
            if _is_the_group_of_an_endpoint(file_input, res):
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
            # or `secret:${local.name_prefix}*`, which says that several secrets are meant.
            if not prefix or prefix.endswith(("-", "/", "prefix}")):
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


def _counts_in_module(file_input: FileInput) -> dict[str, Expression]:
    """The `count` of each resource and each module called, by address."""
    counts: dict[str, Expression] = {}
    sources = file_input.module_sources or {file_input.path: file_input.head_source}
    for path, source in sources.items():
        body = parse_body(path, source)
        for block in body.blocks if body is not None else []:
            count = block.body.attributes.get("count")
            if count is not None and block.type == "resource":
                counts[".".join(block.labels)] = count.expr
            elif count is not None and block.type == "module":
                counts[f"module.{block.labels[0]}"] = count.expr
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


class UnsafeZeroIndexOnConditionalRule:
    """Detect unguarded `[0]` indexing on resources and modules whose count can be zero (`... ? 1 : 0`)."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        body = parse_body(file_input.path, file_input.head_source)
        if body is None:
            return []
        guards = Guards(getattr(file_input.scope, "local_expressions", {}))
        needed_by_address = {
            address: guards.needed_by(count)
            for address, count in _counts_in_module(file_input).items()
            if _can_be_zero(count, file_input.scope)
        }
        findings: list[Finding] = []
        reported: set[tuple[int, str]] = set()
        for read in guards.reads(body):
            address = read.address
            needed = needed_by_address.get(address)
            if needed is None or (read.line, address) in reported:
                continue
            if says_it_exists(read.conditions, address) or (needed and needed <= read.conditions):
                continue
            reported.add((read.line, address))
            # Read whatever happens, it fails as soon as the count is 0. Read under another
            # condition, it fails for some values of the inputs only, which may never be given.
            # The switch of a module is often on in every environment, so that one never blocks.
            is_certain = not read.conditions and not address.startswith("module.")
            severity = Severity.HIGH if is_certain else Severity.MEDIUM
            findings.append(
                Finding(
                    file=file_input.path,
                    line=read.line,
                    category=Category.TUTORIAL_PATTERN,
                    rule_name="unsafe_zero_index_on_conditional",
                    severity=severity,
                    resource=read.reader,
                    message=(
                        f"{read.reader} reads {address}[0], which does not exist when its count "
                        "is 0, and nothing here checks it first — the plan then fails"
                    ),
                    suggestion=f"Wrap with try({address}[0]..., null) or one({address}[*]...).",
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
        # A configuration run on its own finds "./lambda/app.py"; one called as a module does not.
        archives = [
            resource
            for resource in file_input.head_resources
            if file_input.is_called_module and resource.type == "archive_file"
        ]
        for archive in archives:
            for argument in ("source_file", "source_dir"):
                given = archive.attributes.get(argument)
                if given is None or not given.is_literal or not given.raw_value.startswith("."):
                    continue
                findings.append(
                    Finding(
                        file=file_input.path,
                        line=given.range.start.line,
                        category=Category.TUTORIAL_PATTERN,
                        rule_name="relative_file_path_without_path_module",
                        severity=Severity.MEDIUM,
                        resource=archive.address(),
                        message=(
                            f'{argument} = "{given.raw_value}" is read from the folder where '
                            "Terraform runs, and this folder is called as a module from another one"
                        ),
                        suggestion=f'Prefix with "${{path.module}}/{given.raw_value}".',
                    )
                )
        return findings


# --- 10. local_exec_db_or_secret ------------------------------------------

_LOCAL_EXEC_RISKY_RE = re.compile(
    r"\b(psql|mysql|mongosh|sqlcmd)\b|WITH\s+PASSWORD\b"
    r"|\$(?P<variable>(?:PGPASSWORD|[A-Z_]*PASSWORD|[A-Z_]*SECRET)\w*)",
    re.IGNORECASE,
)


def _handles_a_database_or_a_secret(command: str) -> bool:
    for match in _LOCAL_EXEC_RISKY_RE.finditer(command):
        variable = match.group("variable")
        # SECRETS=$(curl ...) and `for SECRET in ...` fill a variable of the script, which holds
        # whatever the script put there and not a secret given to it.
        if variable is None or not re.search(
            rf"\b{variable}=[\"']?\$\(|\bfor\s+{variable}\s+in\b", command
        ):
            return True
    return False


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
                if not _handles_a_database_or_a_secret(cmd_text):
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
    r"(?<!data\.)\b((?:aws|azurerm|google|kubernetes|helm|cloudflare)_[a-z0-9_]+\.[a-zA-Z0-9_-]+)(?:\[[^\]]+\])?\.(?:id|arn)\b"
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
