"""Check module and provider version constraints."""

from __future__ import annotations

import re

from .. import cloudname
from ..parser import Kind, Resource
from ..report.finding import Category, Finding, Severity
from ..schema import KnowledgeBase
from .base import FileInput

#: host), which is the form that takes a separate `version` argument. Local
#: paths (./x, ../x) and everything else are not registry sources.
_REGISTRY_MODULE_SOURCE = re.compile(
    r"^([a-zA-Z0-9._-]+/)?[a-zA-Z0-9._-]+/[a-zA-Z0-9._-]+/[a-zA-Z0-9._-]+$"
)

#: Pulls the ?ref= out of a git source. Its absence is the problem; `ref=main`
#: is the same problem wearing a name.
_GIT_REF_PARAM = re.compile(r"[?&]ref=([^&]+)")

#: Refs that are branches or moving pointers rather than immutable commits or
#: tags. A 40- or 7-hex-char SHA and anything version-shaped are pinned.
_COMMIT_SHA = re.compile(r"^[0-9a-f]{7,40}$")
_VERSION_TAG = re.compile(r"^v?\d+\.\d+")
_KNOWN_MOBILE = frozenset({"main", "master", "HEAD", "develop", "trunk", "latest"})

#: One `name = { ... }` entry inside a required_providers block, capturing the
#: name and its body.
_REQUIRED_PROVIDER_ENTRY = re.compile(r"([a-z][a-z0-9_-]*)\s*=\s*\{(.*?)\}", re.DOTALL)

#: The `source = "namespace/type"` already written inside such an entry.
_DECLARED_SOURCE = re.compile(r'source\s*=\s*"([^"]+)"')


class UnpinnedVersionRule:
    """Flag module sources and provider requirements without version constraints."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for resource in file_input.head_resources:
            if resource.kind is not Kind.MODULE:
                continue
            findings.extend(_check_module_source(file_input.path, resource))
        findings.extend(
            _check_required_providers(file_input.path, file_input.head_source, knowledge_base)
        )
        return findings


def _check_module_source(path: str, resource: Resource) -> list[Finding]:
    source = resource.attributes.get("source")
    if source is None or not source.is_literal or not source.raw_value:
        return []
    value = source.raw_value
    line = source.range.start.line

    def finding(message: str, suggestion: str) -> list[Finding]:
        return [
            Finding(
                file=path,
                line=line,
                category=Category.UNPINNED_VERSION,
                rule_name="unpinned_version",
                severity=Severity.MEDIUM,
                resource=resource.address(),
                cloud_name=cloudname.of(resource),
                message=message,
                suggestion=suggestion,
            )
        ]

    # A local path is versioned by this repository's own history; there is
    # nothing to pin.
    if value.startswith(("./", "../")):
        return []

    if _is_git_source(value):
        match = _GIT_REF_PARAM.search(value)
        if match is None:
            return finding(
                f'module source "{value}" has no ?ref= — every apply takes whatever the '
                "default branch says at that moment, so the plan reviewed here is not the "
                "plan that runs",
                f'source = "{value}?ref=v1.2.3"  # a tag or a commit SHA',
            )
        ref = match.group(1)
        if _COMMIT_SHA.search(ref) or _VERSION_TAG.search(ref):
            return []
        if ref in _KNOWN_MOBILE:
            replaced = value.replace("ref=" + ref, "ref=v1.2.3", 1)
            return finding(
                f"module source pins ?ref={ref}, which is a moving branch — whoever can "
                "push to it decides what runs against your cloud account",
                f'# pin to a tag or commit instead:\nsource = "{replaced}"',
            )
        # An unrecognised ref is more likely a tag we don't recognise the shape
        # of than a branch. Saying nothing beats a false accusation.
        return []

    if _REGISTRY_MODULE_SOURCE.search(value):
        v = resource.attributes.get("version")
        if v is not None and v.is_literal and v.raw_value:
            return []
        return finding(
            f'registry module "{value}" declares no version — Terraform will take the '
            "newest release each time the module is re-initialised",
            'version = "~> 1.2"',
        )
    return []


def _is_git_source(value: str) -> bool:
    return (
        value.startswith(("git::", "git@", "hg::"))
        or "github.com/" in value
        or "gitlab.com/" in value
    )


def _check_required_providers(
    path: str, source: bytes, knowledge_base: KnowledgeBase | None
) -> list[Finding]:
    """Flag providers declared without a version constraint using the HCL AST.

    Reading the AST rather than raw text prevents comments (`# version`) or source strings
    (`source = "hashicorp/aws-version"`) from satisfying the check.
    """
    if not source:
        return []
    from .. import hcl
    from ..hcl.ast import ObjectConsExpr

    try:
        file, diagnostics = hcl.parse_config(source, path)
    except RecursionError:
        return []
    if diagnostics.has_errors():
        return []

    findings: list[Finding] = []
    for block in file.body.blocks:
        if block.type != "terraform":
            continue
        for nested in block.body.blocks:
            if nested.type != "required_providers":
                continue
            for name, attribute in nested.body.attributes.items():
                expr = attribute.expr
                if not isinstance(expr, ObjectConsExpr):
                    continue
                has_version = False
                declared_source = ""
                for item in expr.items:
                    key_val, key_diag = item.key.value(None)
                    if key_diag.has_errors() or key_val.type is not hcl.STRING or key_val.is_null():
                        continue
                    key_name = key_val.as_string()
                    if key_name == "version":
                        has_version = True
                    elif key_name == "source":
                        src_val, src_diag = item.value_expr.value(None)
                        if (
                            not src_diag.has_errors()
                            and src_val.type is hcl.STRING
                            and not src_val.is_null()
                        ):
                            declared_source = src_val.as_string()
                if has_version:
                    continue
                findings.append(
                    Finding(
                        file=path,
                        line=attribute.src_range.start.line,
                        category=Category.UNPINNED_VERSION,
                        rule_name="unpinned_version",
                        severity=Severity.MEDIUM,
                        resource="provider." + name,
                        message=(
                            f'provider "{name}" declares no version constraint — a new major '
                            "release of it can change or break this configuration with no commit "
                            "here to explain why"
                        ),
                        suggestion=_pin_suggestion_from_source(
                            name, declared_source, knowledge_base
                        ),
                    )
                )
    return findings


def _pin_suggestion_from_source(
    name: str, declared_source: str, knowledge_base: KnowledgeBase | None
) -> str:
    """Suggest a provider-pinning block, or return an empty string when unavailable."""
    if knowledge_base is None:
        return ""
    major = _known_major_from_source(name, declared_source, knowledge_base)
    if major is None:
        return ""

    lines = [f"{name} = {{"]
    if declared_source:
        lines.append(f'  source  = "{declared_source}"')
    lines.append(f'  version = "~> {major}.0"')
    lines.append("}")
    return "\n".join(lines)


def _known_major_from_source(
    name: str, declared_source: str, knowledge_base: KnowledgeBase
) -> str | None:
    """Return the provider's known major version, or None."""
    address = declared_source or f"hashicorp/{name}"
    namespace, _, type_ = address.rpartition("/")
    if namespace.lower() != "hashicorp":
        return None
    for provider in knowledge_base.coverage().providers:
        if provider.name == type_:
            return provider.version.split(".")[0] or None
    return None
