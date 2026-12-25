"""Secrets in SSM parameters.

An SSM parameter keeps its value under an argument called `value`, so its name is the only thing
that says it is a secret: `/prod/db/password`.
"""

from __future__ import annotations

import re

from ..parser import Attribute, Resource
from ..report.finding import Category, Finding, Severity
from ..schema import KnowledgeBase
from .aws_graph import ModuleGraph
from .base import FileInput
from .entropy import could_be_a_secret, looks_like_placeholder
from .missing_protection import finding, managed, value

_LAST_NAME_RE = re.compile(r"([A-Za-z0-9_.-]+)$")
_CAPITAL_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
#: The address of a secret kept elsewhere, or the name of one: what such a parameter should hold.
_ADDRESS_RE = re.compile(r"\.(?:arn|id|name)$")
_IGNORED_VALUE_RE = re.compile(r"\bignore_changes\s*=\s*(?:all\b|\[[^\]]*\b(?:insecure_)?value\b)")
_SHORTEST_SECRET = 8


class SsmParameterExposesSecretRule:
    """A secret stored in an unencrypted parameter, or written in the file that creates it."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        # The pack builds this rule, so its lookups are only available once it is loaded.
        from .pack import is_credential_attr_name, match_credential_value_pattern

        findings: list[Finding] = []
        graph: ModuleGraph | None = None
        for resource in managed(file_input, "aws_ssm_parameter"):
            stored = resource.attributes.get("value") or resource.attributes.get("insecure_value")
            if stored is None or "name" not in resource.attributes:
                continue
            graph = graph or ModuleGraph(file_input)
            name = _last_name(graph, resource, resource.attributes["name"])
            if not is_credential_attr_name(name) or not _may_hold_a_secret(graph, resource, stored):
                continue
            written_here = (
                stored.is_literal
                # `ignore_changes = [value]` marks a stand-in: the real value is set by hand.
                and not _IGNORED_VALUE_RE.search(graph.resource_text(resource))
                and len(stored.raw_value) >= _SHORTEST_SECRET
                and not looks_like_placeholder(stored.raw_value)
                # A recognized key format is reported by its own rule.
                and not match_credential_value_pattern("value", stored.raw_value)[1]
            )
            unencrypted = value(resource, "type") in ("String", "StringList")
            if not unencrypted and not written_here:
                continue
            problems = []
            if unencrypted:
                problems.append("is stored without encryption, readable by whoever may read it")
            if written_here:
                problems.append("is written in the source, where it stays in the history")
            findings.append(
                finding(
                    file_input,
                    resource,
                    stored.range.start.line,
                    "ssm_parameter_exposes_secret",
                    Category.TUTORIAL_PATTERN,
                    Severity.HIGH if written_here else Severity.MEDIUM,
                    f'the secret "{name}" in {resource.address()} {" and ".join(problems)} — use '
                    'type = "SecureString" and a value that comes from outside the repository',
                )
            )
        return findings


def _last_name(graph: ModuleGraph, resource: Resource, name: Attribute) -> str:
    """The last part of the parameter's path, in snake case, or "" when it is not written."""
    if name.is_literal:
        path = name.raw_value
    else:
        text = graph.with_locals_written_out(graph.value_text(resource, name)).strip()
        if not (text.startswith('"') and text.endswith('"')):
            return ""
        path = text[1:-1]
    found = _LAST_NAME_RE.search(path)
    if found is None:
        return ""
    return _CAPITAL_RE.sub("_", found.group(1)).replace("-", "_").replace(".", "_").lower()


def _may_hold_a_secret(graph: ModuleGraph, resource: Resource, stored: Attribute) -> bool:
    if stored.is_literal:
        text = stored.raw_value
        return (
            text not in ("", "true", "false")
            and not text.startswith("arn:")
            and could_be_a_secret(text)[1]
        )
    return _ADDRESS_RE.search(graph.value_text(resource, stored)) is None


__all__ = ["SsmParameterExposesSecretRule"]
