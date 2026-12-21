"""Secrets whose sensitivity marker is taken off with `nonsensitive(...)`."""

from __future__ import annotations

import re

from ..parser import Kind
from ..report.finding import Category, Finding, Severity
from ..schema import KnowledgeBase
from .ai_patterns import _line_of_offset, _resource_at_line, _strip_comments
from .aws_graph import ModuleGraph, _matching_brace
from .base import FileInput

_NONSENSITIVE_SECRET_RE = re.compile(
    r"\bnonsensitive\s*\(\s*([^)]*(?:"
    r"random_password|aws_secretsmanager_secret_version|aws_ssm_parameter|tls_private_key"
    r"|password|passwd|secret|private_key|api_key|auth_token|client_secret"
    r")[^)]*)\)",
    re.IGNORECASE,
)

#: `== ""` and `!= null`, on either side: the comparison says whether the secret is set, no more.
_EMPTY_AFTER_RE = re.compile(r'\s*[!=]=\s*(?:""|null\b)')
_EMPTY_BEFORE_RE = re.compile(r'(?:""|\bnull)\s*[!=]=\s*$')
#: The same comparison written inside the call.
_ONLY_A_COMPARISON_RE = re.compile(r'[^?]*[!=]=\s*(?:""|null)\s*')

_SECRET_REFERENCE_RE = re.compile(
    r"random_password|secretsmanager|tls_private_key|password|passwd|secret|private_key|api_key"
    r"|auth_token",
    re.IGNORECASE,
)
_PARAMETER_REFERENCE_RE = re.compile(r"(?<!\w)data\.aws_ssm_parameter\.([\w-]+)")

_LOCAL_REFERENCE_RE = re.compile(r"(?<![\w.])local\.([\w-]+)")
_PARAMETER_PATH_RE = re.compile(r'"(/[^"]*)"')

#: Where AWS publishes parameters anyone can read, such as the current image of each system.
_PUBLIC_PARAMETER_PREFIX = "/aws/service/"


def _reveals_no_secret(source: str, start: int, file_input: FileInput) -> bool:
    """Whether the `nonsensitive(...)` call at `start` only shows if a secret is set, or shows a
    parameter that AWS itself publishes."""
    opening = source.index("(", start)
    closing = _matching_brace(source, opening)
    if closing == -1:
        return False
    if _EMPTY_AFTER_RE.match(source, closing + 1) or _EMPTY_BEFORE_RE.search(
        source[max(0, start - 40) : start]
    ):
        return True
    argument = source[opening + 1 : closing]
    if _ONLY_A_COMPARISON_RE.fullmatch(argument):
        return True
    parameters = set(_PARAMETER_REFERENCE_RE.findall(argument))
    if not parameters or _SECRET_REFERENCE_RE.search(argument):
        return False
    return all(_is_published_by_aws(file_input, name) for name in parameters)


def _is_published_by_aws(file_input: FileInput, name: str) -> bool:
    """Whether the name of a `data.aws_ssm_parameter` starts with AWS's public prefix, written in
    place or in a local it refers to. A local holding several names must hold only public ones."""
    graph = ModuleGraph(file_input)
    data = graph.find(Kind.DATA, "aws_ssm_parameter", name)
    if data is None or "name" not in data.attributes:
        return False
    text = graph.value_text(data, data.attributes["name"])
    definitions = [graph.local_definition(local) for local in _LOCAL_REFERENCE_RE.findall(text)]
    paths = _PARAMETER_PATH_RE.findall("\n".join([text, *definitions]))
    return bool(paths) and all(path.startswith(_PUBLIC_PARAMETER_PREFIX) for path in paths)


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
            if _reveals_no_secret(cleaned, match.start(), file_input):
                continue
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
