"""Credentials in a file the configuration loads, such as a startup script.

`user_data = file("init.sh")` puts the whole script in the machine's metadata and in the state, but
the Terraform file shows only its name.
"""

from __future__ import annotations

from ..hcl.ast import Expression, FunctionCallExpr, ParenthesesExpr, TemplateWrapExpr
from ..parser import Attribute, NestedBlock, Resource
from ..report.finding import Category, Finding, Severity
from ..ruledef import Match
from ..ruledef.rules import RULES
from ..schema import KnowledgeBase
from .base import FileInput
from .declarative import is_placeholder
from .missing_protection import finding
from .policyfile import read_loaded_file


def _credential_formats() -> list[tuple[str, Match]]:
    """The credential formats that are certain enough to be looked for inside a longer text."""
    formats = []
    for rule in RULES:
        if rule.group != "credential_value" or rule.match is None:
            continue
        if rule.match.judge_written_text:
            rule.match.validate()  # Compiles the pattern.
            formats.append((rule.label, rule.match))
    return formats


_CREDENTIAL_FORMATS = _credential_formats()


class CredentialInLoadedFileRule:
    """A password, token or private key in a file read with `file()` or `templatefile()`."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for resource in file_input.head_resources:
            for attribute in _attributes(resource):
                for call in _file_calls(attribute.expression):
                    loaded = read_loaded_file(file_input, call, attribute.context)
                    if loaded is None:
                        continue
                    written_path, text = loaded
                    found = _credential(text)
                    if found is None:
                        continue
                    line, label = found
                    findings.append(
                        finding(
                            file_input,
                            resource,
                            attribute.range.start.line,
                            "credential_in_loaded_file",
                            Category.TUTORIAL_PATTERN,
                            Severity.HIGH,
                            f"{attribute.name} on {resource.address()} loads {written_path}, and "
                            f"line {line} of that file holds a credential: {label} — it is in the "
                            "repository and will be in the state; replace the credential and read "
                            "it from a secret manager when the program starts",
                        )
                    )
        return findings


def _attributes(holder: Resource | NestedBlock) -> list[Attribute]:
    """Every argument of the resource, those of its nested blocks included."""
    attributes = list(holder.attributes.values())
    for block in holder.blocks:
        attributes.extend(_attributes(block))
    return attributes


def _file_calls(expression: Expression | None) -> list[FunctionCallExpr]:
    """The `file()` and `templatefile()` calls of a value, those inside `base64encode()` too."""
    if isinstance(expression, ParenthesesExpr | TemplateWrapExpr):
        return _file_calls(expression.wrapped)
    if not isinstance(expression, FunctionCallExpr):
        return []
    if expression.name in ("file", "templatefile"):
        return [expression]
    return [call for argument in expression.args for call in _file_calls(argument)]


def _credential(text: str) -> tuple[int, str] | None:
    """The line and the kind of the first credential of the text."""
    for label, match in _CREDENTIAL_FORMATS:
        found = match.value_re.search(text) if match.value_re is not None else None
        if found is not None and not is_placeholder(match, text):
            return text.count("\n", 0, found.start()) + 1, label
    return None


__all__ = ["CredentialInLoadedFileRule"]
