"""Calls of a module of the repository that Terraform refuses because of its providers."""

from __future__ import annotations

from collections.abc import Iterator

from ..hcl.ast import Block, Expression, ObjectConsExpr
from ..report.finding import Finding
from ..schema import KnowledgeBase
from .base import FileInput
from .expression_validity import address_of, refused_finding
from .validity import Declarations, called_module, parse_body

#: What a call of a module with its own provider configuration cannot have.
_REFUSED_WITH_A_CONFIGURATION = ("count", "for_each", "depends_on")
#: Modules may call modules; a repository deeper than this is not read further.
_DEEPEST = 6


class ModuleProviderRefusedRule:
    """A module with its own provider configuration that is repeated or given another one, and a
    module that is not given a provider it asks for."""

    reads_only_the_text = True

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        body = parse_body(file_input.path, file_input.head_source)
        if body is None or not file_input.repo_dir:
            return []
        findings = []
        for block in body.blocks_of_type("module"):
            called = called_module(file_input, block)
            if called is None:
                continue
            for line, problem in _problems(file_input, block, called):
                findings.append(
                    refused_finding(
                        file_input,
                        line,
                        "module_provider_refused",
                        address_of(block),
                        f"{address_of(block)} {problem} — Terraform refuses it",
                    )
                )
        return findings


def _problems(
    file_input: FileInput, block: Block, called: Declarations
) -> Iterator[tuple[int, str]]:
    configured = _configured_provider(file_input, called, _DEEPEST)
    for name in _REFUSED_WITH_A_CONFIGURATION:
        if configured and name in block.body.attributes:
            yield (
                block.body.attributes[name].src_range.start.line,
                f"has {name}, and {configured} is configured inside the module: configure it in "
                "the root module and pass it with providers",
            )

    providers = block.body.attributes.get("providers")
    passed = _names_passed(providers.expr) if providers is not None else set()
    if passed is None:
        return
    line = providers.src_range.start.line if providers is not None else 0
    for name in sorted(passed):
        if name in called.providers and _is_configured(called.providers[name]):
            yield line, f"passes the provider {name}, which the module configures itself"

    line = line or block.def_range().start.line
    needed = called.announced_providers | (called.provider_aliases_used - {*called.providers})
    for name in sorted(needed - passed):
        yield (
            line,
            f"does not pass the provider {name}, which the module needs: write "
            f"providers = {{ {name} = ... }}",
        )


def _names_passed(expression: Expression) -> set[str] | None:
    """The keys of `providers = { aws.logs = aws.west }`, or None when they cannot be read."""
    if not isinstance(expression, ObjectConsExpr):
        return None
    names = set()
    for item in expression.items:
        references = item.key.variables()
        if references:
            names.add(references[0].render())
            continue
        key, diagnostics = item.key.value(None)
        if diagnostics.has_errors():
            return None
        names.add(key.as_string())
    return names


def _is_configured(provider: Block) -> bool:
    """Whether a provider block sets more than its alias. Terraform ignores one that does not."""
    return bool(provider.body.blocks or {*provider.body.attributes} - {"alias"})


def _configured_provider(file_input: FileInput, called: Declarations, depth: int) -> str:
    """The first provider a module configures, itself or in a module it calls."""
    for name, provider in called.providers.items():
        if _is_configured(provider):
            return name
    if depth == 0:
        return ""
    for name, block in called.modules.items():
        nested = called_module(file_input, block, called.names[f"module.{name}"][0])
        found = _configured_provider(file_input, nested, depth - 1) if nested is not None else ""
        if found:
            return found
    return ""


__all__ = ["ModuleProviderRefusedRule"]
