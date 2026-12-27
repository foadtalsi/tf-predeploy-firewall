"""Check the names written in data sources, provider blocks and calls to registry modules.

An invented argument fails there as surely as in a resource. `enable_natgateway` on the VPC
module and `most_recent_image` on an AMI lookup both read well and neither exists.
"""

from __future__ import annotations

import difflib

from .. import hcl, providerversion
from ..hcl.ast import Block, Body
from ..report.finding import Category, Finding, Severity
from ..schema import KnowledgeBase, signatures
from .base import FileInput
from .known_aws import closest_known
from .validity import (
    MODULE_ARGUMENTS,
    module_output,
    parse_body,
    references,
    references_of_depends_on,
    whole_module,
)

#: Terraform's own arguments and blocks.
_DATA_META = frozenset({"count", "depends_on", "for_each", "lifecycle", "provider"})
_PROVIDER_META = frozenset({"alias", "version"})

#: Data sources a provider removed whose successor has a name too different to be guessed.
_SUCCESSORS = {"aws_subnet_ids": "aws_subnets"}


class UnknownDataOrProviderArgumentRule:
    """A data source that does not exist, or an argument its provider does not know."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        body = parse_body(file_input.path, file_input.head_source)
        if body is None:
            return []
        findings: list[Finding] = []

        def report(address: str, line: int, message: str) -> None:
            findings.append(
                Finding(
                    file=file_input.path,
                    line=line,
                    category=Category.UNKNOWN_ATTRIBUTE,
                    rule_name="unknown_data_or_provider_argument",
                    severity=Severity.HIGH,
                    resource=address,
                    message=message,
                )
            )

        for block in body.blocks:
            if block.type == "provider" and len(block.labels) == 1:
                name = block.labels[0]
                for line, message in _unknown_names(
                    block.body, signatures.provider_block(name), f"provider {name}", _PROVIDER_META
                ):
                    report(f"provider.{name}", line, message)
            elif block.type == "data" and len(block.labels) == 2:
                data_type, name = block.labels
                known = signatures.data_sources(_provider_of_data(block))
                names = known.get(data_type)
                address = f"data.{data_type}.{name}"
                if names is not None:
                    subject = f"data source {data_type}"
                    for line, message in _unknown_names(block.body, names, subject, _DATA_META):
                        report(address, line, message)
                    continue
                advice = _advice_for_unknown_type(data_type, known, knowledge_base)
                if advice:
                    report(
                        address,
                        block.def_range().start.line,
                        f"data source {data_type} does not exist: {advice} — terraform validate "
                        "refuses it",
                    )
        return findings


def _provider_of_data(block: Block) -> str:
    written = block.body.attributes.get("provider")
    roots = [t.root_name for t in written.expr.variables()] if written is not None else []
    return providerversion.schema_provider_of(block.labels[0], roots[0] if roots else "")


def _advice_for_unknown_type(
    data_type: str,
    known: dict[str, signatures.NamesByPath],
    knowledge_base: KnowledgeBase | None,
) -> str:
    """What to use instead, or "" when the type may belong to a more recent provider."""
    if not known:
        return ""
    if data_type in _SUCCESSORS:
        return f"use {_SUCCESSORS[data_type]}"
    if knowledge_base is not None and knowledge_base.resource_schema(data_type) is not None:
        return "it is a resource, and has no data source of that name"
    closest = closest_known(data_type, set(known), 3)
    return f"did you mean {closest}?" if closest else ""


def _unknown_names(
    body: Body,
    names_by_path: signatures.NamesByPath,
    subject: str,
    allowed_at_top: frozenset[str],
    path: str = "",
) -> list[tuple[int, str]]:
    """The line and the message of each argument or block that is not known where it stands."""
    known = names_by_path.get(path)
    if known is None:
        return []
    allowed = {*known, *(allowed_at_top if not path else ())}
    written = [
        (name, attribute.src_range.start.line, "argument")
        for name, attribute in body.attributes.items()
    ]
    problems: list[tuple[int, str]] = []
    for block in body.blocks:
        is_dynamic = block.type == "dynamic" and bool(block.labels)
        name = block.labels[0] if is_dynamic else block.type
        written.append((name, block.def_range().start.line, "block"))
        contents = [inner.body for inner in block.body.blocks if inner.type == "content"]
        for content in contents if is_dynamic else [block.body]:
            problems += _unknown_names(
                content, names_by_path, subject, allowed_at_top, f"{path}.{name}" if path else name
            )
    place = f" in {path}" if path else ""
    for name, line, kind in written:
        if name not in allowed:
            closest = closest_known(name, allowed, 2)
            hint = f', did you mean "{closest}"?' if closest else ""
            problems.append(
                (
                    line,
                    f'"{name}"{place} is not a known {kind} of {subject}{hint} — terraform '
                    "validate refuses it",
                )
            )
    return problems


class RegistryModuleMismatchRule:
    """A call to a module of the public registry that does not match its inputs and outputs."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        body = parse_body(file_input.path, file_input.head_source)
        if body is None:
            return []
        findings: list[Finding] = []

        def report(name: str, line: int, message: str) -> None:
            findings.append(
                Finding(
                    file=file_input.path,
                    line=line,
                    category=Category.UNKNOWN_ATTRIBUTE,
                    rule_name="registry_module_mismatch",
                    severity=Severity.HIGH,
                    resource=f"module.{name}",
                    message=message,
                )
            )

        for block in body.blocks:
            releases = _releases_called(block)
            if releases is None:
                continue
            name = block.labels[0]
            inputs = frozenset[str]().union(*(known.inputs for known in releases.signatures))
            for argument, attribute in block.body.attributes.items():
                if argument in MODULE_ARGUMENTS or argument in inputs:
                    continue
                closest = _closest_name(argument, inputs)
                if not releases.is_complete and not closest:
                    continue  # A release more recent than this list may have it.
                hint = f', did you mean "{closest}"?' if closest else ""
                report(
                    name,
                    attribute.src_range.start.line,
                    f'module.{name} is passed "{argument}", which {_literal(block, "source")} has '
                    f"no input for as of version {releases.last_version}{hint} — terraform "
                    "validate refuses it",
                )
            required = frozenset.intersection(*(known.required for known in releases.signatures))
            missing = sorted(required - block.body.attributes.keys())
            if missing:
                names = ", ".join(f'"{variable}"' for variable in missing)
                report(
                    name,
                    block.def_range().start.line,
                    f"module.{name} does not pass {names}, which {_literal(block, 'source')} "
                    "requires — terraform validate refuses it",
                )
        findings += _unknown_outputs(file_input, body)
        return findings


def _unknown_outputs(file_input: FileInput, body: Body) -> list[Finding]:
    declarations = whole_module(file_input)
    calls = declarations.modules if declarations is not None else {}
    findings: list[Finding] = []
    reported: set[tuple[str, str]] = set()
    only_ordered = references_of_depends_on(body)
    for _, traversal in references(body):
        reference = module_output(traversal)
        if traversal.range.start.byte in only_ordered:
            continue
        if reference is None or reference in reported or reference[0] not in calls:
            continue
        name, output = reference
        releases = _releases_called(calls[name])
        if releases is None:
            continue
        outputs = frozenset[str]().union(*(known.outputs for known in releases.signatures))
        closest = _closest_name(output, outputs)
        if output in outputs or (not releases.is_complete and not closest):
            continue
        reported.add(reference)
        hint = f", did you mean {closest}?" if closest else ""
        findings.append(
            Finding(
                file=file_input.path,
                line=traversal.range.start.line,
                category=Category.UNKNOWN_ATTRIBUTE,
                rule_name="registry_module_mismatch",
                severity=Severity.HIGH,
                resource=f"module.{name}",
                message=(
                    f"module.{name}.{output} does not exist: {_literal(calls[name], 'source')} has "
                    f'no output "{output}" as of version {releases.last_version}{hint} — the plan '
                    "fails"
                ),
            )
        )
    return findings


def _releases_called(block: Block) -> signatures.ModuleReleases | None:
    if block.type != "module" or len(block.labels) != 1:
        return None
    version = block.body.attributes.get("version")
    constraint = _literal(block, "version")
    if version is not None and not constraint:
        return None  # Written with a variable, which OpenTofu allows.
    return signatures.registry_module(_literal(block, "source"), constraint)


def _literal(block: Block, name: str) -> str:
    attribute = block.body.attributes.get(name)
    if attribute is None:
        return ""
    value, diagnostics = attribute.expr.value(None)
    if diagnostics.has_errors() or value.is_null() or value.type is not hcl.STRING:
        return ""
    return value.as_string()


def _closest_name(name: str, known: frozenset[str]) -> str:
    """The known name this one was most likely meant to be, or ""."""
    found = closest_known(name, known, 2)
    if found:
        return found
    similar = difflib.get_close_matches(name, sorted(known), n=1, cutoff=0.8)
    return similar[0] if similar else ""
