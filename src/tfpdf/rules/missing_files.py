"""`file("${path.module}/policy.json")` when the repository has no such file.

Terraform reads these files during `terraform validate`: one that a build makes later must exist
before.
"""

from __future__ import annotations

import posixpath
from collections.abc import Iterator
from pathlib import Path

from ..hcl import EvalContext, Expression, object_val, string_val, to_string
from ..hcl.ast import ConditionalExpr, FunctionCallExpr
from ..report.finding import Finding, Severity
from ..schema import KnowledgeBase
from .base import FileInput
from .expression_validity import address_of, refused_finding
from .guards import children_of
from .known_aws import closest_known
from .validity import parse_body
from .walk import attributes_within

_READ_A_FILE = frozenset(
    {
        *("file", "filebase64", "filebase64sha256", "filebase64sha512", "filemd5", "filesha1"),
        *("filesha256", "filesha512", "templatefile"),
    }
)
#: What a build produces is rarely in the repository.
_BUILT = (".zip", ".jar", ".whl", ".tar", ".gz", ".tgz", ".war", ".wasm", ".js", ".dist")


class MissingFileRule:
    """A file the configuration reads, whose name is close to one that does exist or that nothing
    in the repository has."""

    reads_only_the_text = True

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        body = parse_body(file_input.path, file_input.head_source)
        if body is None or not file_input.repo_dir:
            return []
        root = Path(file_input.repo_dir).resolve()
        folder = (root / file_input.path).parent
        if not (root / file_input.path).is_file():
            return []
        scope = EvalContext({"path": object_val({"module": string_val(".")})})
        findings = []
        for block in body.blocks:
            for _, attribute in attributes_within(block):
                for call in _reads(attribute.expr):
                    value, diagnostics = call.args[0].value(scope)
                    written, is_text = to_string(value)
                    if diagnostics.has_errors() or not is_text or not written.startswith("./"):
                        continue
                    target = Path(posixpath.normpath(folder / written))
                    if (
                        target.exists()
                        or target.suffix in _BUILT
                        or not target.is_relative_to(root)
                    ):
                        continue
                    neighbours = _files_of_the_same_kind(target)
                    if not neighbours:
                        continue  # Perhaps a copy of the repository with its .tf files only.
                    closest = closest_known(target.name, neighbours, 2)
                    hint = f", did you mean {closest}?" if closest else ""
                    finding = refused_finding(
                        file_input,
                        call.range.start.line,
                        "missing_file",
                        address_of(block),
                        f"{call.name}() reads {written.removeprefix('./')}, which is not in the "
                        f"repository{hint} — terraform validate refuses it, unless something "
                        "makes the file before",
                    )
                    if not closest:
                        finding.severity = Severity.MEDIUM
                    findings.append(finding)
        return findings


def _files_of_the_same_kind(target: Path) -> set[str]:
    if not target.parent.is_dir():
        return set()
    return {file.name for file in target.parent.iterdir() if file.suffix == target.suffix}


def _reads(expression: Expression) -> Iterator[FunctionCallExpr]:
    if isinstance(expression, FunctionCallExpr):
        if expression.name in ("try", "can"):
            return
        if expression.name in _READ_A_FILE and expression.args:
            yield expression
    if isinstance(expression, ConditionalExpr):
        # `fileexists(x) ? file(x) : ""`, and a branch that may not be taken.
        yield from _reads(expression.condition)
        return
    for child in children_of(expression):
        yield from _reads(child)


__all__ = ["MissingFileRule"]
