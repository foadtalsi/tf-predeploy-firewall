"""What kind of value an expression gives, as far as the module shows it."""

from __future__ import annotations

import re
from dataclasses import dataclass
from decimal import Decimal

from .. import hcl, providerversion
from ..hcl import Expression
from ..hcl.ast import LiteralValueExpr, TemplateExpr
from ..hcl.traversal import Traversal, TraverseAttr, TraverseIndex
from ..schema import KnowledgeBase, signatures
from ..schema.arguments import BLOCKS
from .expression_validity import kind_of_value
from .validity import Declarations


@dataclass(slots=True)
class KindReader:
    """Tells what kind of value an expression gives, as far as the module shows it."""

    declarations: Declarations
    locals_by_name: dict[str, Expression]
    knowledge_base: KnowledgeBase | None

    def kind(self, expression: Expression) -> str:
        return kind_of_value(
            expression, self.declarations, self.locals_by_name, 0, self._kind_of_reference
        )

    def _kind_of_reference(self, traversal: Traversal) -> str:
        """`aws_subnet.a.id` is a text: the provider says so."""
        root = traversal.root_name
        steps = traversal[1:]
        if root in ("each", "count", "path", "terraform") and len(steps) == 1:
            name = steps[0].name if isinstance(steps[0], TraverseAttr) else ""
            texts = {("each", "key"), ("path", "module"), ("path", "root"), ("path", "cwd")}
            if (root, name) == ("count", "index"):
                return "number"
            return "string" if (root, name) in {*texts, ("terraform", "workspace")} else ""
        labels = 2 if root == "data" else 1
        if len(steps) <= labels or not all(isinstance(s, TraverseAttr) for s in steps[:labels]):
            return ""
        names = [step.name for step in steps[:labels] if isinstance(step, TraverseAttr)]
        address = ".".join((root, *names))
        if address not in self.declarations.names:
            return ""
        rest = steps[labels:]
        if address in self.declarations.loops:
            if not isinstance(rest[0], TraverseIndex):
                return ""
            rest = rest[1:]
        if len(rest) != 1 or not isinstance(rest[0], TraverseAttr):
            return ""
        type_ = names[0] if root == "data" else root
        provider = providerversion.schema_provider_of(
            type_, self.declarations.provider_references.get(address, "")
        )
        if root == "data":
            arguments = signatures.data_source_arguments(provider, type_)
        else:
            arguments = (
                self.knowledge_base.arguments(type_, provider) if self.knowledge_base else None
            )
        if arguments is None:
            return ""
        kind = arguments[""].kinds.get(rest[0].name, "")
        shape = wanted_shape(kind)
        return "" if kind in BLOCKS or shape == "any" else shape


def wanted_shape(kind: str) -> str:
    outer = kind.partition("(")[0]
    return {"object": "map", "set": "list"}.get(outer, outer)


#: The texts Terraform converts to a bool.
BOOLEAN_TEXTS = frozenset({"true", "false", "1", "0"})


def written_text(expression: Expression) -> str | None:
    """A text written in full, `"high"`."""
    if not isinstance(expression, TemplateExpr):
        return None
    if not all(isinstance(part, LiteralValueExpr) for part in expression.parts):
        return None
    value, diagnostics = expression.value(None)
    return None if diagnostics.has_errors() else hcl.to_string(value)[0]


def is_number(text: str) -> bool:
    return re.fullmatch(r"[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?", text) is not None


def written_number(expression: Expression) -> Decimal | None:
    value, diagnostics = expression.value(None)
    if diagnostics.has_errors() or value.is_null() or value.type is not hcl.NUMBER:
        return None
    return value.as_decimal()


__all__ = [
    "BOOLEAN_TEXTS",
    "KindReader",
    "is_number",
    "wanted_shape",
    "written_number",
    "written_text",
]
