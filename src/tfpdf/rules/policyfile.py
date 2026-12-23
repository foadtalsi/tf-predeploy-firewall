"""Read a file a configuration loads with `file()` or `templatefile()`, such as a policy."""

from __future__ import annotations

from pathlib import Path

from .. import hcl
from ..hcl.ast import Expression, FunctionCallExpr
from ..parser import Attribute
from .base import FileInput

#: AWS caps policies at 20 KB and startup scripts at 16 KB; anything much larger is neither.
_MAX_LOADED_BYTES = 256 * 1024


def read_policy_file(file_input: FileInput, attribute: Attribute) -> tuple[str, str] | None:
    """The written path and the text of the file an argument loads, or None."""
    return read_loaded_file(file_input, attribute.expression, attribute.context)


def read_loaded_file(
    file_input: FileInput, expression: Expression | None, context: hcl.EvalContext | None
) -> tuple[str, str] | None:
    """The written path and the text of the file a `file()` or `templatefile()` call loads, or
    None.

    Only a path inside the repository is read, links included: the path comes from the pull
    request under review.
    """
    if (
        not file_input.repo_dir
        or not isinstance(expression, FunctionCallExpr)
        or expression.name not in ("file", "templatefile")
        or not expression.args
    ):
        return None
    module_path = hcl.object_val(
        {"module": hcl.string_val("."), "root": hcl.string_val("."), "cwd": hcl.string_val(".")}
    )
    scope = (context or hcl.EvalContext()).child({"path": module_path})
    value, diagnostics = expression.args[0].value(scope)
    if diagnostics.has_errors() or value.is_null() or value.type is not hcl.STRING:
        return None
    written = value.as_string()
    try:
        root = Path(file_input.repo_dir).resolve()
        target = (root / Path(file_input.path).parent / written).resolve()
        if not target.is_relative_to(root) or not target.is_file():
            return None
        if target.stat().st_size > _MAX_LOADED_BYTES:
            return None
        return written, target.read_text(encoding="utf-8")
    except (OSError, ValueError):
        return None
