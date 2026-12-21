"""Resolve variables and locals for static analysis.

A variable's value comes, in the order Terraform applies them, from its `default`, then from the
variable files Terraform loads on its own in a root module (`terraform.tfvars`, then
`*.auto.tfvars` in name order, each with its `.json` form), or, for a module called from
elsewhere in the repository, from the arguments of that `module` block. Locals are evaluated
against those variables and against each other.

Only values known before plan are used. A variable whose value depends on something else, a
resource attribute or a `-var` on the command line, stays unknown, and the rules that judge it
stay silent rather than guess.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import PurePosixPath

from .. import hcl
from ..configfile import is_configuration
from ..hcl import EvalContext, Value


class Scope(EvalContext):
    """An evaluation context that also records where each variable's value was set.

    `origins` maps a reference such as `var.public` to the place its value came from,
    `terraform.tfvars` or `module.db in envs/prod/main.tf:12`, so a finding can name the file a
    reader has to change. A default needs no origin: it sits next to the declaration.
    """

    __slots__ = ("local_expressions", "origins")

    def __init__(
        self,
        variables: dict[str, Value],
        origins: dict[str, str],
        local_expressions: dict[str, hcl.Expression] | None = None,
        parent: EvalContext | None = None,
    ) -> None:
        super().__init__(variables, parent)
        self.origins = origins
        #: Every local's expression, including those that did not evaluate, so an analysis can
        #: follow `local.x` into the branches of a conditional the evaluator refused.
        self.local_expressions: dict[str, hcl.Expression] = local_expressions or {}

    def child(self, variables: dict[str, Value]) -> Scope:
        """A scope that adds names, such as `each` or the iterator of a `dynamic` block."""
        return Scope(variables, self.origins, self.local_expressions, parent=self)

    def for_instance(self, variables: dict[str, Value], origins: dict[str, str]) -> Scope:
        """The scope of one instance of a block with `for_each` or `count`."""
        return Scope(variables, {**self.origins, **origins}, self.local_expressions, parent=self)


#: The variable files Terraform reads without a `-var-file` flag, in a root module only.
_AUTO_TFVARS_NAMES = ("terraform.tfvars", "terraform.tfvars.json")
_AUTO_TFVARS_SUFFIXES = (".auto.tfvars", ".auto.tfvars.json")


def is_auto_tfvars(path: str) -> bool:
    """Tell whether Terraform loads this variable file without being asked to."""
    name = PurePosixPath(path).name
    return name in _AUTO_TFVARS_NAMES or name.endswith(_AUTO_TFVARS_SUFFIXES)


def _auto_tfvars_order(path: str) -> tuple[int, str]:
    """Sort key giving Terraform's load order: terraform.tfvars, its JSON form, then the
    *.auto.tfvars files by name. A later file overrides an earlier one."""
    name = PurePosixPath(path).name
    if name in _AUTO_TFVARS_NAMES:
        return (_AUTO_TFVARS_NAMES.index(name), name)
    return (len(_AUTO_TFVARS_NAMES), name)


def tfvars_values(path: str, source: bytes) -> dict[str, Value]:
    """Read the statically known assignments of a variable file; unreadable files give none."""
    values: dict[str, Value] = {}
    if path.endswith(".json"):
        try:
            document = json.loads(source)
        except (json.JSONDecodeError, UnicodeDecodeError, RecursionError):
            return values
        if not isinstance(document, dict):
            return values
        for name, python_value in document.items():
            try:
                values[str(name)] = hcl.from_python(python_value)
            except (TypeError, ValueError, RecursionError):
                continue
        return values

    file, diagnostics = hcl.parse_config(source, path)
    if diagnostics.has_errors():
        return values
    for name, attribute in file.body.attributes.items():
        value, value_diagnostics = attribute.expr.value(None)
        if not value_diagnostics.has_errors() and value.is_wholly_known():
            values[name] = value
    return values


#: More passes than this and a chain of locals is either circular or deeper than any real one.
_MAX_LOCAL_PASSES = 16


def build_scope(
    files_by_path: Mapping[str, bytes],
    caller_values: Mapping[str, Value] | None = None,
    caller_unknown: frozenset[str] = frozenset(),
    caller_origin: str = "",
) -> Scope | None:
    """Build a directory's evaluation context from its Terraform and variable files.

    Without `caller_values`, the directory is read as a root module: its automatically loaded
    variable files apply. With them, it is read as a module called from elsewhere: the caller's
    arguments replace the defaults, the names in `caller_unknown` (arguments the caller passes
    but whose value is not known statically) are unknown whatever their default, and the
    directory's own variable files do not apply, as Terraform ignores them in a child module.
    """
    declared: set[str] = set()
    defaults: dict[str, Value] = {}
    local_expressions: dict[str, hcl.Expression] = {}
    tfvars_files: list[str] = []

    for path, source in files_by_path.items():
        if is_auto_tfvars(path):
            tfvars_files.append(path)
            continue
        if not is_configuration(path):
            continue
        file, diagnostics = hcl.parse_config(source, path)
        if diagnostics.has_errors():
            # One unparseable file must not cost us the scope of the rest of
            # the directory; the engine reports that file's parse error itself.
            continue
        for block in file.body.blocks:
            if block.type == "locals":
                for name, attribute in block.body.attributes.items():
                    local_expressions[name] = attribute.expr
            elif block.type == "variable" and len(block.labels) == 1:
                name = block.labels[0]
                declared.add(name)
                default = block.body.attributes.get("default")
                if default is None:
                    continue
                value, value_diagnostics = default.expr.value(None)
                if not value_diagnostics.has_errors() and value.is_wholly_known():
                    defaults[name] = value

    variables = dict(defaults)
    origins: dict[str, str] = {}
    if caller_values is None:
        for path in sorted(tfvars_files, key=_auto_tfvars_order):
            for name, value in tfvars_values(path, files_by_path[path]).items():
                # An assignment to an undeclared variable is a Terraform warning, not a value.
                if name in declared:
                    variables[name] = value
                    origins[f"var.{name}"] = PurePosixPath(path).name
    else:
        for name, value in caller_values.items():
            if name in declared:
                variables[name] = value
                origins[f"var.{name}"] = caller_origin
        for name in caller_unknown:
            variables.pop(name, None)

    locals_ = _evaluate_locals(local_expressions, variables)

    if not files_by_path:
        return None
    context_variables: dict[str, Value] = {}
    if locals_:
        context_variables["local"] = hcl.object_val(locals_)
    if variables:
        context_variables["var"] = hcl.object_val(variables)
    return Scope(context_variables, origins, local_expressions)


def _evaluate_locals(
    expressions: Mapping[str, hcl.Expression], variables: Mapping[str, Value]
) -> dict[str, Value]:
    """Evaluate locals against the variables and the locals already known, until nothing new
    resolves. A local that refers to an unknown value, or to itself, stays unknown."""
    known: dict[str, Value] = {}
    pending = dict(expressions)
    for _ in range(_MAX_LOCAL_PASSES):
        context_variables: dict[str, Value] = {}
        if variables:
            context_variables["var"] = hcl.object_val(dict(variables))
        if known:
            context_variables["local"] = hcl.object_val(dict(known))
        context = EvalContext(context_variables)
        resolved_now: dict[str, Value] = {}
        for name, expression in pending.items():
            try:
                value, diagnostics = expression.value(context)
            except RecursionError:
                continue
            if not diagnostics.has_errors() and value.is_wholly_known():
                resolved_now[name] = value
        if not resolved_now:
            break
        known.update(resolved_now)
        for name in resolved_now:
            del pending[name]
    return known
