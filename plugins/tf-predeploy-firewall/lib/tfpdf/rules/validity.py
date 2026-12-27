"""Configurations Terraform refuses, reported before anything runs `terraform validate`.

`validate` needs the providers installed and the modules downloaded, which a review of a pull
request often does not have. These checks read the same facts from the schema packs and from the
module's own files: arguments that must be there, arguments that cannot be set, names nothing
declares, and calls that do not match the module they call.

Each check says nothing when a file of the module cannot be read, is written in JSON or overrides
another one: a declaration could be there. They start `experimental`, so they never block.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path, PurePosixPath

from .. import cloudname, hcl, providerversion
from ..configfile import is_configuration, without_replaced_files
from ..hcl.ast import Attribute, Block, Body, Expression
from ..hcl.traversal import Traversal, TraverseAttr, TraverseIndex, TraverseRoot
from ..jsonconfig import as_hcl
from ..parser import Kind, Resource
from ..report.finding import Category, Finding, Severity
from ..schema import Constraints, KnowledgeBase, ResourceSchema, signatures
from .base import FileInput
from .generated_files import declares, generated_texts
from .guards import references_with_a_fallback
from .known_aws import closest_known

# --- against the provider's schema ----------------------------------------


@dataclass(slots=True)
class _Judged:
    """A managed resource with its block as written and what its provider says about the type."""

    resource: Resource
    block: Block
    schema: ResourceSchema
    constraints: Constraints


def _judged_resources(
    file_input: FileInput, knowledge_base: KnowledgeBase | None
) -> Iterator[_Judged]:
    body = parse_body(file_input.path, file_input.head_source)
    if knowledge_base is None or body is None:
        return
    blocks = {
        tuple(block.labels): block
        for block in body.blocks
        if block.type == "resource" and len(block.labels) == 2
    }
    for resource in file_input.head_resources:
        block = blocks.get((resource.type, resource.name))
        if resource.kind is not Kind.RESOURCE or block is None:
            continue
        provider = providerversion.schema_provider_of(resource.type, resource.provider_reference)
        schema = knowledge_base.resource_schema(resource.type, provider)
        constraints = knowledge_base.constraints(resource.type, provider)
        if schema is not None and constraints is not None:
            yield _Judged(resource, block, schema, constraints)


def _written_blocks(block: Block) -> Iterator[tuple[str, int]]:
    """The type and line of each nested block, a `dynamic` one counting as what it generates."""
    for nested in block.body.blocks:
        name = nested.labels[0] if nested.type == "dynamic" and nested.labels else nested.type
        yield name, nested.def_range().start.line


class MissingRequiredArgumentRule:
    """A resource without an argument or block its provider requires."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for judged in _judged_resources(file_input, knowledge_base):
            written = {
                *judged.block.body.attributes,
                *(n for n, _ in _written_blocks(judged.block)),
            }
            missing = [name for name in judged.constraints.required if name not in written]
            if not missing:
                continue
            names = ", ".join(f'"{name}"' for name in missing)
            findings.append(
                _schema_finding(
                    file_input,
                    judged.resource,
                    judged.resource.def_range.start.line,
                    "missing_required_argument",
                    f"{judged.resource.address()} does not set {names}, which "
                    f"{judged.resource.type} requires — terraform validate refuses it",
                )
            )
        return findings


class ReadOnlyAttributeRule:
    """An attribute the provider computes, written as if it could be chosen."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        return [
            _schema_finding(
                file_input,
                judged.resource,
                attribute.src_range.start.line,
                "read_only_attribute_set",
                f'"{name}" on {judged.resource.type} is computed by the provider and cannot be '
                "set — terraform validate refuses it",
            )
            for judged in _judged_resources(file_input, knowledge_base)
            for name, attribute in judged.block.body.attributes.items()
            if name in judged.constraints.read_only
        ]


class UnknownBlockRule:
    """A block at the top of a resource that its type does not have."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for judged in _judged_resources(file_input, knowledge_base):
            allowed = set(judged.schema.top_level)
            for name, line in _written_blocks(judged.block):
                if name in allowed:
                    continue
                closest = closest_known(name, allowed, 2)
                hint = f', did you mean "{closest}"?' if closest else ""
                findings.append(
                    _schema_finding(
                        file_input,
                        judged.resource,
                        line,
                        "unknown_block",
                        f'block "{name}" is not a known block of {judged.resource.type}{hint} — '
                        "terraform validate refuses it",
                    )
                )
        return findings


class InvalidArgumentTypeRule:
    """Text where the provider wants a number or a bool."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        findings: list[Finding] = []
        for judged in _judged_resources(file_input, knowledge_base):
            for name, attribute in judged.block.body.attributes.items():
                # Read as written: a value that comes from a variable is that variable's doing.
                value, diagnostics = attribute.expr.value(None)
                if diagnostics.has_errors() or value.is_null() or not value.is_wholly_known():
                    continue
                if value.type is not hcl.STRING:
                    continue
                text = value.as_string()
                if name in judged.constraints.numbers and not _is_number(text):
                    wanted = "a number"
                elif name in judged.constraints.booleans and text not in _BOOLEAN_TEXTS:
                    wanted = "true or false"
                else:
                    continue
                findings.append(
                    _schema_finding(
                        file_input,
                        judged.resource,
                        attribute.src_range.start.line,
                        "invalid_argument_type",
                        f'"{name}" on {judged.resource.type} takes {wanted}, not "{text[:60]}" — '
                        "terraform validate refuses it",
                    )
                )
        return findings


#: The texts Terraform converts to a bool.
_BOOLEAN_TEXTS = frozenset({"true", "false", "1", "0"})


def _is_number(text: str) -> bool:
    try:
        float(text)
    except ValueError:
        return False
    return text.strip() == text and text.lower().lstrip("+-") not in ("nan", "inf", "infinity")


def _schema_finding(
    file_input: FileInput, resource: Resource, line: int, rule_name: str, message: str
) -> Finding:
    return Finding(
        file=file_input.path,
        line=line,
        category=Category.UNKNOWN_ATTRIBUTE,
        rule_name=rule_name,
        severity=Severity.HIGH,
        resource=resource.address(),
        cloud_name=cloudname.of(resource),
        message=message,
    )


# --- against the module's own files ---------------------------------------


@dataclass(slots=True)
class Declarations:
    """Every name a module directory declares, with the place of its first declaration."""

    names: dict[str, tuple[str, int]] = field(default_factory=dict)
    #: The later declarations of a name already declared: address, file, line.
    repeated: list[tuple[str, str, int]] = field(default_factory=list)
    #: The provider a resource names in its `provider` argument, by address.
    provider_references: dict[str, str] = field(default_factory=dict)
    variables: dict[str, Block] = field(default_factory=dict)
    outputs: set[str] = field(default_factory=set)
    modules: dict[str, Block] = field(default_factory=dict)
    #: "count" or "for_each", by address, for what is declared with one of them.
    loops: dict[str, str] = field(default_factory=dict)
    counts: dict[str, Expression] = field(default_factory=dict)

    def add(self, address: str, path: str, line: int) -> None:
        if address in self.names:
            self.repeated.append((address, path, line))
        else:
            self.names[address] = (path, line)


def parse_body(path: str, source: bytes) -> Body | None:
    if not source or not is_configuration(path):
        return None
    file, diagnostics = hcl.parse_config(source, path)
    return None if diagnostics.has_errors() else file.body


def _is_override(path: str) -> bool:
    stem = PurePosixPath(path).name.removesuffix(".json").removesuffix(".tf").removesuffix(".tofu")
    return stem == "override" or stem.endswith("_override")


def _declarations(sources: dict[str, bytes]) -> Declarations | None:
    """What a directory's files declare, or None when one of them cannot be read for sure."""
    return _declarations_of(tuple(sorted(sources.items())))


@lru_cache(maxsize=256)
def _declarations_of(sources: tuple[tuple[str, bytes], ...]) -> Declarations | None:
    """Kept per content: several rules ask for each file of the directory, and none of them
    changes the answer."""
    declarations = Declarations()
    for path, source in sources:
        if _is_override(path):
            return None
        if not is_configuration(path) or not source.strip():
            continue
        body = parse_body(path, source)
        if body is None:
            return None
        for block in body.blocks:
            _declare(declarations, path, block)
    return declarations


def _declare(declarations: Declarations, path: str, block: Block) -> None:
    line = block.def_range().start.line
    labels = block.labels
    prefix = "" if block.type == "resource" else f"{block.type}."
    address = prefix + ".".join(labels)
    for loop in ("count", "for_each"):
        if loop in block.body.attributes:
            declarations.loops[address] = loop
    if "count" in block.body.attributes:
        declarations.counts[address] = block.body.attributes["count"].expr
    if block.type in ("resource", "data", "ephemeral") and len(labels) == 2:
        declarations.add(address, path, line)
        provider = block.body.attributes.get("provider")
        if provider is not None:
            roots = [traversal.root_name for traversal in provider.expr.variables()]
            declarations.provider_references[address] = roots[0] if roots else ""
    elif block.type == "variable" and len(labels) == 1:
        # A repeated variable is duplicate_block_declaration's to report.
        declarations.names.setdefault(f"var.{labels[0]}", (path, line))
        declarations.variables.setdefault(labels[0], block)
    elif block.type == "output" and len(labels) == 1:
        declarations.add(f"output.{labels[0]}", path, line)
        declarations.outputs.add(labels[0])
    elif block.type == "module" and len(labels) == 1:
        declarations.add(f"module.{labels[0]}", path, line)
        declarations.modules.setdefault(labels[0], block)
    elif block.type == "provider" and len(labels) == 1:
        alias = block.body.attributes.get("alias")
        name = f"{address}.{_text(alias)}" if alias is not None else address
        declarations.add(name, path, line)
    elif block.type == "locals":
        for name, attribute in block.body.attributes.items():
            declarations.add(f"local.{name}", path, attribute.src_range.start.line)
    elif block.type == "check":
        for nested in block.body.blocks:
            if nested.type == "data":
                _declare(declarations, path, nested)


def _text(attribute: Attribute) -> str:
    value, diagnostics = attribute.expr.value(None)
    return "" if diagnostics.has_errors() else hcl.to_string(value)[0]


def whole_module(file_input: FileInput) -> Declarations | None:
    """What the directory of the file under review declares, or None when that is not certain."""
    if file_input.path not in file_input.module_sources:
        return None
    if file_input.repo_dir:
        directory = Path(file_input.repo_dir) / Path(file_input.path).parent
        if not directory.is_dir():
            return None
    return _declarations(file_input.module_sources)


class DuplicateDeclarationRule:
    """Two resources, data sources, modules, providers, outputs or locals with the same name."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        declarations = whole_module(file_input)
        if declarations is None:
            return []
        findings: list[Finding] = []
        for address, path, line in declarations.repeated:
            if path != file_input.path:
                continue
            first_path, first_line = declarations.names[address]
            findings.append(
                Finding(
                    file=path,
                    line=line,
                    category=Category.TUTORIAL_PATTERN,
                    rule_name="duplicate_declaration",
                    severity=Severity.HIGH,
                    resource=address,
                    message=(
                        f"{address} is already declared at {first_path}:{first_line} — "
                        "Terraform refuses two declarations of the same name in a module"
                    ),
                )
            )
        return findings


#: Blocks whose references name what is not in the configuration on purpose, or is not looked up
#: there: an old address, a type.
_SKIPPED_BLOCKS = frozenset({"moved", "removed", "import", "terraform"})
#: Arguments that hold names relative to something else.
_SKIPPED_ARGUMENTS = frozenset({"ignore_changes", "provider", "providers", "type"})


class UndeclaredReferenceRule:
    """A reference to a name, or an attribute, that does not exist."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        body = parse_body(file_input.path, file_input.head_source)
        declarations = whole_module(file_input)
        if body is None or declarations is None:
            return []
        findings: list[Finding] = []
        reported: set[str] = set()
        generated: list[str] | None = None
        unused_providers = _unused_providers(file_input, body)
        for owner, traversal in references(body):
            if any(
                block.type_range.start.byte
                <= traversal.range.start.byte
                < block.close_brace_range.end.byte
                for block in unused_providers
            ):
                continue  # Terraform leaves out a provider nothing uses, and never reads it.
            problem = _problem_with(
                traversal, declarations, knowledge_base, file_input.provider_constraints
            )
            if problem is None:
                continue
            subject, message = problem
            if subject in reported:
                continue  # Once per file: the declaration is what is missing.
            reported.add(subject)
            # An attribute that does not exist is a mistake in whatever folder the file ends up.
            is_a_missing_name = subject.rpartition(".")[0] not in declarations.names
            if is_a_missing_name and file_input.repo_dir:
                if generated is None:
                    folder = posixpath.dirname(file_input.path)
                    generated = generated_texts(file_input.repo_dir, folder)
                if (
                    generated is None
                    or file_input.head_source.decode(errors="replace") in generated
                    or any(declares(text, subject) for text in generated)
                ):
                    continue  # Another tool writes this file, or the one that declares the name.
            is_a_piece = is_a_missing_name and _is_a_piece_of_a_module(file_input, subject)
            findings.append(
                Finding(
                    file=file_input.path,
                    line=traversal.range.start.line,
                    category=Category.UNKNOWN_ATTRIBUTE,
                    rule_name="undeclared_reference",
                    severity=Severity.MEDIUM if is_a_piece else Severity.HIGH,
                    resource=owner,
                    message=message,
                )
            )
        return findings


def _unused_providers(file_input: FileInput, body: Body) -> list[Block]:
    """The `provider` blocks with an alias that nothing in the module names."""
    module = "\n".join(
        source.decode(errors="replace") for source in file_input.module_sources.values()
    )
    unused = []
    for block in body.blocks_of_type("provider"):
        alias = block.body.attributes.get("alias")
        if alias is None or len(block.labels) != 1:
            continue
        name = rf"\b{re.escape(block.labels[0])}\.{re.escape(_text(alias))}(?![\w-])"
        if not re.search(name, module):
            unused.append(block)
    return unused


def _is_a_piece_of_a_module(file_input: FileInput, missing_name: str) -> bool:
    """Whether a file is written to be copied or linked into another folder, where the name it
    misses is declared.

    Its folder is called by no module. Either its name starts with an underscore, as in
    `_shared`, or it is under a folder named `templates` or `pipeline-templates`, or it holds nothing
    but resources and a folder above declares the name.
    """
    if file_input.is_called_module or not file_input.repo_dir:
        return False
    folder = PurePosixPath(file_input.path).parent
    if folder.name.startswith("_"):
        return True
    if any(part == "templates" or part.endswith("-templates") for part in folder.parts):
        return True
    for path, source in file_input.module_sources.items():
        body = parse_body(path, source)
        if body is None or any(block.type not in ("resource", "data") for block in body.blocks):
            return False
    root = Path(file_input.repo_dir).resolve()
    for above in folder.parents:
        declarations = _declarations_in(root, root / above)
        if declarations is not None and missing_name in declarations.names:
            return True
    return False


def references(body: Body) -> Iterator[tuple[str, Traversal]]:
    """Every reference in a file with the address of the block that makes it."""
    for block in body.blocks:
        if block.type in _SKIPPED_BLOCKS:
            continue
        prefix = {"resource": "", "variable": "var.", "locals": "local"}.get(
            block.type, f"{block.type}."
        )
        owner = prefix + ".".join(block.labels)
        # In a `variable` block, `type = object({ name = string })` reads like references.
        for traversal in references_in(block, frozenset()):
            yield owner, traversal


def references_in(block: Block, iterators: frozenset[str]) -> Iterator[Traversal]:
    if block.type == "dynamic" and block.labels:
        named = block.body.attributes.get("iterator")
        names = [t.root_name for t in named.expr.variables()] if named is not None else []
        iterators |= {names[0] if names else block.labels[0]}
    for name, attribute in block.body.attributes.items():
        if name == "iterator" and block.type == "dynamic":
            continue
        if name in _SKIPPED_ARGUMENTS and (name != "type" or block.type == "variable"):
            continue
        for traversal in attribute.expr.variables():
            if traversal.root_name not in iterators:
                yield traversal
    for nested in block.body.blocks:
        yield from references_in(nested, iterators)


_PROVIDER_PREFIXES = ("aws_", "azurerm_", "google_", "kubernetes_", "cloudflare_")


def _problem_with(
    traversal: Traversal,
    declarations: Declarations,
    knowledge_base: KnowledgeBase | None,
    provider_constraints: dict[str, str],
) -> tuple[str, str] | None:
    """What a reference names that does not exist, and how to say it. None when it is fine, or
    when it is not certain."""
    if (
        traversal.root_name == "resource"
        and len(traversal) > 1
        and isinstance(traversal[1], TraverseAttr)
    ):
        # `resource.aws_vpc.main` is another way to write `aws_vpc.main`.
        traversal = Traversal([TraverseRoot(traversal[1].name), *traversal[2:]])
    steps = [step.name for step in traversal[1:] if isinstance(step, TraverseAttr)]
    root = traversal.root_name
    if root == "provider" and len(steps) > 1:
        address = f"provider.{steps[0]}"
        return address, (
            f"{address}.{steps[1]} cannot be read: Terraform has no reference to a provider, so the "
            "plan fails"
        )
    if root in ("var", "local", "module"):
        if len(traversal) < 2 or not isinstance(traversal[1], TraverseAttr):
            return None
        address = f"{root}.{steps[0]}"
        expected = 2
    elif root in ("data", "ephemeral"):
        if len(traversal) < 3 or not all(isinstance(s, TraverseAttr) for s in traversal[1:3]):
            return None
        address = f"{root}.{steps[0]}.{steps[1]}"
        expected = 3
    elif "_" in root and len(traversal) >= 2 and isinstance(traversal[1], TraverseAttr):
        # Every resource type holds an underscore. Another name can hold one too, which is why
        # only a well-known provider's prefix, or a type used in this module, is taken for a type.
        is_type = root.startswith(_PROVIDER_PREFIXES) or any(
            name.startswith(f"{root}.") for name in declarations.names
        )
        if not is_type:
            return None
        address = f"{root}.{steps[0]}"
        expected = 2
    else:
        return None

    if address not in declarations.names:
        same_kind = {
            n for n in declarations.names if n.rpartition(".")[0] == address.rpartition(".")[0]
        }
        closest = closest_known(address, same_kind, 2)
        hint = f" — did you mean {closest}?" if closest else ""
        return address, f"{address} is not declared in this module{hint}, so the plan fails"

    if root == "data":
        return _unknown_data_attribute(
            traversal, expected, address, declarations, provider_constraints
        )
    if root in ("var", "local", "module", "ephemeral") or knowledge_base is None:
        return None
    return _unknown_exported_attribute(
        traversal, expected, address, declarations, knowledge_base, provider_constraints
    )


def _unknown_exported_attribute(
    traversal: Traversal,
    position: int,
    address: str,
    declarations: Declarations,
    knowledge_base: KnowledgeBase,
    provider_constraints: dict[str, str],
) -> tuple[str, str] | None:
    """`aws_db_instance.main.endpont`: the resource exists, the attribute does not."""
    step = _attribute_after(traversal, position)
    if step is None:
        return None
    resource_type = address.partition(".")[0]
    provider = providerversion.schema_provider_of(
        resource_type, declarations.provider_references.get(address, "")
    )
    schema = knowledge_base.resource_schema(resource_type, provider)
    if schema is None or step.name in schema.top_level or step.name == "id":
        return None
    versions = {pack.name: pack.version for pack in knowledge_base.coverage().providers}
    if not _may_be_installed(provider, versions.get(provider, ""), provider_constraints):
        return None
    closest = closest_known(step.name, set(schema.top_level), 2)
    hint = f", did you mean {closest}?" if closest else ""
    return (
        f"{address}.{step.name}",
        f"{address}.{step.name} does not exist: {resource_type} has no attribute "
        f'"{step.name}"{hint} — the plan fails',
    )


def _attribute_after(traversal: Traversal, position: int) -> TraverseAttr | None:
    """The attribute read at this position, or after the index of an instance found there."""
    if position < len(traversal) and isinstance(traversal[position], TraverseIndex):
        position += 1
    step = traversal[position] if position < len(traversal) else None
    return step if isinstance(step, TraverseAttr) else None


def _may_be_installed(
    provider: str, known_version: str, provider_constraints: dict[str, str]
) -> bool:
    """Whether the module accepts the provider version whose attributes are known. Another
    version may have other attributes."""
    return not known_version or providerversion.allows(
        provider_constraints.get(provider, ""), known_version
    )


def _unknown_data_attribute(
    traversal: Traversal,
    position: int,
    address: str,
    declarations: Declarations,
    provider_constraints: dict[str, str],
) -> tuple[str, str] | None:
    """`data.aws_ami.ubuntu.image`: the data source exists, the attribute does not."""
    step = _attribute_after(traversal, position)
    if step is None or step.name == "id":
        return None
    data_type = address.split(".")[1]
    provider = providerversion.schema_provider_of(
        data_type, declarations.provider_references.get(address, "")
    )
    names = signatures.data_sources(provider).get(data_type)
    if names is None or step.name in names[""]:
        return None
    if not _may_be_installed(provider, signatures.provider_version(provider), provider_constraints):
        return None
    closest = closest_known(step.name, set(names[""]), 2)
    hint = f", did you mean {closest}?" if closest else ""
    return (
        f"{address}.{step.name}",
        f"{address}.{step.name} does not exist: the data source {data_type} has no attribute "
        f'"{step.name}"{hint} — the plan fails',
    )


# --- against the modules it calls -----------------------------------------

#: Arguments of a `module` block that are Terraform's own.
MODULE_ARGUMENTS = frozenset({"count", "depends_on", "for_each", "providers", "source", "version"})
_MAX_MODULE_FILES = 200
_MAX_MODULE_FILE_BYTES = 1024 * 1024


class ModuleCallMismatchRule:
    """A call to a module of the repository that does not match its variables and outputs."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        body = parse_body(file_input.path, file_input.head_source)
        if body is None or not file_input.repo_dir:
            return []
        called: dict[str, Declarations] = {}
        own = whole_module(file_input)
        findings: list[Finding] = []

        def report(name: str, line: int, message: str, severity: Severity = Severity.HIGH) -> None:
            findings.append(
                Finding(
                    file=file_input.path,
                    line=line,
                    category=Category.UNKNOWN_ATTRIBUTE,
                    rule_name="module_call_mismatch",
                    severity=severity,
                    resource=f"module.{name}",
                    message=message,
                )
            )

        for name, block in (own.modules if own is not None else {}).items():
            declarations = called_module(file_input, block)
            if declarations is not None:
                called[name] = declarations
        for block in body.blocks:
            if block.type != "module" or len(block.labels) != 1:
                continue
            name = block.labels[0]
            declarations = called.get(name)
            if declarations is None:
                continue
            for argument, attribute in block.body.attributes.items():
                if argument in MODULE_ARGUMENTS or argument in declarations.variables:
                    continue
                closest = closest_known(argument, set(declarations.variables), 2)
                hint = f', did you mean "{closest}"?' if closest else ""
                report(
                    name,
                    attribute.src_range.start.line,
                    f'module.{name} is passed "{argument}", which the module does not declare as '
                    f"a variable{hint} — terraform validate refuses it",
                )
            missing = [
                variable
                for variable, declared in declarations.variables.items()
                if "default" not in declared.body.attributes
                and variable not in block.body.attributes
            ]
            if missing:
                names = ", ".join(f'"{variable}"' for variable in missing)
                report(
                    name,
                    block.def_range().start.line,
                    f"module.{name} does not pass {names}, which the module declares without a "
                    "default — terraform validate refuses it",
                )

        reported: set[str] = set()
        with_a_fallback = references_with_a_fallback(body)
        only_ordered = references_of_depends_on(body)
        for _, traversal in references(body):
            output = module_output(traversal)
            if traversal.range.start.byte in only_ordered:
                continue
            if output is None or output[0] not in called or ".".join(output) in reported:
                continue
            name, output_name = output
            if output_name in called[name].outputs:
                continue
            reported.add(".".join(output))
            closest = closest_known(output_name, called[name].outputs, 2)
            hint = f", did you mean {closest}?" if closest else ""
            has_a_fallback = traversal.range.start.byte in with_a_fallback
            consequence = "`try` always uses its fallback" if has_a_fallback else "the plan fails"
            report(
                name,
                traversal.range.start.line,
                f"module.{name}.{output_name} does not exist: the module has no output "
                f'"{output_name}"{hint} — {consequence}',
                Severity.MEDIUM if has_a_fallback else Severity.HIGH,
            )
        return findings


def references_of_depends_on(body: Body) -> set[int]:
    """Where the references of `depends_on` start. Terraform waits for the whole module there, and
    does not look for the output."""
    return {
        traversal.range.start.byte
        for block in body.blocks
        if "depends_on" in block.body.attributes
        for traversal in block.body.attributes["depends_on"].expr.variables()
    }


def module_output(traversal: Traversal) -> tuple[str, str] | None:
    """The module and output a reference names: module.a.b, module.a[0].b or module.a["k"].b."""
    if traversal.root_name != "module" or len(traversal) < 3:
        return None
    name = traversal[1]
    position = 3 if isinstance(traversal[2], TraverseIndex) else 2
    output = traversal[position] if position < len(traversal) else None
    if not isinstance(name, TraverseAttr) or not isinstance(output, TraverseAttr):
        return None
    return name.name, output.name


def called_module(file_input: FileInput, block: Block) -> Declarations | None:
    """The declarations of the local directory a `module` block calls."""
    source = block.body.attributes.get("source")
    if source is None:
        return None
    value, diagnostics = source.expr.value(None)
    if diagnostics.has_errors() or value.is_null() or value.type is not hcl.STRING:
        return None
    written = value.as_string()
    if not written.startswith(("./", "../")):
        return None
    try:
        root = Path(file_input.repo_dir).resolve()
        directory = (root / Path(file_input.path).parent / written).resolve()
        if not directory.is_relative_to(root) or not directory.is_dir():
            return None  # missing_local_module_path reports it.
    except (OSError, ValueError):
        return None
    return _declarations_in(root, directory)


def _declarations_in(root: Path, directory: Path) -> Declarations | None:
    """What a directory of the repository declares, or None when that is not certain."""
    relative = directory.relative_to(root).as_posix()
    sources: dict[str, bytes] = {}
    try:
        for file in sorted(directory.iterdir()):
            if not is_configuration(file.name):
                continue
            if (
                len(sources) >= _MAX_MODULE_FILES
                or not file.resolve().is_relative_to(root)
                or not file.is_file()
                or file.stat().st_size > _MAX_MODULE_FILE_BYTES
            ):
                return None
            sources[posixpath.join(relative, file.name)] = as_hcl(file.name, file.read_bytes())
    except (OSError, ValueError):
        return None
    return _declarations(without_replaced_files(sources)) if sources else None
