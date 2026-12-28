"""What a provider accepts for each argument of a type: its kind of value, whether it is an argument
or a block, how many times, and the values it may take.

`describe` writes it into a schema file from `terraform providers schema -json`; `Arguments` reads it
back during a scan.
"""

from __future__ import annotations

from collections.abc import Collection, Iterator
from dataclasses import dataclass, field
from typing import Any, NamedTuple

#: The kinds of a block. It is read like a list, a set or an object, and some are written once.
LIST_BLOCK = "block"
SET_BLOCK = "set_block"
SINGLE_LIST_BLOCK = "single_block"
SINGLE_SET_BLOCK = "single_set_block"
OBJECT_BLOCK = "object_block"
BLOCKS = frozenset({LIST_BLOCK, SET_BLOCK, SINGLE_LIST_BLOCK, SINGLE_SET_BLOCK, OBJECT_BLOCK})
BLOCKS_WRITTEN_ONCE = frozenset({SINGLE_LIST_BLOCK, SINGLE_SET_BLOCK, OBJECT_BLOCK})


@dataclass(slots=True)
class ArgumentsAt:
    """The arguments of a type at one path: the top of the block, or a block inside it."""

    #: Name -> "string", "number", "bool", "list(string)", "set(object)", "map(string)", "object",
    #: "any", or one of BLOCKS. "list(nested)" and "set(nested)" hold objects that are never blocks.
    kinds: dict[str, str] = field(default_factory=dict)
    required: list[str] = field(default_factory=list)
    #: The attributes whose value the provider marks as sensitive.
    sensitive: list[str] = field(default_factory=list)
    #: The only values an argument takes, and the lowest and highest number.
    values: dict[str, list[str]] = field(default_factory=dict)
    ranges: dict[str, tuple[float | None, float | None]] = field(default_factory=dict)
    #: The arguments of `values` whose case the provider does not read, and the numbers it only
    #: takes whole.
    any_case: list[str] = field(default_factory=list)
    whole: list[str] = field(default_factory=list)
    #: The shortest and longest text, the regular expression it matches, the characters it cannot
    #: hold, and its format: "arn", "cidr", "ip", "json", "uuid", "rfc3339", or the path of an Azure
    #: identifier.
    lengths: dict[str, tuple[int | None, int | None]] = field(default_factory=dict)
    patterns: dict[str, str] = field(default_factory=dict)
    refused_characters: dict[str, str] = field(default_factory=dict)
    formats: dict[str, str] = field(default_factory=dict)
    #: What a block of this path is refused without, when the schema only calls it a list of objects.
    required_in_block: list[str] = field(default_factory=list)
    #: Groups of which at least one must be written.
    one_of: list[list[str]] = field(default_factory=list)
    #: What cannot be written beside an argument, each pair being held once, and what must be.
    excluded: dict[str, list[str]] = field(default_factory=dict)
    needs: dict[str, list[str]] = field(default_factory=dict)
    #: Whether this is the older way to declare objects: written as `name = [{ ... }]` they need
    #: every name, and written as a block they may leave out any of them.
    is_object_type: bool = False


#: By dotted path, "" being the top.
Arguments = dict[str, ArgumentsAt]


def read(raw: dict[str, Any]) -> Arguments:
    return {
        path: ArgumentsAt(
            kinds={name: kind for kind, names in entry.get("kinds", {}).items() for name in names},
            required=list(entry.get("required", [])),
            sensitive=list(entry.get("sensitive", [])),
            values={name: list(values) for name, values in entry.get("values", {}).items()},
            ranges={
                name: (limits[0], limits[1]) for name, limits in entry.get("ranges", {}).items()
            },
            any_case=list(entry.get("any_case", [])),
            whole=list(entry.get("whole", [])),
            lengths={
                name: (limits[0], limits[1]) for name, limits in entry.get("lengths", {}).items()
            },
            patterns=dict(entry.get("patterns", {})),
            refused_characters=dict(entry.get("refused_characters", {})),
            formats=dict(entry.get("formats", {})),
            required_in_block=list(entry.get("required_in_block", [])),
            one_of=[list(group) for group in entry.get("one_of", [])],
            excluded=entry.get("excluded", {}),
            needs=entry.get("needs", {}),
            is_object_type=bool(entry.get("object_type", False)),
        )
        for path, entry in raw.items()
    }


# --- writing --------------------------------------------------------------


_ABOUT_AN_ARGUMENT = ("values", "ranges", "lengths", "patterns", "refused_characters", "formats")


def describe(block: dict[str, Any], answers: dict[str, Any] | None = None) -> dict[str, Any]:
    """The entry of a type, from its block in the provider's schema.

    `answers` is what the schema does not hold, and the provider said when it was given wrong
    values. What is about an argument is keyed by its dotted path; "one_of" and "required_in_block"
    by the path of the block.
    """
    answers = answers or {}
    described: dict[str, Any] = {}
    for level in _described_levels(block, answers.get("taken_once", ())):
        path, kinds = level.path, level.kinds

        def in_block(name: str, path: str = path) -> str:
            return f"{path}.{name}" if path else name

        by_kind: dict[str, list[str]] = {}
        for name in sorted(kinds):
            by_kind.setdefault(kinds[name], []).append(name)
        entry: dict[str, Any] = {"kinds": dict(sorted(by_kind.items()))}
        if level.required:
            entry["required"] = sorted(level.required)
        if level.sensitive:
            entry["sensitive"] = sorted(level.sensitive)
        if level.is_object_type:
            entry["object_type"] = True
        for title in _ABOUT_AN_ARGUMENT:
            known = answers.get(title, {})
            here = {
                name: known[in_block(name)] for name in sorted(kinds) if in_block(name) in known
            }
            if here:
                entry[title] = here
        for title in ("any_case", "whole"):
            named = [name for name in sorted(kinds) if in_block(name) in answers.get(title, ())]
            if named:
                entry[title] = named
        if names := answers.get("required_in_block", {}).get(path):
            entry["required_in_block"] = sorted(names)
        if groups := answers.get("one_of", {}).get(path):
            entry["one_of"] = sorted(groups)
        if excluded := answers.get("excluded", {}).get(path):
            entry["excluded"] = excluded
        needs = {
            name: answers["needs"][in_block(name)]
            for name in sorted(kinds)
            if in_block(name) in answers.get("needs", {})
        }
        if needs:
            entry["needs"] = needs
        described[path] = entry
    return dict(sorted(described.items()))


#: How many blocks inside one another are described.
_DEEPEST = 11
#: The same for a type with more levels than _MANY_LEVELS: AWS WAF repeats its statements inside
#: themselves, and Kubernetes has the constraints of a pod ten blocks down.
_DEEPEST_IN_A_LARGE_TYPE = 7
_MANY_LEVELS = 500


def _described_levels(block: dict[str, Any], taken_once: Collection[str]) -> list[_Level]:
    levels = list(_levels(block, "", taken_once, _DEEPEST))
    if len(levels) > _MANY_LEVELS:
        return [level for level in levels if _depth_of(level.path) <= _DEEPEST_IN_A_LARGE_TYPE]
    return levels


def _depth_of(path: str) -> int:
    return path.count(".") + 1 if path else 0


class _Level(NamedTuple):
    path: str
    kinds: dict[str, str]
    required: list[str]
    sensitive: list[str]
    is_object_type: bool = False


def _marked(attributes: dict[str, Any], mark: str) -> list[str]:
    return [name for name, attribute in attributes.items() if attribute.get(mark)]


def _levels(
    block: dict[str, Any], path: str, taken_once: Collection[str], deepest: int
) -> Iterator[_Level]:
    attributes = block.get("attributes") or {}
    block_types = block.get("block_types") or {}
    kinds = {name: _kind_of_attribute(attribute) for name, attribute in attributes.items()}
    kinds |= {
        name: _kind_of_block(held, (f"{path}.{name}" if path else name) in taken_once)
        for name, held in block_types.items()
    }
    required = _marked(attributes, "required")
    required += [name for name, held in block_types.items() if held.get("min_items", 0) >= 1]
    yield _Level(path, kinds, required, _marked(attributes, "sensitive"))
    if _depth_of(path) >= deepest:
        return
    prefix = f"{path}." if path else ""
    for name, held in block_types.items():
        yield from _levels(held["block"], prefix + name, taken_once, deepest)
    for name, attribute in attributes.items():
        yield from _levels_of_nested_type(attribute.get("nested_type"), prefix + name, deepest)
        yield from _levels_of_object_type(attribute, prefix + name, deepest)


def _levels_of_nested_type(
    nested_type: dict[str, Any] | None, path: str, deepest: int
) -> Iterator[_Level]:
    # The keys of a map are chosen by the configuration, so its fields have no path.
    if (
        nested_type is None
        or nested_type.get("nesting_mode") == "map"
        or _depth_of(path) >= deepest
    ):
        return
    attributes = nested_type.get("attributes") or {}
    kinds = {name: _kind_of_attribute(attribute) for name, attribute in attributes.items()}
    yield _Level(path, kinds, _marked(attributes, "required"), _marked(attributes, "sensitive"))
    for name, attribute in attributes.items():
        yield from _levels_of_nested_type(attribute.get("nested_type"), f"{path}.{name}", deepest)
        yield from _levels_of_object_type(attribute, f"{path}.{name}", deepest)


def _levels_of_object_type(attribute: dict[str, Any], path: str, deepest: int) -> Iterator[_Level]:
    is_settable = bool(attribute.get("required") or attribute.get("optional"))
    yield from _levels_of_fields(attribute.get("type"), path, deepest, is_settable)


def _levels_of_fields(type_: Any, path: str, deepest: int, is_settable: bool) -> Iterator[_Level]:
    if isinstance(type_, list) and type_[0] in ("list", "set"):
        type_ = type_[1]
    if not isinstance(type_, list) or type_[0] != "object" or _depth_of(path) >= deepest:
        return
    fields = type_[1]
    optional = type_[2] if len(type_) > 2 else []
    # Nobody writes an object that the provider computes.
    required = [name for name in fields if name not in optional] if is_settable else []
    kinds = {name: _kind_of_type(field_) for name, field_ in fields.items()}
    yield _Level(path, kinds, required, [], is_object_type=True)
    for name, field_ in fields.items():
        yield from _levels_of_fields(field_, f"{path}.{name}", deepest, is_settable)


def _kind_of_block(held: dict[str, Any], is_taken_once: bool) -> str:
    if held.get("nesting_mode") in ("single", "group"):
        return OBJECT_BLOCK
    is_taken_once = is_taken_once or held.get("max_items") == 1
    if held.get("nesting_mode") == "set":
        return SINGLE_SET_BLOCK if is_taken_once else SET_BLOCK
    return SINGLE_LIST_BLOCK if is_taken_once else LIST_BLOCK


def _kind_of_attribute(attribute: dict[str, Any]) -> str:
    nested_type = attribute.get("nested_type")
    if nested_type is not None:
        mode = nested_type.get("nesting_mode")
        kinds = {"single": "object", "map": "map(object)", "set": "set(nested)"}
        return kinds.get(mode, "list(nested)")
    return _kind_of_type(attribute.get("type"))


def _kind_of_type(type_: Any) -> str:
    if type_ in ("string", "number", "bool"):
        return str(type_)
    if isinstance(type_, list) and len(type_) >= 2:
        if type_[0] in ("list", "set", "map"):
            inner = _kind_of_type(type_[1])
            return f"{type_[0]}({inner.partition('(')[0]})"
        if type_[0] == "object":
            return "object"
        if type_[0] == "tuple":
            return "list(any)"
    return "any"
