"""The Terraform functions the static evaluator computes.

Only functions whose result depends on nothing but their arguments are here, and only the ones
configurations use to assemble settings: joining lists, merging maps, converting types. A call to
any other function, or with an argument that is not statically known, stays unevaluated.

Encoders (`jsonencode`, `base64encode`, ...) and functions that read files are left out on
purpose: rules read their arguments from the source, and an encoded value would hide them.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable

from . import values as cty
from .values import Value

#: A list or a string longer than this is not a setting anybody wrote. The bounds keep a hostile
#: file from making the scan build enormous values.
MAX_ELEMENTS = 4096
MAX_STRING_LENGTH = 256 * 1024


class CannotEvaluate(ValueError):
    """The call cannot be computed statically, or Terraform itself would reject it."""


def _elements(value: Value) -> tuple[Value, ...]:
    if not isinstance(value.raw, tuple):
        raise CannotEvaluate("expected a list")
    return value.raw


def _entries(value: Value) -> dict[str, Value]:
    if not isinstance(value.raw, dict):
        raise CannotEvaluate("expected a map")
    return value.raw


def _text(value: Value) -> str:
    text, is_primitive = cty.to_string(value)
    if not is_primitive:
        raise CannotEvaluate("expected a string")
    return text


def _whole_number(value: Value) -> int:
    if value.type is not cty.NUMBER or value.is_null():
        raise CannotEvaluate("expected a number")
    number = value.as_decimal()
    if number != number.to_integral_value() or abs(number) > MAX_STRING_LENGTH:
        raise CannotEvaluate("expected a small whole number")
    return int(number)


def _identity(value: Value) -> tuple[object, ...]:
    """A hashable form of a value, equal for the values Terraform considers equal."""
    if isinstance(value.raw, tuple):
        return ("list", *(_identity(element) for element in value.raw))
    if isinstance(value.raw, dict):
        return ("map", *((key, _identity(value.raw[key])) for key in sorted(value.raw)))
    return (value.type.kind.value, value.raw)


def _without_duplicates(elements: Iterable[Value]) -> list[Value]:
    seen: set[tuple[object, ...]] = set()
    kept: list[Value] = []
    for element in elements:
        identity = _identity(element)
        if identity not in seen:
            seen.add(identity)
            kept.append(element)
    return kept


def _bounded_list(elements: Iterable[Value]) -> Value:
    collected: list[Value] = []
    for element in elements:
        collected.append(element)
        if len(collected) > MAX_ELEMENTS:
            raise CannotEvaluate("list too long")
    return cty.list_val(collected)


def _bounded_string(text: str) -> Value:
    if len(text) > MAX_STRING_LENGTH:
        raise CannotEvaluate("string too long")
    return cty.string_val(text)


def _concat(*lists: Value) -> Value:
    return _bounded_list(element for one_list in lists for element in _elements(one_list))


def _merge(*maps: Value) -> Value:
    merged: dict[str, Value] = {}
    for one_map in maps:
        if not one_map.is_null():
            merged.update(_entries(one_map))
    return cty.object_val(merged)


def _to_set(value: Value) -> Value:
    return cty.set_val(sorted(_without_duplicates(_elements(value)), key=lambda e: str(e.raw)))


def _to_bool(value: Value) -> Value:
    if value.type is cty.BOOL:
        return value
    if value.type is cty.STRING and value.raw in ("true", "false"):
        return cty.bool_val(value.raw == "true")
    raise CannotEvaluate("not a bool")


def _to_number(value: Value) -> Value:
    if value.type is cty.NUMBER:
        return value
    text = _text(value)
    if not re.fullmatch(r"-?\d{1,30}(\.\d{1,30})?", text):
        raise CannotEvaluate("not a number")
    return cty.number_val(text)


def _flatten(value: Value) -> Value:
    def walk(elements: tuple[Value, ...]) -> Iterable[Value]:
        for element in elements:
            if isinstance(element.raw, tuple):
                yield from walk(element.raw)
            else:
                yield element

    return _bounded_list(walk(_elements(value)))


def _compact(value: Value) -> Value:
    return cty.list_val([e for e in _elements(value) if not e.is_null() and _text(e) != ""])


def _lookup(entries: Value, key: Value, *default: Value) -> Value:
    found = _entries(entries).get(_text(key))
    if found is not None:
        return found
    if len(default) != 1:
        raise CannotEvaluate("missing key")
    return default[0]


def _element(value: Value, index: Value) -> Value:
    elements = _elements(value)
    if not elements:
        raise CannotEvaluate("empty list")
    return elements[_whole_number(index) % len(elements)]


def _contains(value: Value, wanted: Value) -> Value:
    return cty.bool_val(_identity(wanted) in {_identity(element) for element in _elements(value)})


def _length(value: Value) -> Value:
    if value.type is cty.STRING:
        return cty.number_val(len(_text(value)))
    if isinstance(value.raw, (tuple, dict)):
        return cty.number_val(len(value.raw))
    raise CannotEvaluate("no length")


def _join(separator: Value, *lists: Value) -> Value:
    return _bounded_string(
        _text(separator).join(_text(element) for one in lists for element in _elements(one))
    )


def _split(separator: Value, text: Value) -> Value:
    if not _text(separator):
        raise CannotEvaluate("empty separator")
    return _bounded_list(cty.string_val(part) for part in _text(text).split(_text(separator)))


def _replace(text: Value, wanted: Value, replacement: Value) -> Value:
    searched = _text(wanted)
    if not searched or (len(searched) > 1 and searched.startswith("/") and searched.endswith("/")):
        raise CannotEvaluate("regular expression")
    if len(_text(text)) * (len(_text(replacement)) + 1) > MAX_STRING_LENGTH:
        raise CannotEvaluate("string too long")
    return _bounded_string(_text(text).replace(searched, _text(replacement)))


_FORMAT_VERB = re.compile(r"%(%|s|d|v|[^%sdv])")


def _format(template: Value, *arguments: Value) -> Value:
    remaining = list(arguments)

    def substitute(match: re.Match[str]) -> str:
        verb = match.group(1)
        if verb == "%":
            return "%"
        if verb not in ("s", "d", "v") or not remaining:
            raise CannotEvaluate("unsupported format")
        return _text(remaining.pop(0))

    text = _FORMAT_VERB.sub(substitute, _text(template))
    if remaining:
        raise CannotEvaluate("too many arguments")
    return _bounded_string(text)


def _zipmap(keys: Value, entries: Value) -> Value:
    names, contents = _elements(keys), _elements(entries)
    if len(names) != len(contents):
        raise CannotEvaluate("different lengths")
    return cty.object_val({_text(k): v for k, v in zip(names, contents, strict=True)})


def _slice(value: Value, start: Value, end: Value) -> Value:
    first, last = _whole_number(start), _whole_number(end)
    elements = _elements(value)
    if not 0 <= first <= last <= len(elements):
        raise CannotEvaluate("out of range")
    return cty.list_val(elements[first:last])


FUNCTIONS: dict[str, Callable[..., Value]] = {
    "compact": _compact,
    "concat": _concat,
    "contains": _contains,
    "distinct": lambda value: cty.list_val(_without_duplicates(_elements(value))),
    "element": _element,
    "flatten": _flatten,
    "format": _format,
    "join": _join,
    "keys": lambda value: cty.list_val([cty.string_val(key) for key in sorted(_entries(value))]),
    "length": _length,
    "lookup": _lookup,
    "lower": lambda value: cty.string_val(_text(value).lower()),
    "merge": _merge,
    "replace": _replace,
    "reverse": lambda value: cty.list_val(_elements(value)[::-1]),
    "setunion": lambda *sets: _to_set(_concat(*sets)),
    "slice": _slice,
    "sort": lambda value: cty.list_val(
        [cty.string_val(text) for text in sorted(_text(element) for element in _elements(value))]
    ),
    "split": _split,
    "tobool": _to_bool,
    "tolist": lambda value: cty.list_val(_elements(value)),
    "tomap": lambda value: cty.map_val(_entries(value)),
    "tonumber": _to_number,
    "toset": _to_set,
    "tostring": lambda value: cty.string_val(_text(value)),
    "trimspace": lambda value: cty.string_val(_text(value).strip()),
    "upper": lambda value: cty.string_val(_text(value).upper()),
    "values": lambda value: cty.list_val([_entries(value)[key] for key in sorted(_entries(value))]),
    "zipmap": _zipmap,
}


def call(name: str, arguments: list[Value]) -> Value:
    """Compute a call whose arguments are all known. Raise CannotEvaluate when it cannot be."""
    function = FUNCTIONS.get(name)
    if function is None:
        raise CannotEvaluate(f"{name} is not evaluated")
    try:
        return function(*arguments)
    except (TypeError, ArithmeticError, RecursionError) as exc:
        # The wrong number of arguments, or a type the function does not take.
        raise CannotEvaluate(str(exc)) from exc
