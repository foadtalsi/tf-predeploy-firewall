"""Function calls that fail with the values the repository gives them.

`cidrsubnet(var.vpc_cidr, 10, 1)` with `vpc_cidr = "10.0.0.0/24"`, `timeadd(timestamp(), "1d")`,
`var.sizes[var.environment]` when the map has no such key. A value that is not written in the
repository is not known here, and nothing is said about it.
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import json
import re
import warnings
from collections.abc import Callable, Iterator

from .. import hcl
from ..hcl import EvalContext, Expression, Value
from ..hcl.ast import (
    BinaryOpExpr,
    Block,
    ConditionalExpr,
    ForExpr,
    FunctionCallExpr,
    IndexExpr,
)
from ..report.finding import Finding, Severity
from ..schema import KnowledgeBase
from .base import FileInput
from .expression_validity import address_of, refused_finding
from .guards import children_of
from .known_aws import closest_known
from .validity import parse_body
from .value_kinds import BOOLEAN_TEXTS, is_number

_Network = ipaddress.IPv4Network | ipaddress.IPv6Network


class FunctionValueRefusedRule:
    """A call Terraform cannot compute, and a key or an index that is not there."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        body = parse_body(file_input.path, file_input.head_source)
        if body is None:
            return []
        scope = file_input.scope or EvalContext()
        findings = []
        for block in body.blocks:
            if block.type in ("variable", "moved", "removed") or not _exists(block, scope):
                continue
            for expression in _expressions_of(block):
                for node in _computed(expression, scope):
                    problem = _problem_with(node, scope)
                    if problem:
                        is_a_default = any(read.root_name == "var" for read in node.variables())
                        unless = ", unless another value is given" if is_a_default else ""
                        findings.append(
                            refused_finding(
                                file_input,
                                node.range.start.line,
                                "function_value_refused",
                                address_of(block),
                                f"{problem} — the plan fails{unless}",
                            )
                        )
        return findings


def _exists(block: Block, scope: EvalContext) -> bool:
    """Whether a block is certain to make at least one instance."""
    for name in ("count", "for_each"):
        written = block.body.attributes.get(name)
        if written is None:
            continue
        value = _known(written.expr, scope)
        if value is None or value.is_null():
            return False
        if value.type is hcl.NUMBER:
            return value.as_decimal() > 0
        return bool(value.raw)
    return True


def _expressions_of(block: Block) -> Iterator[Expression]:
    for attribute in block.body.attributes.values():
        yield attribute.expr
    for nested in block.body.blocks:
        # The content of a dynamic block may never be made, and a condition may expect a failure.
        if nested.type not in ("dynamic", "lifecycle", "validation", "precondition"):
            yield from _expressions_of(nested)


def _computed(expression: Expression, scope: EvalContext) -> Iterator[Expression]:
    """The parts of an expression Terraform is certain to compute."""
    yield expression
    if isinstance(expression, ConditionalExpr):
        yield from _computed(expression.condition, scope)
        condition = _known(expression.condition, scope)
        if condition is not None and condition.type is hcl.BOOL and not condition.is_null():
            chosen = expression.true_result if condition.true() else expression.false_result
            yield from _computed(chosen, scope)
        return
    if isinstance(expression, ForExpr):
        yield from _computed(expression.collection, scope)
        return
    if isinstance(expression, BinaryOpExpr) and expression.op in ("&&", "||"):
        yield from _computed(expression.lhs, scope)
        return
    if isinstance(expression, FunctionCallExpr) and expression.name in ("try", "can"):
        return
    for child in children_of(expression):
        yield from _computed(child, scope)


def _known(expression: Expression, scope: EvalContext) -> Value | None:
    value, diagnostics = expression.value(scope)
    if diagnostics.has_errors() or not value.is_wholly_known():
        return None
    return value


def _problem_with(node: Expression, scope: EvalContext) -> str:
    if isinstance(node, IndexExpr):
        return _problem_with_index(node, scope)
    if not isinstance(node, FunctionCallExpr) or node.expand_final:
        return ""
    name = node.name.removeprefix("core::")
    check = _CHECKS.get(name)
    if check is None:
        return ""
    arguments = [_known(argument, scope) for argument in node.args]
    problem = check(arguments)
    if not problem:
        return ""
    # What the others are given may be a secret.
    is_shown = name.startswith("cidr") or name in ("formatdate", "timeadd")
    shown = ", ".join(
        _shown(value) if is_shown and value is not None else "..." for value in arguments
    )
    return f"{name}({shown}) fails: {problem}"


def _shown(value: Value) -> str:
    if value.is_null():
        return "null"
    if value.type is hcl.STRING:
        text = value.as_string()
        return json.dumps(text if len(text) < 40 else f"{text[:40]}...", ensure_ascii=False)
    text, is_simple = hcl.to_string(value)
    return text if is_simple else "..."


def _problem_with_index(node: IndexExpr, scope: EvalContext) -> str:
    collection, diagnostics = node.collection.value(scope)
    key = _known(node.key, scope)
    if diagnostics.has_errors() or collection.is_unknown() or collection.is_null() or key is None:
        return ""
    # An empty map is the default of a module, whose caller gives the real one.
    if key.is_null() or not collection.raw:
        return ""
    text, is_simple = hcl.to_string(key)
    if not is_simple:
        return ""
    if isinstance(collection.raw, dict):
        if text in collection.raw:
            return ""
        closest = closest_known(text, set(collection.raw), 2)
        keys = ", ".join(sorted(collection.raw)[:8])
        hint = f"did you mean {closest}?" if closest else f"its keys are {keys}"
        return f'the key "{text}" is not in this map: {hint}'
    if isinstance(collection.raw, tuple) and is_number(text) and collection.type is not hcl.SET:
        size = len(collection.raw)
        if 0 <= float(text) < size:
            return ""
        if float(text) < 0:
            return f"[{text}]: a list has no element before [0]"
        return f"[{text}] reads past the end of a list of {size}, whose first element is [0]"
    return ""


# --- one check per function -----------------------------------------------
# Each is given the arguments, None standing for one that is not known.

_Arguments = list[Value | None]


def _text(arguments: _Arguments, position: int) -> str | None:
    value = arguments[position] if position < len(arguments) else None
    if value is None or value.is_null() or value.type is not hcl.STRING:
        return None
    return value.as_string()


def _whole_number(arguments: _Arguments, position: int) -> int | None:
    value = arguments[position] if position < len(arguments) else None
    if value is None or value.is_null() or value.type is not hcl.NUMBER:
        return None
    return int(value.as_decimal())


def _elements(arguments: _Arguments, position: int) -> tuple[Value, ...] | None:
    value = arguments[position] if position < len(arguments) else None
    return value.raw if value is not None and isinstance(value.raw, tuple) else None


def _network(text: str | None) -> _Network | None:
    if text is None:
        return None
    address, _, bits = text.partition("/")
    # Terraform still reads the zeros in front of a number.
    address = re.sub(r"(?<![\d.])0+(?=\d)|(?<=\.)0+(?=\d)", "", address)
    try:
        return ipaddress.ip_network(f"{address}/{bits}", strict=False) if bits else None
    except ValueError:
        return None


def _not_a_network(text: str | None) -> str:
    if text is None or _network(text) is not None:
        return ""
    return f'"{text}" is not a range such as "10.0.0.0/16"'


def _cidrsubnet(arguments: _Arguments) -> str:
    text = _text(arguments, 0)
    network = _network(text)
    added, number = _whole_number(arguments, 1), _whole_number(arguments, 2)
    if network is None:
        return _not_a_network(text)
    if added is None:
        return ""
    if network.prefixlen + added > network.max_prefixlen:
        return (
            f"{added} more bits after /{network.prefixlen} is /{network.prefixlen + added}, and an "
            f"address has {network.max_prefixlen}"
        )
    if number is not None and number >= 2**added:
        return f"{added} more bits make {2**added} subnets, numbered from 0 to {2**added - 1}"
    return ""


def _cidrsubnets(arguments: _Arguments) -> str:
    text = _text(arguments, 0)
    network = _network(text)
    if network is None:
        return _not_a_network(text)
    sizes = [_whole_number(arguments, position) for position in range(1, len(arguments))]
    room = 2 ** (network.max_prefixlen - network.prefixlen)
    used = 0
    for added in sizes:
        if added is None:
            return ""
        prefix = network.prefixlen + added
        if prefix > network.max_prefixlen:
            return f"/{prefix} is longer than an address, which has {network.max_prefixlen} bits"
        size = 2 ** (network.max_prefixlen - prefix)
        used = -(-used // size) * size + size
    return f"these subnets do not fit in {text}" if used > room else ""


def _cidrhost(arguments: _Arguments) -> str:
    text = _text(arguments, 0)
    network = _network(text)
    number = _whole_number(arguments, 1)
    if network is None:
        return _not_a_network(text)
    count = network.num_addresses
    if number is None or -count <= number < count:
        return ""
    return f"{text} has {count} addresses, numbered from 0 to {count - 1}"


_DATE = re.compile(r"\d{4}-\d\d-\d\d[Tt]\d\d:\d\d:\d\d(\.\d+)?([Zz]|[+-]\d\d:\d\d)")
_DURATION = re.compile(r"[-+]?(0|((\d+\.?\d*|\.\d+)(ns|us|µs|μs|ms|s|m|h))+)")


def _not_a_date(text: str | None) -> str:
    if text is None or _DATE.fullmatch(text):
        return ""
    return f'"{text}" is not a complete date such as "2026-01-31T00:00:00Z"'


def _timeadd(arguments: _Arguments) -> str:
    duration = _text(arguments, 1)
    if duration is not None and not _DURATION.fullmatch(duration):
        advice = ""
        days = re.fullmatch(r"(-?\d+)\s*d(ays?)?", duration)
        if days:
            advice = f', write "{int(days[1]) * 24}h"'
        return f'"{duration}" is not a duration, whose units are h, m and s{advice}'
    return _not_a_date(_text(arguments, 0))


_DATE_FORMS = frozenset(
    [
        "YYYY",
        "YY",
        "MMMM",
        "MMM",
        "MM",
        "M",
        "DD",
        "D",
        "EEEE",
        "EEE",
        "HH",
        "H",
        "hh",
        "h",
        "AA",
        "aa",
        "mm",
        "m",
        "ss",
        "s",
        "ZZZZZ",
        "ZZZZ",
        "ZZZ",
        "Z",
    ]
)


def _formatdate(arguments: _Arguments) -> str:
    form = _text(arguments, 0)
    for run in re.finditer(r"'(?:[^']|'')*'|(([A-Za-z])\2*)", form or ""):
        letters = run[1]
        if letters and letters not in _DATE_FORMS:
            advice = {"y": "YYYY is the year", "d": "DD is the day", "S": "ss is the second"}
            hint = f" ({advice[letters[0]]})" if letters[0] in advice else ""
            return f"\"{letters}\" is not a part of a date{hint}; a text is written between ' '"
    return _not_a_date(_text(arguments, 1))


def _pattern(text: str | None) -> str:
    if text is None:
        return ""
    around = re.search(r"(?<!\\)\(\?(<?[=!])", text)
    if around:
        return f"Terraform's regular expressions have no (?{around[1]}...)"
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            re.compile(text)
    except re.error as error:
        # Python and Terraform do not read every pattern alike: only what no form accepts.
        if re.match(r"missing \)|unterminated character set|unbalanced parenthesis", error.msg):
            return f"the pattern is not complete, {error.msg}"
    return ""


def _regex(arguments: _Arguments) -> str:
    return _pattern(_text(arguments, 0))


def _replace(arguments: _Arguments) -> str:
    pattern = _text(arguments, 1)
    if pattern is None or len(pattern) < 2 or not (pattern[0] == pattern[-1] == "/"):
        return ""
    return _pattern(pattern[1:-1])


def _jsondecode(arguments: _Arguments) -> str:
    text = _text(arguments, 0)
    try:
        json.loads(text) if text is not None else None
    except ValueError as error:
        where = f" (line {error.lineno})" if isinstance(error, json.JSONDecodeError) else ""
        return f"the text is not JSON{where}"
    return ""


def _base64decode(arguments: _Arguments) -> str:
    text = _text(arguments, 0)
    try:
        base64.b64decode(re.sub(r"[\r\n]", "", text or ""), validate=True)
    except (binascii.Error, ValueError):
        return "the text is not in base64"
    return ""


def _tonumber(arguments: _Arguments) -> str:
    text = _text(arguments, 0)
    return "" if text is None or is_number(text) else "the text is not a number"


def _tobool(arguments: _Arguments) -> str:
    text = _text(arguments, 0)
    return "" if text is None or text in BOOLEAN_TEXTS else 'the text is neither "true" nor "false"'


def _lookup(arguments: _Arguments) -> str:
    holder, key = arguments[0] if arguments else None, _text(arguments, 1)
    if len(arguments) != 2 or holder is None or not isinstance(holder.raw, dict) or key is None:
        return ""
    return (
        ""
        if key in holder.raw or not holder.raw
        else "the map does not have this key, and no default is given"
    )


def _one(arguments: _Arguments) -> str:
    elements = _elements(arguments, 0)
    if elements is None or len(elements) < 2:
        return ""
    return f"it takes a list of one element at most, and this one has {len(elements)}"


def _slice(arguments: _Arguments) -> str:
    elements = _elements(arguments, 0)
    start, end = _whole_number(arguments, 1), _whole_number(arguments, 2)
    if elements is None or start is None or end is None or 0 <= start <= end <= len(elements):
        return ""
    return f"the list has {len(elements)} elements"


def _zipmap(arguments: _Arguments) -> str:
    keys, values = _elements(arguments, 0), _elements(arguments, 1)
    if keys is None or values is None or len(keys) == len(values):
        return ""
    return f"there are {len(keys)} keys and {len(values)} values"


_CHECKS: dict[str, Callable[[_Arguments], str]] = {
    "base64decode": _base64decode,
    "cidrhost": _cidrhost,
    "cidrsubnet": _cidrsubnet,
    "cidrsubnets": _cidrsubnets,
    "formatdate": _formatdate,
    "jsondecode": _jsondecode,
    "lookup": _lookup,
    "one": _one,
    "regex": _regex,
    "regexall": _regex,
    "replace": _replace,
    "slice": _slice,
    "timeadd": _timeadd,
    "tobool": _tobool,
    "tonumber": _tonumber,
    "zipmap": _zipmap,
}


class DefaultRefusedByValidationRule:
    """`default = "t2.micro"` on a variable whose validation wants "t3.micro"."""

    def check(self, file_input: FileInput, knowledge_base: KnowledgeBase | None) -> list[Finding]:
        body = parse_body(file_input.path, file_input.head_source)
        findings = []
        for block in body.blocks_of_type("variable") if body is not None else []:
            default = block.body.attributes.get("default")
            value = _known(default.expr, EvalContext()) if default is not None else None
            # An empty default says that a value must be given.
            if default is None or value is None or not value.raw or len(block.labels) != 1:
                continue
            scope = EvalContext({"var": hcl.object_val({block.labels[0]: value})})
            for validation in block.body.blocks_of_type("validation"):
                condition = validation.body.attributes.get("condition")
                held = _known(condition.expr, scope) if condition is not None else None
                if held is None or held.is_null() or held.type is not hcl.BOOL or held.true():
                    continue
                finding = refused_finding(
                    file_input,
                    default.src_range.start.line,
                    "default_refused_by_validation",
                    address_of(block),
                    f"the default of {address_of(block)} does not pass its "
                    "own validation — the plan fails unless another value is given",
                )
                finding.severity = Severity.MEDIUM
                findings.append(finding)
        return findings


__all__ = ["DefaultRefusedByValidationRule", "FunctionValueRefusedRule"]
