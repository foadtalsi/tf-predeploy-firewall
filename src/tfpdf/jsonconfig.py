"""Rewrite Terraform's JSON syntax (`.tf.json`, `.tofu.json`) as HCL, so that every rule reads it.

Terraform gives both syntaxes the same meaning. JSON does not say which objects are blocks and
which are values: `"versioning": {...}` is a block of a bucket, `"tags": {...}` a map. The
provider's schema decides, and for a type without one, the name does.

Each line of the HCL text remembers the JSON line it comes from, so a finding points at the file
as written.
"""

from __future__ import annotations

import json
import posixpath
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from functools import cache, lru_cache
from json.decoder import scanstring  # type: ignore[attr-defined]
from pathlib import Path

from . import providerversion, schema
from .configfile import is_json_configuration
from .report.finding import Finding
from .schema import signatures


class UnsupportedJSONError(ValueError):
    """Valid JSON that is not a Terraform configuration, or cannot be rewritten for sure."""


@dataclass(frozen=True, slots=True)
class Translation:
    text: bytes
    #: The JSON line each line of `text` comes from, first line first.
    lines: tuple[int, ...]


def as_hcl(path: str, content: bytes) -> bytes:
    """The content of a configuration file in HCL. A JSON file that cannot be rewritten is
    returned as it is: it then fails to parse, and is reported as not analysed."""
    if not is_json_configuration(path):
        return content
    try:
        return translate_if_json(content)
    except (ValueError, RecursionError):
        return content


def translate_if_json(content: bytes) -> bytes:
    """Rewrite JSON text. Text already rewritten is returned as it is: Terraform gives a meaning
    to JSON objects and lists only, and no HCL file starts like one."""
    is_rewritten = content.startswith(_FIRST_LINE)
    return content if is_rewritten else translate(content).text


#: Marks a text as rewritten.
_FIRST_LINE = b"# Rewritten from JSON.\n"


@lru_cache(maxsize=256)
def translate(content: bytes) -> Translation:
    root = _Reader(content.decode("utf-8")).document()
    writer = _Writer()
    writer.add(_FIRST_LINE.decode().rstrip(), 1)
    for file_body in root.items if isinstance(root, _Array) else [root]:
        _write_file(writer, file_body)
    return Translation(("\n".join(writer.text) + "\n").encode(), tuple(writer.lines))


def restore_lines(findings: list[Finding], contents: dict[str, bytes], repo_dir: str) -> None:
    """Point findings in JSON files at the JSON text. The rewritten text is never shown, so a
    fix that edits it is removed."""
    for finding in findings:
        finding.message = _POSITION.sub(
            lambda match: f"{match[1]}:{json_line(match[1], int(match[2]), contents, repo_dir)}",
            finding.message,
        )
        if is_json_configuration(finding.file):
            finding.line = json_line(finding.file, finding.line, contents, repo_dir)
            finding.fix = None


#: `modules/db/main.tf.json:12`, as messages name another place.
_POSITION = re.compile(r"([^\s\"'`(]+\.(?:tf|tofu)\.json):(\d+)")


def json_line(path: str, line: int, contents: dict[str, bytes], repo_dir: str) -> int:
    content = contents.get(path) or contents.get(posixpath.normpath(path))
    try:
        if content is None:
            content = (Path(repo_dir) / path).read_bytes()
        lines = translate(content).lines
    except (OSError, ValueError, RecursionError):
        return line
    return lines[line - 1] if 0 < line <= len(lines) else line


# --- reading JSON with line numbers ----------------------------------------


@dataclass(slots=True)
class _Scalar:
    #: The text of a string, or the token of a number, a bool or null.
    text: str
    is_string: bool
    line: int


@dataclass(slots=True)
class _Array:
    items: list[_Node]
    line: int


@dataclass(slots=True)
class _Object:
    #: Kept as pairs: a repeated key declares two blocks.
    entries: list[tuple[str, _Node]]
    line: int


_Node = _Scalar | _Array | _Object

_SPACE = re.compile(r"[ \t\r\n]*")
_TOKEN = re.compile(r"-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][-+]?\d+)?|true|false|null")


class _Reader:
    """A JSON reader that keeps the line of each value, which the standard one does not."""

    def __init__(self, text: str) -> None:
        self.text = text.removeprefix("\ufeff")
        self.position = 0
        self.line = 1

    def document(self) -> _Node:
        value = self._value()
        self._skip_space()
        if self.position != len(self.text):
            raise self._error("Extra data")
        return value

    def _error(self, message: str) -> json.JSONDecodeError:
        return json.JSONDecodeError(message, self.text, self.position)

    def _move_to(self, position: int) -> None:
        self.line += self.text.count("\n", self.position, position)
        self.position = position

    def _skip_space(self) -> None:
        found = _SPACE.match(self.text, self.position)
        assert found is not None
        self._move_to(found.end())

    def _next(self, expected: str) -> str:
        """Read one of these characters."""
        self._skip_space()
        character = self.text[self.position : self.position + 1]
        if not character or character not in expected:
            raise self._error(f"Expecting one of {' '.join(expected)}")
        self.position += 1
        return character

    def _peek(self) -> str:
        self._skip_space()
        return self.text[self.position : self.position + 1]

    def _string(self) -> str:
        self._next('"')
        value, end = scanstring(self.text, self.position, True)
        self._move_to(end)
        return str(value)

    def _value(self) -> _Node:
        character = self._peek()
        line = self.line
        if character == "{":
            return _Object(list(self._entries()), line)
        if character == "[":
            return _Array(list(self._items()), line)
        if character == '"':
            return _Scalar(self._string(), True, line)
        token = _TOKEN.match(self.text, self.position)
        if token is None:
            raise self._error("Expecting value")
        self._move_to(token.end())
        return _Scalar(token.group(), False, line)

    def _entries(self) -> Iterator[tuple[str, _Node]]:
        self._next("{")
        if self._peek() == "}":
            self._next("}")
            return
        while True:
            key = self._string()
            self._next(":")
            yield key, self._value()
            if self._next(",}") == "}":
                return

    def _items(self) -> Iterator[_Node]:
        self._next("[")
        if self._peek() == "]":
            self._next("]")
            return
        while True:
            yield self._value()
            if self._next(",]") == "]":
                return


# --- which objects are blocks -----------------------------------------------


@dataclass(frozen=True, slots=True)
class _Shape:
    """What a body may hold besides plain arguments."""

    #: Blocks by name, with the number of labels and the shape of their body.
    blocks: dict[str, tuple[int, _Shape]] = field(default_factory=dict)
    #: Arguments whose text is an expression, not a string: `"depends_on": ["aws_vpc.main"]`.
    expressions: frozenset[str] = frozenset()
    #: Arguments whose text is never a template.
    literals: frozenset[str] = frozenset()
    #: The provider's blocks by dotted path, None when the type is not known, and the path here.
    provider_blocks: frozenset[str] | None = frozenset()
    path: str = ""


_ARGUMENTS = _Shape()
_CONDITIONS = {"precondition": (0, _ARGUMENTS), "postcondition": (0, _ARGUMENTS)}
_RESOURCE_BLOCKS = {
    "lifecycle": (
        0,
        _Shape(_CONDITIONS, expressions=frozenset({"ignore_changes", "replace_triggered_by"})),
    ),
    "connection": (0, _ARGUMENTS),
    "provisioner": (1, _Shape({"connection": (0, _ARGUMENTS)}, literals=frozenset({"when"}))),
}
_RESOURCE_EXPRESSIONS = frozenset({"depends_on", "provider"})

_FILE_SHAPES: dict[str, tuple[int, _Shape]] = {
    "module": (1, _Shape(expressions=frozenset({"depends_on", "providers"}))),
    "variable": (
        1,
        _Shape(
            {"validation": (0, _ARGUMENTS)},
            expressions=frozenset({"type"}),
            literals=frozenset({"default", "description"}),
        ),
    ),
    "output": (
        1,
        _Shape({"precondition": (0, _ARGUMENTS)}, expressions=frozenset({"depends_on"})),
    ),
    "locals": (0, _ARGUMENTS),
    "terraform": (
        0,
        _Shape(
            {
                "backend": (1, _ARGUMENTS),
                "cloud": (0, _Shape({"workspaces": (0, _ARGUMENTS)})),
                "provider_meta": (1, _ARGUMENTS),
                "required_providers": (0, _ARGUMENTS),
            }
        ),
    ),
    "moved": (0, _Shape(expressions=frozenset({"from", "to"}))),
    "import": (0, _Shape(expressions=frozenset({"to", "provider"}))),
    "removed": (
        0,
        _Shape({"lifecycle": (0, _ARGUMENTS)}, expressions=frozenset({"from"})),
    ),
}
_TYPED = {"resource": 2, "data": 2, "ephemeral": 2, "provider": 1}

#: Names of maps, for a type whose schema is not known.
_MAP_NAME = re.compile(
    r"(?:^|_)(?:annotations|attributes|headers|labels|map|metadata|options|parameters|properties"
    r"|settings|tags|tags_all|triggers|variables)$"
)
_IDENTIFIER = re.compile(r"[^\W\d][\w-]*")


@cache
def _embedded_schema() -> schema.KnowledgeBase:
    return schema.load()


def _shape_of(kind: str, labels: list[str]) -> _Shape:
    """The shape of a resource, data source, ephemeral resource or provider block."""
    paths: set[str] | None = None
    if kind == "resource":
        known = _embedded_schema().resource_schema(labels[0])
        paths = set(known.nested_blocks) if known is not None else None
    elif kind == "data":
        provider = providerversion.provider_of(labels[0])
        names = signatures.data_sources(provider).get(labels[0])
        paths = set(names) if names is not None else None
    elif kind == "provider":
        paths = set(signatures.provider_block(labels[0])) or None
    return _Shape(
        {} if kind == "provider" else _RESOURCE_BLOCKS,
        expressions=frozenset() if kind == "provider" else _RESOURCE_EXPRESSIONS,
        provider_blocks=None if paths is None else frozenset(paths),
    )


def _is_provider_block(shape: _Shape, name: str, value: _Node) -> bool:
    if shape.provider_blocks is not None:
        return _inner_path(shape, name) in shape.provider_blocks
    if isinstance(value, _Array):
        return True
    assert isinstance(value, _Object)
    return not _MAP_NAME.search(name) and all(
        _IDENTIFIER.fullmatch(key) or key == "//" for key, _ in value.entries
    )


def _inner_path(shape: _Shape, name: str) -> str:
    return f"{shape.path}.{name}" if shape.path else name


# --- writing HCL ------------------------------------------------------------


class _Writer:
    def __init__(self) -> None:
        self.text: list[str] = []
        self.lines: list[int] = []

    def add(self, text: str, line: int) -> None:
        self.text.append(text)
        self.lines.append(line)


def _write_file(writer: _Writer, body: _Node) -> None:
    for name, value in _entries_of(body):
        if name == "//":
            _write_comment(writer, value)
        elif name in _TYPED:
            for labels, inner in _labelled(value, _TYPED[name]):
                _write_block(writer, name, labels, inner, _shape_of(name, labels))
        elif name == "check":
            for labels, inner in _labelled(value, 1):
                _write_check(writer, labels, inner)
        elif name in _FILE_SHAPES:
            label_count, shape = _FILE_SHAPES[name]
            for labels, inner in _labelled(value, label_count):
                _write_block(writer, name, labels, inner, shape)
        else:
            raise UnsupportedJSONError(f'"{name[:60]}" is not a block of Terraform')


def _write_check(writer: _Writer, labels: list[str], body: _Object) -> None:
    writer.add(f"check {_quoted(labels[0])} {{", body.line)
    for name, value in body.entries:
        if name == "data":
            for data_labels, inner in _labelled(value, 2):
                _write_block(writer, name, data_labels, inner, _shape_of(name, data_labels))
        elif name == "assert":
            for _, inner in _labelled(value, 0):
                _write_block(writer, name, [], inner, _ARGUMENTS)
    writer.add("}", body.line)


def _entries_of(value: _Node) -> list[tuple[str, _Node]]:
    if not isinstance(value, _Object):
        raise UnsupportedJSONError(f"an object is expected at line {value.line}")
    return value.entries


def _labelled(value: _Node, label_count: int) -> Iterator[tuple[list[str], _Object]]:
    """The bodies under a block's name, with their labels. Each level may be a list."""
    if isinstance(value, _Array):
        for item in value.items:
            yield from _labelled(item, label_count)
    elif isinstance(value, _Scalar) and value.text == "null" and not value.is_string:
        return
    elif label_count == 0:
        _entries_of(value)
        assert isinstance(value, _Object)
        yield [], value
    else:
        for label, inner in _entries_of(value):
            if label == "//":
                continue
            for labels, body in _labelled(inner, label_count - 1):
                yield [label, *labels], body


def _write_block(
    writer: _Writer, name: str, labels: list[str], body: _Object, shape: _Shape
) -> None:
    writer.add(" ".join([name, *map(_quoted, labels), "{"]), body.line)
    for key, value in body.entries:
        if key == "//":
            _write_comment(writer, value)
            continue
        if not _IDENTIFIER.fullmatch(key):
            raise UnsupportedJSONError(f'"{key[:60]}" is not the name of an argument')
        known = shape.blocks.get(key)
        may_be_block = isinstance(value, _Object) or (
            isinstance(value, _Array)
            and bool(value.items)
            and all(isinstance(item, _Object) for item in value.items)
        )
        if known is not None:
            for inner_labels, inner in _labelled(value, known[0]):
                _write_block(writer, key, inner_labels, inner, known[1])
        elif key == "dynamic" and shape.provider_blocks != frozenset():
            for inner_labels, inner in _labelled(value, 1):
                content = _provider_block_shape(shape, inner_labels[0])
                dynamic = _Shape({"content": (0, content)}, expressions=frozenset({"iterator"}))
                _write_block(writer, key, inner_labels, inner, dynamic)
        elif may_be_block and _is_provider_block(shape, key, value):
            for _, inner in _labelled(value, 0):
                _write_block(writer, key, [], inner, _provider_block_shape(shape, key))
        else:
            _write_value(writer, f"{key} = ", value, "", _mode_of(shape, key))
    writer.add("}", body.line)


def _provider_block_shape(shape: _Shape, name: str) -> _Shape:
    return _Shape(provider_blocks=shape.provider_blocks, path=_inner_path(shape, name))


def _mode_of(shape: _Shape, name: str) -> str:
    if name in shape.expressions:
        return "expression"
    return "literal" if name in shape.literals else "template"


def _write_comment(writer: _Writer, value: _Node) -> None:
    if isinstance(value, _Scalar) and value.is_string:
        writer.add("# " + " ".join(value.text.splitlines()), value.line)


def _write_value(writer: _Writer, before: str, value: _Node, after: str, mode: str) -> None:
    if isinstance(value, _Scalar):
        # An expression written on several lines keeps them: they separate what it holds.
        for text in f"{before}{_scalar(value, mode)}{after}".split("\n"):
            writer.add(text, value.line)
        return
    opening, closing = "{}" if isinstance(value, _Object) else "[]"
    writer.add(before + opening, value.line)
    if isinstance(value, _Object):
        for key, item in value.entries:
            if key != "//":
                name = _quoted(key) if mode != "template" else _template(key)
                _write_value(writer, f"{name} = ", item, "", mode)
    else:
        for item in value.items:
            _write_value(writer, "", item, ",", mode)
    writer.add(closing + after, value.line)


def _scalar(value: _Scalar, mode: str) -> str:
    if not value.is_string:
        return value.text
    if mode == "literal":
        return _quoted(value.text)
    text = value.text.strip() if mode == "expression" else value.text
    if text.startswith("${") and _end_of_code(text, 2, "}") == len(text) - 1:
        text = text[2:-1]
    elif mode == "template":
        return _template(text)
    _end_of_code(text, 0, "")
    return _without_outer_newlines(text.strip())


def _without_outer_newlines(code: str) -> str:
    """Join the lines of an expression, except inside brackets, where a line may end freely."""
    joined: list[str] = []
    depth = 0
    position = 0
    while position < len(code):
        end = position + 1
        if code[position] == '"':
            end = _end_of_string(code, position + 1) + 1
        elif code[position] in "{[(":
            depth += 1
        elif code[position] in "}])":
            depth -= 1
        part = code[position:end]
        joined.append(" " if part == "\n" and depth == 0 else part)
        position = end
    return "".join(joined)


_ESCAPES = {"\\": "\\\\", '"': '\\"', "\n": "\\n", "\r": "\\r", "\t": "\\t"}


def _escaped(text: str) -> str:
    return "".join(
        _ESCAPES.get(character) or (character if character >= " " else f"\\u{ord(character):04x}")
        for character in text
    )


def _quoted(text: str) -> str:
    """The text as an HCL string, without any template in it."""
    return '"' + _escaped(text).replace("${", "$${").replace("%{", "%%{") + '"'


def _template(text: str) -> str:
    """The text as an HCL string, where `${...}` stays an expression."""
    parts: list[str] = []
    position = 0
    while position < len(text):
        if text.startswith(("$${", "%%{"), position):
            parts.append(text[position : position + 3])
            position += 3
        elif text.startswith(("${", "%{"), position):
            end = _end_of_code(text, position + 2, "}")
            parts.append(" ".join(text[position : end + 1].split("\n")))
            position = end + 1
        else:
            parts.append(_escaped(text[position]))
            position += 1
    return '"' + "".join(parts) + '"'


def _end_of_code(text: str, position: int, closing: str) -> int:
    """Where the expression starting here ends: at the closing brace, or at the end of the text.

    A comment or a heredoc could hide what follows once the text is on one line, so an expression
    with one is refused."""
    depth = 0
    while position < len(text):
        character = text[position]
        if character == '"':
            position = _end_of_string(text, position + 1)
        elif character == "#" or text.startswith(("//", "/*", "<<"), position):
            raise UnsupportedJSONError("an expression holds a comment or a heredoc")
        elif character in "{[(":
            depth += 1
        elif character in "}])":
            if depth == 0 and character == closing:
                return position
            depth -= 1
            if depth < 0:
                break
        position += 1
    if closing or depth != 0:
        raise UnsupportedJSONError("an expression is not closed")
    return position


def _end_of_string(text: str, position: int) -> int:
    """The position of the quote that closes a string inside an expression."""
    while position < len(text):
        if text[position] == "\\":
            position += 2
            continue
        if text.startswith(("$${", "%%{"), position):
            position += 3
            continue
        if text.startswith(("${", "%{"), position):
            position = _end_of_code(text, position + 2, "}")
        elif text[position] == '"':
            return position
        position += 1
    raise UnsupportedJSONError("a string in an expression is not closed")
