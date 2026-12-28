"""Tokenize HCL2 while retaining UTF-8 byte offsets and source positions.

A mode stack handles nested templates and interpolations. Newlines remain
significant outside brackets; indented heredocs remove common body indentation.
"""

from __future__ import annotations

import re
from collections.abc import Container
from dataclasses import dataclass
from enum import Enum, auto

from .diagnostics import Diagnostic as Diag
from .diagnostics import Diagnostics, Severity
from .pos import Pos, Range
from .tokens import Token
from .tokens import TokenType as T

_ID_START = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_")
_ID_CONT = _ID_START | frozenset("0123456789-")
_DIGITS = frozenset("0123456789")
_HEX = frozenset("0123456789abcdefABCDEF")
#: What a quoted string holds before the next quote, escape, template or end of line.
_PLAIN_TEXT = re.compile(r'[^"$%\\\n]+')

#: Backslash escapes HCL recognises inside a quoted template. `$${` and `%%{`
#: are template escapes rather than backslash escapes and are handled inline.
_SIMPLE_ESCAPES = {
    "n": "\n",
    "r": "\r",
    "t": "\t",
    '"': '"',
    "\\": "\\",
    "'": "'",
    "`": "`",
}

_TWO_CHAR_OPS = {
    "==": T.EQUAL_OP,
    "!=": T.NOT_EQUAL,
    "<=": T.LESS_THAN_EQ,
    ">=": T.GREATER_THAN_EQ,
    "&&": T.AND,
    "||": T.OR,
    "=>": T.FAT_ARROW,
    "::": T.DOUBLE_COLON,
}

_ONE_CHAR_OPS = {
    "{": T.OBRACE,
    "}": T.CBRACE,
    "[": T.OBRACK,
    "]": T.CBRACK,
    "(": T.OPAREN,
    ")": T.CPAREN,
    ",": T.COMMA,
    ".": T.DOT,
    ":": T.COLON,
    "?": T.QUESTION,
    "=": T.EQUAL,
    "+": T.PLUS,
    "-": T.MINUS,
    "*": T.STAR,
    "/": T.SLASH,
    "%": T.PERCENT,
    "!": T.BANG,
    "<": T.LESS_THAN,
    ">": T.GREATER_THAN,
}


#: Returned by the normal-mode scanner for input that produces no token at all
#: — a newline inside brackets. A sentinel rather than `None` so the return
#: type stays a Token and mypy keeps checking the call sites.
_SUPPRESSED = Token(T.INVALID, "", Range())

#: Empty tokens close one open frame each, so a well-behaved lexer emits at most as many in a
#: row as a file can nest. Far above any real nesting depth, far below a hang.
_MAX_TOKENS_WITHOUT_PROGRESS = 1000


class _Mode(Enum):
    NORMAL = auto()
    TEMPLATE = auto()  # inside "…"
    HEREDOC = auto()  # inside <<EOF … EOF
    INTERP = auto()  # inside ${ … } or %{ … }


@dataclass(slots=True)
class _Frame:
    mode: _Mode
    #: HEREDOC only: the terminator identifier and whether `<<-` was used.
    marker: str = ""
    indented: bool = False
    #: HEREDOC only: the indent to strip, resolved when the terminator is seen.
    dedent: int = 0
    #: INTERP only: brace nesting, so an object literal inside an
    #: interpolation does not close the interpolation.
    brace_depth: int = 0
    #: HEREDOC only: whether the cursor sits at the start of a body line, which
    #: is where the terminator and the dedent apply.
    at_line_start: bool = True


class Lexer:
    """Tokenize Unicode text while tracking UTF-8 byte offsets so ranges can slice the original
    source bytes.
    """

    def __init__(self, source: bytes | str, filename: str = "", start: Pos | None = None) -> None:
        self.text = (
            source.decode("utf-8", errors="replace") if isinstance(source, bytes) else source
        )
        self.filename = filename
        self.i = 0
        self.line = start.line if start else 1
        self.column = start.column if start else 1
        self.byte = start.byte if start else 0
        self.diags = Diagnostics()
        #: The comments met while lexing, in order, for directives that live in comments.
        self.comments: list[Token] = []
        self._stack: list[_Frame] = [_Frame(_Mode.NORMAL)]
        #: Depth of expression brackets, counted across the whole stream.
        #: Newlines are suppressed while non-zero.
        self._bracket_depth = 0
        #: Pre-computed dedent amounts, keyed by the offset the heredoc body
        #: starts at. Filled by a look-ahead when `<<-` is opened, because the
        #: terminator that sets the amount comes after the text it applies to.
        self._heredoc_dedents: dict[int, int] = {}

    # --- cursor -----------------------------------------------------------

    def _pos(self) -> Pos:
        return Pos(line=self.line, column=self.column, byte=self.byte)

    def _peek(self, ahead: int = 0) -> str:
        j = self.i + ahead
        return self.text[j] if j < len(self.text) else ""

    def _at_end(self) -> bool:
        return self.i >= len(self.text)

    def _starts_with(self, s: str) -> bool:
        return self.text.startswith(s, self.i)

    def _advance(self, n: int = 1) -> str:
        passed = self.text[self.i : self.i + n]
        self.i += len(passed)
        self.byte += len(passed) if passed.isascii() else len(passed.encode("utf-8"))
        newlines = passed.count("\n")
        if newlines:
            self.line += newlines
            self.column = len(passed) - passed.rfind("\n")
        else:
            self.column += len(passed)
        return passed

    def _advance_while(self, characters: Container[str]) -> str:
        """Move past every following character that is one of these."""
        end = self.i
        while end < len(self.text) and self.text[end] in characters:
            end += 1
        return self._advance(end - self.i)

    def _tok(self, t: T, text: str, start: Pos, raw: str = "") -> Token:
        return Token(t, text, Range(self.filename, start, self._pos()), raw)

    def _err(self, summary: str, start: Pos, detail: str = "") -> None:
        self.diags.append(
            Diag(Severity.ERROR, summary, detail, Range(self.filename, start, self._pos()))
        )

    @property
    def _frame(self) -> _Frame:
        return self._stack[-1]

    # --- entry point ------------------------------------------------------

    def tokens(self) -> list[Token]:
        out: list[Token] = []
        # Tokens may be empty (a string closed by a newline, a frame closed at the end of the
        # file), but only as many in a row as there are frames to close. Many more without the
        # position moving means the lexer is stuck, and a stuck lexer would hang the scan until
        # the CI job times out.
        tokens_without_progress = 0
        last_byte = -1
        while True:
            token = self._next_token()
            if self.byte == last_byte:
                tokens_without_progress += 1
                if tokens_without_progress > _MAX_TOKENS_WITHOUT_PROGRESS:
                    self._err("Lexer made no progress", self._pos(), "The file is malformed.")
                    out.append(self._tok(T.EOF, "", self._pos()))
                    return out
            else:
                tokens_without_progress = 0
                last_byte = self.byte
            if token.type is T.COMMENT:
                self.comments.append(token)
                continue
            out.append(token)
            if token.type is T.EOF:
                return out

    def _next_token(self) -> Token:
        # A loop rather than recursion: a suppressed newline (one inside
        # brackets) produces no token and has to try again, and a long list
        # written one element per line would otherwise recurse once per line.
        while True:
            mode = self._frame.mode
            if mode is _Mode.TEMPLATE:
                return self._next_template_token()
            if mode is _Mode.HEREDOC:
                return self._next_heredoc_token()
            token = self._next_normal_token()
            if token is not _SUPPRESSED:
                return token

    # --- normal mode ------------------------------------------------------

    def _next_normal_token(self) -> Token:
        character = self._peek()
        if character in (" ", "\t", "\r"):
            self._advance_while(" \t\r")
            character = self._peek()

        start = self._pos()
        if not character:
            return self._tok(T.EOF, "", start)

        if character in _ID_START:  # Most tokens are names.
            return self._scan_ident(start)

        if character == "\n":
            self._advance()
            if self._bracket_depth > 0:
                # Inside [] or (), a newline is whitespace: an expression may
                # wrap freely. Inside {} it is *not*, because both object
                # constructors and block bodies use it to separate items.
                return _SUPPRESSED
            return self._tok(T.NEWLINE, "\n", start)

        if character == "#" or self._starts_with("//"):
            return self._scan_line_comment(start)
        if self._starts_with("/*"):
            return self._scan_block_comment(start)

        if character == '"':
            self._advance()
            self._stack.append(_Frame(_Mode.TEMPLATE))
            return self._tok(T.OQUOTE, '"', start)

        if self._starts_with("<<"):
            return self._scan_heredoc_open(start)

        if character in _DIGITS:
            return self._scan_number(start)

        return self._scan_operator(start, character)

    def _scan_line_comment(self, start: Pos) -> Token:
        end = self.text.find("\n", self.i)
        text = self._advance((len(self.text) if end == -1 else end) - self.i)
        return self._tok(T.COMMENT, text, start)

    def _scan_block_comment(self, start: Pos) -> Token:
        buffer = [self._advance(2)]
        while not self._at_end():
            if self._starts_with("*/"):
                buffer.append(self._advance(2))
                return self._tok(T.COMMENT, "".join(buffer), start)
            buffer.append(self._advance())
        self._err("Unterminated block comment", start, "Expected */ before the end of file.")
        return self._tok(T.COMMENT, "".join(buffer), start)

    def _scan_ident(self, start: Pos) -> Token:
        return self._tok(T.IDENT, self._advance_while(_ID_CONT), start)

    def _scan_number(self, start: Pos) -> Token:
        buffer: list[str] = []
        while not self._at_end() and self._peek() in _DIGITS:
            buffer.append(self._advance())
        if self._peek() == "." and self._peek(1) in _DIGITS:
            buffer.append(self._advance())
            while not self._at_end() and self._peek() in _DIGITS:
                buffer.append(self._advance())
        if self._peek() in ("e", "E"):
            saved = (self.i, self.byte, self.line, self.column)
            exp = [self._advance()]
            if self._peek() in ("+", "-"):
                exp.append(self._advance())
            if self._peek() in _DIGITS:
                while not self._at_end() and self._peek() in _DIGITS:
                    exp.append(self._advance())
                buffer.extend(exp)
            else:
                # `1e` followed by a non-digit is a number then an identifier.
                self.i, self.byte, self.line, self.column = saved
        return self._tok(T.NUMBER, "".join(buffer), start)

    def _scan_operator(self, start: Pos, ch: str) -> Token:
        if self._starts_with("..."):
            self._advance(3)
            return self._tok(T.ELLIPSIS, "...", start)

        two = self.text[self.i : self.i + 2]
        if two in _TWO_CHAR_OPS:
            self._advance(2)
            return self._tok(_TWO_CHAR_OPS[two], two, start)

        if ch in _ONE_CHAR_OPS:
            self._advance()
            t = _ONE_CHAR_OPS[ch]
            if t in (T.OBRACK, T.OPAREN):
                self._bracket_depth += 1
            elif t in (T.CBRACK, T.CPAREN):
                self._bracket_depth = max(0, self._bracket_depth - 1)
            elif t is T.OBRACE and self._frame.mode is _Mode.INTERP:
                self._frame.brace_depth += 1
            elif t is T.CBRACE:
                return self._close_brace(start)
            return self._tok(t, ch, start)

        if (
            self._frame.mode is _Mode.INTERP
            and self._frame.brace_depth == 0
            and self._starts_with("~}")
        ):
            # The `~` strips the whitespace after the sequence.
            self._advance()
            self._advance()
            return self._close_brace(start, "~}")

        bad = self._advance()
        self._err("Invalid character", start, f"The character {bad!r} is not valid in HCL.")
        return self._tok(T.INVALID, bad, start)

    def _close_brace(self, start: Pos, text: str = "}") -> Token:
        """Close a block, object, or interpolation. Only an interpolation frame with no open inner
        braces can end here.
        """
        frame = self._frame
        if frame.mode is _Mode.INTERP:
            if frame.brace_depth > 0:
                frame.brace_depth -= 1
                return self._tok(T.CBRACE, "}", start)
            self._stack.pop()
            self._bracket_depth = max(0, self._bracket_depth - 1)
            return self._tok(T.TEMPLATE_SEQ_END, text, start)
        return self._tok(T.CBRACE, "}", start)

    def _open_sequence(self, token_type: T, start: Pos) -> Token:
        """Read `${` or `%{`, with the `~` that strips the whitespace before it."""
        text = self._advance(2)
        if self._peek() == "~":
            text += self._advance()
        self._bracket_depth += 1
        self._stack.append(_Frame(_Mode.INTERP))
        return self._tok(token_type, text, start)

    # --- quoted template mode --------------------------------------------

    def _next_template_token(self) -> Token:
        start = self._pos()

        if self._at_end():
            self._err("Unterminated string", start, "Expected a closing quote.")
            self._stack.pop()
            return self._tok(T.CQUOTE, "", start)

        if self._peek() == "\n":
            # A quoted string cannot span lines, so it ends here, as it does in HCL, and the
            # rest of the file is still lexed. The newline is left for normal mode. Returning an
            # empty literal without consuming anything would return that literal forever.
            self._err("Invalid multi-line string", start, "Use a heredoc for text spanning lines.")
            self._stack.pop()
            return self._tok(T.CQUOTE, "", start)

        if self._peek() == '"':
            self._advance()
            self._stack.pop()
            return self._tok(T.CQUOTE, '"', start)

        if self._starts_with("${"):
            return self._open_sequence(T.TEMPLATE_INTERP, start)
        if self._starts_with("%{"):
            return self._open_sequence(T.TEMPLATE_CONTROL, start)

        out: list[str] = []
        raw: list[str] = []
        while not self._at_end():
            character = self._peek()
            if character == '"' or self._starts_with("${") or self._starts_with("%{"):
                break
            if self._starts_with("$${"):
                raw.append(self._advance(3))
                out.append("${")
                continue
            if self._starts_with("%%{"):
                raw.append(self._advance(3))
                out.append("%{")
                continue
            if character == "\\":
                raw.append(self._advance())
                out.append(self._scan_escape(start))
                continue
            if character == "\n":
                break  # the next call reports the unterminated string and closes it
            plain = _PLAIN_TEXT.match(self.text, self.i)
            consumed = self._advance(plain.end() - self.i if plain is not None else 1)
            raw.append(consumed)
            out.append(consumed)
        return self._tok(T.QUOTED_LIT, "".join(out), start, "".join(raw))

    def _scan_escape(self, start: Pos) -> str:
        if self._at_end():
            self._err("Unterminated escape sequence", start)
            return ""
        character = self._advance()
        if character in _SIMPLE_ESCAPES:
            return _SIMPLE_ESCAPES[character]
        if character == "u":
            return self._scan_unicode_escape(start, 4)
        if character == "U":
            return self._scan_unicode_escape(start, 8)
        self._err(
            "Invalid escape sequence", start, f"\\{character} is not a valid escape sequence."
        )
        return character

    def _scan_unicode_escape(self, start: Pos, width: int) -> str:
        digits: list[str] = []
        for _ in range(width):
            if self._peek() in _HEX:
                digits.append(self._advance())
            else:
                break
        if len(digits) != width:
            self._err("Invalid unicode escape", start, f"Expected {width} hexadecimal digits.")
            return ""
        return chr(int("".join(digits), 16))

    # --- heredoc mode -----------------------------------------------------

    def _scan_heredoc_open(self, start: Pos) -> Token:
        self._advance(2)  # <<
        indented = False
        if self._peek() == "-":
            self._advance()
            indented = True

        marker_chars: list[str] = []
        while not self._at_end() and self._peek() in _ID_CONT:
            marker_chars.append(self._advance())
        marker = "".join(marker_chars)
        if not marker:
            self._err("Invalid heredoc", start, "Expected an identifier after <<.")
            return self._tok(T.INVALID, "<<", start)

        # Anything between the marker and the newline is not valid HCL, but
        # must not derail the rest of the file.
        while not self._at_end() and self._peek() != "\n":
            self._advance()
        if not self._at_end():
            self._advance()  # the newline that begins the body

        dedent = self._lookahead_dedent(marker) if indented else 0
        self._stack.append(
            _Frame(
                _Mode.HEREDOC, marker=marker, indented=indented, dedent=dedent, at_line_start=True
            )
        )
        return self._tok(T.OHEREDOC, marker, start, raw="-" if indented else "")

    def _lookahead_dedent(self, marker: str) -> int:
        """Find the minimum heredoc body indentation without moving the cursor. Exclude the
        terminator; its indentation must not affect the resulting literal text.
        """
        indents: list[int] = []
        for raw_line in self.text[self.i :].split("\n"):
            stripped = raw_line.strip()
            if stripped == marker:
                break
            if stripped:
                indents.append(len(raw_line) - len(raw_line.lstrip()))
        return min(indents) if indents else 0

    def _next_heredoc_token(self) -> Token:
        frame = self._frame
        start = self._pos()

        if self._at_end():
            self._err(
                "Unterminated heredoc",
                start,
                f"Expected a line containing only {frame.marker} to close the heredoc.",
            )
            self._stack.pop()
            return self._tok(T.CHEREDOC, "", start)

        if frame.at_line_start:
            line_end = self.text.find("\n", self.i)
            line = self.text[self.i :] if line_end < 0 else self.text[self.i : line_end]
            if line.strip() == frame.marker:
                self._advance(len(line))
                # The newline after the terminator is deliberately left in the
                # stream: it is the NEWLINE that terminates the enclosing
                # attribute. Consuming it here would push the attribute's end
                # range onto the following line and put every heredoc-valued
                # attribute one line further down than hcl reports it.
                self._stack.pop()
                return self._tok(T.CHEREDOC, frame.marker, start)
            if frame.dedent:
                # Consume the stripped indent without emitting it. It stays
                # inside the token stream's byte accounting, so ranges after
                # this point remain true to the file.
                to_skip = 0
                while to_skip < frame.dedent and self._peek(to_skip) in " \t":
                    to_skip += 1
                if to_skip:
                    self._advance(to_skip)
                    start = self._pos()
            frame.at_line_start = False

        if self._starts_with("${"):
            return self._open_sequence(T.TEMPLATE_INTERP, start)
        if self._starts_with("%{"):
            return self._open_sequence(T.TEMPLATE_CONTROL, start)

        out: list[str] = []
        while not self._at_end():
            if self._starts_with("$${"):
                self._advance(3)
                out.append("${")
                continue
            if self._starts_with("%%{"):
                self._advance(3)
                out.append("%{")
                continue
            if self._starts_with("${") or self._starts_with("%{"):
                break
            character = self._advance()
            out.append(character)
            if character == "\n":
                frame.at_line_start = True
                break
        return self._tok(T.QUOTED_LIT, "".join(out), start)


def tokenize(source: bytes | str, filename: str = "") -> tuple[list[Token], Diagnostics]:
    """Tokenize a complete source file for the parser."""
    lexer = Lexer(source, filename)
    return lexer.tokens(), lexer.diags
