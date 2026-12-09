"""Lexer for the reconstructed SPL core language."""
from __future__ import annotations

from dataclasses import dataclass

from .errors import SPLLexError, SourceLocation

KEYWORDS = {
    "module", "import", "export", "type", "record", "enum", "state", "const", "let",
    "pure", "effect", "fn", "validate", "require", "ensure", "if", "then", "else",
    "match", "case", "bounded", "for", "in", "return", "reject", "true", "false",
    "None", "Some", "Int", "Bool", "String", "Unit", "List", "Option", "external",
    "verified",
}

TWO_CHAR = {"->", "=>", "==", "!=", "<=", ">=", "&&", "||"}
ONE_CHAR = set("(){}[],:;.=+-*/<>!")


@dataclass(frozen=True)
class Token:
    kind: str
    value: object
    line: int
    column: int

    @property
    def location(self) -> SourceLocation:
        return SourceLocation(self.line, self.column)


class Lexer:
    def __init__(self, source: str):
        self.source = source
        self.length = len(source)
        self.index = 0
        self.line = 1
        self.column = 1

    def _peek(self, offset: int = 0) -> str:
        pos = self.index + offset
        return self.source[pos] if pos < self.length else ""

    def _advance(self) -> str:
        ch = self._peek()
        if not ch:
            return ""
        self.index += 1
        if ch == "\n":
            self.line += 1
            self.column = 1
        else:
            self.column += 1
        return ch

    def _skip_space_and_comments(self) -> None:
        while True:
            while self._peek() and self._peek().isspace():
                self._advance()
            if self._peek() == "/" and self._peek(1) == "/":
                while self._peek() and self._peek() != "\n":
                    self._advance()
                continue
            if self._peek() == "/" and self._peek(1) == "*":
                line, col = self.line, self.column
                self._advance(); self._advance()
                while True:
                    if not self._peek():
                        raise SPLLexError("unterminated block comment", SourceLocation(line, col))
                    if self._peek() == "/" and self._peek(1) == "*":
                        raise SPLLexError("nested block comments are forbidden", SourceLocation(self.line, self.column))
                    if self._peek() == "*" and self._peek(1) == "/":
                        self._advance(); self._advance()
                        break
                    self._advance()
                continue
            return

    def _identifier(self) -> Token:
        line, col = self.line, self.column
        chars = []
        while self._peek().isalnum() or self._peek() == "_":
            chars.append(self._advance())
        value = "".join(chars)
        return Token(value if value in KEYWORDS else "IDENT", value, line, col)

    def _integer(self) -> Token:
        line, col = self.line, self.column
        chars = []
        while self._peek().isdigit():
            chars.append(self._advance())
        text = "".join(chars)
        if len(text) > 1 and text.startswith("0"):
            raise SPLLexError("integer literals may not contain leading zeroes", SourceLocation(line, col))
        return Token("INT", int(text), line, col)

    def _string(self) -> Token:
        line, col = self.line, self.column
        self._advance()
        chars: list[str] = []
        escapes = {"\\": "\\", '"': '"', "n": "\n", "r": "\r", "t": "\t"}
        while True:
            ch = self._peek()
            if not ch:
                raise SPLLexError("unterminated string literal", SourceLocation(line, col))
            if ch == "\n":
                raise SPLLexError("raw newline in string literal", SourceLocation(self.line, self.column))
            if ch == '"':
                self._advance()
                break
            if ch == "\\":
                self._advance()
                escaped = self._peek()
                if escaped not in escapes:
                    raise SPLLexError(f"unsupported string escape: \\{escaped}", SourceLocation(self.line, self.column))
                self._advance()
                chars.append(escapes[escaped])
            else:
                chars.append(self._advance())
        return Token("STRING", "".join(chars), line, col)

    def tokenize(self) -> list[Token]:
        tokens: list[Token] = []
        while True:
            self._skip_space_and_comments()
            if not self._peek():
                tokens.append(Token("EOF", None, self.line, self.column))
                return tokens
            ch = self._peek()
            if ch.isalpha() or ch == "_":
                tokens.append(self._identifier())
                continue
            if ch.isdigit():
                tokens.append(self._integer())
                continue
            if ch == '"':
                tokens.append(self._string())
                continue
            pair = ch + self._peek(1)
            if pair in TWO_CHAR:
                line, col = self.line, self.column
                self._advance(); self._advance()
                tokens.append(Token(pair, pair, line, col))
                continue
            if ch in ONE_CHAR:
                line, col = self.line, self.column
                self._advance()
                tokens.append(Token(ch, ch, line, col))
                continue
            raise SPLLexError(f"invalid character {ch!r}", SourceLocation(self.line, self.column))


def lex(source: str) -> list[Token]:
    return Lexer(source).tokenize()
