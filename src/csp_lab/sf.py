"""Structured Field Values (RFC 9651) dictionary parser, enough for Permissions-Policy.

Follows RFC 9651 sections 4.2.2 (Dictionary), 4.2.1.2 (Inner List), 4.2.3 (Item),
4.2.3.1 (Bare Item), 4.2.3.2 (Parameters), 4.2.3.3 (Key), 4.2.4 (Integer or Decimal),
4.2.5 (String) and 4.2.6 (Token). Byte sequences, booleans, dates and display strings
are parsed loosely since Permissions-Policy does not use them.
"""

from __future__ import annotations

import string
from dataclasses import dataclass

TCHAR = set("!#$%&'*+-.^_`|~" + string.ascii_letters + string.digits)


class SFError(ValueError):
    pass


@dataclass(frozen=True)
class Token:
    value: str


class _Parser:
    def __init__(self, s: str) -> None:
        self.s = s
        self.i = 0

    def peek(self) -> str:
        return self.s[self.i] if self.i < len(self.s) else ""

    def eat(self) -> str:
        ch = self.peek()
        self.i += 1
        return ch

    def skip(self, chars: str) -> None:
        while self.peek() and self.peek() in chars:
            self.i += 1

    def key(self) -> str:
        ch = self.peek()
        if not (ch.islower() and ch.isascii()) and ch != "*":
            raise SFError(f"bad key start at {self.i}")
        out = []
        while self.peek() and (
            (self.peek().islower() and self.peek().isascii()) or self.peek().isdigit() or self.peek() in "_-.*"
        ):
            out.append(self.eat())
        return "".join(out)

    def bare_item(self) -> object:
        ch = self.peek()
        if ch == "-" or ch.isdigit():
            return self.number()
        if ch == '"':
            return self.string()
        if ch.isalpha() or ch == "*":
            out = [self.eat()]
            while self.peek() and (self.peek() in TCHAR or self.peek() in ":/"):
                out.append(self.eat())
            return Token("".join(out))
        if ch == "?":
            self.eat()
            v = self.eat()
            if v not in "01" or not v:
                raise SFError("bad boolean")
            return v == "1"
        if ch in ":@%":
            raise SFError(f"unsupported item type {ch!r}")
        raise SFError(f"unrecognized item at {self.i}")

    def number(self) -> int | float:
        sign = 1
        if self.peek() == "-":
            self.eat()
            sign = -1
        if not self.peek().isdigit():
            raise SFError("bad number")
        num, decimal = "", False
        while self.peek():
            ch = self.peek()
            if ch.isdigit():
                num += self.eat()
            elif ch == "." and not decimal:
                if len(num) > 12:
                    raise SFError("decimal too long")
                num += self.eat()
                decimal = True
            else:
                break
            if (not decimal and len(num) > 15) or (decimal and len(num) > 16):
                raise SFError("number too long")
        if decimal:
            if num.endswith(".") or len(num.split(".")[1]) > 3:
                raise SFError("bad decimal")
            return sign * float(num)
        return sign * int(num)

    def string(self) -> str:
        self.eat()
        out = []
        while self.i < len(self.s):
            ch = self.eat()
            if ch == "\\":
                nxt = self.eat()
                if nxt not in ('"', "\\") or not nxt:
                    raise SFError("bad escape")
                out.append(nxt)
            elif ch == '"':
                return "".join(out)
            elif ord(ch) < 0x20 or ord(ch) >= 0x7F:
                raise SFError("bad string char")
            else:
                out.append(ch)
        raise SFError("unterminated string")

    def params(self) -> dict[str, object]:
        out: dict[str, object] = {}
        while self.peek() == ";":
            self.eat()
            self.skip(" ")
            k = self.key()
            v: object = True
            if self.peek() == "=":
                self.eat()
                v = self.bare_item()
            out[k] = v
        return out

    def item_or_inner(self) -> tuple[object, dict]:
        if self.peek() == "(":
            self.eat()
            items = []
            while self.i < len(self.s):
                self.skip(" ")
                if self.peek() == ")":
                    self.eat()
                    return items, self.params()
                items.append((self.bare_item(), self.params()))
                if self.peek() not in (" ", ")"):
                    raise SFError("bad inner list")
            raise SFError("unterminated inner list")
        return self.bare_item(), self.params()


def parse_dictionary(value: str) -> dict[str, tuple[object, dict]]:
    p = _Parser(value.strip(" "))
    out: dict[str, tuple[object, dict]] = {}
    while p.i < len(p.s):
        k = p.key()
        if p.peek() == "=":
            p.eat()
            member = p.item_or_inner()
        else:
            member = (True, p.params())
        out[k] = member  # duplicates: last one wins
        p.skip(" \t")
        if p.i >= len(p.s):
            return out
        if p.eat() != ",":
            raise SFError(f"expected ',' at {p.i - 1}")
        p.skip(" \t")
        if p.i >= len(p.s):
            raise SFError("trailing comma")
    return out
