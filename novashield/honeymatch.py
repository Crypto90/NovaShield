# NovaShield - Copyright (C) 2026 GamerNova.net and Crypto90
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Patterns a visitor of the fake shell types (grep, sed, awk, pgrep, find -name, *): matched here, never by the re module.

`Pattern` reads the usual regular expressions (basic and extended, plus \\d \\w \\s \\b, lazy quantifiers, \\K and a look-around
at either end, as grep -P has them) and follows all possibilities at once, character by character. The work for a text is
at most its length times the size of the pattern, whatever the pattern looks like. `glob` does the same for file names.

Both report their work to `spend`, so the budget of the command line (honeysys.System) ends a search as well.
"""
from __future__ import annotations

from typing import Any, Callable

MAX_PATTERN, MAX_SIZE, MAX_DEPTH, MAX_REPEAT = 500, 2000, 40, 1000
CHAR, SET, ANY, SPLIT, JUMP, SAVE, LOOK, DONE = range(8)
KEEP, END = 20, 21  # slots: where the shown match starts (\K) and ends ((?=...)); 0..19 are the groups 0-9
CLASSES: dict[str, Callable[[str], bool]] = {
    "digit": str.isdecimal, "alpha": str.isalpha, "alnum": str.isalnum, "upper": str.isupper, "lower": str.islower, "space": str.isspace,
    "blank": lambda c: c in " \t", "punct": lambda c: c.isascii() and c.isprintable() and not c.isalnum() and c != " ",
    "xdigit": lambda c: c in "0123456789abcdefABCDEF", "word": lambda c: c.isalnum() or c == "_", "cntrl": lambda c: ord(c) < 32,
    "print": str.isprintable, "graph": lambda c: c.isprintable() and c != " "}
ESCAPES = {"d": "digit", "w": "word", "s": "space"}


class BadPattern(ValueError):
    """Not a pattern - or one with something that is not supported here (back references)."""


class Chars:
    """A set of characters: single ones, ranges and classes, possibly negated. Remembers what it was asked."""

    def __init__(self, single: str = "", ranges: tuple = (), classes: tuple = (), negate: bool = False, fold: bool = False) -> None:
        self.single, self.ranges, self.classes, self.negate, self.fold = single, ranges, classes, negate, fold
        self.known: dict[str, bool] = {}

    def _one(self, c: str) -> bool:
        return c in self.single or any(lo <= c <= hi for lo, hi in self.ranges) or any(f(c) for f in self.classes)

    def __contains__(self, c: str) -> bool:
        hit = self.known.get(c)
        if hit is None:
            hit = self._one(c) or (self.fold and (self._one(c.lower()) or self._one(c.upper())))
            hit = self.known[c] = hit != self.negate
        return hit


def bracket(p: str, i: int, fold: bool = False, escapes: bool = False, negate: str = "^") -> tuple[Chars, int] | None:
    """The [...] that starts at p[i]: (characters, index after it), None if it is not closed."""
    j, n = i + 1, len(p)
    neg = j < n and p[j] in negate
    j += neg
    single, ranges, classes, first = [], [], [], True
    while j < n and (p[j] != "]" or first):
        first = False
        if p.startswith("[:", j):
            k = p.find(":]", j + 2)
            if k < 0 or p[j + 2:k] not in CLASSES:
                return None
            classes.append(CLASSES[p[j + 2:k]])
            j = k + 2
            continue
        c = p[j]
        if c == "\\" and escapes and j + 1 < n:
            j += 1
            c = p[j]
            if c.lower() in ESCAPES:
                f = CLASSES[ESCAPES[c.lower()]]
                classes.append(f if c.islower() else lambda x, f=f: not f(x))
                j += 1
                continue
            c = {"n": "\n", "t": "\t"}.get(c, c)
        j += 1
        if j + 1 < n and p[j] == "-" and p[j + 1] != "]":
            ranges.append((c, p[j + 1]))
            j += 2
        else:
            single.append(c)
    if j >= n:
        return None
    return Chars("".join(single), tuple(ranges), tuple(classes), bool(neg), fold), j + 1


class Pattern:
    """`search(text, start)` gives the first match as [start, end, start of group 1, end of group 1, ...] or None."""

    def __init__(self, text: str, extended: bool = True, fold: bool = False, spend: Callable[[int], Any] = lambda n: None) -> None:
        if len(text) > MAX_PATTERN:
            raise BadPattern("too long")
        self.p, self.i, self.ext, self.fold, self.spend, self.groups = text, 0, extended, fold, spend, 0
        tree = self._alt(0)
        if self.i < len(text):
            raise BadPattern("Unmatched ) or \\)")
        self.prog: list[tuple] = []
        self.keeps, self.parts = False, 0
        self._emit(tree)
        self.prog.append((DONE,))
        flat = tree[1] if tree[0] == "cat" else [tree]
        self.literal = "".join(x[1] for x in flat) if not fold and flat and all(x[0] == "chr" for x in flat) else None
        self.must = ""  # a text every match contains: rows without it need no closer look
        self.folded = Pattern(text.lower(), extended).literal if fold and text.isascii() else None  # the same as a plain text in lower case
        if not fold:
            run = ""
            for x in [*flat, ("", "")]:
                run = run + x[1] if x[0] == "chr" else ""
                self.must = max(self.must, run, key=len)

    # ------------------------------------------------------------- reading the pattern

    def _op(self) -> str:
        """The operator at the current position ("" for an ordinary character) - \\( and ( swap roles in basic patterns."""
        c = self.p[self.i:self.i + 1]
        if c == "\\" and not self.ext and self.p[self.i + 1:self.i + 2] in ("(", ")", "|", "{", "+", "?"):
            return self.p[self.i:self.i + 2]
        return c if c == "*" or (c in ("(", ")", "|", "{", "+", "?") and self.ext) else ""

    def _alt(self, depth: int) -> tuple:
        if depth > MAX_DEPTH:
            raise BadPattern("too many parentheses")
        branches = [self._cat(depth)]
        while self._op()[-1:] == "|":
            self.i += len(self._op())
            branches.append(self._cat(depth))
        return branches[0] if len(branches) == 1 else ("alt", branches)

    def _cat(self, depth: int) -> tuple:
        out: list[tuple] = []
        p, start = self.p, self.i
        while self.i < len(p):
            op = self._op()
            if op[-1:] in ("|", ")") and op:
                break
            c = p[self.i]
            if op[-1:] == "(":
                node = self._group(depth, len(op), not out and start == 0)
            elif c == "[":
                got = bracket(p, self.i, self.fold, self.ext)
                if got is None:
                    raise BadPattern("Unmatched [, [^, [:, [., or [=")
                node, self.i = ("set", got[0]), got[1]
            elif c == "." or (c == "^" and (self.ext or self.i == start)) or (c == "$" and (self.ext or self._at_end())):
                node = ("any",) if c == "." else ("look", c)
                self.i += 1
            elif c == "\\" and not op:
                node = self._escape()
            else:  # an operator without anything before it stands for itself
                node = self._char(op[-1:] or c)
                self.i += len(op) or 1
                if op:
                    out.append(node)
                    continue
            out.append(self._repeat(node))
        return out[0] if len(out) == 1 else ("cat", out)

    def _at_end(self) -> bool:
        rest = self.p[self.i + 1:self.i + 3]
        return rest in ("", "\\)", "\\|")

    def _char(self, c: str) -> tuple:
        return ("set", Chars(c, fold=True)) if self.fold and c.lower() != c.upper() else ("chr", c)

    def _escape(self) -> tuple:
        c = self.p[self.i + 1:self.i + 2]
        self.i += 2
        if not c:
            raise BadPattern("Trailing backslash")
        if c.lower() in ESCAPES:
            return ("set", Chars(classes=(CLASSES[ESCAPES[c.lower()]],), negate=c.isupper()))
        if c in "bB<>":
            return ("look", c)
        if c == "K":
            return ("save", KEEP)
        if c.isdigit():
            raise BadPattern("back reference")
        return self._char({"n": "\n", "t": "\t"}.get(c, c))

    def _group(self, depth: int, width: int, first: bool) -> tuple:
        p = self.p
        self.i += width
        kind = next((k for k in ("(?:", "(?<=", "(?=") if self.ext and p.startswith(k, self.i - width)), "")
        if not kind and self.ext and p.startswith("?", self.i):
            raise BadPattern("not supported")
        self.i += len(kind) - 1 if kind else 0
        number = 0
        if not kind:
            self.groups += 1
            number = self.groups
        node = self._alt(depth + 1)
        if self._op()[-1:] != ")":
            raise BadPattern("Unmatched ( or \\(")
        self.i += width
        if kind == "(?:":
            return node
        if kind == "(?<=":  # at the start of a pattern: the same as \K after it
            if not first:
                raise BadPattern("not supported")
            return ("cat", [node, ("save", KEEP)])
        if kind == "(?=":  # at its end: the match is shown up to here
            if self.i < len(p) or depth:
                raise BadPattern("not supported")
            return ("cat", [("save", END), node])
        return ("cat", [("save", 2 * number), node, ("save", 2 * number + 1)]) if number < 10 else node

    def _repeat(self, node: tuple) -> tuple:
        p = self.p
        for _ in range(MAX_DEPTH):
            op = self._op()
            if op[-1:] not in ("*", "+", "?", "{") or not op:
                return node
            lo, hi = {"*": (0, None), "+": (1, None), "?": (0, 1)}.get(op[-1], (0, 0))
            end = self.i + len(op)
            if op[-1] == "{":
                close = p.find("}" if self.ext else "\\}", end)
                a, comma, b = p[end:close].partition(",") if close >= 0 else ("", "", "")
                if not all(x.isascii() and x.isdigit() and len(x) < 6 or not x for x in (a, b)) or not (a or b):
                    if self.ext:  # like GNU grep: { stands for itself
                        self.i += 1
                        return ("cat", [node, ("chr", "{")])
                    raise BadPattern("Invalid content of \\{\\}")
                lo, hi = int(a or 0), (int(b) if b else None if comma else int(a or 0))
                end = close + (1 if self.ext else 2)
                if hi is not None and (hi < lo or hi > MAX_REPEAT) or lo > MAX_REPEAT:
                    raise BadPattern("Regular expression too big")
            self.i = end
            lazy = self.ext and p.startswith("?", self.i)
            self.i += lazy
            node = ("rep", node, lo, hi, lazy)
        raise BadPattern("Regular expression too big")

    # ------------------------------------------------------------- the program

    def _emit(self, node: tuple) -> None:
        out, kind = self.prog, node[0]
        self.parts += 1  # a repeated empty group adds work, but nothing to the program
        if max(self.parts, len(out)) > MAX_SIZE:
            raise BadPattern("Regular expression too big")
        if kind == "cat":
            for x in node[1]:
                self._emit(x)
        elif kind == "alt":
            ends = []
            for x in node[1][:-1]:
                at = len(out)
                out.append(())
                self._emit(x)
                ends.append(len(out))
                out.append(())
                out[at] = (SPLIT, at + 1, len(out))
            self._emit(node[1][-1])
            for e in ends:
                out[e] = (JUMP, len(out))
        elif kind == "rep":
            _, inner, lo, hi, lazy = node
            for _ in range(lo):
                self._emit(inner)
            if hi is None:
                at = len(out)
                out.append(())
                self._emit(inner)
                out.append((JUMP, at))
                out[at] = (SPLIT, len(out), at + 1) if lazy else (SPLIT, at + 1, len(out))
            else:
                skips = []
                for _ in range(hi - lo):
                    skips.append(len(out))
                    out.append(())
                    self._emit(inner)
                for s in skips:
                    out[s] = (SPLIT, len(out), s + 1) if lazy else (SPLIT, s + 1, len(out))
        elif kind == "save":
            self.keeps |= node[1] >= KEEP
            out.append((SAVE, node[1]))
        else:
            out.append({"chr": (CHAR, node[-1]), "set": (SET, node[-1]), "any": (ANY,), "look": (LOOK, node[-1])}[kind])

    @staticmethod
    def _holds(what: str, s: str, i: int) -> bool:
        if what == "^":
            return i == 0
        if what == "$":
            return i == len(s)
        word = CLASSES["word"]
        a, b = i > 0 and word(s[i - 1]), i < len(s) and word(s[i])
        return {"b": a != b, "B": a == b, "<": b and not a, ">": a and not b}[what]

    def _follow(self, todo: list, seen: set, out: list, s: str, i: int) -> None:
        """Everything that can be reached from the given places without reading a character, best first."""
        prog = self.prog
        while todo:
            pc, slots = todo.pop()
            if pc in seen:
                continue
            seen.add(pc)
            op = prog[pc]
            k = op[0]
            if k == SPLIT:
                todo.append((op[2], slots))
                todo.append((op[1], slots))
            elif k == JUMP:
                todo.append((op[1], slots))
            elif k == SAVE:
                todo.append((pc + 1, {**slots, op[1]: i}))
            elif k == LOOK:
                if self._holds(op[1], s, i):
                    todo.append((pc + 1, slots))
            else:
                out.append((pc, slots))

    def search(self, s: str, start: int = 0) -> list[int] | None:
        plain = self.literal if not self.fold else self.folded if s.isascii() else None
        if plain is not None:
            self.spend(1)
            i = (s.lower() if self.fold else s).find(plain, start)
            return [i, i + len(plain)] if i >= 0 else None
        if self.must and s.find(self.must, start) < 0:
            self.spend(1)
            return None
        prog, n, best, now, work = self.prog, len(s), None, [], 0
        anchored = prog[0] == (LOOK, "^")
        for i in range(start, n + 1):
            seen: set[int] = set()
            here: list = []
            for pc, slots in now:  # the threads that read the character before, in their order
                self._follow([(pc, slots)], seen, here, s, i)
            if best is None and (i == 0 or not anchored):
                self._follow([(0, {0: i})], seen, here, s, i)
            work += len(seen) + 1
            if work > 256:
                self.spend(work)
                work = 0
            c, now = s[i] if i < n else "", []
            for pc, slots in here:
                op = prog[pc]
                k = op[0]
                if k == DONE:
                    best = {**slots, 1: i}
                    break  # everything after it is less good
                if c and (k == ANY or (k == CHAR and op[1] == c) or (k == SET and c in op[1])):
                    now.append((pc + 1, slots))
            if not now and (best is not None or anchored):
                break
        self.spend(work)
        if best is None:
            return None
        out = [-1] * (2 * min(self.groups, 9) + 2)
        for k, v in best.items():
            if k < len(out):
                out[k] = v
        if self.keeps:
            out[0] = max(out[0], best.get(KEEP, -1))
            out[1] = max(out[0], min(out[1], best.get(END, out[1])))
        return out


def quote(text: str) -> str:
    """An extended pattern for exactly this text."""
    return "".join("\\" + c if c in "\\^$.[]|()*+?{}" else c for c in text)


def reader(text: str, extended: bool = True, fold: bool = False, spend: Callable[[int], Any] = lambda n: None) -> Pattern:
    """The pattern - or, if it needs something that is missing here, one for its own text. A mistake raises BadPattern with grep's words."""
    try:
        return Pattern(text, extended, fold, spend)
    except BadPattern as exc:
        if str(exc)[:1].isupper():
            raise
        return Pattern(quote(text[:MAX_PATTERN // 2]), True, fold, spend)


def glob(pattern: str, name: str, fold: bool = False, spend: Callable[[int], Any] = lambda n: None) -> bool:
    """Does a file name match * ? [...]? After a mismatch only the last * takes one more character."""
    pattern, name = pattern[:1000], name[:4096]
    parts: list[Any] = []  # None: *, "": ?, a character or Chars
    i = 0
    while i < len(pattern):
        c = pattern[i]
        got = bracket(pattern, i, fold, negate="!^") if c == "[" else None
        if got is not None:
            parts.append(got[0])
            i = got[1]
            continue
        if c == "\\" and i + 1 < len(pattern):
            i += 1
            parts.append(pattern[i])
        elif c == "*":
            if not parts or parts[-1] is not None:
                parts.append(None)
        else:
            parts.append("" if c == "?" else c)
        i += 1
    if fold:
        parts, name = [x.lower() if isinstance(x, str) else x for x in parts], name.lower()
    spend(len(pattern))
    p = k = 0
    star, mark = -1, 0
    while k < len(name):
        x = parts[p] if p < len(parts) else False
        if x is None:
            star, mark = p, k
            p += 1
        elif x is not False and (x == "" or x == name[k] or (isinstance(x, Chars) and name[k] in x)):
            p, k = p + 1, k + 1
        elif star >= 0:
            p, mark = star + 1, mark + 1
            spend(k - mark + 2)
            k = mark
        else:
            return False
    return all(x is None for x in parts[p:])
