# -*- coding: utf-8 -*-
"""Display folding of Apple ABI boilerplate: blocks, `__block`, os_log, bridging, constant strings.

Written from the public ABI descriptions (clang "Block Implementation Specification",
os_log buffer layout, Swift String layout). Every pass folds only a completely
understood pattern and leaves the text untouched otherwise.
"""
from __future__ import annotations

import re
import struct
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from swiftlens_support.core import (
    _blank_literals,
    _escape_swift_string,
    _find_matching_paren,
    _paren_balance,
    _split_code_and_comment,
    _split_top_level_args,
    decode_swift_string_words,
    parse_pseudocode_uint64,
)

Items = List[Tuple[str, int]]
ReadMemory = Optional[Callable[[int, int], Optional[bytes]]]

_ASSIGN_RE = re.compile(
    r"^(\s*)((\*\(_[A-Z]+ \*\)&?)?([A-Za-z_]\w*)(?:\[(\d+)\]|\.(_countAndFlagsBits|_object))?) = (.*);$"
)
_DECL_RE = re.compile(r"\b([A-Za-z_]\w*)\)?(?:\[\d+\])?(?:\([^;]*\))?; // \[(?:xsp|rsp|esp|sp)\+([0-9A-F]+)h\]")
_CAST_RE = re.compile(r"^\((?:[A-Za-z_][\w:]* ?\**)\)")
_FUNC_RE = re.compile(r"^&?(?:[A-Za-z_][\w$.]*|`[^`]+`)$")


class _Frame:
    """Stack slots of the function: name -> offset, and which names are arrays."""

    def __init__(self, items: Items, body: int):
        self.offsets: Dict[str, int] = {}
        self.arrays = set()
        for t, _ in items[:body]:
            m = _DECL_RE.search(t)
            if m:
                self.offsets[m.group(1)] = int(m.group(2), 16)
                if re.search(r"\b%s\[\d+\];" % re.escape(m.group(1)), t):
                    self.arrays.add(m.group(1))

    def writes_slot(self, m: re.Match) -> bool:
        """False if the target goes through the value of the variable, as in `*(_QWORD *)p = 1`."""
        _, _, cast, name, index, _, _ = m.groups()
        through_pointer = index is not None or (cast is not None and not cast.endswith("&"))
        return name in self.arrays or not through_pointer


class _Store:
    """One `lvalue = rhs;` statement whose target is a known stack slot."""

    def __init__(self, text: str, frame: _Frame):
        self.ok = False
        code, comment = _split_code_and_comment(text)
        m = None if comment else _ASSIGN_RE.match(code)
        if not m or not frame.writes_slot(m):
            return
        self.indent, self.lvalue, _, self.name, index, field, self.value = m.groups()
        self.rhs = _CAST_RE.sub("", self.value)
        if self.name not in frame.offsets:
            return
        self.offset = frame.offsets[self.name] + 8 * int(index or 0) + (8 if field == "_object" else 0)
        self.ok = True


def _stores(items: Items, i: int, count: int, frame: _Frame) -> Optional[List[_Store]]:
    """`count` consecutive stores that always run together."""
    out = [_Store(t, frame) for t, _ in items[i : i + count]]
    # A different indentation means that a brace-less `if` or `else` controls one of them.
    if len(out) < count or not all(s.ok and s.indent == out[0].indent for s in out):
        return None
    return out


def _body_start(items: Items) -> int:
    for i, (t, _) in enumerate(items):
        if t.strip() == "{":
            for j in range(i + 1, len(items)):
                if not items[j][0].strip():
                    return j + 1
            return i + 1
    return 0


def _is_only_written(items: Items, body: int, frame: _Frame, lvalue: str, name: str, whole: bool) -> bool:
    """True if the slot is never read by name, so hiding its store hides no definition."""
    lvalue_re = re.compile(re.escape(lvalue) + r"(?![\w\[])")
    name_re = re.compile(r"(?<![\w.>])" + re.escape(name) + r"\b(?!:(?!:))")
    for t, _ in items[body:]:
        if name not in t:
            continue
        code = _blank_literals(_split_code_and_comment(t)[0])
        m = _ASSIGN_RE.match(code)
        if m and m.group(4) == name and frame.writes_slot(m):
            code = m.group(7)
        if (name_re if whole else lvalue_re).search(code):
            return False
    return True


def _is_read_by_value(items: Items, body: int, frame: _Frame, name: str) -> bool:
    """True if a scalar is used other than by assigning to it or taking its address."""
    read_re = re.compile(r"(?<![\w.>&])%s\b(?!:(?!:))" % re.escape(name))
    for t, _ in items[body:]:
        code = _blank_literals(_split_code_and_comment(t)[0])
        m = _ASSIGN_RE.match(code)
        if m and m.group(4) == name and frame.writes_slot(m):
            code = m.group(7)
        if read_re.search(code):
            return True
    return False


def _hideable(items: Items, body: int, frame: _Frame, stores: Sequence[_Store], base: str) -> bool:
    return all(_is_only_written(items, body, frame, s.lvalue, s.name, s.name != base) for s in stores)


def _drop_dead_decls(items: Items, body: int, names: set) -> Items:
    text = "\n".join(_blank_literals(t) for t, _ in items[body:])
    dead = {n for n in names if not re.search(r"\b%s\b" % re.escape(n), text)}

    def _is_dead(t: str) -> bool:
        m = _DECL_RE.search(t)
        return bool(m and m.group(1) in dead)

    return [it for i, it in enumerate(items) if i >= body or not _is_dead(it[0])]


def _number(text: str) -> Optional[int]:
    return parse_pseudocode_uint64(text.strip())


def _fold_block_literal(items: Items, i: int, body: int, frame: _Frame):
    """`{isa, flags, invoke, descriptor}` header of a stack block."""
    if "_NSConcreteStackBlock" not in items[i][0]:
        return None
    s = _stores(items, i, 4, frame)
    if s is None or s[0].rhs.lstrip("&") != "_NSConcreteStackBlock":
        return None
    if [x.offset - s[0].offset for x in s] != [0, 8, 16, 24]:
        return None
    flags = _number(s[1].rhs)
    if flags is None or flags >> 32 or not _FUNC_RE.match(s[2].rhs) or not _FUNC_RE.match(s[3].rhs):
        return None
    if not _hideable(items, body, frame, s[1:], s[0].name):
        return None
    name = s[0].name if s[0].lvalue.endswith("[0]") else s[0].lvalue
    text = "%s%s = ^%s;  // block: flags 0x%X, descriptor %s" % (
        s[0].indent, name, s[2].rhs.lstrip("&"), flags, s[3].rhs)
    return [(text, items[i][1])], 4, {x.name for x in s}


def _fold_byref(items: Items, i: int, body: int, frame: _Frame):
    """`{isa = 0, forwarding = &self, flags | size << 32, [copy, dispose]}` of a `__block` variable."""
    s = _stores(items, i, 3, frame)
    if s is None or s[0].rhs not in ("0", "nil"):
        return None
    base = s[0].name
    if s[1].rhs.lstrip("&") != base or [x.offset - s[0].offset for x in s[:3]] != [0, 8, 16]:
        return None
    word = _number(s[2].rhs)
    if word is None:
        return None
    flags, size = word & 0xFFFFFFFF, word >> 32
    has_helpers = bool(flags & (1 << 25))
    # The high nibble is the layout kind; a `__block` variable always records one.
    if not flags >> 28 or flags & 0x0DFFFFFF or not (0x30 if has_helpers else 0x20) - 7 <= size <= 0x10000:
        return None
    count, note = 3, ""
    if has_helpers:
        s = _stores(items, i, 5, frame)
        if s is None or [x.offset - s[0].offset for x in s[3:]] != [24, 32]:
            return None
        if not all(_FUNC_RE.match(x.rhs) for x in s[3:]):
            return None
        count, note = 5, ", copy %s, dispose %s" % (s[3].rhs, s[4].rhs)
    is_array = base in frame.arrays
    if not _hideable(items, body, frame, (s[:1] if is_array else []) + s[2:count], base):
        return None
    if not is_array and _is_read_by_value(items, body, frame, base):
        return None
    text = "%s%s = %s;  // __block variable: size 0x%X, flags 0x%X%s" % (
        s[1].indent, s[1].lvalue, s[1].value, size, flags, note)
    return [(text, items[i + 1][1])], count, {x.name for x in s[2:count]}


_LOG_CALL_RE = re.compile(r"^(\s*)_?(_os_log(?:_error|_debug|_fault)?_impl)\(")


_FORMAT_SPEC_RE = re.compile(r"%(?!%)(?:\{[^}]*\})?[-+ #0]*(\*|\d+)?(?:\.(\*|\d+)?)?")


def _format_matches_items(fmt: str, kinds: Sequence[int]) -> bool:
    """True if every buffer item is one argument of the format string, in order.

    Item kinds: 0 scalar, 1 count, 2 string pointer, 3 data pointer, 4 object. A count is
    an argument only for `*`; a constant precision and privacy masks add items of their own.
    """
    expected = []
    for m in _FORMAT_SPEC_RE.finditer(fmt.replace("%%", "")):
        expected += [1] * m.groups().count("*") + [0]
    return len(expected) == len(kinds) and all(
        kind == 1 if want else kind in (0, 2, 3, 4) for want, kind in zip(expected, kinds))


def _fold_os_log(items: Items, i: int, body: int, frame: _Frame):
    """Return `(new items, first index, one past last index, names)` for a decoded os_log call."""
    m = _LOG_CALL_RE.match(items[i][0])
    if not m:
        return None
    end, text = i + 1, items[i][0].strip()
    while _paren_balance(text) > 0 and end < len(items) and end < i + 12:
        text += " " + items[end][0].strip()
        end += 1
    if any(_split_code_and_comment(t)[1] for t, _ in items[i:end]):
        return None
    if not text.endswith(");") or _paren_balance(text) != 0:
        return None
    args = [re.sub(r"^\w+: ", "", a.strip()) for a in _split_top_level_args(text[text.index("(") + 1 : -2])]
    if len(args) != 6:
        return None
    m_buf = re.match(r"^(?:\(uint8_t \*\))?&?([A-Za-z_]\w*)$", args[4])
    size = _number(args[5].rstrip("u"))
    if not m_buf or m_buf.group(1) not in frame.offsets or size is None or not args[3].startswith('"'):
        return None
    buffer = m_buf.group(1)
    base = frame.offsets[buffer]
    stores: Dict[int, _Store] = {}
    first = i
    while first > body:
        s = _Store(items[first - 1][0], frame)
        if not s.ok or s.indent != m.group(1) or not base <= s.offset < base + size or s.offset in stores:
            break
        stores[s.offset] = s
        first -= 1
    head = stores.get(base)
    word = _number(head.rhs) if head else None
    if word is None or word >> 32:
        return None
    count, desc, pos, values, kinds = (word >> 8) & 0xFF, word >> 16, base + 4, [], []
    used = {base}
    for k in range(count):
        if k:
            s = stores.get(pos)
            desc = _number(s.rhs) if s else None
            if desc is None or desc >> 16:
                return None
            used.add(pos)
            pos += 2
        s = stores.get(pos)
        if s is None:
            return None
        used.add(pos)
        values.append(s.value)
        kinds.append((desc >> 4) & 0xF)
        pos += desc >> 8
    if pos != base + size or used != set(stores) or not _format_matches_items(args[3], kinds):
        return None
    names = {s.name for s in stores.values()}
    if any(re.search(r"\b%s\b" % re.escape(n), v) for n in names for v in values):
        return None
    others = items[:first] + items[end:]
    if not all(_is_only_written(others, body, frame, s.lvalue, s.name, True) for s in stores.values()
               if s.name != buffer):
        return None
    if buffer not in frame.arrays and _is_read_by_value(others, body, frame, buffer):
        return None
    level = "" if m.group(2) == "_os_log_impl" else m.group(2)[len("_os_log"):-len("_impl")]
    call = "%sos_log%s(%s);" % (
        m.group(1), level, ", ".join([args[1], "type: " + args[2], args[3]] + values))
    return [(call, items[i][1])], first, end, names


_EMPTY_WORD1 = ("isImmortal|isASCII|isSmall", "0xE000000000000000LL", "0xE000000000000000")
_BRIDGE_RE = re.compile(r"\b(String|Array|Dictionary)\._bridgeToObjectiveC\(\)\(")
_WITNESS_RE = re.compile(r"^&`protocol witness table for [^`]+`$")
_TYPE_ARG_RE = re.compile(r"^(?:\(char \*\))?&`type metadata for ([\w.]+)`(?: \+ 8)?$|^([A-Za-z_][\w.]*)\.self$")


def _bridge_expr(kind: str, args: Sequence[str]) -> Optional[str]:
    if kind == "String" and len(args) == 2:
        a, b = args
        if a.endswith("._countAndFlagsBits") and b == a[: -len("_countAndFlagsBits")] + "_object":
            return a[: -len("._countAndFlagsBits")] + " as NSString"
        if "." in a and b == a + "_hi" and re.match(r"^[\w.]+$", a):
            return a + " as NSString"
        if a in ("0", "0LL") and b in _EMPTY_WORD1:
            return '"" as NSString'
        return "String(%s, %s) as NSString" % (a, b)
    types = [next(filter(None, m.groups())) if m else None for m in map(_TYPE_ARG_RE.match, args[1:3])]
    if not args or not re.match(r"^[\w.]+$", args[0]):
        return None
    if kind == "Array" and len(args) == 2 and types[0]:
        return "%s as [%s] as NSArray" % (args[0], types[0])
    if kind == "Dictionary" and len(args) == 4 and all(types) and _WITNESS_RE.match(args[3]):
        return "%s as [%s: %s] as NSDictionary" % (args[0], types[0], types[1])
    return None


def _rewrite_bridges(line: str) -> str:
    pos = 0
    while "_bridgeToObjectiveC()(" in line:
        m = _BRIDGE_RE.search(line, pos)
        if not m:
            break
        close = _find_matching_paren(line, m.end() - 1)
        in_literal = _blank_literals(line)[m.start() : m.end()] != m.group(0)
        expr = None
        if close > 0 and not in_literal:
            expr = _bridge_expr(m.group(1), [a.strip() for a in _split_top_level_args(line[m.end() : close])])
        if expr is None:
            pos = m.end()
            continue
        before, after = line[: m.start()], line[close + 1 :]
        if not (before.endswith((" = ", "(", ", ", ": ", "return ")) and after[:1] in (";", ",", ")")):
            expr = "(%s)" % expr
        line = before + expr + after
        pos = len(before)
    return line


_SLOW_COMPARE_RE = re.compile(r"^\(`_stringCompareWithSmolCheck\(_:_:expecting:\)`\((.*)\) & 1\) ([!=]=) 0$")
_DECODED_COMPARE_RE = re.compile(r'^\(([\w.]+), ([\w.]+)\) ([!=]=) ("(?:\\.|[^"\\])*")$')
_WORD_RE = re.compile(r"^[A-Za-z_][\w.]*$")


def _split_top_level(text: str, separator: str) -> List[str]:
    """Split outside parentheses, literals and backticked names."""
    masked = re.sub(r"`[^`]*`|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'", lambda m: "_" * len(m.group(0)), text)
    parts, depth, start, i = [], 0, 0, 0
    while i < len(text):
        if masked[i] in "([{":
            depth += 1
        elif masked[i] in ")]}":
            depth -= 1
        elif depth == 0 and masked.startswith(separator, i):
            parts.append(text[start:i].strip())
            i += len(separator)
            start = i
            continue
        i += 1
    return parts + [text[start:].strip()]


def _strip_parens(text: str) -> str:
    while text.startswith("(") and _find_matching_paren(text, 0) == len(text) - 1:
        text = text[1:-1].strip()
    return text


def _word(text: str):
    """A String word as an int or a variable name; None for anything that could have an effect."""
    text = _CAST_RE.sub("", _strip_parens(text.strip()))
    value = _number(text)
    return value if value is not None else text if _WORD_RE.match(text) else None


def _fold_string_comparison(items: Items, i: int, read: ReadMemory):
    """`a0 == b0 && a1 == b1 || slowCompare(a0, a1, b0, b1)` -> `(a0, a1) == "text"`."""
    m = re.match(r"^(\s*)((?:else )?if) \( ", items[i][0])
    if not m:
        return None
    end, text = i + 1, items[i][0].strip()
    while _paren_balance(text) > 0 and end < len(items) and end < i + 24:
        text += " " + items[end][0].strip()
        end += 1
    if "_stringCompareWithSmolCheck" not in text or _paren_balance(text) != 0:
        return None
    if not text.endswith(" )") or any(_split_code_and_comment(t)[1] or "/*" in t for t, _ in items[i:end]):
        return None
    condition = text[len(m.group(2)) + 3 : -2]
    # `!(a == b)` arrives with every operator inverted.
    negated = len(_split_top_level(condition, "||")) == 1
    outer, inner, op, failed = ("&&", "||", "!=", "==") if negated else ("||", "&&", "==", "!=")
    alternatives = _split_top_level(condition, outer)
    slow = _SLOW_COMPARE_RE.match(alternatives[-1])
    if len(alternatives) != 2 or not slow or slow.group(2) != failed:
        return None
    fast_path = _strip_parens(alternatives[0]) if negated else alternatives[0]
    args = [_word(re.sub(r"^\w+: ", "", a)) for a in _split_top_level_args(slow.group(1).strip())]
    if len(args) != 5 or args[4] != 0 or None in args:
        return None

    head = "%s%s ( " % (m.group(1), m.group(2))
    decoded = _DECODED_COMPARE_RE.match(fast_path)
    if decoded:
        words = args[2:4] if decoded.groups()[:2] == tuple(args[:2]) else args[:2]
        if set(map(str, args[:4])) != set(map(str, words)) | set(decoded.groups()[:2]) or decoded.group(3) != op:
            return None
        found = decode_swift_string_words(*words, read) if all(isinstance(w, int) for w in words) else None
        if not found or _escape_swift_string(found[1]) != decoded.group(4):
            return None
        return [(head + fast_path + " )", items[i][1])], end - i
    fast = _split_top_level(fast_path, inner)
    if len(fast) != 2:
        return None

    # Only the first operand always runs, so only there may assignments and calls appear.
    *before, first = _split_top_level(_strip_parens(fast[0]), ",")
    sides = _split_top_level(first, op)
    if len(sides) != 2:
        return None
    assigned = re.match(r"^([A-Za-z_]\w*) = (?!=)", _strip_parens(sides[0]))
    if assigned:
        before.append(_strip_parens(sides[0]))
        sides[0] = assigned.group(1)
    pairs = [{_word(x) for x in sides}, {_word(x) for x in _split_top_level(_strip_parens(fast[1]), op)}]
    a0, a1, b0, b1 = args[:4]
    if pairs not in ([{a0, b0}, {a1, b1}], [{a1, b1}, {a0, b0}]):
        return None

    if isinstance(a0, int) and isinstance(a1, int):
        a0, a1, b0, b1 = b0, b1, a0, a1
    if any(isinstance(x, int) for x in (a0, a1)) or isinstance(b0, int) != isinstance(b1, int):
        return None
    if isinstance(b0, int):
        found = decode_swift_string_words(b0, b1, read) if read else None
        if not found:
            return None
        other = _escape_swift_string(found[1])
    else:
        other = "(%s, %s)" % (b0, b1)
    test = "(%s, %s) %s %s" % (a0, a1, op, other)
    if not before:
        return [(head + test + " )", items[i][1])], end - i
    lines = [x + "," for x in before] + [test + ") )"]
    new = [(head + "(" + lines[0], items[i][1])]
    new += [(" " * (len(head) + 1) + x, items[min(i + k, end - 1)][1]) for k, x in enumerate(lines[1:], 1)]
    return new, end - i


_CONST_STORE_RE = re.compile(r"^(\s*)(\S.*?) = (?:stru|xmmword|unk)_([0-9A-F]+);$")
_QWORD_CONST_RE = re.compile(r"^\s*(\S.*?) = ((?:0x[0-9A-F]+|\d+|is[A-Z]\w*)(?:[|\w]*));$")
_TARGET_RES = (
    (re.compile(r"^\*\(_[A-Z]+ \*\)\(([A-Za-z_]\w*) \+ (\d+|0x[0-9A-F]+)\)$"), None),
    (re.compile(r"^\*\(\(_QWORD \*\)([A-Za-z_]\w*) \+ (\d+|0x[0-9A-F]+)\)$"), 8),
    (re.compile(r"^([A-Za-z_]\w*)\[(\d+)\]$"), None),
)


_CALL_WORD_RE = re.compile(r"^\s*a(\d): ([^,\s]+),$")


def _annotate_compared_constants(items: Items, read: ReadMemory) -> Items:
    """Name the constant operand of a comparison that has to stay as it is."""
    out = list(items)
    for i in range(len(items) - 1):
        if not items[i][0].rstrip().endswith("_stringCompareWithSmolCheck(_:_:expecting:)`("):
            continue
        for j in (i + 1, i + 3):
            words = [_CALL_WORD_RE.match(t) for t, _ in items[j : j + 2]]
            if len(words) != 2 or not all(words):
                continue
            lo, hi = (_number(w.group(2)) for w in words)
            found = decode_swift_string_words(lo, hi, read) if None not in (lo, hi) else None
            if found:
                out[j] = ("%s  // %s" % (items[j][0], _escape_swift_string(found[1])), items[j][1])
    return out


def _annotate_selected_strings(items: Items, body: int, read: ReadMemory) -> Items:
    """Name the strings of `c ? "a" : "b"`, which is compiled to one if/else per String word."""
    out = list(items)
    for i in range(body, len(items) - 7):
        lines = [t for t, _ in items[i : i + 8]]
        condition = re.match(r"^\s*if \( .* \)$", lines[0])
        if not condition or lines[4] != lines[0] or not lines[2].strip() == lines[6].strip() == "else":
            continue
        stores = [re.match(r"^\s*(\w+) = (.+);$", lines[k]) for k in (1, 3, 5, 7)]
        if not all(stores):
            continue
        a, b, c, d = (m.group(1) for m in stores)
        if a != b or c != d or a == c or re.search(r"\b%s\b" % a, lines[0]):
            continue  # the first store must not change the second condition
        x, y, z, w = (_number(m.group(2)) for m in stores)
        found = [
            decode_swift_string_words(lo, hi, read) if None not in (lo, hi) else None for lo, hi in ((x, z), (y, w))
        ]
        if not any(f and f[1] for f in found):
            continue
        for k, f in zip((1, 3), found):
            if f:
                out[i + k] = ("%s  // %s" % (lines[k], _escape_swift_string(f[1])), items[i + k][1])
    return out


def _heap_target(lvalue: str, scales: Dict[str, int]) -> Optional[Tuple[str, int]]:
    for rx, scale in _TARGET_RES:
        m = rx.match(lvalue)
        if m:
            scale = scale or scales.get(m.group(1))
            return (m.group(1), int(m.group(2), 0) * scale) if scale else None
    return None


def _annotate_constant_strings(items: Items, body: int, read: Callable[[int, int], Optional[bytes]]) -> Items:
    scales = {}
    for t, _ in items[:body]:
        m = re.match(r"^\s*(.+?)(\*?)([A-Za-z_]\w*);", t)
        if m:
            wide = re.match(r"(?:id|_QWORD|void \*|__int64|unsigned __int64)\s*$", m.group(1))
            scales[m.group(3)] = 8 if m.group(2) and wide else 1 if not m.group(2) or re.match(
                r"(?:void|char|_BYTE)\s*$", m.group(1)) else 0
    out = list(items)
    for i in range(body, len(items)):
        m = _CONST_STORE_RE.match(items[i][0])
        if not m:
            continue
        raw = read(int(m.group(3), 16), 16)
        if not raw or len(raw) != 16:
            continue
        lo, hi = struct.unpack("<QQ", raw)
        found = decode_swift_string_words(lo, hi, read)
        note = _escape_swift_string(found[1]) if found and found[1] else ""
        target = None if note else _heap_target(m.group(2), scales)
        if target:
            # A vectorised store often holds the first word of a String whose second word is stored nearby.
            indent = m.group(1)
            for step in (1, -1):
                for j in range(i + step, i + 5 * step, step):
                    if not body <= j < len(items):
                        break
                    text = items[j][0]
                    same_block = re.match(r"%s\S.*;(?:\s*//.*)?$" % indent, text)
                    if not same_block or re.match(r"\s*(?:%s = |return\b|goto\b|break\b)" % target[0], text):
                        break
                    mq = _QWORD_CONST_RE.match(text)
                    value = _number(mq.group(2)) if mq else None
                    if value is None or _heap_target(mq.group(1), scales) != (target[0], target[1] + 16):
                        continue
                    found = decode_swift_string_words(hi, value, read)
                    if found and found[1]:
                        note = "[+0x%X] %s" % (target[1] + 8, _escape_swift_string(found[1]))
                    break
                if note:
                    break
        if note:
            out[i] = ("%s  // %s" % (items[i][0], note), items[i][1])
    return out


def fold_apple_idioms(items: Sequence[Tuple[str, int]], read_memory: ReadMemory = None) -> Items:
    """Run all passes on `(line, origin)` pairs; the origin of a folded line is kept."""
    items = list(items)
    body = _body_start(items)
    frame = _Frame(items, body)
    hidden: set = set()
    i = body
    while i < len(items):
        line = items[i][0]
        if "_os_log" in line:
            log = _fold_os_log(items, i, body, frame)
            if log:
                new, first, end, names = log
                items[first:end] = new
                hidden |= names
                i = first + 1
                continue
        if "if ( " in line:
            comparison = _fold_string_comparison(items, i, read_memory)
            if comparison:
                new, count = comparison
                items[i : i + count] = new
                i += len(new)
                continue
        folded = None
        if " = " in line:
            folded = _fold_block_literal(items, i, body, frame) or _fold_byref(items, i, body, frame)
        if folded:
            new, count, names = folded
            items[i : i + count] = new
            hidden |= names
        elif "_bridgeToObjectiveC" in line:
            items[i] = (_rewrite_bridges(line), items[i][1])
        i += 1
    if read_memory is not None:
        items = _annotate_constant_strings(items, body, read_memory)
        items = _annotate_compared_constants(items, read_memory)
        items = _annotate_selected_strings(items, body, read_memory)
    return _drop_dead_decls(items, body, hidden) if hidden else items
