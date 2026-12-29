# -*- coding: utf-8 -*-
"""Pseudocode text transformations and Swift ABI decoding. No IDA imports are required."""
from __future__ import annotations

import re
import base64
import struct
from functools import lru_cache
from typing import Callable, Dict, FrozenSet, Iterable, List, NamedTuple, Optional, Sequence, Tuple

_U56 = (1 << 56) - 1
_IMMORTAL_STRING_BIAS = 0x20

# Swift 5 _StringObject discriminator bits (word1 high byte, bits 56..63)
_IMMORTAL_BIT = 1 << 63
_IS_SMALL_BIT = 1 << 61
_IS_FOREIGN_BIT = 1 << 60

# IDA Pro color / address tag constants (matching ida_lines)
COLOR_ON = "\x01"
COLOR_OFF = "\x02"
COLOR_ESC = "\x03"
COLOR_INV = "\x04"
COLOR_ADDR = "\x28"  # '('
COLOR_ADDR_SIZE_64 = 16

SCOLOR_STRING = "\x0a"
SCOLOR_NUMBER = "\x0c"
SCOLOR_KEYWORD = "\x20"
SCOLOR_AUTOCMT = "\x02"


def s32(value: int) -> int:
    """Interpret an unsigned 32-bit integer as signed."""
    value &= 0xFFFFFFFF
    return value - 0x100000000 if value & 0x80000000 else value


def decode_utf8(data: bytes, min_chars: int = 1) -> Optional[str]:
    """Decode a candidate UTF-8 string, rejecting binary/control-heavy data."""
    if not data:
        return None
    data = data.split(b"\x00", 1)[0]
    if not data:
        return None
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return None
    if len(text) < min_chars:
        return None
    if any(ord(ch) < 0x20 and ch not in "\t\r\n" for ch in text):
        return None
    return text


def decode_exact_utf8(data: bytes, min_chars: int = 1) -> Optional[str]:
    """Decode exact-length UTF-8 data (embedded NUL is rejected)."""
    if data is None or b"\x00" in data:
        return None
    if len(data) == 0:
        return "" if min_chars == 0 else None
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return None
    if len(text) < min_chars:
        return None
    if any(ord(ch) < 0x20 and ch not in "\t\r\n" for ch in text):
        return None
    return text


def decode_swift_small_string_words(word0: int, word1: int) -> Optional[str]:
    """Decode a Swift 5 inline small String (0..15 UTF-8 bytes, 64-bit LE).

    Identified by the Swift ABI `isSmall` discriminator bit (word1 bit 61).
    """
    if (word1 & _IS_SMALL_BIT) == 0:
        return None
    # Valid Swift small strings are always immortal (bit 63) and non-foreign (bit 60 == 0).
    if (word1 & _IMMORTAL_BIT) == 0 or (word1 & _IS_FOREIGN_BIT) != 0:
        return None
    length = (word1 >> 56) & 0x0F
    if length > 15:
        return None
    raw = struct.pack("<QQ", word0 & 0xFFFFFFFFFFFFFFFF, word1 & 0xFFFFFFFFFFFFFFFF)[:15]
    if any(raw[length:]):
        return None  # Swift zeroes unused bytes, so the two words do not belong together.
    if length == 0:
        return ""
    raw = raw[:length]
    return decode_exact_utf8(raw, min_chars=1)


def decode_swift_large_string_words(
    word0: int,
    word1: int,
    read_memory: Callable[[int, int], Optional[bytes]],
) -> Optional[Tuple[int, str]]:
    """Decode a Swift 5 immortal large String argument pair (tail-allocated or shared/unmanaged).

    In Swift 5 ABI:
      - Tail-allocated immortal strings (`word0` bit 60 `isTailAllocated` == 1, `word1` tag 0x80)
        bias the pointer by -0x20 so runtime code shares heap header offset math (+0x20).
      - Shared/unmanaged immortal strings (`word1` tag 0xC0 or 0x80 with `isTailAllocated` == 0)
        point directly to the UTF-8 buffer.
    """
    candidates = ((word0, word1), (word1, word0))
    for length_word, pointer_word in candidates:
        length_tag = (length_word >> 56) & 0xFF
        pointer_tag = (pointer_word >> 56) & 0xFF
        if (length_tag & 0x0F) != 0:
            continue
        length = length_word & _U56
        base_pointer = pointer_word & _U56
        if not (1 <= length <= 4096) or base_pointer < 0x1000:
            continue

        is_tail = (length_tag & 0x10) != 0
        if is_tail and pointer_tag == 0x80:
            ptr_candidates = (base_pointer + _IMMORTAL_STRING_BIAS, base_pointer)
        elif (not is_tail) and pointer_tag in (0xC0, 0x80) and (length_tag in (0x00, 0x40, 0x80, 0xC0)):
            ptr_candidates = (base_pointer, base_pointer + _IMMORTAL_STRING_BIAS)
        else:
            continue

        for pointer in ptr_candidates:
            try:
                raw = read_memory(pointer, int(length))
            except Exception:
                raw = None
            if raw is None or len(raw) != length:
                continue
            # Literals are NUL-terminated: anything else means the length belongs to another string.
            try:
                following = read_memory(pointer + int(length), 1)
            except Exception:
                following = None
            if following is not None and len(following) == 1 and bytes(following) != b"\0":
                continue
            decoded = decode_exact_utf8(raw, min_chars=1)
            if decoded is not None:
                return pointer, decoded
    return None


def order_swift_string_words(word_a: int, word_b: int) -> Tuple[int, int]:
    """Return the words as `(count/flags or small payload, object/discriminator)`."""

    def _fits(count: int, obj: int) -> bool:
        if decode_swift_small_string_words(count, obj) is not None:
            return True
        return (obj >> 56) & 0xFF in (0x80, 0xC0) and 1 <= (count & _U56) <= 4096 < (obj & _U56)

    return (word_b, word_a) if _fits(word_b, word_a) and not _fits(word_a, word_b) else (word_a, word_b)


def decode_swift_string_words(
    word0: int,
    word1: int,
    read_memory: Callable[[int, int], Optional[bytes]],
) -> Optional[Tuple[Optional[int], str]]:
    """Decode either a Swift large String or an inline small String pair."""
    large = decode_swift_large_string_words(word0, word1, read_memory)
    if large is not None:
        return large
    small = decode_swift_small_string_words(word0, word1)
    if small is not None:
        return None, small
    return None


def decode_relative_pointer(
    slot_ea: int,
    raw_u32: int,
    read_pointer: Callable[[int], Optional[int]],
) -> Optional[int]:
    """Decode a Swift relative pointer, including the indirectable low bit."""
    raw_u32 &= 0xFFFFFFFF
    is_indirect = bool(raw_u32 & 1)
    target = slot_ea + s32(raw_u32 & 0xFFFFFFFE)
    if not is_indirect:
        return target
    try:
        return read_pointer(target)
    except Exception:
        return None


def context_kind(flags: int) -> str:
    kind = flags & 0x1F
    return {
        0: "module",
        1: "extension",
        2: "anonymous",
        3: "protocol",
        4: "opaque",
        16: "class",
        17: "struct",
        18: "enum",
    }.get(kind, "unknown_%d" % kind)


def field_descriptor_kind(kind: int) -> str:
    return {
        0: "struct",
        1: "class",
        2: "enum",
        3: "multi-payload enum",
        4: "protocol",
        5: "class protocol",
        6: "Objective-C protocol",
        7: "Objective-C class",
    }.get(kind, "unknown_%d" % kind)


_RUNTIME_HELPERS = (
    ("swift_unknownobjectweakloadstrong", "Weak reference promoted to a strong reference"),
    ("swift_bridgeobjectrelease", "Release of a bridged Swift/Objective-C object"),
    ("swift_bridgeobjectretain", "Retain of a bridged Swift/Objective-C object"),
    ("swift_beginaccess", "Swift exclusivity access begins"),
    ("swift_endaccess", "Swift exclusivity access ends"),
    ("swift_gettypebymanglednameincontext", "Resolve Swift type metadata from a mangled name"),
    ("swift_gettypebymangledname", "Resolve Swift type metadata from a mangled name"),
    ("swift_getobjecttype", "Retrieve the dynamic Swift object type"),
    ("swift_allocobject", "Allocate a Swift heap object"),
    ("swift_deallocobject", "Deallocate a Swift heap object"),
    ("swift_task_alloc", "Allocate Swift concurrency task storage"),
    ("swift_task_dealloc", "Deallocate Swift concurrency task storage"),
    ("swift_task_switch", "Swift concurrency task executor switch"),
    ("swift_continuation_resume", "Resume a Swift concurrency continuation"),
    ("swift_retain", "Retain a Swift object"),
    ("swift_release", "Release a Swift object"),
    ("swift_once", "Swift once-only initialization"),
)


def classify_runtime_symbol(symbol: str) -> Optional[str]:
    """Return a human-readable description for known Swift runtime helpers."""
    if not symbol:
        return None
    folded = re.sub(r"[^a-z0-9_]", "", symbol.lower())
    for needle, description in _RUNTIME_HELPERS:
        if needle in folded:
            return description
    return None


def is_swift_mangled_name(name: str) -> bool:
    if not name:
        return False
    return "$s" in name or "$S" in name or name.startswith("_T0") or name.startswith("_$s")


def sanitize_identifier(text: str, max_len: int = 72) -> str:
    """Turn a demangled label into a stable conservative IDA-safe identifier."""
    text = text.strip()
    text = re.sub(r"\s*\([^)]*\)", "", text)
    text = text.split(" -> ", 1)[0]
    text = text.replace("Swift.", "")
    text = re.sub(r"[^A-Za-z0-9_]+", "_", text)
    text = re.sub(r"_+", "_", text).strip("_")
    if not text:
        text = "swift_symbol"
    if not re.match(r"[A-Za-z_]", text):
        text = "swift_" + text
    return text[:max_len]


# ---------------------------------------------------------------------------
# ARC / exclusivity noise line detector
# ---------------------------------------------------------------------------
_ARC_NOISE_RE = re.compile(
    r"^\s*(?:"
    r"_?swift_(?:retain|release|retain_n|release_n|bridgeObjectRetain|bridgeObjectRelease|"
    r"unknownObjectRetain|unknownObjectRelease|beginAccess|endAccess|"
    r"weakRetain|weakRelease|unownedRetain|unownedRelease|errorRetain|errorRelease)"
    r"|_?objc_(?:retain|release|autorelease|destroyWeak)"
    r"|__?Block_release"
    r")\s*\([^;]*\)\s*;\s*(?://.*)?$"
)


_VWT_DESTROY_RE = re.compile(
    r"^\s*(?:"
    r"\(\*\(void\s*\([^)]*\*\*\)\([^)]*Swift::Metadata\s*\*\)\)\([A-Za-z_]\w*\s*\+\s*8\)\)\([^;]+\)"
    r"|[A-Za-z_]\w*->destroy\([^;]+\)"
    r")\s*;\s*(?://.*)?$"
)


_LITERAL_RE = re.compile(r"'(?:\\.|[^'\\]){1,8}'|\"(?:\\.|[^\"\\])*\"")
# A call through a pointer or cast has no callee name directly before its arguments.
_INDIRECT_CALL_RE = re.compile(r"\)\)\s*\(|\)\w+\)\s*\(")


def _blank_literals(code: str) -> str:
    """Replace string and character literals so their contents cannot look like code."""
    return _LITERAL_RE.sub('""', code)


_CALLEE_RE = re.compile(r"(`[^`]+`|(?<![\w$.])[A-Za-z_]\w*)\(|\]\(")
_ARC_CALLEE_RE = re.compile(r"_?(?:swift|objc)_\w*(?:retain|release|Retain|Release)\w*$")


def _has_nested_call(statement: str, skip_callee: bool = True) -> bool:
    """True if the arguments of a call statement evaluate another non-ARC call.

    Pass `skip_callee=False` when `statement` is only the argument list.
    """
    code = _blank_literals(statement).strip()
    if not skip_callee and _INDIRECT_CALL_RE.search(code):
        return True
    calls = [m for m in _CALLEE_RE.finditer(code) if m.start() > 0 or not skip_callee]
    return any(m.group(1) is None or not _ARC_CALLEE_RE.match(m.group(1)) for m in calls)


def _is_pointer_call(name: str, statement: str) -> bool:
    """True for `name(...);` and `((T)name)(...);` statements."""
    cast = r"\(\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)\s*" + re.escape(name) + r"\)"
    return bool(re.match(r"^(?:" + cast + "|" + re.escape(name) + r")\s*\([^;]*\)\s*;\s*$", statement))


def _last_call_args(statement: str) -> str:
    """Text inside the final `(...)` of a call statement."""
    code = _blank_literals(statement).rstrip().rstrip(";").rstrip()
    depth = 0
    for i in range(len(code) - 1, -1, -1):
        depth += (code[i] == ")") - (code[i] == "(")
        if depth == 0:
            return code[i + 1 : -1]
    return code


def is_branch_body(plain_lines: Sequence[str], idx: int) -> bool:
    """True if statement `idx` is the brace-less body of an `if`, `else`, `for` or `while`.

    Hiding it would make the next statement look conditional.
    """
    k = idx - 1
    while k >= 0 and re.match(r"^\s*(?:LABEL_\d+:)?\s*$", _split_code_and_comment(plain_lines[k])[0]):
        k -= 1
    if k < 0:
        return False
    header = _split_code_and_comment(plain_lines[k])[0].strip()
    if header in ("else", "do"):
        return True
    if not header.endswith(")"):
        return False
    balance = _paren_balance(header)
    while balance < 0 and k > 0:
        k -= 1
        header = _split_code_and_comment(plain_lines[k])[0].strip()
        balance += _paren_balance(header)
    return bool(re.match(r"(?:else )?(?:if|for|while) \(", header))


def is_arc_noise_line(plain_line: str) -> bool:
    """Return True if a pseudocode line is a standalone ARC, exclusivity, or VWT destroy call."""
    if not plain_line:
        return False
    if _ARC_NOISE_RE.match(plain_line):
        if _INDIRECT_CALL_RE.search(_blank_literals(plain_line)):
            return False
    elif not _VWT_DESTROY_RE.match(plain_line):
        return False
    return not _has_nested_call(plain_line)


_IVAR_TOKEN_RE = re.compile(r"OBJC_IVAR_[\w$.]+")
_PROP_ADDRESS_RE = re.compile(r"&\s*\w+(?:\.|->)([\w$]+)")


@lru_cache(maxsize=2)
def _text_without_arc_noise(plain_lines: Tuple[str, ...]) -> str:
    """Code that stays visible, without literals, comments and argument labels."""
    out = []
    i = 0
    while i < len(plain_lines):
        merged = try_merge_multiline_statement(plain_lines, i)
        text, end = merged if merged else (plain_lines[i], i + 1)
        if not is_arc_noise_line(text):
            code = _blank_literals(_split_code_and_comment(text)[0])
            code = _IVAR_TOKEN_RE.sub(lambda m: _extract_ivar_prop_name(m.group(0)) or m.group(0), code)
            out.append(re.sub(r"\b\w+:(?=\s)", "", code))
        i = end
    return "\n".join(out)


def hides_last_ivar_mention(plain_lines: Sequence[str], start: int, end: int) -> bool:
    """True if hiding the noise lines `[start, end)` would hide the name of a property completely."""
    names = set()
    for t in plain_lines[start:end]:
        names.update(filter(None, map(_extract_ivar_prop_name, _IVAR_TOKEN_RE.findall(t))))
        names.update(_PROP_ADDRESS_RE.findall(t))
    if not names:
        return False
    visible = _text_without_arc_noise(tuple(plain_lines))
    return any(not re.search(r"(?<![\w$])%s(?![\w$])" % re.escape(n), visible) for n in names)


# ---------------------------------------------------------------------------
# UIKit / Foundation objc_msgSend enum & flag annotations
# ---------------------------------------------------------------------------
_UI_ALERT_STYLE = {
    0: "UIAlertControllerStyle.actionSheet",
    1: "UIAlertControllerStyle.alert",
}

_UI_ACTION_STYLE = {
    0: "UIAlertActionStyle.default",
    1: "UIAlertActionStyle.cancel",
    2: "UIAlertActionStyle.destructive",
}

_UI_ANIMATION_CURVE = {
    0x00000: ".curveEaseInOut",
    0x10000: ".curveEaseIn",
    0x20000: ".curveEaseOut",
    0x30000: ".curveLinear",
}

_UI_ANIMATION_FLAGS = (
    (0x0001, ".layoutSubviews"),
    (0x0002, ".allowUserInteraction"),
    (0x0004, ".beginFromCurrentState"),
    (0x0008, ".repeat"),
    (0x0010, ".autoreverse"),
)


def _decode_animation_options(val: int) -> str:
    parts = []
    curve = _UI_ANIMATION_CURVE.get(val & 0x30000)
    if curve:
        parts.append(curve)
    for mask, name in _UI_ANIMATION_FLAGS:
        if val & mask:
            parts.append(name)
    return " | ".join(parts) if parts else ("0x%X" % val)


def annotate_uikit_msgsend(selector: str, arg_values: Sequence[Optional[int]]) -> Optional[str]:
    """Return a human-readable hint for common UIKit objc_msgSend calls."""
    if not selector:
        return None
    if selector == "alertControllerWithTitle:message:preferredStyle:" and len(arg_values) >= 3:
        style = arg_values[2]
        if style in _UI_ALERT_STYLE:
            return "UIAlertController(preferredStyle: %s)" % _UI_ALERT_STYLE[style]
    elif selector == "actionWithTitle:style:handler:" and len(arg_values) >= 2:
        style = arg_values[1]
        if style in _UI_ACTION_STYLE:
            return "UIAlertAction(style: %s)" % _UI_ACTION_STYLE[style]
    elif selector == "presentViewController:animated:completion:" and len(arg_values) >= 2:
        anim = arg_values[1]
        if anim in (0, 1):
            return "present(..., animated: %s)" % ("true" if anim else "false")
    elif selector == "dismissViewControllerAnimated:completion:" and len(arg_values) >= 1:
        anim = arg_values[0]
        if anim in (0, 1):
            return "dismiss(animated: %s)" % ("true" if anim else "false")
    elif selector in ("pushViewController:animated:", "popToViewController:animated:") and len(arg_values) >= 2:
        anim = arg_values[1]
        if anim in (0, 1):
            return "%s animated=%s" % (selector.split(":")[0], "true" if anim else "false")
    elif selector == "popViewControllerAnimated:" and len(arg_values) >= 1:
        anim = arg_values[0]
        if anim in (0, 1):
            return "popViewController(animated: %s)" % ("true" if anim else "false")
    elif selector == "animateWithDuration:delay:options:animations:completion:" and len(arg_values) >= 1:
        for val in arg_values[:3]:
            if val is not None and (val & 0x30000 or val in (0, 1, 2, 4, 8, 16)):
                return "UIView.animate(options: %s)" % _decode_animation_options(val)
    return None


# ---------------------------------------------------------------------------
# Swift-like Clean Mode (Pseudocode expression simplifier & tag preservation)
# ---------------------------------------------------------------------------
_OBJC_IVAR_RE = re.compile(
    r"\*\([^()]+\)\s*&\s*([A-Za-z_]\w*)\[OBJC_IVAR_\$_[A-Za-z0-9_$.]+\.([A-Za-z_]\w*)\]"
    r"|\*(?:\([^()]+\)\s*)?\(\s*(?:\([^()]+\)\s*)?([A-Za-z_]\w*)\s*\+\s*OBJC_IVAR_\$_[A-Za-z0-9_$.]+\.([A-Za-z_]\w*)\s*\)"
)
_OBJC_OPT_SELF_RE = re.compile(
    r"(?:\((?:id|void\s*\*|Class)\)\s*)?_?objc_opt_self\((?:a1:\s*)?&OBJC_CLASS_\$_([A-Za-z_]\w*)[^)]*\)"
)
_OBJC_ALLOC_ZONE_RE = re.compile(
    r"_?objc_allocWithZone\((?:\(Class\)\s*)?&OBJC_CLASS_\$_([A-Za-z_]\w*)\)"
)


def _escape_swift_string(s: str) -> str:
    escaped = (
        s.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
    )
    return '"%s"' % escaped


def _find_matching_paren(text: str, open_idx: int) -> int:
    """Find the index of ')' matching '(' at open_idx, respecting quotes."""
    depth = 0
    in_quote: Optional[str] = None
    escaped = False
    for i in range(open_idx, len(text)):
        ch = text[i]
        if in_quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            continue
        if ch in ('"', "'"):
            in_quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
    return -1


def _paren_balance(text: str) -> int:
    """Return net parenthesis depth (open - close) ignoring quoted strings."""
    depth = 0
    in_quote: Optional[str] = None
    escaped = False
    for ch in text:
        if in_quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            continue
        if ch in ('"', "'"):
            in_quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
    return depth


def _split_top_level_args(arg_str: str) -> List[str]:
    """Split comma-separated C arguments at top-level nesting depth."""
    args: List[str] = []
    cur: List[str] = []
    depth_p = depth_b = depth_c = 0
    in_quote: Optional[str] = None
    escaped = False
    for ch in arg_str:
        if in_quote:
            cur.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            continue
        if ch in ('"', "'"):
            in_quote = ch
            cur.append(ch)
        elif ch == "(":
            depth_p += 1
            cur.append(ch)
        elif ch == ")":
            depth_p = max(0, depth_p - 1)
            cur.append(ch)
        elif ch == "[":
            depth_b += 1
            cur.append(ch)
        elif ch == "]":
            depth_b = max(0, depth_b - 1)
            cur.append(ch)
        elif ch == "{":
            depth_c += 1
            cur.append(ch)
        elif ch == "}":
            depth_c = max(0, depth_c - 1)
            cur.append(ch)
        elif ch == "," and depth_p == 0 and depth_b == 0 and depth_c == 0:
            args.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        args.append(tail)
    return args


def _unwrap_function_call(text: str, func_name: str) -> str:
    """Replace `func_name(inner)` with `inner`, handling nested parentheses and false prefixes."""
    needle = func_name + "("
    search_start = 0
    for _ in range(16):
        idx = text.find(needle, search_start)
        if idx == -1:
            break
        # Ensure identifier boundary before func_name; if part of a longer identifier, keep searching.
        if idx > 0 and (text[idx - 1].isalnum() or text[idx - 1] == "_"):
            search_start = idx + 1
            continue
        open_idx = idx + len(func_name)
        close_idx = _find_matching_paren(text, open_idx)
        if close_idx == -1:
            search_start = idx + 1
            continue
        inner = re.sub(r"^[A-Za-z_]\w*:\s+", "", text[open_idx + 1 : close_idx].strip())
        text = text[:idx] + inner + text[close_idx + 1 :]
        search_start = idx
    return text


def _same_string_word1(a: int, b: int) -> bool:
    """Compare discriminator words; small strings may differ only in the isASCII bit."""
    if a == b:
        return True
    ascii_bit = 0x40 << 56
    return bool(a & b & _IS_SMALL_BIT) and (a | ascii_bit) == (b | ascii_bit)


def match_swift_string_args(
    args_text: str,
    inline_pairs: Sequence[Tuple[int, int, str]],
) -> Optional[str]:
    """Match a `String._bridgeToObjectiveC()(<args_text>)` argument list to its decoded string.

    Both words must match: strings of equal length share word0, so word0 alone is ambiguous.
    """
    if not args_text or not inline_pairs:
        return None
    args = [re.sub(r"^[A-Za-z_]\w*:\s*", "", a) for a in _split_top_level_args(args_text)]
    if len(args) != 2:
        return None
    word0, word1 = parse_pseudocode_uint64(args[0]), parse_pseudocode_uint64(args[1])
    if word0 is None or word1 is None:
        return None
    for w0, w1, decoded in inline_pairs:
        if (w0 & 0xFFFFFFFFFFFFFFFF) == word0 and _same_string_word1(w1 & 0xFFFFFFFFFFFFFFFF, word1):
            return decoded
    return None


def _replace_swift_bridge_strings(
    text: str,
    inline_pairs: Sequence[Tuple[int, int, str]],
) -> str:
    """Replace `String._bridgeToObjectiveC()(0x..., 0x...)` directly with `"decoded"`."""
    needle = "String._bridgeToObjectiveC()("
    pos = 0
    while inline_pairs:
        idx = text.find(needle, pos)
        if idx == -1:
            break
        open_idx = idx + len(needle) - 1
        close_idx = _find_matching_paren(text, open_idx)
        decoded = match_swift_string_args(text[open_idx + 1 : close_idx], inline_pairs) if close_idx != -1 else None
        if decoded is None:
            pos = open_idx + 1
            continue
        cast = re.search(r"\((?:void\s*\*|id)\)\s*$", text[:idx])
        start = cast.start() if cast else idx
        literal = _escape_swift_string(decoded)
        text = text[:start] + literal + text[close_idx + 1 :]
        pos = start + len(literal)
    return text


def _replace_generic_swift_string_args(
    text: str,
    inline_pairs: Sequence[Tuple[int, int, str]],
) -> str:
    """Replace adjacent Swift String 2-word args in any call (large or small, hex or decimal+enum)."""
    if not inline_pairs or "(" not in text:
        return text
    upper = text.upper()
    for w0, w1, decoded in inline_pairs:
        # 1. Empty string pair: [label:] 0, [label:] isImmortal|isASCII|isSmall (no smallCount)
        if decoded == "" and w0 == 0:
            if ("ISSMALL" in upper or "E000000000000000" in upper) and "SMALLCOUNT" not in upper:
                empty_disc = r"(?:(?:isImmortal|isASCII|isSmall)(?:\|(?:isImmortal|isASCII|isSmall))+|0[xX]E000000000000000[uUlL]*)"
                if "__PAIR128__" in upper:
                    p128 = re.compile(r"__PAIR128__\s*\(\s*" + empty_disc + r"\s*,\s*0[uUlL]*\s*\)", re.IGNORECASE)
                    text = p128.sub('""', text)
                pat = re.compile(
                    r"(?:[A-Za-z_]\w*:\s*)?0[uUlL]*\s*,\s*(?:[A-Za-z_]\w*:\s*)?" + empty_disc,
                    re.IGNORECASE,
                )
                new_text = pat.sub('""', text)
                if new_text != text:
                    text = new_text
                    upper = text.upper()
            continue

        if w0 == 0 and w1 == 0:
            continue
        w0_hex = "%X" % w0
        w1_hex = "%X" % w1
        w0_dec = str(w0)

        # Build matcher for arg0 (hex, decimal, or Swift discriminator enum|length)
        arg0_alts = []
        if len(w0_hex) >= 4 and w0_hex in upper:
            arg0_alts.append(r"0[xX]0*" + re.escape(w0_hex) + r"[uUlL]*")
        if w0 != 0 and w0_dec in text:
            arg0_alts.append(r"(?<![0-9A-FXa-fx])" + re.escape(w0_dec) + r"[uUlL]*(?![0-9A-Fa-f])")
        # Handle Hex-Rays enum expansion for large strings: e.g. isASCIIMask|isNFCMask|isTailAllocatedMask|0x18LL
        if ((w0 >> 56) & 0x10) != 0 and "ISTAILALLOCATEDMASK" in upper:
            str_len = w0 & _U56
            if 1 <= str_len <= 4096:
                len_hex = "%X" % str_len
                len_dec = str(str_len)
                arg0_alts.append(
                    r"(?:[A-Za-z0-9_]+\|)*isTailAllocatedMask(?:\|[A-Za-z0-9_]+)*\|"
                    r"(?:0[xX]0*" + re.escape(len_hex) + r"|" + re.escape(len_dec) + r")[uUlL]*"
                )
        if not arg0_alts:
            continue
        arg0_pat = r"(?:[A-Za-z_]\w*:\s*)?(?:\([A-Za-z0-9_*\s]+\)\s*)?(?:" + "|".join(arg0_alts) + r")"

        # Build matcher for arg1 (hex or Swift discriminator enum expression)
        arg1_alts = []
        if len(w1_hex) >= 8 and w1_hex in upper:
            arg1_alts.append(r"0[xX]0*" + re.escape(w1_hex) + r"[uUlL]*")
        if ((w1 >> 56) & 0xFF) in (0x80, 0xC0) and "ISIMMORTAL" in upper:
            raw_ptr_hex = "%X" % (w1 & _U56)
            if len(raw_ptr_hex) >= 6 and raw_ptr_hex in upper:
                arg1_alts.append(
                    r"(?:[A-Za-z0-9_]+\|)*isImmortal[A-Za-z0-9_]*\|0[xX]0*" + re.escape(raw_ptr_hex) + r"[uUlL]*"
                )
        if (w1 & _IS_SMALL_BIT) != 0 and "ISSMALL" in upper:
            small_len = (w1 >> 56) & 0x0F
            if small_len > 0:
                # Bytes 9..15 of the text live in word1, so they have to match as well.
                payload = w1 & _U56
                arg1_alts.append(
                    r"(?:[A-Za-z0-9_]+\|)*smallCount%d" % small_len
                    + (r"\|0[xX]0*%X[uUlL]*" % payload if payload else r"(?![\w|])")
                )
        if not arg1_alts:
            continue
        arg1_pat = r"(?:[A-Za-z_]\w*:\s*)?(?:\([A-Za-z0-9_*\s]+\)\s*)?(?:" + "|".join(arg1_alts) + r")"

        # Support 128-bit Swift String return pairs: `__PAIR128__(w1, w0)` -> `"decoded"`
        if "__PAIR128__" in upper:
            pair128_pat = re.compile(
                r"__PAIR128__\s*\(\s*" + arg1_pat + r"\s*,\s*" + arg0_pat + r"\s*\)",
                re.IGNORECASE,
            )
            new_text = pair128_pat.sub(lambda _m, d=decoded: _escape_swift_string(d), text)
            if new_text != text:
                text = new_text
                upper = text.upper()

        pat = re.compile(arg0_pat + r"\s*,\s*" + arg1_pat, re.IGNORECASE)
        new_text = pat.sub(lambda _m, d=decoded: _escape_swift_string(d), text)
        if new_text != text:
            text = new_text
            upper = text.upper()
    return text


# Positions of the floating-point parameters of common selectors.
_FLOAT_PARAMS = {
    "animateWithDuration:animations:": (0,),
    "animateWithDuration:animations:completion:": (0,),
    "animateWithDuration:delay:options:animations:completion:": (0, 1),
    "animateWithDuration:delay:usingSpringWithDamping:initialSpringVelocity:options:animations:completion:": (0, 1, 2, 3),
    "transitionWithView:duration:options:animations:completion:": (1,),
    "transitionFromViewController:toViewController:duration:options:animations:completion:": (2,),
    "initWithDuration:curve:animations:": (0,),
    "initWithDuration:dampingRatio:animations:": (0, 1),
    "scheduledTimerWithTimeInterval:target:selector:userInfo:repeats:": (0,),
    "scheduledTimerWithTimeInterval:repeats:block:": (0,),
    "timerWithTimeInterval:target:selector:userInfo:repeats:": (0,),
    "timerWithTimeInterval:repeats:block:": (0,),
    "setContentHuggingPriority:forAxis:": (0,),
    "setContentCompressionResistancePriority:forAxis:": (0,),
    "configurationWithPointSize:weight:": (0,),
    "configurationWithPointSize:weight:scale:": (0,),
    "initWithTimeInterval:sinceDate:": (0,),
    "dateWithTimeInterval:sinceDate:": (0,),
    "setFloat:forKey:": (0,),
    "setDouble:forKey:": (0,),
    "encodeFloat:forKey:": (0,),
    "encodeDouble:forKey:": (0,),
    "constraintEqualToAnchor:constant:": (1,),
    "constraintLessThanOrEqualToAnchor:constant:": (1,),
    "constraintGreaterThanOrEqualToAnchor:constant:": (1,),
    "constraintEqualToAnchor:multiplier:": (1,),
    "constraintEqualToAnchor:multiplier:constant:": (1, 2),
    "fontWithName:size:": (1,),
    "initWithURL:cachePolicy:timeoutInterval:": (2,),
    "requestWithURL:cachePolicy:timeoutInterval:": (2,),
    "performSelector:withObject:afterDelay:": (2,),
}

def _register_class(arg: str, floats: Iterable[str]) -> Optional[str]:
    """Whether an argument is passed as "float" or "general", or None if the text does not tell."""
    code = _blank_literals(arg).strip()
    if re.search(r"[<>=!]=|&&|\|\||\s[<>]\s", code):
        return "general"
    if re.match(r"^\*?\((?:double|float|CGFloat)(?: \*)?\)|^COERCE_(?:DOUBLE|FLOAT)\(", code):
        return "float"
    if re.match(r"[&\"^]|\([A-Za-z_][\w: ]*\**\)", code):
        return "general"
    if re.search(r"[\w`\]]\(", code):
        return None  # the result type of a call is unknown
    if re.search(r"\b(?:dbl|flt)_[0-9A-F]+\b|(?<![\w.])\d+\.\d+", code) or any(
        t in floats for t in re.findall(r"(?<![\w.>])[A-Za-z_]\w*(?![\w.])", code)
    ):
        return "float"
    return "general" if re.match(r"^(?:-?\d\w*|[A-Za-z_]\w*)$", code) else None


def _order_send_args(
    selector: str, args: Sequence[str], floats: Iterable[str], kinds: Optional[Sequence[Optional[str]]] = None
) -> Optional[Sequence[str]]:
    """Arguments in selector order, or None if the order cannot be known.

    Without a prototype, Hex-Rays lists the general-purpose registers of an arm64 call first
    and the floating-point registers after them, whatever the selector says.
    """
    if kinds and set(kinds) == {"typed"}:
        return args
    if kinds and not set(kinds) <= {"general", "float"}:
        return None
    kinds = kinds or [_register_class(a, floats) for a in args]
    params = _FLOAT_PARAMS.get(selector)
    if params is None:
        if "float" not in kinds or set(kinds) == {"float"}:
            return args
        after_float = kinds[kinds.index("float") :]
        return args if "general" in after_float else None

    def fits(positions: Sequence[int]) -> bool:
        return all(k is None or (k == "float") == (i in positions) for i, k in enumerate(kinds))

    split = len(args) - len(params)
    if fits(range(split, len(args))):
        general, floating = iter(args[:split]), iter(args[split:])
        return [next(floating if i in params else general) for i in range(len(args))]
    return args if fits(params) else None


def _format_objc_send(
    recv: str, selector: str, args: Sequence[str], floats: Iterable[str] = (), sends: Optional[Dict] = None
) -> str:
    """Render a message send without ever dropping a selector label or an argument."""
    if ":" not in selector:
        return "%s.%s(%s)" % (recv, selector, ", ".join(args))
    parts = selector.split(":")[:-1]
    if len(parts) == 1:
        return "%s.%s(%s)" % (recv, parts[0], ", ".join(args))
    kinds = (sends or {}).get((selector, len(args)))
    ordered = _order_send_args(selector, args, floats, kinds) if len(parts) == len(args) and all(parts) else None
    if ordered is not None:
        args = ordered
        labeled = [args[0]] + ["%s: %s" % (p, v) for p, v in zip(parts[1:], args[1:])]
        return "%s.%s(%s)" % (recv, parts[0], ", ".join(labeled))
    return "[%s %s](%s)" % (recv, selector, ", ".join(args))


def _rewrite_objc_msgsend_calls(
    text: str, floats: Iterable[str] = (), sends: Optional[Dict] = None
) -> str:
    """Rewrite `objc_msgSend(recv, "sel:arg:", a, b)` -> `recv.sel(a, arg: b)`."""
    needle = "objc_msgSend("
    search_end = len(text)
    for _ in range(16):
        idx = text.rfind(needle, 0, search_end)
        if idx == -1:
            break
        if idx > 0 and (text[idx - 1].isalnum() or text[idx - 1] == "_"):
            search_end = idx
            continue
        open_idx = idx + len("objc_msgSend")
        close_idx = _find_matching_paren(text, open_idx)
        if close_idx == -1:
            search_end = idx
            continue
        arg_str = text[open_idx + 1 : close_idx]
        args = _split_top_level_args(arg_str)
        if len(args) < 2:
            search_end = idx
            continue
        sel_arg = args[1]
        if not (len(sel_arg) >= 2 and sel_arg[0] == '"' and sel_arg[-1] == '"'):
            search_end = idx
            continue
        selector = sel_arg[1:-1]
        recv = re.sub(r"^\(id\)\s*", "", args[0].strip())
        rest = args[2:]

        if not selector.strip(":"):
            search_end = idx
            continue
        call_repr = _format_objc_send(recv, selector, rest, floats, sends)

        text = text[:idx] + call_repr + text[close_idx + 1 :]
        search_end = len(text)
    return text


def _split_code_and_comment(plain_line: str) -> Tuple[str, str]:
    """Split a pseudocode line into (code_part, trailing_comment) respecting quotes."""
    in_quote: Optional[str] = None
    escaped = False
    for i in range(len(plain_line) - 1):
        ch = plain_line[i]
        if in_quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            continue
        if ch in ('"', "'"):
            in_quote = ch
        elif ch == "/" and plain_line[i + 1] == "/":
            return plain_line[:i].rstrip(), plain_line[i:]
    return plain_line, ""



_BASE64_CALL_RE = re.compile(
    r'base64Encoded[^"]*"([A-Za-z0-9+/]{8,}={0,2})"'
)


def decode_base64_hint(code: str) -> Optional[str]:
    """If a line passes a literal Base64 string to base64Encoded, return a UTF-8 hint."""
    if "base64Encoded" not in code:
        return None
    m = _BASE64_CALL_RE.search(code)
    if not m:
        return None
    b64_str = m.group(1)
    if len(b64_str) % 4 != 0:
        return None
    try:
        raw = base64.b64decode(b64_str, validate=True)
    except Exception:
        return None
    decoded = decode_exact_utf8(raw, min_chars=2)
    if decoded:
        return "base64 -> %s" % _escape_swift_string(decoded)
    return None


_OBJC_OPT_NEW_RE = re.compile(
    r"(?:\((?:id|void\s*\*|Class)\)\s*)?_?objc_opt_new\((?:a1:\s*)?&OBJC_CLASS_\$_([A-Za-z_]\w*)[^)]*\)"
)
_DISCRIMINATOR_ENUM_BITS: Dict[str, int] = {
    "ISIMMORTAL": 0x80 << 56,
    "ISIMMORTALMASK": 0x80 << 56,
    "ISASCII": 0x40 << 56,  # discriminator byte; `isASCIIMask` is a count flag
    "ISASCIIMASK": 0x80 << 56,
    "ISNFC": 0x40 << 56,
    "ISNFCMASK": 0x40 << 56,
    "ISSMALL": 0x20 << 56,
    "ISSMALLMASK": 0x20 << 56,
    "ISNATIVELYSTORED": 0x20 << 56,
    "ISTAILALLOCATED": 0x10 << 56,
    "ISTAILALLOCATEDMASK": 0x10 << 56,
    **{"SMALLCOUNT%d" % k: (k << 56) for k in range(16)},
}

_ASSIGN_CONST_RE = re.compile(
    r"^(\s*[^=;!<>]+?(?<![=!<>])=\s*)"
    r"((?:\([A-Za-z0-9_*\s]+\)\s*)?[0-9A-Za-z_|]+)"
    r"(\s*;.*)$"
)

_EQ_ATOM = r"(?:(?:\([A-Za-z0-9_*\s]+\)\s*)?(?<![\w.>])[0-9A-Za-z_|]+(?:(?:\.|->)[A-Za-z_]\w*)*)"
_EQ_PAIR_RE = re.compile(
    r"(" + _EQ_ATOM + r")\s*(==|!=)\s*(" + _EQ_ATOM + r")\s*"
    r"(&&|\|\|)\s*"
    r"(" + _EQ_ATOM + r")\s*\2\s*(" + _EQ_ATOM + r")"
)


def parse_pseudocode_uint64(token_expr: str) -> Optional[int]:
    """Parse a 64-bit integer or Swift::_StringObject::Discriminator expression from pseudocode."""
    if not token_expr:
        return None
    s = re.sub(r"^\([A-Za-z0-9_*\s]+\)\s*", "", token_expr.strip())
    if not s:
        return None
    parts = [p.strip() for p in s.split("|") if p.strip()]
    if not parts:
        return None
    total = 0
    matched_any = False
    for p in parts:
        up = p.upper()
        if up in _DISCRIMINATOR_ENUM_BITS:
            total |= _DISCRIMINATOR_ENUM_BITS[up]
            matched_any = True
            continue
        cleaned_num = re.sub(r"[uUlL]+$", "", p)
        try:
            if cleaned_num.lower().startswith("0x"):
                val = int(cleaned_num, 16)
            elif cleaned_num.isdigit():
                val = int(cleaned_num, 10)
            else:
                return None
            total |= (val & 0xFFFFFFFFFFFFFFFF)
            matched_any = True
        except ValueError:
            return None
    return (total & 0xFFFFFFFFFFFFFFFF) if matched_any else None


def _rewrite_objc_msgsend_super_calls(
    text: str, floats: Iterable[str] = (), sends: Optional[Dict] = None
) -> str:
    """Rewrite `objc_msgSendSuper2(&v15, "viewWillAppear:", a)` -> `super.viewWillAppear(a)`."""
    for fn_name in ("objc_msgSendSuper2", "objc_msgSendSuper"):
        needle = fn_name + "("
        search_end = len(text)
        for _ in range(8):
            idx = text.rfind(needle, 0, search_end)
            if idx == -1:
                break
            if idx > 0 and (text[idx - 1].isalnum() or text[idx - 1] == "_"):
                search_end = idx
                continue
            open_idx = idx + len(fn_name)
            close_idx = _find_matching_paren(text, open_idx)
            if close_idx == -1:
                search_end = idx
                continue
            args = _split_top_level_args(text[open_idx + 1 : close_idx])
            if len(args) < 2:
                search_end = idx
                continue
            sel_arg = re.sub(r"^[A-Za-z_]\w*:\s*", "", args[1]).strip()
            if not (len(sel_arg) >= 2 and sel_arg[0] == '"' and sel_arg[-1] == '"'):
                search_end = idx
                continue
            selector = sel_arg[1:-1]
            rest = [re.sub(r"^[A-Za-z_]\w*:\s*", "", a).strip() for a in args[2:]]
            if not selector.strip(":"):
                search_end = idx
                continue
            call_repr = _format_objc_send("super", selector, rest, floats, sends)
            text = text[:idx] + call_repr + text[close_idx + 1 :]
            search_end = len(text)
    return text


_CF_BARRIER_RE = re.compile(
    r"^\s*(?:if\s*\(|else\b|for\s*\(|while\s*\(|switch\s*\(|case\b|default\s*:|goto\b|return\b|LABEL_\d+\s*:|[{}])"
)


def rewrite_split_swift_string_lines(
    plain_lines: Sequence[str],
    inline_pairs: Sequence[Tuple[int, int, str]],
    read_memory: Optional[Callable[[int, int], Optional[bytes]]] = None,
    clean_mode: bool = True,
) -> Dict[int, str]:
    """Detect & rewrite 2-word Swift String assignments and inline `==`/`!=` checks across lines.

    Safety rules:
      - Tracks forward active scalar constants (e.g. `v3 = 0x1000000000000018LL;`) until reassigned
        or a `LABEL_` merge point, so inline `==`/`!=` comparisons referencing `v3` decode accurately
        even if `v3` is reused later in the function, without overwriting `v3` itself.
      - Never pairs a `Swift::String` struct field (`v4._object`) with a separate scalar (`v3`).
      - Never pairs across control-flow barriers (`if`, `else`, `for`, `while`, `switch`, `goto`, `return`, `LABEL_`, `{`, `}`).
    """
    replacements: Dict[int, str] = {}
    if not plain_lines:
        return replacements

    pair_lookup: Dict[Tuple[int, int], str] = {}
    for w0, w1, text in inline_pairs:
        pair_lookup[order_swift_string_words(w0 & 0xFFFFFFFFFFFFFFFF, w1 & 0xFFFFFFFFFFFFFFFF)] = text

    def _resolve_pair(val0: int, val1: int) -> Optional[Tuple[int, int, str]]:
        if (val0, val1) in pair_lookup:
            return val0, val1, pair_lookup[(val0, val1)]
        if (val1, val0) in pair_lookup:
            return val1, val0, pair_lookup[(val1, val0)]
        if read_memory is not None:
            r01 = decode_swift_string_words(val0, val1, read_memory)
            if r01 is not None:
                if (val1 & _IS_SMALL_BIT) != 0 or ((val0 >> 56) & 0x10) != 0 or ((val1 >> 56) & 0xFF) in (0x80, 0xC0):
                    return val0, val1, r01[1]
                return val1, val0, r01[1]
            r10 = decode_swift_string_words(val1, val0, read_memory)
            if r10 is not None:
                return val1, val0, r10[1]
        else:
            s01 = decode_swift_small_string_words(val0, val1)
            if s01 is not None:
                return val0, val1, s01
            s10 = decode_swift_small_string_words(val1, val0)
            if s10 is not None:
                return val1, val0, s10
        return None

    scalar_assign_counts: Dict[str, int] = {}
    scalar_const_vals: Dict[str, int] = {}
    any_lhs_re = re.compile(r"^\s*([A-Za-z_]\w*)\s*=(?!=)\s*(.+);\s*$")
    for line in plain_lines:
        code, _ = _split_code_and_comment(line)
        m_lhs = any_lhs_re.match(code)
        if m_lhs:
            vname = m_lhs.group(1)
            scalar_assign_counts[vname] = scalar_assign_counts.get(vname, 0) + 1
            cval = parse_pseudocode_uint64(m_lhs.group(2))
            if cval is not None:
                scalar_const_vals[vname] = cval
        for m_ref in re.finditer(r"&\s*([A-Za-z_]\w*)\b", code):
            vref = m_ref.group(1)
            scalar_assign_counts[vref] = scalar_assign_counts.get(vref, 0) + 2
        for vref in _indirect_writes(code):
            scalar_assign_counts[vref] = scalar_assign_counts.get(vref, 0) + 2

    global_const_vars: Dict[str, int] = {
        k: v for k, v in scalar_const_vals.items() if scalar_assign_counts.get(k, 0) == 1
    }
    active_consts: Dict[str, int] = dict(global_const_vars)

    def _parse_const_or_var(expr_str: str) -> Optional[int]:
        val = parse_pseudocode_uint64(expr_str)
        if val is not None:
            return val
        stripped = re.sub(r"^\([A-Za-z0-9_*\s]+\)\s*", "", expr_str.strip())
        return active_consts.get(stripped)

    changed: List[str] = []
    scopes: List[set] = [set()]
    # Pass A: Inline 2-word Swift String equality/inequality checks (supports literal or active const var like `v3`)
    for idx, line in enumerate(plain_lines):
        code, comment = _split_code_and_comment(line)
        for name in changed:
            active_consts.pop(name, None)
        changed = [v for v in _indirect_writes(code) if v in active_consts]
        scopes[-1].update(changed)
        stripped = code.strip()
        if stripped == "{":
            scopes.append(set())
        elif stripped == "}" or re.match(r"(?:case\b|default\s*:)", stripped):
            # Other paths did not run the stores of this block.
            for name in scopes[-1]:
                active_consts.pop(name, None)
            if stripped == "}" and len(scopes) > 1:
                inner = scopes.pop()
                scopes[-1].update(inner)
        elif re.match(r"(?:LABEL_\d+\s*:|(?:for|while)\b|do$)", stripped):
            active_consts = dict(global_const_vars)
        m_lhs_cur = any_lhs_re.match(code)
        if m_lhs_cur:
            vn_cur = m_lhs_cur.group(1)
            if vn_cur not in global_const_vars:
                scopes[-1].add(vn_cur)
            cv_cur = parse_pseudocode_uint64(m_lhs_cur.group(2))
            if cv_cur is not None and not (vn_cur not in global_const_vars and is_branch_body(plain_lines, idx)):
                active_consts[vn_cur] = cv_cur
            elif vn_cur not in global_const_vars:
                active_consts.pop(vn_cur, None)

        if "==" not in code and "!=" not in code:
            continue
        m_eq = _EQ_PAIR_RE.search(code)
        if not m_eq:
            continue
        lhs1, op_str, rhs1 = m_eq.group(1), m_eq.group(2), m_eq.group(3)
        lhs2, rhs2 = m_eq.group(5), m_eq.group(6)

        c1_r = _parse_const_or_var(rhs1)
        c1_l = _parse_const_or_var(lhs1)
        if c1_r is not None and c1_l is None:
            var1, c1 = lhs1.strip(), c1_r
        elif c1_l is not None and c1_r is None:
            var1, c1 = rhs1.strip(), c1_l
        else:
            continue

        c2_r = _parse_const_or_var(rhs2)
        c2_l = _parse_const_or_var(lhs2)
        if c2_r is not None and c2_l is None:
            var2, c2 = lhs2.strip(), c2_r
        elif c2_l is not None and c2_r is None:
            var2, c2 = rhs2.strip(), c2_l
        else:
            continue

        resolved = _resolve_pair(c1, c2)
        if resolved is None:
            continue
        _, _, text = resolved
        escaped = _escape_swift_string(text)
        if clean_mode:
            var1_clean = re.sub(r"^\([A-Za-z0-9_*\s]+\)\s*", "", var1)
            var2_clean = re.sub(r"^\([A-Za-z0-9_*\s]+\)\s*", "", var2)
            new_cond = "(%s, %s) %s %s" % (var1_clean, var2_clean, op_str, escaped)
            new_code = code[: m_eq.start()] + new_cond + code[m_eq.end() :]
            replacements[idx] = ("%s  %s" % (new_code, comment)) if comment else new_code
        else:
            note = "// SwiftString(%s)" % escaped
            if note not in comment:
                replacements[idx] = "%s  %s" % (line.rstrip(), note)

    ident_total_uses: Dict[str, int] = {}
    for line in plain_lines:
        c_only, _ = _split_code_and_comment(line)
        for m_id in re.finditer(r"\b[A-Za-z_]\w*\b", c_only):
            tok = m_id.group(0)
            ident_total_uses[tok] = ident_total_uses.get(tok, 0) + 1

    # Pass B: Split 2-word constant assignments strictly within the same basic block
    assigns: List[Tuple[int, str, str, str, int, str]] = []
    for idx, line in enumerate(plain_lines):
        if idx in replacements or _CF_BARRIER_RE.match(line):
            continue
        code, comment = _split_code_and_comment(line)
        m = _ASSIGN_CONST_RE.match(code)
        if not m:
            continue
        val = parse_pseudocode_uint64(m.group(2))
        if val is None:
            continue
        lhs_prefix, rhs_expr = m.group(1), m.group(2)
        lhs_key = lhs_prefix.split("=")[0].strip()
        assigns.append((idx, lhs_key, lhs_prefix, rhs_expr, val, comment))

    def _compatible_lhs_pair(key_a: str, key_b: str) -> bool:
        if key_a == key_b:
            return False
        a_is_field = ("." in key_a or "->" in key_a)
        b_is_field = ("." in key_b or "->" in key_b)
        if a_is_field != b_is_field:
            return False
        if a_is_field and b_is_field:
            base_a = re.split(r"\.|->", key_a, maxsplit=1)[0].strip()
            base_b = re.split(r"\.|->", key_b, maxsplit=1)[0].strip()
            return base_a == base_b
        if re.match(r"^[A-Za-z_]\w*$", key_a) and ident_total_uses.get(key_a, 0) > 3:
            return False
        if re.match(r"^[A-Za-z_]\w*$", key_b) and ident_total_uses.get(key_b, 0) > 3:
            return False
        return True

    used = set()

    def _emit(first, second, w0_c: int, w1_c: int, decoded_text: str) -> None:
        idx_a, _, pref_a, rhs_a, val_a, cmt_a = first
        idx_b, _, pref_b, rhs_b, val_b, cmt_b = second
        escaped = _escape_swift_string(decoded_text)
        byte_len = len(decoded_text.encode("utf-8"))
        is_small = (w1_c & _IS_SMALL_BIT) != 0

        if is_small:
            a_is_payload = (val_a == w0_c)
        else:
            a_is_payload = (val_a == w1_c)

        if clean_mode:
            if a_is_payload:
                pay_idx, pay_pref, pay_rhs, pay_cmt = idx_a, pref_a, rhs_a, cmt_a
                len_idx, len_line, len_cmt = idx_b, plain_lines[idx_b], cmt_b
            else:
                pay_idx, pay_pref, pay_rhs, pay_cmt = idx_b, pref_b, rhs_b, cmt_b
                len_idx, len_line, len_cmt = idx_a, plain_lines[idx_a], cmt_a

            pay_note = "/* %s */" % pay_rhs.strip()
            new_pay = "%s%s;  %s" % (pay_pref, escaped, pay_note)
            if pay_cmt:
                new_pay = "%s  %s" % (new_pay, pay_cmt)
            replacements[pay_idx] = new_pay

            len_code, _ = _split_code_and_comment(len_line)
            len_note = "// SwiftString len=%d" % byte_len
            if len_cmt:
                replacements[len_idx] = "%s  %s  %s" % (len_code, len_note, len_cmt)
            else:
                replacements[len_idx] = "%s  %s" % (len_code, len_note)
        else:
            replacements[idx_a] = "%s  // SwiftString(%s) [1/2]" % (plain_lines[idx_a].rstrip(), escaped)
            replacements[idx_b] = "%s  // SwiftString(%s) [2/2]" % (plain_lines[idx_b].rstrip(), escaped)
        used.add(idx_a)
        used.add(idx_b)

    # Words passed as adjacent call arguments belong together wherever they were assigned.
    all_code = "\n".join(_split_code_and_comment(ln)[0] for ln in plain_lines)
    arg = r"\s*(?:[A-Za-z_]\w*:\s*)?(?:\([A-Za-z0-9_*\s]+\)\s*)?([A-Za-z_]\w*)\s*"
    linked = {(m.group(1), m.group(2)) for m in re.finditer(r"(?=[(,]" + arg + "," + arg + r"[,)])", all_code)}
    if linked:
        by_line = {a[0]: a for a in assigns}
        block: Dict[str, Tuple[int, str, str, str, int, str]] = {}
        for idx, line in enumerate(plain_lines):
            if _CF_BARRIER_RE.match(line):
                block = {}
                continue
            m_lhs = any_lhs_re.match(_split_code_and_comment(line)[0])
            if not m_lhs:
                continue
            block.pop(m_lhs.group(1), None)
            cur = by_line.get(idx)
            if cur is None:
                continue
            block[cur[1]] = cur
            for lo_key, hi_key in linked:
                if cur[1] not in (lo_key, hi_key) or lo_key == hi_key:
                    continue
                lo, hi = block.get(lo_key), block.get(hi_key)
                if lo is None or hi is None or lo[0] in used or hi[0] in used:
                    continue
                resolved = _resolve_pair(lo[4], hi[4])
                if resolved is not None and resolved[:2] == (lo[4], hi[4]):
                    _emit(*sorted((lo, hi)), *resolved)
                    break

    for pos in range(len(assigns)):
        idx_a, key_a, pref_a, rhs_a, val_a, cmt_a = assigns[pos]
        if idx_a in used:
            continue
        for nxt in range(pos + 1, len(assigns)):
            idx_b, key_b, pref_b, rhs_b, val_b, cmt_b = assigns[nxt]
            if idx_b in used:
                continue
            if idx_b - idx_a > 4:
                break
            if any(_CF_BARRIER_RE.match(plain_lines[k]) for k in range(idx_a + 1, idx_b)):
                break
            if not _compatible_lhs_pair(key_a, key_b):
                continue

            resolved = _resolve_pair(val_a, val_b)
            if resolved is None:
                continue
            _emit(assigns[pos], assigns[nxt], *resolved)
            break

    return replacements


def _extract_ivar_prop_name(ivar_token: str) -> Optional[str]:
    """Extract property name from either `OBJC_IVAR_$_Class.prop` or `OBJC_IVAR___Class_prop`."""
    if not ivar_token.startswith("OBJC_IVAR_"):
        return None
    if "." in ivar_token:
        prop = ivar_token.rsplit(".", 1)[1].strip()
        return prop if prop else None
    rest = re.sub(r"^OBJC_IVAR_(?:\$_|_+)", "", ivar_token)
    m_sw = re.match(r"^_?Tt[A-Za-z0-9]+?_([A-Za-z_]\w*)$", rest)
    if m_sw:
        return m_sw.group(1)
    if "_" in rest:
        cls_part, prop_part = rest.split("_", 1)
        if cls_part and prop_part:
            return prop_part
    return None


def _replace_objc_ivar_accesses(code: str) -> str:
    """Shorten both `OBJC_IVAR_$_Class.prop` and `OBJC_IVAR____Class_prop` expressions."""
    if "OBJC_IVAR_" not in code:
        return code

    # 1. `*(type *)&obj[OBJC_IVAR_... + off]` or `*(type *)((char *)obj + OBJC_IVAR_... + off)`
    ptr_add_re = re.compile(
        r"\*(?:\([^()]+\)\s*)?\(\s*(?:\([^()]+\)\s*)?([A-Za-z_]\w*)\s*\+\s*(OBJC_IVAR_[A-Za-z0-9_$.]+)(?:\s*\+\s*(\d+))?\s*\)"
    )

    def _repl_add(m: re.Match) -> str:
        obj, iv_tok, off = m.group(1), m.group(2), m.group(3)
        prop = _extract_ivar_prop_name(iv_tok)
        if not prop:
            return m.group(0)
        if off == "8":
            return "%s.%s_hi" % (obj, prop)
        if off:
            return "*(%s.%s + %s)" % (obj, prop, off)
        return "%s.%s" % (obj, prop)

    code = ptr_add_re.sub(_repl_add, code)

    # 2. `*(type *)&obj[OBJC_IVAR_... + off]`
    idx_ptr_re = re.compile(
        r"\*\([^()]+\)\s*&\s*([A-Za-z_]\w*)\[\s*(OBJC_IVAR_[A-Za-z0-9_$.]+)(?:\s*\+\s*(\d+))?\s*\]"
    )

    def _repl_idx_ptr(m: re.Match) -> str:
        obj, iv_tok, off = m.group(1), m.group(2), m.group(3)
        prop = _extract_ivar_prop_name(iv_tok)
        if not prop:
            return m.group(0)
        if off == "8":
            return "%s.%s_hi" % (obj, prop)
        if off:
            return "*(%s.%s + %s)" % (obj, prop, off)
        return "%s.%s" % (obj, prop)

    code = idx_ptr_re.sub(_repl_idx_ptr, code)

    # 3. Bare `obj[OBJC_IVAR_...]`
    bare_idx_re = re.compile(r"\b([A-Za-z_]\w*)\[\s*(OBJC_IVAR_[A-Za-z0-9_$.]+)\s*\]")

    def _repl_bare(m: re.Match) -> str:
        obj, iv_tok = m.group(1), m.group(2)
        prop = _extract_ivar_prop_name(iv_tok)
        return ("%s.%s" % (obj, prop)) if prop else m.group(0)

    return bare_idx_re.sub(_repl_bare, code)


def _rewrite_metadata_accessor_calls(code: str) -> str:
    """Safely rewrite `` `type metadata accessor for Foo`(<nested parens>).value `` -> `Foo.self`."""
    needle = "`type metadata accessor for "
    pos = 0
    for _ in range(12):
        idx = code.find(needle, pos)
        if idx == -1:
            break
        end_bt = code.find("`", idx + len(needle))
        if end_bt == -1:
            break
        type_name = code[idx + len(needle) : end_bt].strip()
        # Check optional leading `(Class)` or `(objc_class *)` cast right before idx
        start_idx = idx
        m_cast = re.search(r"\(\s*(?:Class|objc_class\s*\*)\s*\)\s*$", code[:idx])
        if m_cast:
            start_idx = m_cast.start()
        # Match `(...)` right after `end_bt`
        after = end_bt + 1
        while after < len(code) and code[after].isspace():
            after += 1
        if after >= len(code) or code[after] != "(":
            pos = end_bt + 1
            continue
        close_p = _find_matching_paren(code, after)
        if close_p == -1 or _has_nested_call(code[after + 1 : close_p], skip_callee=False):
            pos = end_bt + 1
            continue
        tail_end = close_p + 1
        if code[tail_end:].startswith(".value"):
            tail_end += len(".value")
        replacement = "%s.self" % type_name
        code = code[:start_idx] + replacement + code[tail_end:]
        pos = start_idx + len(replacement)
    return code


def _rewrite_swift_alloc_object_calls(code: str) -> str:
    """Safely rewrite `swift_allocObject(metadata, size, align)` with nested parens using `_split_top_level_args`."""
    needle = "swift_allocObject("
    pos = 0
    for _ in range(12):
        idx = code.find(needle, pos)
        if idx == -1:
            break
        if idx > 0 and (code[idx - 1].isalnum() or code[idx - 1] == "_"):
            pos = idx + 1
            continue
        open_p = idx + len("swift_allocObject")
        close_p = _find_matching_paren(code, open_p)
        if close_p == -1:
            pos = open_p + 1
            continue
        args = _split_top_level_args(code[open_p + 1 : close_p])
        if len(args) == 3:
            meta_arg = re.sub(r"^(?:metadata:\s*)?(?:\(const Swift::Metadata\s*\*\)\s*)?", "", args[0]).strip()
            size_arg = re.sub(r"^(?:requiredSize:\s*)?", "", args[1]).strip()
            # If size_arg is `LODWORD(Foo[6].kind)` (class instance size from metadata), omit noisy size
            if "LODWORD(" in size_arg and ".kind)" in size_arg:
                rep = "swift_allocObject(%s)" % meta_arg
            else:
                rep = "swift_allocObject(%s, size: %s)" % (meta_arg, size_arg)
            code = code[:idx] + rep + code[close_p + 1 :]
            pos = idx + len(rep)
        else:
            pos = close_p + 1
    return code


def _sub_outside_strings(pattern: str, repl: Callable[[re.Match], str], code: str) -> str:
    """`re.sub` that never edits the contents of a string literal."""
    return re.sub(
        r'"(?:\\.|[^"\\])*"|(?P<hit>' + pattern + ")",
        lambda m: m.group(0) if m.group("hit") is None else repl(m),
        code,
    )


def simplify_pseudocode_line(
    plain_line: str,
    inline_pairs: Sequence[Tuple[int, int, str]] = (),
    floats: Iterable[str] = (),
    sends: Optional[Dict] = None,
) -> Tuple[str, bool]:
    """Transform a Hex-Rays C pseudocode line into cleaner Swift/ObjC-like syntax."""
    if not plain_line:
        return plain_line, False
    code, comment = _split_code_and_comment(plain_line)
    original_code = code
    original_comment = comment

    # 1. Unwrap ARC return-value & retain wrappers
    for wrapper in () if is_arc_noise_line(code) else (
        "objc_retainAutoreleasedReturnValue",
        "objc_unsafeClaimAutoreleasedReturnValue",
        "objc_retainAutoreleaseReturnValue",
        "objc_retainAutorelease",
        "objc_retain",
        "objc_autoreleaseReturnValue",
        "swift_bridgeObjectRetain",
        "swift_unknownObjectRetain",
    ):
        if (wrapper + "(") in code:
            code = _unwrap_function_call(code, wrapper)

    # 2. Replace Swift String bridge calls and generic 2-word Swift String args
    if inline_pairs:
        if "bridgeToObjectiveC" in code:
            code = _replace_swift_bridge_strings(code, inline_pairs)
        code = _replace_generic_swift_string_args(code, inline_pairs)

    # 3. Shorten OBJC_IVAR_... property accesses (both `OBJC_IVAR_$_Class.prop` and `OBJC_IVAR____Class_prop`)
    if "OBJC_IVAR_" in code:
        code = _replace_objc_ivar_accesses(code)

    # 4. Shorten objc_opt_self / objc_opt_new / objc_allocWithZone / swift_getObjCClassFromMetadata
    if "OBJC_CLASS_$_" in code:
        code = _OBJC_OPT_SELF_RE.sub(r"\1", code)
        code = _OBJC_OPT_NEW_RE.sub(r"\1.new()", code)
        code = _OBJC_ALLOC_ZONE_RE.sub(r"\1.alloc()", code)
    if "swift_getObjCClassFromMetadata" in code:
        code = re.sub(
            r"_?objc_allocWithZone\(\s*_?swift_getObjCClassFromMetadata\(\s*(?:metadata:\s*)?([A-Za-z0-9_.]+?)(?:\.self)?\s*\)\s*\)",
            r"\1.alloc()",
            code,
        )
        code = re.sub(
            r"_?swift_getObjCClassFromMetadata\(\s*(?:metadata:\s*)?([A-Za-z0-9_.]+?)(?:\.self)?\s*\)",
            r"\1.self",
            code,
        )
    if "objc_allocWithZone(" in code and ".self)" in code:
        code = re.sub(r"_?objc_allocWithZone\(\s*([A-Za-z0-9_.]+?)\.self\s*\)", r"\1.alloc()", code)

    # 5. Strip noisy Swift function-pointer cast around backticked Swift thunks
    if "(`" in code or ")`" in code:
        code = re.sub(r"\(\([^`]+\)(`[^`]+`)\)\s*\(", r"\1(", code)

    # 5b. Shorten `type metadata accessor for Foo`(request: ...).value -> Foo.self (balanced parens!)
    if "`type metadata accessor for " in code:
        code = _rewrite_metadata_accessor_calls(code)

    # 5c. Shorten `dispatch thunk of Foo` -> `Foo`
    if "`dispatch thunk of " in code:
        code = code.replace("`dispatch thunk of ", "`")

    # 5d. Shorten Swift VWT dynamic stack-alloca expression (raw `*(vwt + 64)`, `vwt->size`, or `(size_var + 15) & -16`)
    if "0xFFFFFFFFFFFFFFF0" in code:
        if "+ 64)" in code:
            code = re.sub(
                r"(?<==\s)(?:\([^)=]+\)\s*)?\(?\s*(?:\(char\s*\*\)\s*)?&?[A-Za-z_]\w*\s*-\s*\(\(\*\(_QWORD\s*\*\)\(([^()\s]+)\s*\+\s*64\)\s*\+\s*15(?:LL)?\)\s*&\s*0xFFFFFFFFFFFFFFF0(?:LL)?\)\)?",
                r"swift_alloca(\1)",
                code,
            )
        if "->size" in code:
            code = re.sub(
                r"(?<==\s)(?:\([^)=]+\)\s*)?\(?\s*(?:\(char\s*\*\)\s*)?&?[A-Za-z_]\w*\s*-\s*\(\(([A-Za-z_]\w*)->size\s*\+\s*15(?:LL)?\)\s*&\s*0xFFFFFFFFFFFFFFF0(?:LL)?\)\)?",
                r"swift_alloca(\1)",
                code,
            )
        if "+ 15)" in code or "+ 15LL)" in code:
            code = re.sub(
                r"(?<==\s)(?:\([^)=]+\)\s*)?\(?\s*(?:\(char\s*\*\)\s*)?&?[A-Za-z_]\w*\s*-\s*\(\(([A-Za-z_]\w*)\s*\+\s*15(?:LL)?\)\s*&\s*0xFFFFFFFFFFFFFFF0(?:LL)?\)\)?",
                r"swift_alloca(\1)",
                code,
            )

    # 5e. Compact swift_allocObject(...) with balanced parenthesis parsing
    if "swift_allocObject(" in code:
        code = _rewrite_swift_alloc_object_calls(code)

    # 6. Rewrite objc_msgSend & objc_msgSendSuper2
    if "objc_msgSendSuper" in code:
        code = _rewrite_objc_msgsend_super_calls(code, floats, sends)
    if "objc_msgSend(" in code:
        code = code.replace("_objc_msgSend(", "objc_msgSend(")
        code = _rewrite_objc_msgsend_calls(code, floats, sends)

    # 6b. Strip IDA 9.5 synthetic `a1: `, `a2: `, ... parameter labels (keep real ObjC/Swift labels)
    if ": " in code:
        code = _sub_outside_strings(
            r"(?<=[\(,])\s*a\d+:\s*", lambda m: " " if m.group(0).startswith(" ") else "", code
        )

    # 6c. Generic Swift/iOS runtime & UIKit expression cleanups
    if "swift_unknownObjectWeakLoadStrong(" in code:
        code = re.sub(
            r"(?:\([A-Za-z0-9_*\s]+\)\s*)?_?swift_unknownObjectWeakLoadStrong\(\s*(?:ref:\s*)?(?:\(void\s*\*\)\s*)?\(?([^)]+?)\)?\s*\)",
            r"swift_weakLoadStrong(\1)",
            code,
        )
    if "&classRef_" in code:
        code = re.sub(
            r"\bsub_[0-9A-Fa-f]+\(\s*0\s*,\s*&qword_[0-9A-Fa-f]+\s*,\s*&classRef_([A-Za-z_]\w*)\s*\)",
            r"\1.self",
            code,
        )
    if "_colorLiteralRed:" in code:
        code = re.sub(
            r"`UIColor\.init\(_colorLiteralRed:green:blue:alpha:\)`\(\s*(?:self:\s*[^,]+,\s*)?(?:_colorLiteralRed:\s*)?([^,]+),\s*(?:green:\s*)?([^,]+),\s*(?:blue:\s*)?([^,]+),\s*(?:alpha:\s*)?([^)]+)\)",
            r"UIColor(red: \1, green: \2, blue: \3, alpha: \4)",
            code,
        )
    if "`enum case for " in code:
        code = re.sub(r"\(OpaqueValuePtr\)\s*`enum case for ([^`]+)`", r"`\1`", code)
        code = code.replace("`enum case for ", "`")
    if "+ 104))" in code and "Swift::Metadata" in code:
        code = re.sub(
            r"\(\*\(void\s*\([^)]*\*\*\)\([^)]*Swift::Metadata\s*\*\)\)\([A-Za-z_]\w*\s*\+\s*104\)\)\(([^,]+),\s*([^,]+),\s*[^)]+\)",
            r"swift_initEnum(\1, \2)",
            code,
        )
    if "(unsigned __int8)" in code:
        code = re.sub(r"\(unsigned __int8\)([A-Za-z_]\w*\.[A-Za-z_]\w*)", r"\1", code)
    if "*(id *)(" in code:
        code = re.sub(r"\*\(id\s*\*\)\(([^)]+)\)\.([A-Za-z_]\w*)\(", r"(*(id *)(\1)).\2(", code)

    if 'Swift::String("' in code or '__SwiftStr("' in code:
        code = re.sub(r'(?:\bSwift::String|__SwiftStr)\(("([^"\\]|\\.)*")\)', r"\1", code)
    if 'String._bridgeToObjectiveC()("' in code:
        code = re.sub(r'(?:\((?:void\s*\*|id|NSString\s*\*?)\)\s*)?String\._bridgeToObjectiveC\(\)\(("([^"\\]|\\.)*")\)', r"\1", code)
    if "*(Swift::String *)" in code:
        code = re.sub(r"\*\(Swift::String\s*\*\)\s*&?\s*([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+)", r"\1", code)
    if ".self.alloc()" in code:
        code = code.replace(".self.alloc()", ".alloc()")

    # 6d. Strip redundant leading `(void *)` / `(id)` cast right after `= ` and replace `nullptr` -> `nil`
    if "= (" in code:
        code = re.sub(r"=\s*\((?:void\s*\*|id)\)\s*", "= ", code)
    if "nullptr" in code:
        code = _sub_outside_strings(r"\bnullptr\b", lambda _m: "nil", code)

    # 7. Helpful inline decoding hints (Base64 & Swift utf8CString +32 buffer header)
    b64_hint = decode_base64_hint(code)
    if b64_hint and b64_hint not in comment:
        comment = ("%s  /* %s */" % (comment, b64_hint)) if comment else ("// %s" % b64_hint)
    if "+ 32)" in code and "fopen(" in code and "utf8CString" not in comment:
        cstr_note = "Swift utf8CString (+0x20 header)"
        comment = ("%s  /* %s */" % (comment, cstr_note)) if comment else ("// %s" % cstr_note)

    if code == original_code and comment == original_comment:
        return plain_line, False

    if comment:
        return "%s  %s" % (code, comment), True
    return code, True


# ---------------------------------------------------------------------------
# IDA Color / Address Tag Preservation & Re-colorization
# ---------------------------------------------------------------------------
_RECOLOR_TOKEN_RE = re.compile(
    r'"(?:\\.|[^"\\])*"'          # double-quoted string literal
    r"|`[^`]+`"                   # backticked Swift demangled symbol
    r"|/\*.*?\*/"                 # inline block comment
    r"|//.*$"                     # trailing line comment
    r"|\b0[xX][0-9A-Fa-f]+[uUlL]*\b"  # hex literal
    r"|\b\d+(?:\.\d+)?[uUlLfF]*\b"    # decimal/float literal
    r"|\b[A-Za-z_]\w*\b"          # identifier
)
_C_KEYWORDS = frozenset((
    "if", "else", "while", "for", "do", "switch", "case", "default",
    "return", "break", "continue", "goto", "nullptr", "NULL", "true", "false",
    "void", "int", "char", "bool", "float", "double",
))


def extract_ida_tag_context(
    tagged_line: str,
    addr_size: int = COLOR_ADDR_SIZE_64,
) -> Tuple[str, Dict[str, str]]:
    """Extract the leading COLOR_ADDR anchor and identifier -> tagged_span map from an IDA line.

    This preserves Hex-Rays cursor-to-EA sync, double-click navigation, rename (N),
    and syntax colors when Clean Mode rewrites a line.
    """
    leading_addr = ""
    token_tags: Dict[str, str] = {}
    if not tagged_line:
        return leading_addr, token_tags

    n = len(tagged_line)
    i = 0
    current_addr = ""
    current_color = ""
    buf_chars: List[str] = []
    buf_color = ""
    buf_addr = ""

    def _flush_buf():
        if not buf_chars:
            return
        text = "".join(buf_chars)
        # Extract identifier tokens from this uniform-tag span
        for m in re.finditer(r"`[^`]+`|\b[A-Za-z_]\w*\b", text):
            ident = m.group(0)
            # Skip synthetic parameter-label tokens like a1/a2/a3 followed by ':'
            end_pos = m.end()
            if end_pos < len(text) and text[end_pos] == ":":
                continue
            if ident not in token_tags and (buf_color or buf_addr):
                wrapped = ident
                if buf_color:
                    wrapped = COLOR_ON + buf_color + wrapped + COLOR_OFF + buf_color
                if buf_addr:
                    wrapped = COLOR_ON + COLOR_ADDR + buf_addr + wrapped + COLOR_OFF + COLOR_ADDR
                token_tags[ident] = wrapped
        buf_chars.clear()

    while i < n:
        ch = tagged_line[i]
        if ch == COLOR_ON and i + 1 < n:
            _flush_buf()
            code = tagged_line[i + 1]
            if code == COLOR_ADDR:
                addr_val = tagged_line[i + 2 : i + 2 + addr_size]
                if len(addr_val) == addr_size:
                    current_addr = addr_val
                    if not leading_addr:
                        leading_addr = COLOR_ON + COLOR_ADDR + addr_val
                i += 2 + addr_size
            elif 0x01 <= ord(code) <= 0x27:
                # Only preserve standard 1-byte IDA SCOLOR_* codes; ignore extended tags.
                current_color = code
                i += 2
            else:
                current_color = ""
                i += 2
        elif ch == COLOR_OFF and i + 1 < n:
            _flush_buf()
            code = tagged_line[i + 1]
            if code == COLOR_ADDR:
                current_addr = ""
                i += 2
            else:
                if current_color == code:
                    current_color = ""
                i += 2
        elif ch == COLOR_ESC and i + 1 < n:
            if not buf_chars:
                buf_color = current_color
                buf_addr = current_addr
            buf_chars.append(tagged_line[i + 1])
            i += 2
        elif ch == COLOR_INV:
            i += 1
        else:
            if not buf_chars:
                buf_color = current_color
                buf_addr = current_addr
            buf_chars.append(ch)
            i += 1
    _flush_buf()
    return leading_addr, token_tags


def recolor_cleaned_line(
    cleaned_plain: str,
    leading_addr: str = "",
    token_tags: Optional[Dict[str, str]] = None,
) -> str:
    """Re-apply preserved IDA COLOR_ADDR/color tags and syntax highlighting to a cleaned line."""
    if not cleaned_plain:
        return cleaned_plain
    ttags = token_tags or {}

    def _repl(match: re.Match) -> str:
        tok = match.group(0)
        if tok.startswith('"'):
            return COLOR_ON + SCOLOR_STRING + tok + COLOR_OFF + SCOLOR_STRING
        if tok.startswith("//") or tok.startswith("/*"):
            return COLOR_ON + SCOLOR_AUTOCMT + tok + COLOR_OFF + SCOLOR_AUTOCMT
        if tok.startswith("`"):
            return ttags.get(tok, tok)
        if tok[0].isdigit():
            return COLOR_ON + SCOLOR_NUMBER + tok + COLOR_OFF + SCOLOR_NUMBER
        if tok in ttags:
            return ttags[tok]
        if tok in _C_KEYWORDS:
            return COLOR_ON + SCOLOR_KEYWORD + tok + COLOR_OFF + SCOLOR_KEYWORD
        return tok

    colored = _RECOLOR_TOKEN_RE.sub(_repl, cleaned_plain)
    if leading_addr and (COLOR_ON + COLOR_ADDR) not in colored:
        return leading_addr + colored
    return colored


_CONTROL_FLOW_START_RE = re.compile(r"^\s*(?:if|else\s+if|while|for|switch)\s*\(")


def can_start_multiline_clean_merge(plain_line: str) -> bool:
    """Conservatively check if a line is the start of a multi-line call safe to merge."""
    if not plain_line or "{" in plain_line or "}" in plain_line:
        return False
    code, comment = _split_code_and_comment(plain_line)
    if comment:
        return False
    if _CONTROL_FLOW_START_RE.match(code):
        return False
    if _paren_balance(code) <= 0:
        return False
    # Must look like a call expression (has `(` and does not end with `;`)
    return "(" in code and not code.rstrip().endswith(";")


def try_merge_multiline_statement(
    plain_lines: Sequence[str],
    start_idx: int,
    max_span: Optional[int] = None,
) -> Optional[Tuple[str, int]]:
    """Conservatively merge a multi-line ObjC/Swift call into one line.

    Scans dynamically until parentheses balance (`balance == 0`) or a structural
    boundary (`{`, `}`, blank line, comment, or unexpected `;`) is reached.
    Returns (merged_plain_line, end_idx_exclusive) or None if unsafe/incomplete.
    """
    n_lines = len(plain_lines)
    if start_idx >= n_lines:
        return None
    first = plain_lines[start_idx]
    if not can_start_multiline_clean_merge(first):
        return None
    indent = first[: len(first) - len(first.lstrip(" "))]
    parts = [first.strip()]
    balance = _paren_balance(first)
    limit = n_lines if max_span is None else min(n_lines, start_idx + max_span)

    for j in range(start_idx + 1, limit):
        nxt = plain_lines[j]
        if not nxt or "{" in nxt or "}" in nxt:
            return None
        code, comment = _split_code_and_comment(nxt)
        if comment:
            return None
        stripped = code.strip()
        parts.append(stripped)
        balance += _paren_balance(code)
        if balance < 0:
            return None
        if balance == 0:
            merged = indent + " ".join(parts)
            merged = _sub_outside_strings(r"\(\s+", lambda _m: "(", merged)
            merged = _sub_outside_strings(r"\s+\)", lambda _m: ")", merged)
            if merged.rstrip().endswith(";"):
                return merged, j + 1
            return None
        # If a semicolon appears while parentheses are still open, abort
        if stripped.endswith(";"):
            return None
    return None


_IF_NULL_CHECK_RE = re.compile(r"^(\s*)if\s*\(\s*([A-Za-z_]\w*)\s*==\s*(?:nullptr|nil|0)\s*\)\s*$")
_BREAK_TRAP_RE = re.compile(r"^\s*__break\s*\(\s*1u?\s*\)\s*;\s*$")


def try_collapse_clean_block(
    plain_lines: Sequence[str],
    start_idx: int,
) -> Optional[Tuple[Optional[str], int]]:
    """Collapse boilerplate multi-line blocks in Clean Mode.

    1. Empty `else { }` block -> returns (None, next_idx) to omit completely.
    2. 2-line Swift force-unwrap trap:
           if ( v25 == nullptr )
             __break(1u);
       -> returns ("  if ( v25 == nil ) __break(1u);", start_idx + 2)
    """
    n = len(plain_lines)
    if start_idx >= n:
        return None
    cur = plain_lines[start_idx].strip()

    if cur == "else" and start_idx + 2 < n:
        if plain_lines[start_idx + 1].strip() == "{" and plain_lines[start_idx + 2].strip() == "}":
            return None, start_idx + 3

    m = _IF_NULL_CHECK_RE.match(plain_lines[start_idx])
    if m and start_idx + 1 < n and _BREAK_TRAP_RE.match(plain_lines[start_idx + 1]):
        indent, var_name = m.group(1), m.group(2)
        return "%sif ( %s == nil ) __break(1u);" % (indent, var_name), start_idx + 2

    return None


# ---------------------------------------------------------------------------
# Whole-Function Structural Clean Mode Passes
# ---------------------------------------------------------------------------
_IVAR_TOKEN_ASSIGN_RE = re.compile(
    r"^\s*([A-Za-z_]\w*)\s*=\s*(OBJC_IVAR_[A-Za-z0-9_$.]+)\s*;\s*$"
)
_PROP_ADDR_ALIAS_RE = re.compile(
    r"^\s*([A-Za-z_]\w*)\s*=\s*&\s*([A-Za-z_]\w*\.[A-Za-z_]\w*)\s*;\s*$"
)
_SIMPLE_VAR_ALIAS_RE = re.compile(
    r"^\s*([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*)\s*;\s*$"
)
_BRIDGE_FROM_OBJC_CALL_RE = re.compile(
    r"^(\s*)([A-Za-z_]\w*)\s*=\s*`static String\._unconditionallyBridgeFromObjectiveC\(_:\)`\(([^)]*)\)\s*;\s*$"
)
_FASTPATH_EQ_IF_RE = re.compile(
    r"^(\s*)if\s*\(\s*\(([A-Za-z_]\w*),\s*([A-Za-z_]\w*)\)\s*==\s*(\"[^\"]*\")\s*\)\s*$"
)
_SMOL_CHECK_CALL_RE = re.compile(
    r"^\s*([A-Za-z_]\w*)\s*=\s*`_stringCompareWithSmolCheck\(_:_:expecting:\)`\(\s*([A-Za-z_]\w*),\s*([A-Za-z_]\w*),\s*(\"[^\"]*\"),\s*0\s*\)\s*;\s*$"
)
_SMOL_BIT_IF_RE = re.compile(
    r"^(\s*)if\s*\(\s*\(\s*([A-Za-z_]\w*)\s*&\s*1\s*\)\s*==\s*0\s*\)\s*$"
)
_VWT_DESTROY_FN_PTR_RE = re.compile(
    r"^\s*([A-Za-z_]\w*)\s*=\s*(?:"
    r"\*\(void\s*\([^)]*\*\*\)\([^)]*Swift::Metadata\s*\*\)\)\([A-Za-z_]\w*\s*\+\s*8\)"
    r"|(?:\((?:[^()]|\([^()]*\))*\)\s*)?[A-Za-z_]\w*->destroy"
    r")\s*;\s*$"
)
_VWT_ASSIGN_DESTROY_CALL_RE = re.compile(
    r"^\s*([A-Za-z_]\w*)\s*=\s*\(\([A-Za-z0-9_*\s]+\([A-Za-z0-9_*\s]+\)\([^)]*Swift::Metadata\s*\*\)\)\s*[A-Za-z_]\w*->destroy\)\([^;]+\)\s*;\s*$"
)
_LOCAL_DECL_LINE_RE = re.compile(
    r"^\s*(?!(?:return|goto)\b)(?:const\s+|unsigned\s+|signed\s+|struct\s+)*[A-Za-z_$][A-Za-z0-9_:$]*[\s\*]+"
    r"(?:\(\s*[A-Za-z_]*\s*\*+\s*([A-Za-z_]\w*)\s*\)\s*\([^;]*\)|([A-Za-z_]\w*)(?:\[[0-9]+\])?)\s*;\s*(?://.*)?$"
)
_PROLOGUE_DEAD_ASSIGN_RE = re.compile(
    r"^\s*([A-Za-z_]\w*)\s*=\s*(?:\([A-Za-z0-9_*:\s]+\)\s*)?(?:"
    r"[A-Za-z0-9_.]+\.self"
    r"|[A-Za-z_]\w*\[-1\]\.kind"
    r"|\*\(_QWORD\s*\*\)\([A-Za-z_]\w*(?:\[-1\]\.kind)?\s*\+\s*64\)"
    r"|[A-Za-z_]\w*->size"
    r"|swift_alloca\([^)]+\)"
    r")\s*;\s*$"
)


def _find_matching_brace_line(lines: Sequence[str], open_brace_idx: int) -> int:
    """Find matching `}` line index for `{` on `open_brace_idx`."""
    depth = 0
    for k in range(open_brace_idx, len(lines)):
        s = lines[k].strip()
        if s == "{":
            depth += 1
        elif s == "}":
            depth -= 1
            if depth == 0:
                return k
        else:
            in_q: Optional[str] = None
            esc = False
            for ch in s:
                if in_q:
                    if esc:
                        esc = False
                    elif ch == "\\":
                        esc = True
                    elif ch == in_q:
                        in_q = None
                    continue
                if ch in ('"', "'"):
                    in_q = ch
                elif ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
            if depth == 0 and k >= open_brace_idx:
                return k
    return -1


_INC_DEC_RE = re.compile(r"(?:\+\+|--)\s*([A-Za-z_]\w*)|\b([A-Za-z_]\w*)\s*(?:\+\+|--)")
# `LOBYTE(x) = ...`, `HIDWORD(x) = ...`
_PARTIAL_WRITE_RE = re.compile(r"\b_?[A-Z][A-Z0-9_]*\(\s*([A-Za-z_]\w*)\s*\)\s*(?:[-+*/%|&^]|<<|>>)?=(?!=)")
# Members of by-value structs. Other `x.name = ...` are property stores through a pointer.
_STRUCT_FIELD_WRITE_RE = re.compile(
    r"^\s*([A-Za-z_]\w*)\.(?:_object|_countAndFlagsBits|value_word|value|state|receiver|super_class|n\d+_\w+)\b[^=]*=(?!=)"
)
_ANY_WRITE_RE = re.compile(
    r"(?<![\w.>$&])([A-Za-z_]\w*)(?:\.\w+)*\s*(=(?!=)|(?:[-+*/%|&^]|<<|>>)=)"
)


def _indirect_writes(code: str) -> List[str]:
    """Variables changed other than by one plain statement-level `x = ...`."""
    code = _blank_literals(code)
    out = [m.group(1) or m.group(2) for m in _INC_DEC_RE.finditer(code)]
    out.extend(_PARTIAL_WRITE_RE.findall(code))
    for m in _ANY_WRITE_RE.finditer(code):
        before = code[: m.start()].rstrip()
        if before.endswith((")", "*")):
            continue  # `*(T *)p = x` writes through p, not to p
        if m.group(2) != "=" or before:
            out.append(m.group(1))
    return out


def _count_all_lhs_writes(items: Sequence[Tuple[str, int]], start_idx: int) -> Dict[str, int]:
    """Count how many times each variable itself is written to (or has its address taken)."""
    writes: Dict[str, int] = {}
    lhs_re = re.compile(r"^\s*([A-Za-z_]\w*)(?:\.[A-Za-z_]\w*)?\s*=(?!=)")
    for txt, _ in items[start_idx:]:
        code, _ = _split_code_and_comment(txt)
        m = lhs_re.match(code)
        if m:
            v = m.group(1)
            writes[v] = writes.get(v, 0) + 1
        for v in _indirect_writes(code):
            writes[v] = writes.get(v, 0) + 2
        for m_ref in re.finditer(r"&\s*([A-Za-z_]\w*)\b", code):
            vr = m_ref.group(1)
            writes[vr] = writes.get(vr, 0) + 2
    return writes


_TYPE_SIZES = (
    (re.compile(r"\*"), 8),
    (re.compile(r"\b(?:_BYTE|char|bool|BOOL|__int8|_BOOL1)\b"), 1),
    (re.compile(r"\b(?:_WORD|__int16|short)\b"), 2),
    (re.compile(r"\b(?:_DWORD|__int32|int|float)\b"), 4),
    (re.compile(r"\b(?:_QWORD|__int64|double|id|Class|SEL|Swift::OpaqueValue)\b"), 8),
    (re.compile(r"\b(?:__int128|_OWORD|objc_super|Swift::String|CGSize|CGPoint|NSRange)\b"), 16),
    (re.compile(r"\bCGRect\b"), 32),
)


_FLOAT_LOCAL_RE = re.compile(r"(?:^\s*|[(,]\s*)(?:double|float|CGFloat|__n128)\s+([A-Za-z_]\w*)(?=\s*[;,)])")
_STACK_LOCATION_RE = re.compile(r"//\s*\[(?:xsp|rsp|esp|sp)([+-])([0-9A-Fa-f]+)h\]")
_REGISTER_LOCATION_RE = re.compile(r"//\s*[xw](\d+)(?![\w.:])")
# Other registers, flags, register pairs, and structs scattered over registers only.
_OTHER_REGISTER = (
    r"(?:[xwvqdshbt]\d+|kr[0-9A-F]+|[zcnvospa]f|cc|off|fp|lr|sp"
    r"|[re]?[abcd]x|[abcd][lh]|[re]?(?:si|di|bp|sp)|(?:si|di|bp|sp)l|r\d+[dwb]?|[xyz]mm\d+|st\d+)"
)
_OTHER_LOCATION_RE = re.compile(
    r"//\s*(?:%s(?:_\d+)?(?:\^\d+)?|[0-9A-F]+:%s(?:_\d+)?\.\d+(?:,[0-9A-F]+:%s(?:_\d+)?\.\d+)*)(?=\s|$)"
    % ((_OTHER_REGISTER,) * 3)
)


class Local(NamedTuple):
    """Where a local variable lives. `kind` is "stack", "register", "other" or "unknown"."""

    kind: str
    position: int = 0  # stack offset or number of a general-purpose register
    size: Optional[int] = None
    is_array: bool = False


class FunctionFacts(NamedTuple):
    """What has to be known about a function before any of its lines may be hidden."""

    floats: FrozenSet[str]
    locals: Dict[str, Local]
    reliable: bool  # False if the location of any declared local is unknown
    # (selector, argument count) -> how each argument is passed: "general" or "float" register,
    # "typed" by a prototype, or None if unknown. The whole value is None if calls disagree.
    sends: Dict[Tuple[str, int], Optional[Tuple[Optional[str], ...]]] = {}


_DECLARED_NAME_RE = re.compile(r"^\s+\S.*?\b([A-Za-z_]\w*)\)?(?:\[\d+\])*(?:\([^;]*\))?;")


def declared_locals(plain_lines: Sequence[str]) -> Tuple[Dict[str, str], bool]:
    """Declaration line of every local variable, and whether all declarations could be read."""
    out: Dict[str, str] = {}
    start = next((i + 1 for i, t in enumerate(plain_lines) if t.strip() == "{"), len(plain_lines))
    body = plain_lines[start:]
    if not any(not line.strip() for line in body):
        return out, not any(_LOCAL_DECL_LINE_RE.match(line) for line in body[:1])  # no locals
    for line in body:
        if not line.strip():
            return out, True  # a blank line separates the declarations from the code
        m = _DECLARED_NAME_RE.match(line)
        if not m or not (_LOCAL_DECL_LINE_RE.match(line) or re.search(r";\s*//", line)):
            break
        out[m.group(1)] = line
    return out, False


def facts_from_text(plain_lines: Sequence[str]) -> FunctionFacts:
    """Read the facts from the declarations and their location comments."""
    declared, complete = declared_locals(plain_lines)
    found: Dict[str, Local] = {}
    for name, line in declared.items():
        decl = line.split("//")[0]
        m_array = re.search(r"\[(\d+)\]\s*;", decl)
        count = int(m_array.group(1)) if m_array else 1
        size = next((sz * count for rx, sz in _TYPE_SIZES if rx.search(decl)), None)
        m_stack, m_register = _STACK_LOCATION_RE.search(line), _REGISTER_LOCATION_RE.search(line)
        if m_stack:
            kind, position = "stack", int(m_stack.group(1) + m_stack.group(2), 16)
        elif m_register:
            kind, position = "register", int(m_register.group(1))
        else:
            kind, position = "other" if _OTHER_LOCATION_RE.search(line) else "unknown", 0
        found[name] = Local(kind, position, size, bool(m_array))
    head = [t for t in plain_lines[: next((i for i, t in enumerate(plain_lines) if t.strip() == "{"), 0)]]
    floats = {n for t in head + list(declared.values()) for n in _FLOAT_LOCAL_RE.findall(t.split("//")[0])}
    return FunctionFacts(frozenset(floats), found, complete and all(v.kind != "unknown" for v in found.values()))


def _find_protected_stack_block_vars(
    items: Sequence[Tuple[str, int]],
    stmt_start: int,
    facts: FunctionFacts,
) -> set:
    """Stack variables whose stores may be read through memory although their name is never used.

    Hex-Rays splits blocks and structs on the stack into separate locals and passes only the
    address of the first one, so everything contiguous with an escaping base must be kept.
    """
    if not facts.reliable:
        return set(facts.locals)
    fn_rhs_re = re.compile(r"^\s*([A-Za-z_]\w*)\s*=\s*(?:&?\s*)?(?:sub_|nullsub_)[0-9A-Fa-f]+\s*;\s*$")
    protected = set()
    body = []
    for txt, _ in items[stmt_start:]:
        m_fn = fn_rhs_re.match(txt)
        if m_fn:
            protected.add(m_fn.group(1))
        code, _ = _split_code_and_comment(txt)
        body.append(_blank_literals(code))
    text = "\n".join(body)
    one_word = r"(?:_QWORD|_DWORD|_WORD|_BYTE|double|float|CGFloat|id|(?:unsigned )?__int\d\d?|[^()]*\*) \*"
    for base in re.findall(r"\*\((?!%s\))[^()]+\*\)&([A-Za-z_]\w*)" % one_word, text):
        # Both words are read, and the second one is a separate local in the next register.
        first = facts.locals.get(base)
        if first and first.kind == "register":
            protected.update(
                n for n, v in facts.locals.items() if v.kind == "register" and v.position == first.position + 1
            )
    addressed = set(re.findall(r"&\s*([A-Za-z_]\w*)", text))
    # An array decays to its address when it is mentioned without a subscript.
    bare = set(re.findall(r"(?<![\w.>])([A-Za-z_]\w*)\b(?!\s*\[)", text))

    reach: Optional[int] = None  # end offset of the current escaping object
    decls = sorted(
        ((v.position, v.size, n, v.is_array) for n, v in facts.locals.items() if v.kind == "stack"),
        key=lambda d: d[0],
    )
    escaping = []
    for pos, (off, size, name, is_array) in enumerate(decls):
        if size is None:
            size = decls[pos + 1][0] - off if pos + 1 < len(decls) else 0
        # Alignment padding, and locals Hex-Rays optimised away, leave small holes.
        contiguous = reach is not None and off <= reach + 8
        if contiguous:
            protected.add(name)
        if contiguous or name in addressed or (is_array and name in bare):
            escaping.append((off, off + size, name))
            reach = max(reach or 0, off + size) if contiguous else off + size
        else:
            reach = None
    for off, size, name, _ in decls:
        # A union member that starts before the escaping one.
        if any(off < end and start < off + (size or 1) and name != other for start, end, other in escaping):
            protected.add(name)
    return protected


_SMOL_FAILED_IF_RE = re.compile(
    r"^if\s*\(\s*\(`_stringCompareWithSmolCheck\(_:_:expecting:\)`\([^()&|]*\)\s*&\s*1\)\s*==\s*0\s*\)$"
)


def _is_word_of(value: int, text: str) -> bool:
    """True if `value` can be one of the two words of the Swift String `text`."""
    data = text.encode("utf-8")
    if len(data) <= 15:
        word0, word1 = struct.unpack("<QQ", data.ljust(15, b"\0") + bytes([0xA0 | len(data)]))
        return value == word0 or _same_string_word1(value, word1)
    return value & 0xFFFFFFFFFFFF == len(data) or value >> 56 == 0x80


def _is_plain_smol_fallback(condition: str, fast_cond: str, before: Sequence[str]) -> bool:
    """True if `condition` is `fast_cond || slow path` and everything shown of the slow path agrees.

    Hex-Rays may show only some of the words, or group them into `Swift::String` variables.
    """
    m_fast = re.match(r'^\(([\w.]+), ([\w.]+)\) == "(.*)"$', fast_cond)
    if not m_fast or not condition.startswith("if ( " + fast_cond):
        return False
    slow = condition[len("if ( " + fast_cond) :]
    m_call = re.search(r"`_stringCompareWithSmolCheck\(_:_:expecting:\)`\(([^()]*(?:\(Swift::String \*\)[^()]*)*)\) & 1\) != 0[ )]*$", slow)
    if not m_call or "&&" in _blank_literals(slow) or _blank_literals(slow).count("||") != 1:
        return False
    if len(_CALLEE_RE.findall(_blank_literals(slow))) != 1:
        return False
    inline = slow[: m_call.start()]
    if any("." not in target for target in re.findall(r"([\w.]+) = ", _blank_literals(inline))):
        return False  # assigns a plain variable that later code may read
    args = [re.sub(r"^\w+: ", "", a) for a in _split_top_level_args(m_call.group(1))]
    if not args or len(args) > 3:
        return False
    text, operands = m_fast.group(3), m_fast.groups()[:2]
    history = "\n".join(before) + "\n" + inline

    def agrees(expr: str, depth: int = 0) -> bool:
        expr = re.sub(r"/\*.*?\*/", "", expr).strip()
        expr = re.sub(r"^(?:\*\(Swift::String \*\)&|\([\w ]+\**\))\s*", "", expr)
        if expr in operands or expr == '"%s"' % text:
            return True
        value = parse_pseudocode_uint64(expr)
        if value is not None:
            return _is_word_of(value, text)
        if depth == 2 or not re.match(r"^\w+$", expr):
            return False
        last = {}
        for m in re.finditer(r'(?<![\w.])%s(\.\w+)? = ("(?:\\.|[^"\\])*"|[^;,\n]+)' % expr, history):
            last[m.group(1)] = m.group(2)
        return bool(last) and all(agrees(v, depth + 1) for v in last.values())

    return all(agrees(a) for a in args[:2])


def _same_literal(fast_cond: str, slow_lines: Sequence[str]) -> bool:
    """False if the slow path visibly compares against another literal than the fast path."""
    literal = re.search(r'"(?:\\.|[^"\\])*"', fast_cond)
    found = re.findall(r'"(?:\\.|[^"\\])*"', "\n".join(re.sub(r"/\*.*?\*/", "", ln) for ln in slow_lines))
    return bool(literal) and all(f == literal.group(0) for f in found)


def _is_inside_loop(lines: Sequence[str], idx: int) -> bool:
    """True if line `idx` is nested in anything other than plain `if`/`else` blocks."""
    for k in range(idx - 1, 0, -1):
        if lines[k].strip() != "{" or _find_matching_brace_line(lines, k) <= idx:
            continue
        if lines[k].startswith("{"):
            return False  # function body
        # Long conditions wrap, so walk up to the line that opens the parentheses.
        balance = 0
        header = ""
        for h in range(k - 1, -1, -1):
            header = lines[h].strip()
            balance += _paren_balance(header)
            if header and balance >= 0:
                break
        if not re.match(r"(?:if|else)\b", header):
            return True
    return False


def _is_repeated(lines: Sequence[str], idx: int) -> bool:
    """True if line `idx` can run more than once (structured loop or backward goto)."""
    if _is_inside_loop(lines, idx):
        return True
    labels = {m.group(1) for t in lines[:idx] for m in [re.match(r"\s*(LABEL_\d+)\s*:", t)] if m}
    return any(m.group(1) in labels for t in lines[idx:] for m in re.finditer(r"\bgoto\s+(LABEL_\d+)", t))


_GCD_ASYNC_RE = re.compile(r"`OS_dispatch_queue\.(async|asyncAfter)\(([^`]*)\)`(?:\))?\(")
_ASSIGN_RE = re.compile(r"^([A-Za-z_]\w*)((?:\[\d+\])|(?:\.value_word))?\s*=(?!=)\s*(.+);$")
_FN_VALUE_RE = re.compile(r"^(?:\([^`]*\)\s*)?&?((?:sub_|nullsub_)[0-9A-Fa-f]+)$")
_GCD_SCAN_LINES = 70


def _strip_casts(expr: str) -> str:
    return re.sub(r"^(?:\([A-Za-z_][\w:\s]*\**\s*\)\s*)+", "", expr.strip())


def _fold_gcd_call(
    done: List[Tuple[str, int]],
    call: Tuple[str, int],
    following: Sequence[Tuple[str, int]],
    facts: FunctionFacts,
) -> Optional[List[Tuple[str, int]]]:
    """Fold the block setup in front of a GCD call; None unless the block is fully understood.

    A setup line is removed only if it is known boilerplate and defines nothing that a
    remaining line still reads.
    """
    if not facts.reliable:
        return None  # a capture may live in a local whose place is unknown
    txt, oidx = call
    m_call = _GCD_ASYNC_RE.search(txt)
    if not m_call:
        return None
    close = _find_matching_paren(txt, m_call.end() - 1)
    if close == -1:
        return None
    args = _split_top_level_args(txt[m_call.end() : close])
    is_after = m_call.group(1) == "asyncAfter"
    queue_arg = _strip_casts(args.pop(0)[5:]) if args and args[0].startswith("self:") else None
    if not args:
        return None
    exec_var = _strip_casts(args[-1])
    group = None
    if m_call.group(2).startswith("group:") and _strip_casts(args[0]) not in ("0", "0LL", "nil", "nullptr"):
        group = args[0]

    body_open = next((i + 1 for i, (t, _) in enumerate(done) if t.strip() == "{"), 0)
    offsets = {n: v.position for n, v in facts.locals.items() if v.kind == "stack"}
    stmt_start = body_open
    declared = set()
    while stmt_start < len(done):
        m_d = _LOCAL_DECL_LINE_RE.match(done[stmt_start][0])
        if done[stmt_start][0].strip() and not m_d:
            break
        if m_d:
            declared.add(m_d.group(1) or m_d.group(2))
        stmt_start += 1

    removable = set()
    slots: Dict[int, str] = {}
    base: Optional[str] = None
    block_var: Optional[str] = None
    block_idx = -1
    work_item: Optional[str] = None
    work_idx = -1
    main_vars = set()
    copies: Dict[str, str] = {}
    qos: Optional[str] = None
    global_vars = set()
    delay: Optional[str] = None
    saw_now = False
    context: Optional[str] = None
    context_lines: List[int] = []

    def _slot_of(name: str, sub: Optional[str]) -> Optional[int]:
        if base is None:
            return None
        if name == base:
            return int(sub[1:-1]) if sub and sub.startswith("[") else 0
        if sub is None and name in offsets and base in offsets:
            delta = offsets[name] - offsets[base]
            if 0 < delta < 0x100 and delta % 8 == 0:
                return delta // 8
        return None

    for b in range(len(done) - 1, max(body_open, len(done) - _GCD_SCAN_LINES) - 1, -1):
        line = done[b][0].strip()
        if not line or line in ("{", "}") or line.startswith(("if ", "else", "LABEL_", "goto ", "return", "while ", "for ", "do")):
            break
        m_a = _ASSIGN_RE.match(line)
        lhs, sub, rhs = (m_a.group(1), m_a.group(2), m_a.group(3)) if m_a else (None, None, line.rstrip(";"))

        if "_Block_copy(" in line:
            if block_idx != -1:
                break
            m_b = re.search(r"_Block_copy\(\s*(?:aBlock:\s*)?&?\s*([A-Za-z_]\w*)\s*\)", line)
            if not m_b:
                return None
            base, block_var, block_idx = m_b.group(1), lhs, b
            removable.add(b)
            continue
        if lhs and block_idx != -1:
            slot = _slot_of(lhs, sub)
            if slot is not None:
                slots.setdefault(slot, rhs)
                if slot == 5:
                    context = _strip_casts(rhs)
                removable.add(b)
                continue
        if context and re.match(r"^[A-Za-z_]\w*$", context) and (
            (lhs == context and "swift_allocObject(" in rhs)
            or re.match(r"^(?:\*\(.*\b)?%s\b.*[\])]\s*=(?!=)" % re.escape(context), line)
            or re.match(r"^_?swift_unknownObjectWeakInit\(\s*(?:\w+:\s*)?%s\b" % re.escape(context), line)
        ):
            context_lines.append(b)
            continue
        if (lhs and lhs not in declared and not re.match(r"^v\d+$", lhs)) or (
            m_a is None and re.match(r"^[^\"`]*?(?<![=!<>])=(?!=)", line)
        ):
            continue  # stores to a global, property or pointer: visible to other code

        if "OS_dispatch_queue.main.getter" in line:
            if lhs:
                main_vars.add(lhs)
            elif queue_arg is None:
                main_vars.add("")
            removable.add(b)
        elif "OS_dispatch_queue.global(qos:)" in line:
            global_vars.add(lhs or "")
            removable.add(b)
        elif "DispatchQoS.QoSClass." in line and ".self" not in line:
            m_q = re.search(r"DispatchQoS\.QoSClass\.([A-Za-z_]\w*)", line)
            if qos is None and m_q:
                qos = "." + m_q.group(1)
            removable.add(b)
        elif "`DispatchWorkItem.init(" in line:
            work_item, work_idx = lhs, b
            removable.add(b)
        elif "`static DispatchTime.now()`" in line:
            saw_now = True
            removable.add(b)
        elif "`+ infix(_:_:)`(" in line:
            open_p = line.index("`(", line.index("`+ infix")) + 1
            close_p = _find_matching_paren(line, open_p)
            infix_args = _split_top_level_args(line[open_p + 1 : close_p]) if close_p != -1 else []
            if len(infix_args) < 2:
                return None
            if delay is None:
                delay = re.sub(r"^[A-Za-z_]\w*:\s*", "", infix_args[-1])
            removable.add(b)
        elif (
            "classRef_OS_dispatch_queue" in line
            or "OS_dispatch_queue.self" in line
            or "DispatchWorkItem.self" in line
            or "DispatchWorkItem_md" in line
            or "DispatchQoS.unspecified" in line
            or "SetAlgebra.init" in line
            or "_swiftEmptyArrayStorage" in line
            or "__swift_get_error()" in line
            or "->destroy" in line
            or re.match(r"^destroy\s*\([^;]+\)\s*;$", line)
            or re.match(r"^DispatchTime\w*\s*=", line)
            or ("protocol conformance descriptor" in line and re.match(r"^(?:v\d+\s*=\s*)?sub_[0-9A-Fa-f]+\(", line))
            or re.match(r"^(?:v\d+\s*=\s*)?sub_[0-9A-Fa-f]+\(&unk_[0-9A-Fa-f]+,\s*&unk_[0-9A-Fa-f]+\)\s*;$", line)
            or re.match(r"^v\d+\s*=\s*sub_[0-9A-Fa-f]+\((?:&qword_[0-9A-Fa-f]+,\s*&unk_[0-9A-Fa-f]+,\s*&unk_[0-9A-Fa-f]+)\);$", line)
            or (block_idx == -1 and re.match(r"^v\d+\s*=\s*sub_[0-9A-Fa-f]+\(\s*(?:0|v\d+)?\s*\);$", line))
        ):
            removable.add(b)
        elif lhs and sub is None and re.match(r"^[A-Za-z_]\w*$", _strip_casts(rhs)) and (
            lhs in offsets or re.match(r"^(?:v\d+|\w+_(?:md|vwt)|error)$", lhs)
        ):
            copies.setdefault(lhs, _strip_casts(rhs))
            removable.add(b)
        elif re.match(r"^(?:v\d+\s*=\s*)?(?:\([^()]*\)\s*)?swift_allocObject\(|^_?swift_unknownObjectWeakInit\(", line) or (
            "static DispatchWorkItemFlags." in line or "static DispatchQoS." in line
        ) or re.match(r"^v\d+\[\d+\]\s*=", line):
            continue  # understood, but it carries information: keep it
        else:
            break

    if block_idx == -1:
        return None
    invoke = _FN_VALUE_RE.match(slots.get(2, ""))
    closure = _FN_VALUE_RE.match(slots.get(4, ""))
    if not invoke or any(n > 5 for n in slots):
        return None
    if closure and 5 in slots:
        handler, thunk = closure.group(1), invoke.group(1)
    elif not any(n >= 4 for n in slots):
        for t, _ in done[stmt_start:]:
            m_a = _ASSIGN_RE.match(t.strip())
            if m_a and (_slot_of(m_a.group(1), m_a.group(2)) or 0) >= 4:
                return None  # captures exist but lie outside the part that was understood
        handler, thunk = invoke.group(1), None
    else:
        return None
    if work_item:
        if exec_var != work_item or (block_var and not re.search(r"\b%s\b" % block_var, done[work_idx][0] + str(copies))):
            # `error` carries the block when Hex-Rays loses the register; accept only that form.
            if exec_var != work_item or not re.search(r"\berror\b", done[work_idx][0]):
                return None
    elif block_var is None or copies.get(exec_var, exec_var) != block_var:
        return None
    if is_after and not saw_now:
        return None

    queue = queue_arg
    if queue is not None and queue in copies and queue not in main_vars | global_vars:
        queue = copies[queue]
    if queue in main_vars or (queue is None and main_vars):
        label = "DispatchQueue.main"
    elif queue in global_vars or (queue is None and global_vars):
        if qos is None:
            return None
        label = "DispatchQueue.global(qos: %s)" % qos
    else:
        label = queue_arg or "DispatchQueue"

    capture = ""
    if closure and context not in ("0", "0LL", "nil", "nullptr", None):
        capture = ", capture: %s" % context
        texts = [done[i][0].strip() for i in context_lines]
        allocs = [t for t in texts if "swift_allocObject(" in t]
        stores = [t for t in texts if "swift_allocObject(" not in t]
        if len(allocs) == 1 and len(stores) == 1:
            m_one = re.match(r"^\w+\[2\]\s*=\s*([A-Za-z_]\w*)\s*;$", stores[0])
            m_weak = re.match(
                r"^_?swift_unknownObjectWeakInit\([^,]*?\+\s*(?:2|16)\s*,\s*(?:\w+:\s*)?([A-Za-z_]\w*)\s*\)\s*;$", stores[0]
            )
            if m_one or m_weak:
                capture = (", capture: %s" % m_one.group(1)) if m_one else (", weakCapture: %s" % m_weak.group(1))
                removable.update(context_lines)

    # Keep every line whose result is still read by something that stays.
    in_loop = any(re.match(r"\s*(?:while|for|do)\b", t) for t, _ in done[body_open:])
    first = min(removable)
    ids = lambda t: set(re.findall(r"(?<![\w.>])[A-Za-z_]\w*", _blank_literals(_split_code_and_comment(t)[0])))
    outside = set()
    for t, _ in following:
        outside |= ids(t)
    if in_loop:
        for t, _ in done[body_open:first]:
            if not _LOCAL_DECL_LINE_RE.match(t):
                outside |= ids(t)
    outside |= ids(capture.replace("capture:", "").replace("weakCapture:", ""))
    if label == queue_arg:
        outside |= ids(label)
    if group:
        outside |= ids(group)
    if delay:
        outside |= ids(delay)
    if work_item:
        outside.discard(work_item)
    while True:
        needed = set(outside)
        for i in range(first, len(done)):
            if i not in removable:
                needed |= ids(done[i][0])
        # Fields next to an escaping struct are read through its address, not by name.
        kept = [it for i, it in enumerate(done) if i not in removable]
        needed |= {
            v
            for v in _find_protected_stack_block_vars(kept + list(following), stmt_start, facts)
            if v != base and _slot_of(v, None) is None and v in offsets
        }
        back = set()
        for i in removable:
            m_a = _ASSIGN_RE.match(done[i][0].strip())
            if m_a and m_a.group(1) in needed:
                back.add(i)
        if not back:
            break
        if block_idx in back or any(
            _slot_of(m.group(1), m.group(2)) is not None
            for i in back
            for m in [_ASSIGN_RE.match(done[i][0].strip())]
            if i < block_idx
        ):
            return None
        removable -= back

    indent = txt[: len(txt) - len(txt.lstrip(" "))]
    note = "  // block thunk: %s" % thunk if thunk and thunk != handler else ""
    deadline = "deadline: .now()%s, " % (" + %s" % delay if delay else "") if is_after else ""
    grp = "group: %s, " % group if group else ""
    method = "asyncAfter" if is_after else "async"
    out = [it for i, it in enumerate(done) if i not in removable]
    if work_item and any(work_item in ids(t) for t, _ in following):
        out.append(("%s%s = DispatchWorkItem(block: %s%s);%s" % (indent, work_item, handler, capture, note), oidx))
        out.append(("%s%s.%s(%s%sexecute: %s);" % (indent, label, method, grp, deadline, work_item), oidx))
    else:
        out.append(("%s%s.%s(%s%sexecute: %s%s);%s" % (indent, label, method, grp, deadline, handler, capture, note), oidx))
    return out


def _is_last_mention_of_literal(items: Sequence[Tuple[str, int]], start: int, idx: int) -> bool:
    """True if removing line `idx` would hide a string literal shown nowhere else.

    Hex-Rays can lose the call argument that consumes a string, which makes it look unused.
    """
    literals = [t for t in re.findall(r'"(?:\\.|[^"\\])*"', items[idx][0]) if t != '""']
    return any(
        not any(lit in t for pos, (t, _) in enumerate(items[start:], start) if pos != idx) for lit in literals
    )


def _count_body_usages(seq: Sequence[Tuple[str, int]], start_i: int) -> Dict[str, int]:
    """Count identifier mentions, ignoring comments, literals, fields and `label:` arguments."""
    counts: Dict[str, int] = {}
    for t, _ in seq[start_i:]:
        code_only, _ = _split_code_and_comment(t)
        code_only = re.sub(r"/\*.*?\*/", "", code_only)
        code_only = _blank_literals(code_only)
        # Hex-Rays prints a ternary as `a ? b : c`, so only a colon without a space marks a label.
        for m_id in re.finditer(r"(?<!\.)(?<!->)\b([A-Za-z_]\w*)\b(?!:(?!:))", code_only):
            w = m_id.group(1)
            counts[w] = counts.get(w, 0) + 1
    return counts


def apply_clean_structural_passes(
    plain_lines: Sequence[str],
    facts: Optional[FunctionFacts] = None,
) -> List[Tuple[str, int]]:
    """Run whole-function Swift ABI & iOS semantic passes on line-cleaned pseudocode.

    Returns a list of `(final_plain_line, representative_stage1_idx)` so preserved
    IDA address and color tags can be re-applied accurately.
    """
    n = len(plain_lines)
    if n == 0:
        return []

    if facts is None:
        facts = facts_from_text(plain_lines)
    items: List[Tuple[str, int]] = [(plain_lines[i], i) for i in range(n)]
    branch_bodies = {i for i in range(n) if ";" in plain_lines[i] and is_branch_body(plain_lines, i)}

    def _locate_stmt_start(seq: Sequence[Tuple[str, int]]) -> Tuple[int, int]:
        b_open = 0
        for idx_b, (t, _) in enumerate(seq):
            if t.strip() == "{":
                b_open = idx_b + 1
                break
        st = b_open
        while st < len(seq):
            s = seq[st][0].strip()
            if not s or _LOCAL_DECL_LINE_RE.match(seq[st][0]):
                st += 1
            else:
                break
        return b_open, st

    # ------------------------------------------------------------------
    # Pass 1: Safe Indirect OBJC_IVAR offset (both `$_` and `___`) & property-pointer propagation
    # ------------------------------------------------------------------
    _, st0 = _locate_stmt_start(items)
    protected_vars = _find_protected_stack_block_vars(items, st0, facts)
    write_counts = _count_all_lhs_writes(items, st0)

    ivar_vars: Dict[str, str] = {}
    prop_ptr_vars: Dict[str, str] = {}
    for text, oidx in items[st0:]:
        m = _IVAR_TOKEN_ASSIGN_RE.match(text)
        if m and write_counts.get(m.group(1), 0) == 1 and oidx not in branch_bodies:
            prop_extracted = _extract_ivar_prop_name(m.group(2))
            if prop_extracted:
                ivar_vars[m.group(1)] = prop_extracted
        mp = _PROP_ADDR_ALIAS_RE.match(text)
        if mp and write_counts.get(mp.group(1), 0) == 1 and oidx not in branch_bodies:
            prop_ptr_vars[mp.group(1)] = mp.group(2)

    if ivar_vars or prop_ptr_vars:
        updated: List[Tuple[str, int]] = []
        for idx_cur, (text, oidx) in enumerate(items):
            if idx_cur >= st0:
                m = _IVAR_TOKEN_ASSIGN_RE.match(text)
                if m and m.group(1) in ivar_vars:
                    updated.append((text, oidx))
                    continue
                mp = _PROP_ADDR_ALIAS_RE.match(text)
                if mp:
                    pvar = mp.group(1)
                    if pvar in prop_ptr_vars:
                        other_uses = [
                            t for j_u, (t, _) in enumerate(items[st0:], st0)
                            if j_u != idx_cur and re.search(r"\b" + re.escape(pvar) + r"\b", t)
                        ]
                        if other_uses and all(
                            re.match(r"^\s*\*(?:\([^)]+\)\s*)?" + re.escape(pvar) + r"\s*=(?!=)", u)
                            for u in other_uses
                        ):
                            continue
                        else:
                            prop_ptr_vars.pop(pvar, None)

                new_t = text
                for iv_var, prop in ivar_vars.items():
                    if iv_var not in new_t:
                        continue
                    # *(type *)&obj[iv_var] = 0 -> obj.prop = nil
                    new_t = re.sub(
                        r"\*\((?:_QWORD|id|Class|[^()]*\*)\s*\*\)\s*&\s*([A-Za-z_]\w*)\["
                        + re.escape(iv_var) + r"\]\s*=\s*0(?=\s*;)",
                        r"\1." + prop + " = nil",
                        new_t,
                    )
                    # *(type *)&obj[iv_var] -> obj.prop
                    new_t = re.sub(
                        r"\*\([^()]+\)\s*&\s*([A-Za-z_]\w*)\[" + re.escape(iv_var) + r"\]",
                        r"\1." + prop,
                        new_t,
                    )
                    # *((type *)obj + iv_var) or *(type *)((char *)obj + iv_var) -> obj.prop
                    new_t = re.sub(
                        r"\*(?:\([^()]+\)\s*)?\(\s*(?:\([^()]+\)\s*)?([A-Za-z_]\w*)\s*\+\s*" + re.escape(iv_var) + r"\s*\)",
                        r"\1." + prop,
                        new_t,
                    )
                    # obj[iv_var] -> obj.prop
                    new_t = re.sub(
                        r"\b([A-Za-z_]\w*)\[" + re.escape(iv_var) + r"\]",
                        r"\1." + prop,
                        new_t,
                    )
                for pvar, ptarget in prop_ptr_vars.items():
                    if pvar in new_t:
                        new_t = re.sub(
                            r"^(\s*)\*(?:\([^)]+\)\s*)?" + re.escape(pvar) + r"(\s*=(?!=))",
                            r"\1" + ptarget + r"\2",
                            new_t,
                        )
                updated.append((new_t, oidx))
            else:
                updated.append((text, oidx))
        # An offset variable may go only once every use of it has been rewritten.
        rest = [t for t, _ in updated[st0:] if not _IVAR_TOKEN_ASSIGN_RE.match(t)]
        unused = {v for v in ivar_vars if v not in protected_vars and not any(re.search(r"\b" + re.escape(v) + r"\b", t) for t in rest)}
        items = []
        for text, oidx in updated:
            m = _IVAR_TOKEN_ASSIGN_RE.match(text)
            if not (m and m.group(1) in unused) or oidx in branch_bodies:
                items.append((text, oidx))

    # ------------------------------------------------------------------
    # Pass 1c: Prune dead `objc_super` struct setup (`v1.receiver = self; v1.super_class = ...;`)
    #   left over after `objc_msgSendSuper2(&v1, ...)` was rewritten to `super.foo(...)`!
    # ------------------------------------------------------------------
    b_open_sup, st_sup = _locate_stmt_start(items)
    objc_super_vars = set()
    for txt, _ in items[b_open_sup:st_sup]:
        m_sup = re.match(r"^\s*objc_super\s+([A-Za-z_]\w*)\s*;", txt)
        if m_sup:
            objc_super_vars.add(m_sup.group(1))
    if objc_super_vars:
        live_super = set()
        for txt, _ in items[st_sup:]:
            for sv_name in objc_super_vars:
                if re.search(r"\b" + re.escape(sv_name) + r"\b(?!\.(?:receiver|super_class)\s*=(?!=))", txt):
                    live_super.add(sv_name)
        dead_super = objc_super_vars - live_super
        if dead_super:
            items = [
                (txt, oidx)
                for idx_s, (txt, oidx) in enumerate(items)
                if not (
                    idx_s >= st_sup
                    and oidx not in branch_bodies
                    and any(
                        re.match(r"^\s*" + re.escape(sv_name) + r"\.(?:receiver|super_class)\s*=", txt)
                        for sv_name in dead_super
                    )
                )
            ]

    # ------------------------------------------------------------------
    # Pass 2: Swift String comparison fast/slow path folding (all 3 forms)
    # ------------------------------------------------------------------
    bridged_pair_to_src: Dict[Tuple[str, str], str] = {}
    _, st_br = _locate_stmt_start(items)
    w_counts_br = _count_all_lhs_writes(items, st_br)
    p2_items: List[Tuple[str, int]] = []
    k = 0
    while k < len(items):
        if k + 2 < len(items):
            m_br = _BRIDGE_FROM_OBJC_CALL_RE.match(items[k + 1][0])
            m_hi = _SIMPLE_VAR_ALIAS_RE.match(items[k + 2][0])
            m_src = re.match(r"^(\s*)([A-Za-z_]\w*)\s*=\s*(.+);\s*$", items[k][0])
            if m_br and m_hi and m_src:
                src_var = m_src.group(2)
                lo_var = m_br.group(2)
                hi_var = m_hi.group(1)
                # Hex-Rays may lose the argument, but a visible one has to be this source.
                bridged_arg = _strip_casts(re.sub(r"^\s*\w+:\s*", "", m_br.group(3)))
                if bridged_arg in ("", src_var) and all(w_counts_br.get(v, 0) == 1 for v in (src_var, lo_var, hi_var)):
                    bridged_pair_to_src[(lo_var, hi_var)] = src_var
        p2_items.append(items[k])
        k += 1
    items = p2_items

    _, st_b = _locate_stmt_start(items)
    w_counts_b = _count_all_lhs_writes(items, st_b)
    protected_vars = _find_protected_stack_block_vars(items, st_b, facts)
    bool_eq_re = re.compile(r"^\s*([A-Za-z_]\w*)\s*=\s*(\([^;]+?\)\s*==\s*\"[^\"]*\")\s*;\s*$")
    bool_eq_map: Dict[str, str] = {}
    for pos_b, (txt, oidx) in enumerate(items[st_b:], st_b):
        mb = bool_eq_re.match(txt)
        if (
            mb
            and oidx not in branch_bodies
            and mb.group(1) not in protected_vars
            and w_counts_b.get(mb.group(1), 0) == 1
        ):
            # The comparison may be moved only if nothing can change its operands.
            operands = re.findall(r"[A-Za-z_]\w*", mb.group(2).split("==")[0])
            later_writes = _count_all_lhs_writes(items, pos_b + 1)
            if all(w_counts_b.get(v, 0) <= 1 and v not in later_writes for v in operands):
                bool_eq_map[mb.group(1)] = mb.group(2)

    if bool_eq_map:
        p2_bool: List[Tuple[str, int]] = []
        for idx_c, (txt, oidx) in enumerate(items):
            if idx_c >= st_b:
                mb = bool_eq_re.match(txt)
                if mb and mb.group(1) in bool_eq_map:
                    continue
                for bvar, bexpr in bool_eq_map.items():
                    if bvar in txt:
                        alone = r"(^\s*if\s*\(\s*)" + re.escape(bvar) + r"(?=\s*(?:\)\s*$|$))"
                        txt = re.sub(alone, lambda m, e=bexpr: m.group(1) + e, txt)
                        txt = re.sub(r"\b" + re.escape(bvar) + r"\b", lambda _m, e=bexpr: "(%s)" % e, txt)
            p2_bool.append((txt, oidx))
        items = p2_bool

    p2_or: List[Tuple[str, int]] = []
    k = 0
    while k < len(items):
        line_k, oidx_k = items[k]
        m_or_start = re.match(r"^(\s*)if \( (\([\w.]+, [\w.]+\) == \"(?:\\.|[^\"\\])*\")$", line_k)
        if m_or_start and k + 1 < len(items) and items[k + 1][0].lstrip().startswith("||"):
            end_if, balance = k + 1, _paren_balance(line_k)
            while end_if < min(len(items), k + 10) and balance > 0:
                balance += _paren_balance(items[end_if][0])
                end_if += 1
            joined = " ".join(items[j][0].strip() for j in range(k, end_if))
            if balance == 0 and _is_plain_smol_fallback(joined, m_or_start.group(2), [t for t, _ in items[:k]]):
                p2_or.append((line_k + " )", oidx_k))
                k = end_if
                continue
        p2_or.append(items[k])
        k += 1
    items = p2_or

    p2b_items: List[Tuple[str, int]] = []
    plain_seq = [t for t, _ in items]
    k = 0
    while k < len(items):
        m_if = _FASTPATH_EQ_IF_RE.match(plain_seq[k])
        if (
            m_if
            and k + 6 < len(items)
            and plain_seq[k + 1].strip() == "{"
            and plain_seq[k + 2].strip() == "}"
            and plain_seq[k + 3].strip() == "else"
            and plain_seq[k + 4].strip() == "{"
        ):
            else_close = _find_matching_brace_line(plain_seq, k + 4)
            m_smol = _SMOL_CHECK_CALL_RE.match(plain_seq[k + 5]) if else_close > k + 6 else None
            m_bit = _SMOL_BIT_IF_RE.match(plain_seq[k + 6]) if (m_smol and else_close > k + 7) else None
            if (
                else_close != -1
                and m_smol
                and m_bit
                and m_smol.group(2) == m_if.group(2)
                and m_smol.group(3) == m_if.group(3)
                and m_smol.group(4) == m_if.group(4)
                and m_bit.group(2) == m_smol.group(1)
            ):
                indent_if = m_if.group(1)
                v_lo, v_hi, str_lit = m_if.group(2), m_if.group(3), m_if.group(4)
                lhs_repr = bridged_pair_to_src.get((v_lo, v_hi), "(%s, %s)" % (v_lo, v_hi))
                inner_body = items[k + 7 : else_close]
                p2b_items.append(("%sif ( %s != %s )" % (indent_if, lhs_repr, str_lit), items[k][1]))
                for b_txt, b_oidx in inner_body:
                    if b_txt.startswith("  ") and not b_txt.lstrip().startswith("LABEL_"):
                        p2b_items.append((b_txt[2:], b_oidx))
                    else:
                        p2b_items.append((b_txt, b_oidx))
                k = else_close + 1
                continue
        p2b_items.append(items[k])
        k += 1
    items = p2b_items

    # The bridged words are redundant only if the folded comparisons were their sole users.
    _, st_br = _locate_stmt_start(items)
    protected_vars = _find_protected_stack_block_vars(items, st_br, facts)
    for lo_var, hi_var in bridged_pair_to_src:
        uses = _count_body_usages(items, st_br)
        if uses.get(lo_var, 0) == 1 and uses.get(hi_var, 0) == 1 and not protected_vars & {lo_var, hi_var}:
            items = [
                it
                for pos, it in enumerate(items)
                if pos < st_br or not re.match(r"^\s*(?:%s|%s)\s*=(?!=)" % (lo_var, hi_var), it[0])
            ]

    changed_2d = True
    while changed_2d:
        changed_2d = False
        plain_seq = [t for t, _ in items]
        p2d_items: List[Tuple[str, int]] = []
        k = 0
        while k < len(items):
            m_neq = re.match(r"^(\s*)if\s*\(\s*(\([^)]+\)\s*!=\s*\"[^\"]*\")\s*\)\s*$", plain_seq[k])
            if m_neq and k + 3 < len(items) and plain_seq[k + 1].strip() == "{":
                outer_close = _find_matching_brace_line(plain_seq, k + 1)
                if outer_close != -1:
                    inner_if_idx = -1
                    for s_idx in range(k + 2, min(outer_close, k + 7)):
                        st_line = plain_seq[s_idx].strip()
                        if "_stringCompareWithSmolCheck" in st_line and st_line.startswith("if (") and _SMOL_FAILED_IF_RE.match(
                            _blank_literals(st_line)
                        ):
                            inner_if_idx = s_idx
                            break
                        if not re.match(r"^v\d+(?:\._countAndFlagsBits|\._object)?\s*=", st_line):
                            break
                    if (
                        inner_if_idx != -1
                        and _same_literal(m_neq.group(2), plain_seq[k + 2 : inner_if_idx + 1])
                        and inner_if_idx + 1 < outer_close
                        and plain_seq[inner_if_idx + 1].strip() == "{"
                    ):
                        inner_close = _find_matching_brace_line(plain_seq, inner_if_idx + 1)
                        if inner_close == outer_close - 1:
                            p2d_items.append(items[k])
                            p2d_items.append(items[k + 1])
                            # Operand copies go away with the slow path unless something else reads them.
                            others = plain_seq[_locate_stmt_start(items)[1] : k + 2] + plain_seq[inner_if_idx + 1 :]
                            for b_it in items[k + 2 : inner_if_idx]:
                                b_var = re.escape(re.match(r"\s*(\w+)", b_it[0]).group(1))
                                b_read = re.compile(r"\b%s\b(?!(?:\.\w+)?\s*=(?!=))" % b_var)
                                if any(b_read.search(o) for o in others):
                                    p2d_items.append(b_it)
                            for b_txt, b_oidx in items[inner_if_idx + 2 : inner_close]:
                                if b_txt.startswith("  ") and not b_txt.lstrip().startswith("LABEL_"):
                                    p2d_items.append((b_txt[2:], b_oidx))
                                else:
                                    p2d_items.append((b_txt, b_oidx))
                            p2d_items.append(items[outer_close])
                            k = outer_close + 1
                            changed_2d = True
                            continue
            p2d_items.append(items[k])
            k += 1
        items = p2d_items

    is_void_func = bool(items and re.match(r"^\s*void\s+(?!\*)", items[0][0]))
    if is_void_func:
        changed_tail = True
        while changed_tail:
            changed_tail = False
            plain_seq = [t for t, _ in items]
            for k in range(len(items)):
                m_neq = re.match(r"^(\s*)if\s*\(\s*(\([^)]+\))\s*!=\s*(\"[^\"]*\")\s*\)\s*$", plain_seq[k])
                if not m_neq or k + 2 >= len(items) or plain_seq[k + 1].strip() != "{":
                    continue
                close_idx = _find_matching_brace_line(plain_seq, k + 1)
                if close_idx == -1:
                    continue
                if all(
                    plain_seq[t_idx].strip() == "}" for t_idx in range(close_idx + 1, len(items))
                ) and not _is_inside_loop(plain_seq, k):
                    indent_neq, lhs_tup, rhs_str = m_neq.group(1), m_neq.group(2), m_neq.group(3)
                    new_tail_items: List[Tuple[str, int]] = list(items[:k])
                    new_tail_items.append(("%sif ( %s == %s )" % (indent_neq, lhs_tup, rhs_str), items[k][1]))
                    new_tail_items.append(("%s  return;" % indent_neq, items[k][1]))
                    for b_txt, b_oidx in items[k + 2 : close_idx]:
                        if b_txt.startswith("  ") and not b_txt.lstrip().startswith("LABEL_"):
                            new_tail_items.append((b_txt[2:], b_oidx))
                        else:
                            new_tail_items.append((b_txt, b_oidx))
                    new_tail_items.extend(items[close_idx + 1 :])
                    items = new_tail_items
                    changed_tail = True
                    break

    # ------------------------------------------------------------------
    # Pass 3: Hide indirect VWT destroy function-pointer calls (raw `+ 8` and typed `->destroy`)
    #   Including `v27 = ((...*)QoSClass_vwt->destroy)(v11, QoSClass_md);` where `v27` is only a dummy x0 pass-through
    #   into `static DispatchTime.now()(v27);`!
    # ------------------------------------------------------------------
    vwt_destroy_ptrs = set()
    _, st_vwt = _locate_stmt_start(items)
    vwt_writes = _count_all_lhs_writes(items, st_vwt)
    for txt, _ in items[st_vwt:]:
        m = _VWT_DESTROY_FN_PTR_RE.match(txt)
        if m and vwt_writes.get(m.group(1), 0) == 1:
            vwt_destroy_ptrs.add(m.group(1))

    p3_items: List[Tuple[str, int]] = []
    destroy_defs = set()  # original line numbers; dropped below unless the pointer is still used
    idx_p3 = 0
    while idx_p3 < len(items):
        txt, oidx = items[idx_p3]
        if oidx in branch_bodies:
            p3_items.append((txt, oidx))
            idx_p3 += 1
            continue
        m_asg_dest = _VWT_ASSIGN_DESTROY_CALL_RE.match(txt)
        if m_asg_dest:
            ret_v = m_asg_dest.group(1)
            # If next line is `static DispatchTime.now()(ret_v);`, strip dummy `ret_v` arg and drop destroy line!
            if idx_p3 + 1 < len(items) and ("`static DispatchTime.now()`(%s)" % ret_v) in items[idx_p3 + 1][0]:
                nxt_txt, nxt_oidx = items[idx_p3 + 1]
                p3_items.append((nxt_txt.replace("(%s)" % ret_v, "()"), nxt_oidx))
                idx_p3 += 2
                continue
        m_dfn = _VWT_DESTROY_FN_PTR_RE.match(txt)
        if m_dfn:
            fn_v = m_dfn.group(1)
            if fn_v in vwt_destroy_ptrs:
                destroy_defs.add(oidx)
                p3_items.append((txt, oidx))
                idx_p3 += 1
                continue
            if idx_p3 + 1 < len(items):
                nxt_s = items[idx_p3 + 1][0].strip()
                if _is_pointer_call(fn_v, nxt_s) and not _has_nested_call(
                    _last_call_args(nxt_s), skip_callee=False
                ):
                    destroy_defs.add(oidx)
                    p3_items.append((txt, oidx))
                    idx_p3 += 2
                    continue
        s = txt.strip()
        if vwt_destroy_ptrs and any(
            _is_pointer_call(fn_v, s)
            for fn_v in vwt_destroy_ptrs
        ) and not _has_nested_call(_last_call_args(s), skip_callee=False):
            idx_p3 += 1
            continue
        if re.match(r"^\(\([A-Za-z0-9_*\s]+\([A-Za-z0-9_*\s]+\)\([^)]*Swift::Metadata\s*\*\)\)[A-Za-z_]\w*->destroy\)\([^;]+\)\s*;\s*$", s) and not (
            _has_nested_call(_last_call_args(s), skip_callee=False)
        ):
            idx_p3 += 1
            continue
        p3_items.append((txt, oidx))
        idx_p3 += 1
    _, st_vwt = _locate_stmt_start(p3_items)
    fn_uses = _count_body_usages(p3_items, st_vwt)
    def_counts: Dict[str, int] = {}
    for txt, oidx in p3_items:
        if oidx in destroy_defs:
            fn_v = _ASSIGN_RE.match(txt.strip()).group(1)
            def_counts[fn_v] = def_counts.get(fn_v, 0) + 1
    items = [
        (txt, oidx)
        for txt, oidx in p3_items
        if oidx not in destroy_defs
        or fn_uses.get(_ASSIGN_RE.match(txt.strip()).group(1), 0) > def_counts[_ASSIGN_RE.match(txt.strip()).group(1)]
    ]

    # ------------------------------------------------------------------
    # Pass 4: Fold Swift GCD (`DispatchQueue.main` / `DispatchQueue.global(qos:)` / `DispatchWorkItem`)!
    #   Handles both direct block `asyncAfter(deadline:qos:flags:execute:)` AND
    #   `vWork = DispatchWorkItem.init(flags:block:)(...)` + `asyncAfter(deadline:execute:)(..., vWork)`!
    # ------------------------------------------------------------------
    p4_items: List[Tuple[str, int]] = []
    k = 0
    while k < len(items):
        txt, oidx = items[k]
        if "`OS_dispatch_queue.async" in txt:
            folded = _fold_gcd_call(p4_items, items[k], items[k + 1 :], facts)
            if folded is not None:
                p4_items = folded
                k += 1
                if k < len(items) and re.match(r"^\s*destroy\s*\([^;]+\)\s*;\s*$", items[k][0]):
                    k += 1
                continue
        p4_items.append((txt, oidx))
        k += 1
    items = p4_items

    # ------------------------------------------------------------------
    # Pass 5: Clean dead intermediate loads, copy-equivalence register aliases,
    #         and trivial goto thunks — WITH closure / stack-block protection!
    # ------------------------------------------------------------------
    b_open_p5, stmt_start = _locate_stmt_start(items)
    protected_vars = _find_protected_stack_block_vars(items, stmt_start, facts)

    usages = _count_body_usages(items, stmt_start)
    p5_items: List[Tuple[str, int]] = []
    for idx_cur, (txt, oidx) in enumerate(items):
        if idx_cur >= stmt_start:
            m_dead = re.match(r"^\s*(v\d+)\s*=\s*([^;()]+);\s*$", txt)
            if (
                m_dead
                and oidx not in branch_bodies
                and m_dead.group(1) not in protected_vars
                and usages.get(m_dead.group(1), 0) <= 1
                and not _is_last_mention_of_literal(items, stmt_start, idx_cur)
            ):
                continue
        p5_items.append((txt, oidx))
    items = p5_items

    # Pass 5c: SSA-safe metadata `.self` inlining & closed copy-equivalence alias propagation
    _, st_idx_alias = _locate_stmt_start(items)
    all_lhs_assigns: Dict[str, List[str]] = {}
    assign_any_re = re.compile(r"^\s*(?:[A-Za-z_]\w*\s*:\s*)?([A-Za-z_]\w*)\s*=(?!=)\s*(.+);\s*(?://.*)?$")
    for txt, oidx in items[st_idx_alias:]:
        m_a = assign_any_re.match(txt)
        if m_a:
            all_lhs_assigns.setdefault(m_a.group(1), []).append(m_a.group(2).strip())
            if oidx in branch_bodies:
                all_lhs_assigns[m_a.group(1)].append("<changed>")
        for m_ref in re.finditer(r"&\s*([A-Za-z_]\w*)\b", txt):
            all_lhs_assigns.setdefault(m_ref.group(1), []).append("<addr_taken>")

    meta_self_aliases: Dict[str, str] = {}
    for var_k, rhs_list in all_lhs_assigns.items():
        if (
            len(rhs_list) == 1
            and var_k not in protected_vars
            and re.match(r"^[A-Za-z_][A-Za-z0-9_.]*\.self$", rhs_list[0])
        ):
            if var_k.endswith("_md") or re.match(r"^[A-Za-z_]\w*_md_\d+$", var_k) or (var_k.startswith("v") and var_k[1:].isdigit()):
                used_for_vwt = any(("%s[-1]" % var_k) in t for t, _ in items[st_idx_alias:])
                if not used_for_vwt:
                    meta_self_aliases[var_k] = rhs_list[0]

    if meta_self_aliases:
        next_items_m: List[Tuple[str, int]] = []
        for idx_c, (txt, oidx) in enumerate(items):
            if idx_c >= st_idx_alias:
                m_a = assign_any_re.match(txt)
                if m_a and m_a.group(1) in meta_self_aliases:
                    continue
                for mv, mtarget in meta_self_aliases.items():
                    if mv in txt:
                        txt = re.sub(r"\b" + re.escape(mv) + r"\.value\b", mtarget, txt)
                        txt = re.sub(r"\b" + re.escape(mv) + r"\b", mtarget, txt)
                if ".self.alloc()" in txt:
                    txt = txt.replace(".self.alloc()", ".alloc()")
            next_items_m.append((txt, oidx))
        items = next_items_m

    _, st_idx_alias = _locate_stmt_start(items)
    all_lhs_assigns.clear()
    for txt, oidx in items[st_idx_alias:]:
        m_a = assign_any_re.match(txt)
        if m_a:
            all_lhs_assigns.setdefault(m_a.group(1), []).append(m_a.group(2).strip())
            if oidx in branch_bodies:
                all_lhs_assigns[m_a.group(1)].append("<changed>")
        for m_ref in re.finditer(r"&\s*([A-Za-z_]\w*)\b", txt):
            all_lhs_assigns.setdefault(m_ref.group(1), []).append("<addr_taken>")

    declared = set()
    b_open_a, _ = _locate_stmt_start(items)
    for txt, _ in items[b_open_a:st_idx_alias]:
        m_d = _LOCAL_DECL_LINE_RE.match(txt)
        if m_d:
            declared.add(m_d.group(1) or m_d.group(2))
    for txt, _ in items[st_idx_alias:]:
        code_only = _split_code_and_comment(txt)[0]
        for v in _indirect_writes(code_only) + _STRUCT_FIELD_WRITE_RE.findall(code_only):
            all_lhs_assigns.setdefault(v, []).append("<changed>")

    def _first_line(pattern: str) -> int:
        rx = re.compile(pattern)
        return next((i for i in range(st_idx_alias, len(items)) if rx.search(items[i][0])), -1)

    alias_to_root: Dict[str, str] = {}
    for root_cand, root_rhs_list in list(all_lhs_assigns.items()):
        if "<addr_taken>" in root_rhs_list or "<changed>" in root_rhs_list:
            continue
        if root_cand not in declared:
            continue  # a parameter or global already holds another value before its assignment
        if root_cand.startswith("v") and root_cand[1:].isdigit():
            continue
        equiv = {root_cand}
        added = True
        while added:
            added = False
            for v_cand, v_rhss in all_lhs_assigns.items():
                if v_cand in equiv or v_cand in protected_vars or not (v_cand.startswith("v") and v_cand[1:].isdigit()):
                    continue
                if v_rhss and all(r in equiv for r in v_rhss):
                    equiv.add(v_cand)
                    added = True
        if len(equiv) > 1:
            non_equiv_rhss = [r for r in root_rhs_list if r not in equiv]
            # Every alias must be copied after the only real definition and before its first use.
            root_def = _first_line(r"^\s*%s\s*=(?!=)" % re.escape(root_cand))
            if _is_repeated([t for t, _ in items], root_def):
                continue  # the next round changes the root but not its older copy
            in_order = all(
                _first_line(r"\b%s\b" % re.escape(v_m))
                == _first_line(r"^\s*%s\s*=(?!=)" % re.escape(v_m))
                > root_def
                for v_m in equiv
                if v_m != root_cand
            )
            if len(non_equiv_rhss) == 1 and in_order:
                for v_m in equiv:
                    if v_m != root_cand:
                        alias_to_root[v_m] = root_cand

    if alias_to_root:
        next_items_a: List[Tuple[str, int]] = []
        for idx_c, (txt, oidx) in enumerate(items):
            if idx_c >= st_idx_alias:
                for av, rv in alias_to_root.items():
                    if av in txt:
                        txt = re.sub(r"\b" + re.escape(av) + r"\b", rv, txt)
                m_self = _SIMPLE_VAR_ALIAS_RE.match(txt)
                if m_self and m_self.group(1) == m_self.group(2):
                    continue
            next_items_a.append((txt, oidx))
        items = next_items_a

    # Strip unused return-value variable on genuine standalone function/method calls (NEVER on dereferences `*(type *)(...)`!)
    _, st_idx_call = _locate_stmt_start(items)
    call_usages = _count_body_usages(items, st_idx_call)
    genuine_call_rhs_re = re.compile(r"^(?:\([A-Za-z0-9_*\s]+\)\s*)?(?:`[^`]+`|[A-Za-z_][A-Za-z0-9_.]*)\s*\(")
    p5c_items: List[Tuple[str, int]] = []
    for idx_c, (txt, oidx) in enumerate(items):
        if idx_c >= st_idx_call:
            m_unused_ret = re.match(r"^(\s*)(v\d+)\s*=\s*(.+;\s*(?://.*)?)$", txt)
            if (
                m_unused_ret
                and m_unused_ret.group(2) not in protected_vars
                and call_usages.get(m_unused_ret.group(2), 0) <= 1
                and genuine_call_rhs_re.match(m_unused_ret.group(3).lstrip())
                and not m_unused_ret.group(3).lstrip().startswith("swift_alloca(")
            ):
                rhs_call = re.sub(r"^\([A-Za-z0-9_*\s]+\)\s*", "", m_unused_ret.group(3))
                txt = m_unused_ret.group(1) + rhs_call
        p5c_items.append((txt, oidx))
    items = p5c_items

    # Collapse trivial goto-thunk labels (preserving fallthrough semantics)
    label_redirects: Dict[str, str] = {}
    for idx_l in range(len(items) - 1):
        m_lbl = re.match(r"^\s*(LABEL_\d+)\s*:\s*$", items[idx_l][0])
        m_gt = re.match(r"^\s*goto\s+(LABEL_\d+)\s*;\s*$", items[idx_l + 1][0])
        if m_lbl and m_gt and m_lbl.group(1) != m_gt.group(1):
            label_redirects[m_lbl.group(1)] = m_gt.group(1)

    if label_redirects:
        for k_lbl in list(label_redirects.keys()):
            tgt = label_redirects[k_lbl]
            seen_l = {k_lbl}
            while tgt in label_redirects and tgt not in seen_l:
                seen_l.add(tgt)
                tgt = label_redirects[tgt]
            label_redirects[k_lbl] = tgt

        p5d_items: List[Tuple[str, int]] = []
        idx_l = 0
        while idx_l < len(items):
            txt, oidx = items[idx_l]
            m_lbl = re.match(r"^\s*(LABEL_\d+)\s*:\s*$", txt)
            if m_lbl and m_lbl.group(1) in label_redirects and idx_l + 1 < len(items):
                m_gt = re.match(r"^\s*goto\s+(LABEL_\d+)\s*;\s*$", items[idx_l + 1][0])
                if m_gt:
                    prev_s = p5d_items[-1][0].strip() if p5d_items else ""
                    no_fallthrough = (
                        (prev_s.startswith(("goto ", "return")) or prev_s == "__break(1u);")
                        and p5d_items[-1][1] not in branch_bodies
                    )
                    idx_l += 2 if no_fallthrough else 1
                    continue
            for old_l, new_l in label_redirects.items():
                if old_l in txt:
                    txt = re.sub(r"\bgoto\s+" + re.escape(old_l) + r"\b", "goto " + new_l, txt)
            p5d_items.append((txt, oidx))
            idx_l += 1
        items = p5d_items

        p5e_items: List[Tuple[str, int]] = []
        idx_l = 0
        while idx_l < len(items):
            if (
                idx_l + 3 < len(items)
                and items[idx_l][0].lstrip().startswith("if (")
                and items[idx_l + 1][0].strip() == "{"
                and re.match(r"^\s*goto\s+LABEL_\d+\s*;\s*$", items[idx_l + 2][0])
                and items[idx_l + 3][0].strip() == "}"
            ):
                p5e_items.append(items[idx_l])
                gt_indent = items[idx_l][0][: len(items[idx_l][0]) - len(items[idx_l][0].lstrip(" "))] + "  "
                p5e_items.append((gt_indent + items[idx_l + 2][0].strip(), items[idx_l + 2][1]))
                idx_l += 4
                continue
            p5e_items.append(items[idx_l])
            idx_l += 1
        items = p5e_items

    # ------------------------------------------------------------------
    # Pass 6: Prune dead prologue VWT/metadata setup lines, dead Swift::String
    #         write-only temporaries, and unused local declarations —
    #         STRICTLY respecting `protected_vars` (never deleting closure handlers / stack-block fields)!
    # ------------------------------------------------------------------
    dead_str_field_re = re.compile(
        r"^\s*(v\d+)(?:\._countAndFlagsBits|\._object)?\s*=\s*(?:\"[^\"]*\"|[^;()]+|Swift::String\(\"[^\"]*\"\)|__SwiftStr\(\"[^\"]*\"\))\s*;\s*$"
    )

    def _strip_all_comments(line_s: str) -> str:
        c_part, _ = _split_code_and_comment(line_s)
        return re.sub(r"/\*.*?\*/", "", c_part).rstrip()

    for _ in range(5):
        b_open_p6, st_idx = _locate_stmt_start(items)
        protected_vars = _find_protected_stack_block_vars(items, st_idx, facts)
        usages = _count_body_usages(items, st_idx)

        lhs_write_occurrences: Dict[str, int] = {}
        for txt, _ in items[st_idx:]:
            c_only = _strip_all_comments(txt)
            m_df = dead_str_field_re.match(c_only)
            if m_df:
                vn = m_df.group(1)
                lhs_write_occurrences[vn] = lhs_write_occurrences.get(vn, 0) + 1

        next_items: List[Tuple[str, int]] = []
        changed_any = False
        for idx_cur, (txt, oidx) in enumerate(items):
            if idx_cur >= st_idx and oidx not in branch_bodies:
                m_pa = _PROLOGUE_DEAD_ASSIGN_RE.match(txt)
                if m_pa and m_pa.group(1) not in protected_vars and usages.get(m_pa.group(1), 0) <= 1:
                    changed_any = True
                    continue
                m_alias = _SIMPLE_VAR_ALIAS_RE.match(txt)
                if m_alias and m_alias.group(1) not in protected_vars and usages.get(m_alias.group(1), 0) <= 1:
                    # Drop dead temporary copies like `v22 = v41;` or `v41 = DispatchTime_md;` (not `result = ...` or `self = ...`)
                    lhs_v = m_alias.group(1)
                    if (lhs_v.startswith("v") and lhs_v[1:].isdigit()) or lhs_v in ("size",) or lhs_v.endswith(("_md", "_vwt")):
                        changed_any = True
                        continue
                c_only = _strip_all_comments(txt)
                m_df = dead_str_field_re.match(c_only)
                if m_df:
                    vn = m_df.group(1)
                    if (
                        vn not in protected_vars
                        and usages.get(vn, 0) == lhs_write_occurrences.get(vn, 0)
                        and not _is_last_mention_of_literal(items, st_idx, idx_cur)
                    ):
                        changed_any = True
                        continue
            next_items.append((txt, oidx))
        items = next_items
        if not changed_any:
            break

    # Collapse empty `else { }` blocks that may emerge after dead copy removal (e.g. `else { v22 = v41; }` -> `else { }`)
    p6_clean: List[Tuple[str, int]] = []
    idx_e = 0
    while idx_e < len(items):
        if (
            idx_e + 2 < len(items)
            and items[idx_e][0].strip() == "else"
            and items[idx_e + 1][0].strip() == "{"
            and items[idx_e + 2][0].strip() == "}"
        ):
            idx_e += 3
            continue
        p6_clean.append(items[idx_e])
        idx_e += 1
    items = p6_clean

    body_open, st_idx = _locate_stmt_start(items)
    protected_vars = _find_protected_stack_block_vars(items, st_idx, facts)
    final_usages = _count_body_usages(items, st_idx)
    final_items: List[Tuple[str, int]] = []
    for idx_cur, (txt, oidx) in enumerate(items):
        if body_open <= idx_cur < st_idx:
            s = txt.strip()
            if not s:
                final_items.append((txt, oidx))
                continue
            m_decl = _LOCAL_DECL_LINE_RE.match(txt)
            if m_decl:
                var_name = m_decl.group(1) or m_decl.group(2)
                if var_name and var_name not in protected_vars and final_usages.get(var_name, 0) == 0:
                    continue
        final_items.append((txt, oidx))

    return final_items
