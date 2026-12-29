# -*- coding: utf-8 -*-
"""SwiftLens: readable Swift and Objective-C pseudocode for IDA Pro.

This file holds everything that talks to IDA: hooks, menu actions and database
annotations. The text transformations live in `swiftlens_support` and do not
import IDA, so they can be tested without it.
"""
from __future__ import annotations

import json
import re
import struct
import traceback
from collections import Counter

import ida_idaapi
import ida_idp
import ida_auto
import ida_kernwin
import ida_bytes
import ida_funcs
import ida_lines
import ida_nalt
import ida_name
import ida_segment
import ida_strlist
import ida_xref
import ida_hexrays
import idautils
import idc

from swiftlens_support import __version__
from swiftlens_support.core import (
    annotate_uikit_msgsend,
    apply_clean_structural_passes,
    classify_runtime_symbol,
    context_kind,
    decode_relative_pointer,
    decode_swift_small_string_words,
    decode_swift_string_words,
    decode_utf8,
    field_descriptor_kind,
    FunctionFacts,
    Local,
    declared_locals,
    facts_from_text,
    hides_last_ivar_mention,
    is_arc_noise_line,
    is_branch_body,
    is_swift_mangled_name,
    sanitize_identifier,
    extract_ida_tag_context,
    match_swift_string_args,
    order_swift_string_words,
    recolor_cleaned_line,
    rewrite_split_swift_string_lines,
    simplify_pseudocode_line,
    try_collapse_clean_block,
    try_merge_multiline_statement,
)
from swiftlens_support.apple_idioms import fold_apple_idioms
from swiftlens_support.ios_helpers import (
    classify_security_symbol,
    generate_frida_hook_script,
    generate_swift_struct_decl,
    is_api_endpoint_string,
    is_coding_keys_type,
    parse_objc_method_name,
)

PLUGIN_NAME = "SwiftLens"
MENU_NAME = "swiftlens_menu"
MENU_PATH = "Edit/Plugins/SwiftLens/"
ACTION_PREFIX = "swiftlens:"

_ACTIONS = []
_HANDLERS = []
_VIEWERS = []
_HEXRAYS_READY = False
_OPTIMIZER = None
_AUTO_ENABLED = True
_CLEAN_MODE = True
_FOLD_ARC_NOISE = True
_INLINE_STRINGS = True
_AUTO_DB_DONE = False
_AUTO_DB_TIMER = None
_AUTO_STABLE_POLLS = 0
_AUTO_UI_HOOKS = None
_AUTO_IDB_HOOKS = None
_AUTO_HEXRAYS_HOOKS = None
_AUTO_ANNOTATED_FUNCTIONS = set()
_FUNC_STRINGS_CACHE = {}
_OBJC_SEL_TO_IMPS = None
_SWIFT_DB_DETECTED = False
_HEXRAYS_RETRY_TIMER = None
_HEXRAYS_RETRY_COUNT = 0


def _log(message):
    ida_kernwin.msg("[SwiftLens] %s\n" % message)


def _warn(message):
    ida_kernwin.warning("SwiftLens: %s" % message)


def _safe_name(ea):
    try:
        return ida_name.get_name(ea) or idc.get_name(ea) or ""
    except Exception:
        return ""


def _demangle(name):
    if not name or not is_swift_mangled_name(name):
        return None
    candidates = [name]
    if name.startswith("_"):
        candidates.append(name[1:])
    for candidate in candidates:
        try:
            flags = getattr(ida_name, "MNG_SHORT_FORM", 0)
            result = ida_name.demangle_name(candidate, flags)
            if result and result != candidate:
                return result
        except Exception:
            pass
    return None


def _get_current_func():
    ea = ida_kernwin.get_screen_ea()
    fn = ida_funcs.get_func(ea)
    if fn is None:
        _warn("The cursor is not inside a function.")
        return None
    return fn


def _read_bytes(ea, size):
    if size < 0 or size > 64 * 1024 * 1024:
        return None
    try:
        return ida_bytes.get_bytes(ea, size)
    except Exception:
        return None


def _read_u32(ea):
    data = _read_bytes(ea, 4)
    if not data or len(data) != 4:
        return None
    return struct.unpack("<I", data)[0]


def _read_u64(ea):
    data = _read_bytes(ea, 8)
    if not data or len(data) != 8:
        return None
    return struct.unpack("<Q", data)[0]


def _read_cstr(ea, max_len=512):
    data = _read_bytes(ea, max_len)
    if not data:
        return None
    data = data.split(b"\x00", 1)[0]
    return decode_utf8(data)


def _read_swift_string_bytes(ea, length):
    if not isinstance(ea, int) or not isinstance(length, int):
        return None
    if length < 1 or length > 4096:
        return None
    try:
        seg = ida_segment.getseg(ea)
        if seg is None or ea + length > int(seg.end_ea):
            return None
        seg_name = (ida_segment.get_segm_name(seg) or "").lower()
        if seg_name in ("__text", "__stubs", "__auth_stubs", "__symbolstub1"):
            return None
    except Exception:
        return None
    return _read_bytes(ea, length)


def _read_constant_bytes(ea, length):
    """Read bytes that cannot change at run time; variables only have an initial value."""
    seg = ida_segment.getseg(ea)
    if seg is None or (ida_segment.get_segm_name(seg) or "").lower() in ("__data", "__bss", "__common"):
        return None
    return _read_swift_string_bytes(ea, length)


def _ensure_ida_utf8_strlit(ea, text):
    """Define verified Swift UTF-8 backing storage as a `char[]` string literal in IDA.

    Fixes cases where IDA leaves Swift UTF-8 storage as `unk_...` or raw `db` bytes
    because Swift passes `-0x20` biased pointers without direct xrefs to `ea`.
    """
    if not isinstance(ea, int) or ea == ida_idaapi.BADADDR or not text:
        return False
    try:
        byte_len = len(text.encode("utf-8"))
        if byte_len < 1 or byte_len > 4096:
            return False
        flags = ida_bytes.get_full_flags(ea)
        if ida_bytes.is_strlit(flags):
            return True
        strtype = getattr(ida_nalt, "STRTYPE_C", 0)
        # If there is an trailing NUL byte right after `byte_len`, include it so IDA types it as standard C string
        nxt = _read_bytes(ea + byte_len, 1)
        total_len = (byte_len + 1) if (nxt == b"\x00") else byte_len
        return bool(ida_bytes.create_strlit(ea, total_len, strtype))
    except Exception:
        return False


def _comment_at(ea, comment, repeatable=False):
    if ea is None or ea == ida_idaapi.BADADDR:
        return False
    try:
        old = idc.get_cmt(ea, 1 if repeatable else 0) or ""
        marker = "[SwiftLens]"
        if marker in old:
            if comment in old:
                return True
            comment = old.rstrip() + "\n" + comment
        elif old:
            comment = old.rstrip() + "\n" + comment
        return bool(idc.set_cmt(ea, comment, repeatable))
    except Exception:
        return False


def _call_target(expr, depth=0):
    if expr is None or depth > 6:
        return ida_idaapi.BADADDR
    try:
        if expr.op == ida_hexrays.cot_obj:
            return expr.obj_ea
        if expr.op in (
            getattr(ida_hexrays, "cot_cast", -1),
            getattr(ida_hexrays, "cot_ref", -2),
            getattr(ida_hexrays, "cot_ptr", -3),
        ):
            return _call_target(expr.x, depth + 1)
    except Exception:
        pass
    return ida_idaapi.BADADDR


def _number_value(expr, var_consts=None):
    try:
        if expr.op == ida_hexrays.cot_num:
            return int(expr.n.value(expr.type)) & 0xFFFFFFFFFFFFFFFF
        if var_consts and expr.op == ida_hexrays.cot_var:
            return var_consts.get(int(expr.v.idx))
        if expr.op == getattr(ida_hexrays, "cot_cast", -1):
            return _number_value(expr.x, var_consts)
    except Exception:
        return None
    return None


def _extract_var_idx(expr, depth=0):
    """Extract underlying local variable index from var / &var / *(var + off)."""
    if expr is None or depth > 5:
        return None
    try:
        op = expr.op
        if op == ida_hexrays.cot_var:
            return int(expr.v.idx)
        if op in (
            getattr(ida_hexrays, "cot_ref", -1),
            getattr(ida_hexrays, "cot_ptr", -2),
            getattr(ida_hexrays, "cot_cast", -3),
            getattr(ida_hexrays, "cot_memptr", -4),
            getattr(ida_hexrays, "cot_memref", -5),
        ):
            return _extract_var_idx(expr.x, depth + 1)
        if op == getattr(ida_hexrays, "cot_add", -6):
            idx = _extract_var_idx(expr.x, depth + 1)
            if idx is not None:
                return idx
            return _extract_var_idx(expr.y, depth + 1)
    except Exception:
        pass
    return None


def _extract_func_ea(expr, depth=0):
    """Extract a function EA from a function pointer expression."""
    if expr is None or depth > 5:
        return None
    try:
        op = expr.op
        if op == ida_hexrays.cot_obj:
            ea = int(expr.obj_ea)
            if ida_funcs.get_func(ea) is not None:
                return ea
            return None
        if op in (
            getattr(ida_hexrays, "cot_ref", -1),
            getattr(ida_hexrays, "cot_cast", -2),
        ):
            return _extract_func_ea(expr.x, depth + 1)
    except Exception:
        pass
    return None


def _extract_selector_string(expr):
    """Extract Objective-C selector string from an objc_msgSend arg1 expression."""
    if expr is None:
        return None
    try:
        if expr.op == getattr(ida_hexrays, "cot_str", -999):
            val = getattr(expr, "string", None)
            if isinstance(val, bytes):
                return val.decode("utf-8", errors="replace")
            return str(val) if val else None
        if expr.op == ida_hexrays.cot_obj:
            return _read_cstr(int(expr.obj_ea))
        if expr.op in (
            getattr(ida_hexrays, "cot_cast", -1),
            getattr(ida_hexrays, "cot_ref", -2),
        ):
            return _extract_selector_string(expr.x)
    except Exception:
        pass
    return None


def _candidate_values(expr, var_consts=None, var_const_history=None):
    val = _number_value(expr, var_consts)
    if val is not None:
        return [val]
    try:
        target = expr.x if expr.op == getattr(ida_hexrays, "cot_cast", -1) else expr
        if var_const_history and target.op == ida_hexrays.cot_var:
            return list(var_const_history.get(int(target.v.idx), ()))
    except Exception:
        pass
    return []


def _canonicalize_pair(w_a, w_b):
    """Order (w0, w1) canonically as (count_or_inline_bytes, discriminator_or_pointer)."""
    decoded = decode_swift_string_words(w_a, w_b, _read_swift_string_bytes)
    if decoded is not None:
        ptr, text = decoded
        if ptr is not None and ((w_a >> 56) & 0xFF) in (0x80, 0xC0) and ((w_b >> 56) & 0x10) != 0:
            return ptr, text, w_b, w_a
        return ptr, text, w_a, w_b
    small_rev = decode_swift_small_string_words(w_b, w_a)
    if small_rev is not None:
        return None, small_rev, w_b, w_a
    return None


def _recover_string_pairs(call_expr, call_name="", var_consts=None, var_const_history=None):
    """Recover adjacent Swift String ABI words from any call or __PAIR128__ helper."""
    folded_name = (call_name or "").lower()
    if any(tok in folded_name for tok in ("objc_msgsend", "objc_retain", "objc_release", "swift_allocobject", "swift_retain", "swift_release")):
        return []
    results = []
    try:
        args = list(call_expr.a)
    except Exception:
        args = []
    is_pair128 = "pair128" in folded_name
    for i in range(len(args) - 1):
        cands0 = _candidate_values(args[i], var_consts, var_const_history)
        cands1 = _candidate_values(args[i + 1], var_consts, var_const_history)
        for v0 in cands0:
            for v1 in cands1:
                canon = _canonicalize_pair(v1, v0) if is_pair128 else _canonicalize_pair(v0, v1)
                if canon is not None:
                    pointer, text, w0_c, w1_c = canon
                    item = {"address": pointer, "text": text, "word0": w0_c, "word1": w1_c}
                    if not any(r["word0"] == w0_c and r["word1"] == w1_c for r in results):
                        results.append(item)
    return results


def _call_name(call_expr):
    target = _call_target(call_expr.x)
    if target != ida_idaapi.BADADDR:
        name = _safe_name(target)
        if name:
            return target, name
    try:
        if call_expr.x.op == getattr(ida_hexrays, "cot_helper", -1):
            return ida_idaapi.BADADDR, call_expr.x.helper
    except Exception:
        pass
    try:
        return ida_idaapi.BADADDR, call_expr.x.print1(None)
    except Exception:
        return ida_idaapi.BADADDR, "<indirect call>"


def _read_string_at(ea):
    """Read a likely UTF-8 C string or UTF-16LE string at an xref target."""
    raw = _read_bytes(ea, 512)
    if not raw:
        return None
    utf8 = decode_utf8(raw)
    if utf8 and len(utf8) >= 2:
        return utf8
    end = None
    for i in range(0, len(raw) - 1, 2):
        if raw[i:i + 2] == b"\x00\x00":
            end = i
            break
    if end and end >= 4:
        try:
            text = raw[:end].decode("utf-16le", errors="strict")
            if text and not any(ord(ch) < 0x20 for ch in text):
                return text
        except UnicodeDecodeError:
            pass
    return None


class _CtreeCollector(ida_hexrays.ctree_visitor_t):
    def __init__(self):
        super(_CtreeCollector, self).__init__(ida_hexrays.CV_FAST)
        self.calls = []
        self.strings = []
        self.numeric_constants = []
        self.string_literals = []
        self.block_links = []
        self.uikit_hints = []
        self.stats = Counter()
        self._var_consts = {}
        self._var_const_history = {}
        self._recent_consts = []
        self._block_var_handlers = {}

    def visit_expr(self, expr):
        try:
            op = expr.op
            # Track local variable numeric assignments (preserving history across if/else branches)
            if op == ida_hexrays.cot_asg:
                num_rhs = _number_value(expr.y, self._var_consts)
                if expr.x.op == ida_hexrays.cot_var:
                    lhs_idx = int(expr.x.v.idx)
                    if num_rhs is not None:
                        self._var_consts[lhs_idx] = num_rhs
                        hist = self._var_const_history.setdefault(lhs_idx, [])
                        if num_rhs not in hist:
                            hist.append(num_rhs)
                    else:
                        self._var_consts.pop(lhs_idx, None)
                if num_rhs is not None:
                    asg_ea = int(expr.ea)
                    # Check against recent constant assignments (e.g. v4 = 0x8000...; v3 = 0x1000...;)
                    for prev_val, prev_ea in self._recent_consts[-4:]:
                        if prev_val == num_rhs:
                            continue
                        decoded = decode_swift_string_words(prev_val, num_rhs, _read_swift_string_bytes)
                        if not decoded:
                            decoded = decode_swift_string_words(num_rhs, prev_val, _read_swift_string_bytes)
                        if decoded:
                            pointer, text = decoded
                            # Order word0 (length/small) and word1 (pointer/tag) canonically
                            if decode_swift_string_words(prev_val, num_rhs, _read_swift_string_bytes):
                                w0_c, w1_c = prev_val, num_rhs
                            else:
                                w0_c, w1_c = num_rhs, prev_val
                            item = {
                                "address": pointer,
                                "text": text,
                                "word0": w0_c,
                                "word1": w1_c,
                                "call_ea": asg_ea if asg_ea != ida_idaapi.BADADDR else prev_ea,
                                "call_name": "<assignment>",
                            }
                            if not any(s.get("word0") == w0_c and s.get("word1") == w1_c for s in self.strings):
                                self.strings.append(item)
                            break
                    self._recent_consts.append((num_rhs, asg_ea))
                # Track block invoke function pointer assignments: e.g. aBlock.invoke = sub_XXX
                func_ea = _extract_func_ea(expr.y)
                if func_ea is not None:
                    var_idx = _extract_var_idx(expr.x)
                    if var_idx is not None:
                        self._block_var_handlers[var_idx] = func_ea

            if op in (getattr(ida_hexrays, "cot_eq", -10), getattr(ida_hexrays, "cot_ne", -11)):
                for side_a, side_b in ((expr.x, expr.y), (expr.y, expr.x)):
                    for c_val in _candidate_values(side_a, self._var_consts, self._var_const_history):
                        asg_ea = int(expr.ea)
                        for prev_val, prev_ea in self._recent_consts[-6:]:
                            if prev_val == c_val:
                                continue
                            canon = _canonicalize_pair(prev_val, c_val)
                            if canon is not None:
                                pointer, text, w0_c, w1_c = canon
                                item = {
                                    "address": pointer,
                                    "text": text,
                                    "word0": w0_c,
                                    "word1": w1_c,
                                    "call_ea": asg_ea if asg_ea != ida_idaapi.BADADDR else prev_ea,
                                    "call_name": "<cmp>",
                                }
                                if not any(s.get("word0") == w0_c and s.get("word1") == w1_c for s in self.strings):
                                    self.strings.append(item)
                                break
                        self._recent_consts.append((c_val, asg_ea))

            if op == ida_hexrays.cot_num:
                value = _number_value(expr)
                if value is not None:
                    self.numeric_constants.append({"value": value, "ea": int(expr.ea)})
            elif op == getattr(ida_hexrays, "cot_str", -999):
                value = getattr(expr, "string", None)
                if isinstance(value, bytes):
                    value = value.decode("utf-8", errors="replace")
                if value:
                    self.string_literals.append({"ea": int(expr.ea), "text": str(value)})

            if op == ida_hexrays.cot_call:
                target, name = _call_name(expr)
                demangled = _demangle(name)
                runtime_desc = classify_runtime_symbol(name) or classify_runtime_symbol(demangled or "")
                call = {
                    "ea": int(expr.ea),
                    "target": int(target),
                    "name": name,
                    "demangled": demangled,
                    "runtime": runtime_desc,
                }
                self.calls.append(call)

                # Feature 2: Recover Swift large & small strings (including via local vars)
                for recovered in _recover_string_pairs(expr, demangled or name, self._var_consts, self._var_const_history):
                    recovered["call_ea"] = int(expr.ea)
                    recovered["call_name"] = name
                    if not any(s.get('word0') == recovered['word0'] and s.get('word1') == recovered['word1'] for s in self.strings):
                        self.strings.append(recovered)

                # Feature 3: Link __Block_copy(&aBlock) to its invoke handler
                if "block_copy" in (name or "").lower():
                    try:
                        args = list(expr.a)
                    except Exception:
                        args = []
                    if args:
                        bvar = _extract_var_idx(args[0])
                        if bvar is not None and bvar in self._block_var_handlers:
                            handler_ea = self._block_var_handlers[bvar]
                            hname = _safe_name(handler_ea) or ("sub_%X" % handler_ea)
                            hdem = _demangle(hname)
                            item = {
                                "call_ea": int(expr.ea),
                                "handler_ea": handler_ea,
                                "handler_name": hdem or hname,
                            }
                            if item not in self.block_links:
                                self.block_links.append(item)

                # Feature 4: UIKit objc_msgSend annotations
                if "objc_msgsend" in (name or "").lower():
                    try:
                        args = list(expr.a)
                    except Exception:
                        args = []
                    if len(args) >= 2:
                        sel = _extract_selector_string(args[1])
                        if sel:
                            arg_vals = [_number_value(a, self._var_consts) for a in args[2:]]
                            hint = annotate_uikit_msgsend(sel, arg_vals)
                            if hint:
                                item = {"call_ea": int(expr.ea), "selector": sel, "hint": hint}
                                if item not in self.uikit_hints:
                                    self.uikit_hints.append(item)
        except Exception as exc:
            _log("ctree expression scan warning: %s" % exc)
        return 0

    def visit_insn(self, insn):
        try:
            if insn.op == getattr(ida_hexrays, "cit_if", -100):
                self.stats["if"] += 1
            elif insn.op == getattr(ida_hexrays, "cit_switch", -101):
                self.stats["switch"] += 1
            elif insn.op == getattr(ida_hexrays, "cit_goto", -102):
                self.stats["goto"] += 1
            elif insn.op == getattr(ida_hexrays, "cit_return", -103):
                self.stats["return"] += 1
            elif insn.op == getattr(ida_hexrays, "cit_block", -104):
                self.stats["block"] += 1
        except Exception:
            pass
        return 0


def _collect_data_xref_strings(fn):
    found = []
    seen = set()
    try:
        for item_ea in idautils.FuncItems(fn.start_ea):
            for target in idautils.DataRefsFrom(item_ea):
                if target in seen:
                    continue
                seen.add(target)
                text = _read_string_at(target)
                if text:
                    found.append({"address": int(target), "text": text, "xref_ea": int(item_ea)})
    except Exception as exc:
        _log("data xref string scan warning: %s" % exc)
    return found


def _format_function_report(fn, cfunc, collector, data_strings):
    name = _safe_name(fn.start_ea) or "sub_%X" % fn.start_ea
    lines = [
        "SwiftLens %s — current function" % __version__,
        "=" * 72,
        "Function: %s" % name,
        "Address:  0x%X" % fn.start_ea,
        "Size:     0x%X bytes" % (fn.end_ea - fn.start_ea),
        "",
        "Control-flow summary (ctree):",
    ]
    if collector.stats:
        for key in ("if", "switch", "goto", "return", "block"):
            if collector.stats.get(key):
                lines.append("  %-8s %d" % (key, collector.stats[key]))
    else:
        lines.append("  No ctree statement counts available.")
    lines += ["", "Swift / runtime calls:"]
    runtime_calls = [c for c in collector.calls if c["runtime"] or c["demangled"]]
    if runtime_calls:
        for call in runtime_calls:
            label = call["demangled"] or call["name"]
            suffix = (" — " + call["runtime"]) if call["runtime"] else ""
            lines.append("  0x%X  %s%s" % (call["ea"], label, suffix))
    else:
        lines.append("  No recognized Swift runtime / demangled calls found.")
    lines += ["", "Swift string constants recovered:"]
    if collector.strings:
        for item in collector.strings:
            addr_label = ("0x%X" % item["address"]) if item["address"] is not None else "<inline>"
            lines.append('  %s  %r  (call 0x%X: %s)' % (
                addr_label, item["text"], item["call_ea"], item["call_name"]))
    else:
        lines.append("  None found.")
    lines += ["", "Block / closure handlers linked:"]
    if collector.block_links:
        for item in collector.block_links:
            lines.append("  call 0x%X -> 0x%X  %s" % (
                item["call_ea"], item["handler_ea"], item["handler_name"]))
    else:
        lines.append("  None found.")
    lines += ["", "UIKit objc_msgSend hints:"]
    if collector.uikit_hints:
        for item in collector.uikit_hints:
            lines.append("  0x%X  %s" % (item["call_ea"], item["hint"]))
    else:
        lines.append("  None found.")
    lines += ["", "String references from data xrefs:"]
    if data_strings:
        for item in data_strings:
            lines.append('  0x%X  %r  (xref from 0x%X)' % (
                item["address"], item["text"], item["xref_ea"]))
    else:
        lines.append("  None found.")
    return lines


def _remove_legacy_swiftlens_user_comments(cfunc):
    removed = 0
    try:
        user_cmts = getattr(cfunc, "user_cmts", None)
        if user_cmts is None:
            return 0
        it = ida_hexrays.user_cmts_begin(user_cmts)
        end = ida_hexrays.user_cmts_end(user_cmts)
        while it != end:
            nxt = ida_hexrays.user_cmts_next(it)
            value = ida_hexrays.user_cmts_second(it)
            try:
                comment = value.c_str()
            except Exception:
                comment = str(value)
            if "[SwiftLens]" in str(comment):
                ida_hexrays.user_cmts_erase(user_cmts, it)
                removed += 1
            it = nxt
        if removed:
            cfunc.save_user_cmts()
    except Exception as exc:
        _log("legacy ctree comment cleanup skipped: %s" % exc)
    return removed


def _remove_legacy_recovered_string_idb_comments():
    removed = 0
    marker = "[SwiftLens] Recovered Swift String:"
    try:
        for ea in idautils.Heads():
            old = idc.get_cmt(ea, 0) or ""
            if marker not in old:
                continue
            kept = [line for line in old.splitlines() if marker not in line]
            new = "\n".join(kept).strip()
            idc.set_cmt(ea, new if new else None, 0)
            removed += 1
    except Exception as exc:
        _log("legacy String-comment cleanup partially completed: %s" % exc)
    if removed:
        _log("removed %d stale recovered-String database comments" % removed)
    return removed


def _annotate_cfunc(cfunc, fn=None, include_data_xrefs=True):
    """Add SwiftLens annotations to an already-built cfunc and cache display hints."""
    if cfunc is None:
        return {"calls": 0, "strings": 0, "data_strings": 0, "comments": 0}
    try:
        entry_ea = int(cfunc.entry_ea)
    except Exception:
        entry_ea = ida_idaapi.BADADDR
    if fn is None and entry_ea != ida_idaapi.BADADDR:
        fn = ida_funcs.get_func(entry_ea)

    collector = _CtreeCollector()
    try:
        collector.apply_to(cfunc.body, None)
    except Exception as exc:
        _log("automatic ctree traversal warning: %s" % exc)

    if entry_ea != ida_idaapi.BADADDR:
        _FUNC_STRINGS_CACHE[entry_ea] = list(collector.strings)

    swift_calls = [c for c in collector.calls if c["runtime"] or c["demangled"]]
    data_strings = []
    if include_data_xrefs and fn is not None and (_SWIFT_DB_DETECTED or swift_calls or collector.strings):
        data_strings = _collect_data_xref_strings(fn)

    _remove_legacy_swiftlens_user_comments(cfunc)
    comments_written = 0

    for call in swift_calls:
        parts = []
        if call["runtime"]:
            parts.append("[SwiftLens] " + call["runtime"])
        if call["demangled"]:
            parts.append("[SwiftLens] " + call["demangled"])
        text = "\n".join(parts)
        if _comment_at(call["ea"], text, False):
            comments_written += 1

    for item in collector.string_literals:
        text = "[SwiftLens] UTF-8 string literal: %s" % item["text"]
        if _comment_at(item.get("ea"), text, False):
            comments_written += 1

    for item in collector.strings:
        if not item["text"]:
            continue
        text = "[SwiftLens] Recovered Swift String: %r" % item["text"]
        call_ea = item.get("call_ea")
        if call_ea not in (None, ida_idaapi.BADADDR):
            if _comment_at(call_ea, text, False):
                comments_written += 1
        if item.get("address") not in (None, ida_idaapi.BADADDR):
            _ensure_ida_utf8_strlit(item["address"], item["text"])
            if _comment_at(item["address"], text, False):
                comments_written += 1

    for item in collector.block_links:
        text = "[SwiftLens] Block handler -> 0x%X (%s)" % (item["handler_ea"], item["handler_name"])
        if _comment_at(item["call_ea"], text, False):
            comments_written += 1

    for item in collector.uikit_hints:
        text = "[SwiftLens] %s" % item["hint"]
        if _comment_at(item["call_ea"], text, False):
            comments_written += 1

    for item in data_strings:
        if _comment_at(item["xref_ea"], "[SwiftLens] String reference: %s" % item["text"], False):
            comments_written += 1
        if _comment_at(item["address"], "[SwiftLens] String: %s" % item["text"], False):
            comments_written += 1

    return {
        "calls": len(swift_calls),
        "strings": len(collector.strings),
        "block_links": len(collector.block_links),
        "uikit_hints": len(collector.uikit_hints),
        "data_strings": len(data_strings),
        "comments": comments_written,
        "numeric_constants": len(collector.numeric_constants),
        "ctree_string_literals": len(collector.string_literals),
        "collector": collector,
    }


class _SendVisitor(ida_hexrays.ctree_visitor_t):
    """Record how every argument of an Objective-C message send is passed."""

    def __init__(self):
        super(_SendVisitor, self).__init__(ida_hexrays.CV_FAST)
        self.sends = {}

    def visit_expr(self, expr):
        if expr.op == ida_hexrays.cot_call and len(expr.a) >= 4:
            try:
                self._record(expr)
            except Exception as exc:
                _log("cannot read the call at 0x%X: %s" % (int(expr.ea), exc))
        return 0

    def _record(self, expr):
        sel = expr.a[1]
        while sel.op in (ida_hexrays.cot_cast, ida_hexrays.cot_ref):
            sel = sel.x
        if sel.op == ida_hexrays.cot_str:
            name = str(sel.string)
        elif sel.op == ida_hexrays.cot_obj:
            raw = ida_bytes.get_strlit_contents(sel.obj_ea, -1, ida_nalt.STRTYPE_C)
            name = raw.decode("utf-8", "replace") if raw else ""
        else:
            return
        kinds = tuple(_passing(arg) for arg in list(expr.a)[2:])
        key = (name, len(kinds))
        self.sends[key] = kinds if self.sends.get(key, kinds) == kinds else None


def _passing(arg):
    """How an argument is passed, or None if that is unknown.

    The decompiler gives a variadic argument the formal type of its register: an integer or
    `double`. The type of the expression itself can differ, as in `v5.n128_u64[0]`.
    """
    formal = arg.formal_type
    if not formal.present() or formal.is_udt():
        return None
    if not arg.is_vararg:
        return "typed"
    return "float" if formal.is_floating() else "general"


def _is_float_type(tif):
    return tif.is_floating() or str(tif) == "__n128"


def _local_from_lvar(lvar):
    where = lvar.location
    size = None if lvar.is_unknown_width else int(lvar.width)
    is_array = bool(lvar.type().is_array())
    if where.is_stkoff():
        return Local("stack", int(where.stkoff()), size, is_array)
    if where.is_scattered():
        parts = [(int(p.stkoff()), int(p.size)) for p in where.scattered() if p.is_stkoff()]
        if parts:
            start = min(off for off, _ in parts)
            return Local("stack", start, max(off + n for off, n in parts) - start, is_array)
    elif where.is_reg1():
        m = re.match(r"[xw](\d+)$", ida_hexrays.get_mreg_name(where.reg1(), lvar.width) or "")
        if m:
            return Local("register", int(m.group(1)), size, is_array)
    elif not (where.is_reg2() or where.is_ea()):
        return Local("unknown")
    return Local("other", 0, size, is_array)


def _function_facts(cfunc, plain_lines):
    """Types and locations from the decompiler, or from the text if they cannot be read."""
    try:
        lvars = [lvar for lvar in cfunc.get_lvars() if lvar.name]
        found = {str(lvar.name): _local_from_lvar(lvar) for lvar in lvars}
        floats = frozenset(str(lvar.name) for lvar in lvars if _is_float_type(lvar.type()))
        visitor = _SendVisitor()
        visitor.apply_to(cfunc.body, None)
        declared, complete = declared_locals(plain_lines)
        if not set(declared) <= set(found):
            raise ValueError("a declared local is missing")
        reliable = complete and all(found[name].kind != "unknown" for name in declared)
        return FunctionFacts(floats, found, reliable, visitor.sends)
    except Exception as exc:
        _log("reading declarations as text for 0x%X: %s" % (int(cfunc.entry_ea), exc))
        return facts_from_text(plain_lines)


def _apply_pseudocode_display_filters(cfunc):
    """Swift-like Clean Mode (line + whole-function structural passes) + silent ARC hiding.

    Strictly READ-ONLY on the IDB (never mutates IDB items during func_printed).
    Snapshots all lines into pure Python values before sv.clear() to avoid UAF,
    and preserves COLOR_ADDR tags across folded/propagated identifiers so click-to-jump,
    xrefs, and rename (N) continue working seamlessly.
    """
    if cfunc is None or (not _CLEAN_MODE and not _FOLD_ARC_NOISE and not _INLINE_STRINGS):
        return
    try:
        sv = cfunc.get_pseudocode()
        if sv is None or len(sv) == 0:
            return
        entry_ea = int(cfunc.entry_ea)
        if entry_ea not in _FUNC_STRINGS_CACHE and getattr(cfunc, "body", None) is not None:
            try:
                _col = _CtreeCollector()
                _col.apply_to(cfunc.body, None)
                _FUNC_STRINGS_CACHE[entry_ea] = list(_col.strings)
            except Exception:
                pass

        cached_strings = _FUNC_STRINGS_CACHE.get(entry_ea, [])
        inline_pairs = []
        if (_CLEAN_MODE or _INLINE_STRINGS) and cached_strings:
            for item in cached_strings:
                w0 = item.get("word0")
                w1 = item.get("word1")
                if w0 is not None and w1 is not None:
                    inline_pairs.append((*order_swift_string_words(int(w0), int(w1)), item["text"]))

        addr_size = int(getattr(ida_lines, "COLOR_ADDR_SIZE", 16))

        orig_lines = []
        plain_lines = []
        for idx in range(len(sv)):
            sl = sv[idx]
            lstr = str(sl.line)
            bg = getattr(sl, "bgcolor", None)
            orig_lines.append((lstr, bg))
            plain_lines.append(ida_lines.tag_remove(lstr) or "")

        split_rewrites = {}
        if _CLEAN_MODE or _INLINE_STRINGS:
            split_rewrites = rewrite_split_swift_string_lines(
                plain_lines,
                inline_pairs,
                read_memory=_read_swift_string_bytes,
                clean_mode=bool(_CLEAN_MODE),
            )

        hide_arc = _CLEAN_MODE or _FOLD_ARC_NOISE
        n_lines = len(orig_lines)

        def _is_hidden(statement, start, end):
            return (
                hide_arc
                and is_arc_noise_line(statement)
                and not is_branch_body(plain_lines, start)
                and not hides_last_ivar_mention(plain_lines, start, end)
            )

        if _CLEAN_MODE:
            facts = _function_facts(cfunc, plain_lines)
            # Stage 1: Line & multi-line expression simplification + tag extraction
            stage1_records = []  # list of (plain_text, orig_tagged_str, lead_addr, token_tags, bgcolor, was_changed)
            func_token_tags = {}
            modified = False
            i = 0

            while i < n_lines:
                line_str, bgcolor = orig_lines[i]
                plain = plain_lines[i]

                if _is_hidden(plain, i, i + 1):
                    modified = True
                    i += 1
                    continue

                collapsed = try_collapse_clean_block(plain_lines, i)
                if collapsed is not None:
                    collapsed_plain, next_i = collapsed
                    modified = True
                    if collapsed_plain is not None:
                        la, tmap = extract_ida_tag_context(line_str, addr_size=addr_size)
                        for tok, sp in tmap.items():
                            func_token_tags.setdefault(tok, sp)
                        stage1_records.append((collapsed_plain, line_str, la, tmap, bgcolor, True))
                    i = next_i
                    continue

                merged = try_merge_multiline_statement(plain_lines, i)
                if merged is not None:
                    merged_plain, next_i = merged
                    if _is_hidden(merged_plain, i, next_i):
                        modified = True
                        i = next_i
                        continue
                    cleaned, changed = simplify_pseudocode_line(merged_plain, inline_pairs, facts.floats, facts.sends)
                    if changed:
                        lead_addr = ""
                        merged_tags = {}
                        for k in range(i, next_i):
                            la, tmap = extract_ida_tag_context(orig_lines[k][0], addr_size=addr_size)
                            if not lead_addr and la:
                                lead_addr = la
                            for tok, sp in tmap.items():
                                merged_tags.setdefault(tok, sp)
                                func_token_tags.setdefault(tok, sp)
                        stage1_records.append((cleaned, line_str, lead_addr, merged_tags, bgcolor, True))
                        modified = True
                        i = next_i
                        continue

                la, tmap = extract_ida_tag_context(line_str, addr_size=addr_size)
                for tok, sp in tmap.items():
                    func_token_tags.setdefault(tok, sp)

                base_plain = split_rewrites.get(i, plain)
                cleaned, changed = simplify_pseudocode_line(base_plain, inline_pairs, facts.floats, facts.sends)
                line_changed = (i in split_rewrites) or changed
                if line_changed:
                    modified = True
                stage1_records.append((cleaned, line_str, la, tmap, bgcolor, line_changed))
                i += 1

            # Stage 2: Whole-function structural passes (String bridge/cmp folding, GCD asyncAfter, dead var pruning)
            s1_plains = [rec[0] for rec in stage1_records]
            struct_out = fold_apple_idioms(
                apply_clean_structural_passes(s1_plains, facts), _read_constant_bytes, facts
            )
            if len(struct_out) != len(s1_plains) or any(
                txt != s1_plains[s1_idx] for txt, s1_idx in struct_out
            ):
                modified = True

            if not modified:
                return

            new_entries = []
            for final_plain, s1_idx in struct_out:
                s1_plain, orig_tagged, la, local_tmap, bgcolor, s1_changed = stage1_records[s1_idx]
                if not s1_changed and final_plain == s1_plain:
                    new_entries.append((orig_tagged, bgcolor))
                else:
                    combined_tags = dict(func_token_tags)
                    combined_tags.update(local_tmap)
                    recolored = recolor_cleaned_line(final_plain, la, combined_tags)
                    new_entries.append((recolored, bgcolor))
        else:
            # Non-Clean Mode (ARC hiding / inline string comments only)
            new_entries = []
            modified = False
            i = 0
            while i < n_lines:
                line_str, bgcolor = orig_lines[i]
                plain = plain_lines[i]
                if _is_hidden(plain, i, i + 1):
                    modified = True
                    i += 1
                    continue
                if _INLINE_STRINGS:
                    if i in split_rewrites:
                        la, tmap = extract_ida_tag_context(line_str, addr_size=addr_size)
                        recolored = recolor_cleaned_line(split_rewrites[i], la, tmap)
                        new_entries.append((recolored, bgcolor))
                        modified = True
                        i += 1
                        continue
                    if inline_pairs and "bridgeToObjectiveC" in plain and "SwiftString(" not in plain:
                        m = re.search(r"bridgeToObjectiveC\(\)\(([^)]*)\)", plain)
                        if m:
                            decoded = match_swift_string_args(m.group(1), inline_pairs)
                            if decoded is not None:
                                suffix = ida_lines.COLSTR(
                                    "  /* SwiftString(%r) */" % decoded,
                                    ida_lines.SCOLOR_AUTOCMT,
                                )
                                line_str = line_str + suffix
                                modified = True
                new_entries.append((line_str, bgcolor))
                i += 1

            if not modified:
                return

        sv.clear()
        for line_str, bgcolor in new_entries:
            new_sl = ida_kernwin.simpleline_t(line_str)
            if bgcolor is not None:
                try:
                    new_sl.bgcolor = bgcolor
                except Exception:
                    pass
            sv.push_back(new_sl)
    except Exception as exc:
        _log("pseudocode display filter warning: %s" % exc)

def _auto_annotate_cfunc(cfunc):
    if not _AUTO_ENABLED or cfunc is None:
        return
    try:
        entry_ea = int(cfunc.entry_ea)
    except Exception:
        return
    if entry_ea in _AUTO_ANNOTATED_FUNCTIONS:
        # Refresh string cache on F5 re-decompile without rewriting IDB comments
        try:
            collector = _CtreeCollector()
            collector.apply_to(cfunc.body, None)
            _FUNC_STRINGS_CACHE[entry_ea] = list(collector.strings)
        except Exception:
            pass
        return
    _AUTO_ANNOTATED_FUNCTIONS.add(entry_ea)
    try:
        result = _annotate_cfunc(cfunc, include_data_xrefs=False)
        _log(
            "ctree scan 0x%X: Swift strings=%d, blocks=%d, UIKit=%d, runtime=%d, comments=%d"
            % (
                entry_ea,
                result["strings"],
                result["block_links"],
                result["uikit_hints"],
                result["calls"],
                result["comments"],
            )
        )
    except Exception as exc:
        _AUTO_ANNOTATED_FUNCTIONS.discard(entry_ea)
        _log("automatic function annotation failed at 0x%X: %s" % (entry_ea, exc))


def analyze_current_function(annotate=True, show=True):
    if not _HEXRAYS_READY:
        _warn("The Hex-Rays decompiler is not initialized.")
        return None
    fn = _get_current_func()
    if fn is None:
        return None
    try:
        cfunc = ida_hexrays.decompile(fn.start_ea)
    except Exception as exc:
        _warn("Decompilation failed: %s" % exc)
        return None
    if cfunc is None:
        _warn("This function could not be decompiled.")
        return None

    collector = _CtreeCollector()
    try:
        collector.apply_to(cfunc.body, None)
    except Exception as exc:
        _log("ctree traversal warning: %s" % exc)
    data_strings = _collect_data_xref_strings(fn)

    if annotate:
        result = _annotate_cfunc(cfunc, fn=fn, include_data_xrefs=True)
        try:
            cfunc.refresh_func_ctext()
        except Exception:
            pass
        _log("Annotations added (comments: %d)." % result["comments"])

    lines = _format_function_report(fn, cfunc, collector, data_strings)
    report = {
        "function": {
            "ea": int(fn.start_ea),
            "end_ea": int(fn.end_ea),
            "name": _safe_name(fn.start_ea),
        },
        "calls": collector.calls,
        "swift_strings": collector.strings,
        "block_links": collector.block_links,
        "uikit_hints": collector.uikit_hints,
        "data_strings": data_strings,
        "control_flow": dict(collector.stats),
    }
    if show:
        _show_report("SwiftLens — 0x%X" % fn.start_ea, lines)
    return report


class _ReportViewer(ida_kernwin.simplecustviewer_t):
    def __init__(self, title, lines):
        super(_ReportViewer, self).__init__()
        self._title = title
        self._lines = lines

    def show_report(self):
        if not self.Create(self._title):
            return False
        for line in self._lines:
            self.AddLine(str(line))
        self.Show()
        return True


def _show_report(title, lines):
    try:
        viewer = _ReportViewer(title, lines)
        if viewer.show_report():
            _VIEWERS.append(viewer)
        else:
            _log("Could not open the report view.")
    except Exception as exc:
        _log("report viewer error: %s" % exc)
        for line in lines:
            _log(line)


def _segment_list():
    out = []
    for i in range(ida_segment.get_segm_qty()):
        seg = ida_segment.getnseg(i)
        if seg is None:
            continue
        name = ida_segment.get_segm_name(seg) or ""
        out.append((int(seg.start_ea), int(seg.end_ea), name))
    return out


def _find_sections(token):
    token = token.lower()
    return [(start, end, name) for start, end, name in _segment_list() if token in name.lower()]


def _relative_target(slot_ea):
    raw = _read_u32(slot_ea)
    if raw is None or raw == 0:
        return None
    return decode_relative_pointer(slot_ea, raw, _read_u64)


def _parse_field_descriptor(fd_ea):
    if not fd_ea or fd_ea == ida_idaapi.BADADDR:
        return None
    data = _read_bytes(fd_ea, 16)
    if not data or len(data) < 16:
        return None
    try:
        kind, record_size, num_fields = struct.unpack_from("<HHI", data, 8)
    except struct.error:
        return None
    record_size = int(record_size)
    num_fields = min(int(num_fields), 512)
    if record_size < 12 or record_size > 64:
        return {"kind": field_descriptor_kind(kind), "fields": [], "warning": "unexpected record size %d" % record_size}
    fields = []
    field_records = []
    for i in range(num_fields):
        rec_ea = fd_ea + 16 + i * record_size
        type_ea = _relative_target(rec_ea + 4)
        name_ea = _relative_target(rec_ea + 8)
        field_name = _read_cstr(name_ea) if name_ea else None
        mangled_type = _read_cstr(type_ea) if type_ea else None
        if field_name:
            fields.append(field_name)
            record = {"name": field_name}
            if mangled_type:
                record["mangled_type"] = mangled_type
                demangled_type = _demangle(mangled_type)
                if demangled_type:
                    record["demangled_type"] = demangled_type
            field_records.append(record)
    return {"kind": field_descriptor_kind(kind), "fields": fields, "field_records": field_records}


def _parse_context_descriptor(desc_ea):
    data = _read_bytes(desc_ea, 24)
    if not data or len(data) < 12:
        return None
    flags = struct.unpack_from("<I", data, 0)[0]
    kind = context_kind(flags)
    name_slot = desc_ea + 8
    name_ea = _relative_target(name_slot)
    name = _read_cstr(name_ea) if name_ea else None
    if not name:
        return None
    item = {"address": int(desc_ea), "flags": int(flags), "kind": kind, "name": name, "fields": []}
    if kind == "class" and _read_u32(desc_ea + 20):
        item["has_superclass"] = True
    if kind in ("class", "struct", "enum"):
        field_slot = desc_ea + 16
        fd_ea = _relative_target(field_slot)
        field_info = _parse_field_descriptor(fd_ea) if fd_ea else None
        if field_info:
            item["field_descriptor_kind"] = field_info.get("kind")
            item["fields"] = field_info.get("fields", [])
            item["field_records"] = field_info.get("field_records", [])
            if field_info.get("warning"):
                item["warning"] = field_info["warning"]
    return item


def _scan_reflection_strings():
    strings = []
    seen = set()
    for start, end, name in _find_sections("__swift5_reflstr"):
        size = end - start
        if size <= 0 or size > 64 * 1024 * 1024:
            continue
        data = _read_bytes(start, size)
        if not data:
            continue
        offset = 0
        for chunk in data.split(b"\x00"):
            if chunk:
                text = decode_utf8(chunk)
                if text and text not in seen:
                    strings.append({"address": int(start + offset), "text": text, "section": name})
                    seen.add(text)
            offset += len(chunk) + 1
            if len(strings) >= 100000:
                return strings
    return strings


def _iter_existing_ida_strings(max_items=50000):
    """Iterate IDA's ALREADY-BUILT string list without triggering `build_strlist()`."""
    out = []
    try:
        qty = int(ida_strlist.get_strlist_qty())
        if qty <= 0:
            return out
        si = ida_strlist.string_info_t()
        limit = min(qty, max_items)
        for idx in range(limit):
            if not ida_strlist.get_strlist_item(si, idx):
                continue
            ea = int(si.ea)
            length = int(si.length)
            if length <= 0 or length > 2048:
                continue
            raw = _read_bytes(ea, length)
            if not raw:
                continue
            text = decode_utf8(raw)
            if text:
                out.append((ea, text))
    except Exception as exc:
        _log("existing strlist read warning: %s" % exc)
    return out


def scan_swift_metadata(annotate=True, show=True):
    sections = _segment_list()
    swift_sections = [(s, e, n) for s, e, n in sections if "swift5" in n.lower() or "swift" in n.lower()]
    types_sections = _find_sections("__swift5_types")
    types = []
    seen_desc = set()
    for start, end, section_name in types_sections:
        cursor = start
        max_entries = min((end - start) // 4, 200000)
        for _ in range(max_entries):
            desc_ea = _relative_target(cursor)
            cursor += 4
            if not desc_ea or desc_ea == ida_idaapi.BADADDR or desc_ea in seen_desc:
                continue
            item = _parse_context_descriptor(desc_ea)
            if item:
                item["source_section"] = section_name
                types.append(item)
                seen_desc.add(desc_ea)
                if annotate:
                    label = "[SwiftLens] %s %s" % (item["kind"], item["name"])
                    if item.get("fields"):
                        label += " | fields: " + ", ".join(item["fields"])
                    _comment_at(desc_ea, label, False)

    reflection_strings = _scan_reflection_strings()
    ida_strings = []
    if show:
        for ea, text in _iter_existing_ida_strings():
            if any(ord(ch) > 127 for ch in text):
                ida_strings.append({"address": ea, "text": text})

    lines = [
        "SwiftLens — Swift metadata scan",
        "=" * 72,
        "Swift-related IDA segments: %d" % len(swift_sections),
    ]
    for _, _, name in swift_sections:
        lines.append("  %s" % name)
    lines += ["", "Context descriptors parsed from __swift5_types: %d" % len(types)]
    for item in types:
        line = "  0x%X  %-6s %s" % (item["address"], item["kind"], item["name"])
        if item.get("fields"):
            line += " { " + ", ".join(item["fields"]) + " }"
        lines.append(line)
        for field in item.get("field_records", []):
            if field.get("mangled_type"):
                type_label = field.get("demangled_type") or field["mangled_type"]
                lines.append("      - %s : %s" % (field["name"], type_label))
    if not types:
        lines.append("  None parsed. Binary may be stripped, optimized, or use different section naming.")
    lines += ["", "__swift5_reflstr entries decoded: %d" % len(reflection_strings)]
    for item in reflection_strings[:250]:
        lines.append("  0x%X  %s" % (item["address"], item["text"]))
    if len(reflection_strings) > 250:
        lines.append("  ... %d more" % (len(reflection_strings) - 250))
    lines += ["", "Non-ASCII strings from IDA Strings: %d" % len(ida_strings)]
    for item in ida_strings[:150]:
        lines.append("  0x%X  %s" % (item["address"], item["text"]))
    if len(ida_strings) > 150:
        lines.append("  ... %d more" % (len(ida_strings) - 150))
    report = {
        "swift_segments": [{"start": s, "end": e, "name": n} for s, e, n in swift_sections],
        "types": types,
        "reflection_strings": reflection_strings,
        "non_ascii_ida_strings": ida_strings,
    }
    if show:
        _show_report("SwiftLens — metadata", lines)
    return report


def annotate_demangled_symbols(show=True):
    results = []
    count = 0
    try:
        names = list(idautils.Names())
    except Exception:
        names = []
    for ea, name in names:
        if not is_swift_mangled_name(name):
            continue
        demangled = _demangle(name)
        if not demangled:
            continue
        results.append({"ea": int(ea), "mangled": name, "demangled": demangled})
        _comment_at(ea, "[SwiftLens] Demangled: %s" % demangled, True)
        count += 1
    lines = ["SwiftLens — Swift symbol demangling", "=" * 72, "Demangled symbols: %d" % count]
    for item in results[:1000]:
        lines.append("0x%X  %s" % (item["ea"], item["demangled"]))
    if len(results) > 1000:
        lines.append("... %d more" % (len(results) - 1000))
    if not results:
        lines.append("No IDA-visible Swift mangled symbols were found.")
    if show:
        _show_report("SwiftLens — demangled symbols", lines)
    return results


def export_current_report():
    report = analyze_current_function(annotate=False, show=False)
    if report is None:
        return
    metadata = scan_swift_metadata(annotate=False, show=False)
    output = {"analysis": report, "metadata": metadata}
    path = ida_kernwin.ask_file(True, "swiftlens_report.json", "Export SwiftLens report")
    if not path:
        return
    try:
        with open(path, "w", encoding="utf-8") as fp:
            json.dump(output, fp, ensure_ascii=False, indent=2)
        _log("JSON report saved: %s" % path)
    except Exception as exc:
        _warn("Could not save the JSON report: %s" % exc)


class _GotoChainOptimizer(ida_hexrays.optblock_t):
    def __init__(self):
        super(_GotoChainOptimizer, self).__init__()
        self.installed = False

    def func(self, blk):
        try:
            if self._handle_chain(blk):
                return 1
        except Exception as exc:
            _log("goto-chain optimizer skipped a block: %s" % exc)
        return 0

    def _handle_chain(self, blk):
        tail = blk.tail
        if tail is None or tail.opcode != ida_hexrays.m_goto:
            return False
        try:
            initial = tail.l.b
            target = initial
            visited = set()
            mba = blk.mba
            while True:
                if target in visited:
                    return False
                visited.add(target)
                block = mba.get_mblock(target)
                if block is None or block.head is None:
                    return False
                first = ida_hexrays.getf_reginsn(block.head)
                if first is None or first.opcode != ida_hexrays.m_goto:
                    break
                target = first.l.b
            if target == initial:
                return False
            tail.l.b = target
            if len(blk.succset) > 0:
                blk.succset[0] = target
            mba.get_mblock(target).predset.add(blk.serial)
            mba.get_mblock(initial).predset._del(blk.serial)
            mba.mark_chains_dirty()
            mba.verify(True)
            return True
        except Exception:
            return False


def toggle_goto_optimizer():
    global _OPTIMIZER
    if not _HEXRAYS_READY:
        _warn("Hex-Rays is not available.")
        return
    if _OPTIMIZER is None:
        _OPTIMIZER = _GotoChainOptimizer()
    try:
        if _OPTIMIZER.installed:
            _OPTIMIZER.remove()
            _OPTIMIZER.installed = False
            _log("Goto-chain simplifier disabled.")
        else:
            _OPTIMIZER.install()
            _OPTIMIZER.installed = True
            _log("Goto-chain simplifier enabled. It applies from the next decompilation.")
    except Exception as exc:
        _warn("Could not toggle the goto-chain simplifier: %s" % exc)


def _refresh_current_vdui():
    try:
        w = ida_kernwin.get_current_widget()
        vdui = ida_hexrays.get_widget_vdui(w) if w else None
        if vdui:
            vdui.refresh_ctext()
    except Exception:
        pass


def show_swiftlens_status():
    _log(
        "Status: version=%s, file=%s, Hex-Rays=%s, CleanMode=%s, HideARC=%s, Auto=%s, cached_funcs=%d"
        % (
            __version__,
            __file__,
            "ready" if _HEXRAYS_READY else "not ready",
            "ON" if _CLEAN_MODE else "OFF",
            "ON" if _FOLD_ARC_NOISE else "OFF",
            "ON" if _AUTO_ENABLED else "OFF",
            len(_FUNC_STRINGS_CACHE),
        )
    )


def toggle_clean_mode():
    global _CLEAN_MODE
    _CLEAN_MODE = not _CLEAN_MODE
    _log("Swift-like Clean Mode: %s" % ("ENABLED" if _CLEAN_MODE else "DISABLED"))
    _refresh_current_vdui()


def toggle_arc_folding():
    global _FOLD_ARC_NOISE
    _FOLD_ARC_NOISE = not _FOLD_ARC_NOISE
    _log("Hide ARC/exclusivity noise lines: %s" % ("ENABLED" if _FOLD_ARC_NOISE else "DISABLED"))
    _refresh_current_vdui()


def toggle_inline_strings():
    global _INLINE_STRINGS
    _INLINE_STRINGS = not _INLINE_STRINGS
    _log("Inline Swift String display: %s" % ("ENABLED" if _INLINE_STRINGS else "DISABLED"))
    _refresh_current_vdui()


# ---------------------------------------------------------------------------
# Automatic operation & Hex-Rays hooks
# ---------------------------------------------------------------------------
class _SwiftLensHexraysHooks(ida_hexrays.Hexrays_Hooks):
    """Annotate functions at CMAT_FINAL and filter pseudocode at func_printed."""
    def maturity(self, cfunc, new_maturity):
        try:
            if new_maturity == getattr(ida_hexrays, "CMAT_FINAL", -1):
                _auto_annotate_cfunc(cfunc)
        except Exception as exc:
            _log("Hex-Rays maturity hook warning: %s" % exc)
        return 0

    def func_printed(self, cfunc):
        try:
            _apply_pseudocode_display_filters(cfunc)
        except Exception as exc:
            _log("Hex-Rays func_printed hook warning: %s" % exc)
        return 0


class _SwiftLensIDBHooks(ida_idp.IDB_Hooks):
    def auto_empty_finally(self):
        _schedule_auto_database_scan()

    def closebase(self):
        _reset_auto_database_state()


_POPUP_ACTIONS_COMMON = (
    ACTION_PREFIX + "analyze",
    ACTION_PREFIX + "objc_xrefs",
    ACTION_PREFIX + "frida_hook",
)

_POPUP_ACTIONS_PSEUDOCODE = (
    ACTION_PREFIX + "clean_mode",
    ACTION_PREFIX + "fold_arc",
    ACTION_PREFIX + "inline_str",
)

_POPUP_ACTIONS_GLOBAL = (
    ACTION_PREFIX + "ios_audit",
    ACTION_PREFIX + "metadata",
    ACTION_PREFIX + "import_structs",
    ACTION_PREFIX + "demangle",
    ACTION_PREFIX + "export",
)


class _SwiftLensUIHooks(ida_kernwin.UI_Hooks):
    def database_inited(self, is_new_database, idc_script):
        _install_idb_hooks()
        _install_hexrays_hooks()
        _schedule_auto_database_scan()

    def plugin_loaded(self, plugin_info):
        _install_hexrays_hooks()

    def database_closed(self):
        _reset_auto_database_state()

    def finish_populating_widget_popup(self, widget, popup_handle, ctx=None):
        try:
            wtype = ida_kernwin.get_widget_type(widget)
            bwn_disasm = getattr(ida_kernwin, "BWN_DISASM", -1)
            bwn_pseudo = getattr(ida_kernwin, "BWN_PSEUDOCODE", -2)
            if wtype not in (bwn_disasm, bwn_pseudo):
                return
            popup_actions = list(_POPUP_ACTIONS_COMMON)
            if wtype == bwn_pseudo:
                popup_actions.extend(_POPUP_ACTIONS_PSEUDOCODE)
            popup_actions.extend(_POPUP_ACTIONS_GLOBAL)
            for action_id in popup_actions:
                if action_id in _ACTIONS:
                    ida_kernwin.attach_action_to_popup(
                        widget,
                        popup_handle,
                        action_id,
                        "SwiftLens/",
                        ida_kernwin.SETMENU_APP,
                    )
        except Exception as exc:
            _log("context menu popup hook warning: %s" % exc)


def _reset_auto_database_state():
    global _AUTO_DB_DONE, _AUTO_STABLE_POLLS, _AUTO_DB_TIMER, _SWIFT_DB_DETECTED
    _AUTO_DB_DONE = False
    _AUTO_STABLE_POLLS = 0
    _SWIFT_DB_DETECTED = False
    _AUTO_ANNOTATED_FUNCTIONS.clear()
    _FUNC_STRINGS_CACHE.clear()
    global _OBJC_SEL_TO_IMPS
    _OBJC_SEL_TO_IMPS = None
    if _AUTO_DB_TIMER is not None:
        try:
            ida_kernwin.unregister_timer(_AUTO_DB_TIMER)
        except Exception:
            pass
        _AUTO_DB_TIMER = None


def _install_idb_hooks():
    global _AUTO_IDB_HOOKS
    if _AUTO_IDB_HOOKS is not None:
        return
    try:
        hook = _SwiftLensIDBHooks()
        if hook.hook():
            _AUTO_IDB_HOOKS = hook
    except Exception as exc:
        _log("could not install IDB auto-analysis hook: %s" % exc)


def _schedule_hexrays_retry():
    global _HEXRAYS_RETRY_TIMER, _HEXRAYS_RETRY_COUNT
    if _HEXRAYS_RETRY_TIMER is not None or _HEXRAYS_READY:
        return
    _HEXRAYS_RETRY_COUNT = 0

    def _tick():
        global _HEXRAYS_RETRY_TIMER, _HEXRAYS_RETRY_COUNT
        _HEXRAYS_RETRY_COUNT += 1
        if _install_hexrays_hooks():
            _HEXRAYS_RETRY_TIMER = None
            return -1
        if _HEXRAYS_RETRY_COUNT >= 120:
            _HEXRAYS_RETRY_TIMER = None
            _log("Hex-Rays was not detected after 60 seconds; pseudocode annotation remains unavailable")
            return -1
        return 500

    try:
        _HEXRAYS_RETRY_TIMER = ida_kernwin.register_timer(500, _tick)
        _log("waiting for Hex-Rays initialization (automatic retry enabled)")
    except Exception as exc:
        _HEXRAYS_RETRY_TIMER = None
        _log("could not schedule Hex-Rays retry: %s" % exc)


def _install_hexrays_hooks():
    global _HEXRAYS_READY, _AUTO_HEXRAYS_HOOKS
    if _AUTO_HEXRAYS_HOOKS is not None:
        return True
    try:
        _HEXRAYS_READY = bool(ida_hexrays.init_hexrays_plugin())
    except Exception as exc:
        _HEXRAYS_READY = False
        _log("Hex-Rays initialization check failed: %s" % exc)
        return False
    if not _HEXRAYS_READY:
        return False
    try:
        hook = _SwiftLensHexraysHooks()
        if not hook.hook():
            _log("Hex-Rays is ready, but automatic pseudocode hook registration failed")
            return False
        _AUTO_HEXRAYS_HOOKS = hook
        _log("Hex-Rays ready; automatic pseudocode annotations & ARC folding enabled")
        return True
    except Exception as exc:
        _log("could not install automatic Hex-Rays hook: %s" % exc)
        return False


def _run_auto_database_scan():
    """Lightweight, non-blocking Swift detection on database open (<5ms)."""
    global _AUTO_DB_DONE, _SWIFT_DB_DETECTED
    if _AUTO_DB_DONE or not _AUTO_ENABLED:
        return
    try:
        sections = _segment_list()
        swift_sections = [n for _, _, n in sections if "swift" in n.lower()]
        _SWIFT_DB_DETECTED = bool(swift_sections)
        _AUTO_DB_DONE = True
        _log(
            "ready (fast startup): Swift=%s, swift_segments=%d (use Ctrl+Alt+M / Ctrl+Alt+A for full DB scans)"
            % (_SWIFT_DB_DETECTED, len(swift_sections))
        )
    except Exception:
        _log("automatic database check failed:\n%s" % traceback.format_exc())
        _AUTO_DB_DONE = True


def _schedule_auto_database_scan():
    global _AUTO_DB_TIMER, _AUTO_STABLE_POLLS
    if not _AUTO_ENABLED or _AUTO_DB_DONE or _AUTO_DB_TIMER is not None:
        return
    _AUTO_STABLE_POLLS = 0

    def _tick():
        global _AUTO_DB_TIMER, _AUTO_STABLE_POLLS
        try:
            if not ida_auto.auto_is_ok():
                _AUTO_STABLE_POLLS = 0
                return 500
            _AUTO_STABLE_POLLS += 1
            if _AUTO_STABLE_POLLS < 4:
                return 500
            _AUTO_DB_TIMER = None
            _run_auto_database_scan()
            return -1
        except Exception:
            _AUTO_DB_TIMER = None
            _log("auto-scan scheduler failed:\n%s" % traceback.format_exc())
            return -1

    try:
        _AUTO_DB_TIMER = ida_kernwin.register_timer(500, _tick)
    except Exception as exc:
        _AUTO_DB_TIMER = None
        _log("could not schedule automatic database scan: %s" % exc)


def toggle_automatic_analysis():
    global _AUTO_ENABLED, _AUTO_DB_TIMER
    _AUTO_ENABLED = not _AUTO_ENABLED
    if _AUTO_ENABLED:
        _log("automatic analysis enabled")
        _install_idb_hooks()
        _schedule_auto_database_scan()
    else:
        if _AUTO_DB_TIMER is not None:
            try:
                ida_kernwin.unregister_timer(_AUTO_DB_TIMER)
            except Exception:
                pass
            _AUTO_DB_TIMER = None
        _log("automatic analysis disabled; manual actions remain available")


class _ActionHandler(ida_kernwin.action_handler_t):
    def __init__(self, callback):
        super(_ActionHandler, self).__init__()
        self.callback = callback

    def activate(self, ctx):
        try:
            self.callback()
        except Exception:
            _warn("An exception occurred. See the traceback in the Output window.")
            _log(traceback.format_exc())
        return 1

    def update(self, ctx):
        return ida_kernwin.AST_ENABLE_ALWAYS


def _register_action(action_id, label, callback, shortcut=None, tooltip=""):
    handler = _ActionHandler(callback)
    desc = ida_kernwin.action_desc_t(action_id, label, handler, shortcut, tooltip)
    if ida_kernwin.register_action(desc):
        _ACTIONS.append(action_id)
        _HANDLERS.append(handler)
        attached = ida_kernwin.attach_action_to_menu(MENU_PATH, action_id, ida_kernwin.SETMENU_APP)
        if not attached:
            ida_kernwin.attach_action_to_menu("Edit/Plugins/", action_id, ida_kernwin.SETMENU_APP)
        return True
    return False




# ---------------------------------------------------------------------------
# iOS reversing actions
# ---------------------------------------------------------------------------
def _build_objc_selector_index():
    """Index ObjC method names ('-[Class sel:]' / '+[Class sel:]') by selector."""
    global _OBJC_SEL_TO_IMPS
    if _OBJC_SEL_TO_IMPS is not None:
        return _OBJC_SEL_TO_IMPS
    index = {}
    try:
        for ea, name in idautils.Names():
            parsed = parse_objc_method_name(name)
            if not parsed:
                continue
            _, _, selector = parsed
            index.setdefault(selector, []).append((int(ea), name))
    except Exception as exc:
        _log("ObjC selector index warning: %s" % exc)
    _OBJC_SEL_TO_IMPS = index
    return index


def resolve_objc_msgsend_xrefs(show=True):
    """Resolve objc_msgSend calls in current function to ObjC IMPs and add xrefs."""
    if not _HEXRAYS_READY:
        _warn("The Hex-Rays decompiler is not initialized.")
        return []
    fn = _get_current_func()
    if fn is None:
        return []
    try:
        cfunc = ida_hexrays.decompile(fn.start_ea)
    except Exception as exc:
        _warn("Decompilation failed: %s" % exc)
        return []
    if cfunc is None:
        return []

    sel_index = _build_objc_selector_index()
    resolved = []

    class _MsgSendVisitor(ida_hexrays.ctree_visitor_t):
        def __init__(self):
            super(_MsgSendVisitor, self).__init__(ida_hexrays.CV_FAST)

        def visit_expr(self, expr):
            try:
                if expr.op != ida_hexrays.cot_call:
                    return 0
                _, name = _call_name(expr)
                if "objc_msgsend" not in (name or "").lower():
                    return 0
                args = list(expr.a)
                if len(args) < 2:
                    return 0
                sel = _extract_selector_string(args[1])
                if not sel:
                    return 0
                imps = sel_index.get(sel, [])
                if not imps:
                    return 0
                call_ea = int(expr.ea)
                if len(imps) == 1:
                    imp_ea, imp_name = imps[0]
                    ida_xref.add_cref(call_ea, imp_ea, ida_xref.fl_CN | ida_xref.XREF_USER)
                    _comment_at(call_ea, "[SwiftLens] IMP -> 0x%X (%s)" % (imp_ea, imp_name), False)
                    resolved.append((call_ea, sel, imp_ea, imp_name, True))
                else:
                    preview = ", ".join("0x%X(%s)" % (ea, n) for ea, n in imps[:3])
                    _comment_at(call_ea, "[SwiftLens] IMP candidates (%d): %s" % (len(imps), preview), False)
                    resolved.append((call_ea, sel, imps[0][0], "%d candidates: %s" % (len(imps), preview), False))
            except Exception:
                pass
            return 0

    _MsgSendVisitor().apply_to(cfunc.body, None)
    try:
        cfunc.refresh_func_ctext()
    except Exception:
        pass

    lines = [
        "SwiftLens %s — objc_msgSend Xref Resolution" % __version__,
        "=" * 72,
        "Function: 0x%X (%s)" % (fn.start_ea, _safe_name(fn.start_ea)),
        "Resolved calls: %d" % len(resolved),
        "",
    ]
    for call_ea, sel, imp_ea, label, added_xref in resolved:
        tag = "[XREF ADDED]" if added_xref else "[MULTI]"
        lines.append("  0x%X  %s  %-32s -> %s" % (call_ea, tag, sel, label))
    if not resolved:
        lines.append("  No matching local ObjC IMPs found for objc_msgSend calls in this function.")
    if show:
        _show_report("SwiftLens — objc_msgSend Xrefs", lines)
    return resolved


def import_swift_structs_to_local_types(show=True):
    """Generate IDA Local Types C structs from __swift5_types descriptors."""
    metadata = scan_swift_metadata(annotate=False, show=False)
    types = metadata.get("types", [])
    created = []
    failed = []
    skipped = 0
    for item in types:
        decl = generate_swift_struct_decl(item)
        if not decl:
            skipped += 1
            continue
        try:
            err = idc.parse_decls(decl, 0)
            if err == 0:
                created.append((item["name"], len(item.get("fields", [])), decl))
            else:
                failed.append((item["name"], "parse_decls returned %d" % err))
        except Exception as exc:
            failed.append((item["name"], str(exc)))

    lines = [
        "SwiftLens %s — Swift Structs -> IDA Local Types" % __version__,
        "=" * 72,
        "Parsed descriptors: %d" % len(types),
        "Imported structs:   %d" % len(created),
        "Skipped (layout not known, or no fields): %d" % skipped,
        "Failed:             %d" % len(failed),
        "",
    ]
    for name, fcount, _ in created[:200]:
        lines.append("  [OK] Swift_%s (%d fields)" % (sanitize_identifier(name, 60), fcount))
    if len(created) > 200:
        lines.append("  ... %d more" % (len(created) - 200))
    if failed:
        lines += ["", "Errors:"]
        for name, reason in failed[:50]:
            lines.append("  [ERR] %s: %s" % (name, reason))
    if show:
        _show_report("SwiftLens — Swift Local Types", lines)
    return created


def scan_ios_audit_overview(show=True):
    """Scan API endpoints, Codable CodingKeys, and Security-sensitive APIs."""
    metadata = scan_swift_metadata(annotate=False, show=False)
    coding_keys = [t for t in metadata.get("types", []) if is_coding_keys_type(t)]

    endpoints = []
    seen_ep = set()
    for ea, raw_text in _iter_existing_ida_strings(max_items=100000):
        text = raw_text.strip()
        if text not in seen_ep and is_api_endpoint_string(text):
            seen_ep.add(text)
            endpoints.append((ea, text))

    security_hits = []
    try:
        for ea, name in idautils.Names():
            hit = classify_security_symbol(name)
            if not hit:
                continue
            category, desc = hit
            xrefs = list(idautils.CodeRefsTo(ea, 0))
            security_hits.append((category, int(ea), name, desc, xrefs[:5]))
    except Exception:
        pass

    lines = [
        "SwiftLens %s — iOS Audit Overview (API / CodingKeys / Security)" % __version__,
        "=" * 72,
        "1. API Endpoints & URLs found: %d" % len(endpoints),
    ]
    for ea, text in endpoints[:200]:
        lines.append("  0x%X  %s" % (ea, text))
    if len(endpoints) > 200:
        lines.append("  ... %d more" % (len(endpoints) - 200))

    lines += ["", "2. Codable CodingKeys enums found: %d" % len(coding_keys)]
    for item in coding_keys[:150]:
        fields = ", ".join(item.get("fields", []))
        lines.append("  0x%X  %s { %s }" % (item["address"], item["name"], fields))
    if len(coding_keys) > 150:
        lines.append("  ... %d more" % (len(coding_keys) - 150))

    lines += ["", "3. Security-Sensitive APIs (Keychain / Crypto / SSL / Biometrics): %d" % len(security_hits)]
    for category, ea, name, desc, xrefs in security_hits[:200]:
        xref_str = ", ".join("0x%X" % x for x in xrefs) if xrefs else "no direct code xrefs"
        lines.append("  [%-10s] 0x%X  %s  — %s (callers: %s)" % (category, ea, name, desc, xref_str))
    if len(security_hits) > 200:
        lines.append("  ... %d more" % (len(security_hits) - 200))

    if show:
        _show_report("SwiftLens — iOS Audit Overview", lines)
    return {"endpoints": endpoints, "coding_keys": coding_keys, "security": security_hits}


def _copy_to_clipboard(text):
    """Best-effort clipboard copy via Qt (IDA UI) without external dependencies."""
    for mod_name in ("PyQt5.QtWidgets", "PySide6.QtWidgets", "PySide2.QtWidgets"):
        try:
            parts = mod_name.split(".")
            mod = __import__(mod_name, fromlist=[parts[-1]])
            cb = mod.QApplication.clipboard()
            if cb is not None:
                cb.setText(text)
                return True
        except Exception:
            continue
    return False


def generate_frida_script_for_current_function(show=True):
    """Generate a Frida hook script for the current function and copy to clipboard."""
    fn = _get_current_func()
    if fn is None:
        return None
    base = int(ida_nalt.get_imagebase())
    rva = int(fn.start_ea) - base
    name = _safe_name(fn.start_ea) or ("sub_%X" % fn.start_ea)
    demangled = _demangle(name)
    try:
        mod_name = ida_nalt.get_root_filename() or "TARGET_BINARY"
    except Exception:
        mod_name = "TARGET_BINARY"

    script = generate_frida_hook_script(name, rva, module_name=mod_name, demangled_name=demangled)
    copied = _copy_to_clipboard(script)
    _log("Frida hook generated for %s (RVA 0x%X)%s" % (name, rva, " [copied to clipboard]" if copied else ""))
    if show:
        _show_report("SwiftLens — Frida Hook (0x%X)" % fn.start_ea, script.splitlines())
    return script


def _register_ui():
    try:
        ida_kernwin.create_menu(MENU_NAME, "SwiftLens", "Edit/Plugins/")
    except Exception:
        pass
    _register_action(
        ACTION_PREFIX + "analyze",
        "Analyze and annotate current function",
        lambda: analyze_current_function(annotate=True, show=True),
        "Ctrl+Alt+S",
        "Find Swift runtime calls, recover Swift strings, link blocks, and annotate pseudocode.",
    )
    _register_action(
        ACTION_PREFIX + "clean_mode",
        "Toggle Swift-like Clean Mode (unwrap ARC / rewrite msgSend & strings)",
        toggle_clean_mode,
        "Ctrl+Alt+C",
        "Simplify Hex-Rays pseudocode into clean Swift/ObjC-like syntax (non-destructive display filter).",
    )
    _register_action(
        ACTION_PREFIX + "fold_arc",
        "Toggle hiding ARC / exclusivity noise lines",
        toggle_arc_folding,
        "Ctrl+Alt+F",
        "Fold standalone swift_retain/release, objc_retain/release, and beginAccess lines in pseudocode.",
    )
    _register_action(
        ACTION_PREFIX + "inline_str",
        "Toggle inline Swift String hints",
        toggle_inline_strings,
        None,
        "Display recovered SwiftString(...) hints inline on matching pseudocode lines.",
    )
    _register_action(
        ACTION_PREFIX + "metadata",
        "Scan Swift metadata and reflection strings",
        lambda: scan_swift_metadata(annotate=True, show=True),
        "Ctrl+Alt+M",
        "Parse common __swift5_types context descriptors and reflection strings.",
    )
    _register_action(
        ACTION_PREFIX + "demangle",
        "Demangle Swift symbols and annotate",
        annotate_demangled_symbols,
        None,
        "Demangle IDA-visible Swift mangled names and add repeatable comments.",
    )
    _register_action(
        ACTION_PREFIX + "export",
        "Export current analysis + metadata as JSON",
        export_current_report,
        None,
        "Export the current function analysis and Swift metadata to JSON.",
    )
    _register_action(
        ACTION_PREFIX + "optimizer",
        "Toggle conservative goto-chain simplifier",
        toggle_goto_optimizer,
        None,
        "Optional microcode optimization for chains of unconditional goto blocks.",
    )
    _register_action(
        ACTION_PREFIX + "objc_xrefs",
        "Resolve objc_msgSend Xrefs in current function",
        lambda: resolve_objc_msgsend_xrefs(show=True),
        "Ctrl+Alt+X",
        "Match objc_msgSend selectors to local ObjC IMPs and add user cross-references.",
    )
    _register_action(
        ACTION_PREFIX + "import_structs",
        "Import Swift structs to IDA Local Types",
        lambda: import_swift_structs_to_local_types(show=True),
        None,
        "Generate C struct definitions from __swift5_types and import into IDA Local Types.",
    )
    _register_action(
        ACTION_PREFIX + "ios_audit",
        "iOS Audit Overview (APIs / CodingKeys / Security)",
        lambda: scan_ios_audit_overview(show=True),
        "Ctrl+Alt+A",
        "List API endpoints, Codable CodingKeys, and Keychain/Crypto/SSL APIs.",
    )
    _register_action(
        ACTION_PREFIX + "frida_hook",
        "Generate Frida hook script for current function",
        lambda: generate_frida_script_for_current_function(show=True),
        "Ctrl+Alt+H",
        "Generate a Frida Interceptor/ObjC hook script for the current function and copy to clipboard.",
    )
    _register_action(
        ACTION_PREFIX + "status",
        "Show SwiftLens status & version in Output",
        show_swiftlens_status,
        None,
        "Log active SwiftLens version, file path, and mode flags to IDA Output window.",
    )
    _register_action(
        ACTION_PREFIX + "auto",
        "Toggle automatic database + pseudocode analysis",
        toggle_automatic_analysis,
        None,
        "Automatically scan Swift metadata after IDA analysis and annotate functions when decompiled.",
    )


class swiftlens_plugin_t(ida_idaapi.plugin_t):
    flags = ida_idaapi.PLUGIN_FIX | ida_idaapi.PLUGIN_KEEP
    comment = "Swift-oriented metadata, string, runtime and decompiler analysis helpers"
    help = "SwiftLens menu: Edit > Plugins > SwiftLens"
    wanted_name = "SwiftLens"
    wanted_hotkey = ""

    def init(self):
        global _HEXRAYS_READY, _AUTO_UI_HOOKS
        _HEXRAYS_READY = False
        _register_ui()
        try:
            _AUTO_UI_HOOKS = _SwiftLensUIHooks()
            _AUTO_UI_HOOKS.hook()
        except Exception as exc:
            _log("could not install UI lifecycle hooks: %s" % exc)
        _install_idb_hooks()
        if not _install_hexrays_hooks():
            _schedule_hexrays_retry()
        try:
            if ida_segment.get_segm_qty() > 0 and ida_auto.auto_is_ok():
                _schedule_auto_database_scan()
        except Exception:
            pass
        _log(
            "%s loaded. Hex-Rays: %s; Clean Mode: ON; ARC hiding: ON"
            % (__version__, "ready" if _HEXRAYS_READY else "waiting for decompiler load")
        )
        return ida_idaapi.PLUGIN_KEEP

    def run(self, arg):
        _install_hexrays_hooks()
        analyze_current_function(annotate=True, show=True)

    def term(self):
        global _OPTIMIZER, _AUTO_UI_HOOKS, _AUTO_IDB_HOOKS, _AUTO_HEXRAYS_HOOKS, _AUTO_DB_TIMER, _HEXRAYS_RETRY_TIMER
        if _OPTIMIZER is not None and getattr(_OPTIMIZER, "installed", False):
            try:
                _OPTIMIZER.remove()
            except Exception:
                pass
        for hook_name in ("_AUTO_HEXRAYS_HOOKS", "_AUTO_IDB_HOOKS", "_AUTO_UI_HOOKS"):
            hook = globals().get(hook_name)
            if hook is not None:
                try:
                    hook.unhook()
                except Exception:
                    pass
                globals()[hook_name] = None
        if _AUTO_DB_TIMER is not None:
            try:
                ida_kernwin.unregister_timer(_AUTO_DB_TIMER)
            except Exception:
                pass
            _AUTO_DB_TIMER = None
        if _HEXRAYS_RETRY_TIMER is not None:
            try:
                ida_kernwin.unregister_timer(_HEXRAYS_RETRY_TIMER)
            except Exception:
                pass
            _HEXRAYS_RETRY_TIMER = None
        for action_id in list(_ACTIONS):
            try:
                ida_kernwin.detach_action_from_menu(MENU_PATH, action_id)
                ida_kernwin.unregister_action(action_id)
            except Exception:
                pass
        _ACTIONS[:] = []
        _HANDLERS[:] = []
        try:
            ida_kernwin.delete_menu(MENU_NAME)
        except Exception:
            pass


def PLUGIN_ENTRY():
    return swiftlens_plugin_t()
