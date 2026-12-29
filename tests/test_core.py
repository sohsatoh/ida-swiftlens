# -*- coding: utf-8 -*-
import unittest
from swiftlens_support.core import (
    COLOR_ADDR,
    COLOR_OFF,
    COLOR_ON,
    SCOLOR_STRING,
    annotate_uikit_msgsend,
    apply_clean_structural_passes,
    decode_swift_large_string_words,
    decode_swift_small_string_words,
    extract_ida_tag_context,
    is_arc_noise_line,
    recolor_cleaned_line,
    simplify_pseudocode_line,
    rewrite_split_swift_string_lines,
    try_collapse_clean_block,
    try_merge_multiline_statement,
)


def swift_words(text, address=None):
    """Return `(word0, word1, text)` for a small string, or for a large one stored at address + 0x20."""
    data = text.encode("utf-8")
    if address is not None:
        return (0x10 << 56) | len(data), (0x80 << 56) | address, text
    raw = data.ljust(15, b"\0") + bytes([(0xE0 if data.isascii() else 0xA0) | len(data)])
    return int.from_bytes(raw[:8], "little"), int.from_bytes(raw[8:], "little"), text


class TestSwiftLensCore(unittest.TestCase):
    def test_large_string_with_bias(self):
        expected = "ダウンロードを開始しますか？"
        payload = expected.encode("utf-8")
        assert len(payload) == 42
        base_addr = 0x100004000
        mem = {base_addr + 0x20: payload}

        def read_mem(ea, size):
            data = mem.get(ea)
            if data and len(data) >= size:
                return data[:size]
            return None

        res = decode_swift_large_string_words(0x100000000000002A, 0x8000000100004000, read_mem)
        self.assertEqual(res, (base_addr + 0x20, expected))

    def test_small_strings(self):
        self.assertEqual(decode_swift_small_string_words(0x0, 0xE000000000000000), "")
        self.assertEqual(decode_swift_small_string_words(0x4B4F, 0xE200000000000000), "OK")
        self.assertEqual(decode_swift_small_string_words(0x0000B881E3A1ACE6, 0xA600000000000000), "次へ")
        self.assertEqual(decode_swift_small_string_words(0x83E3BC83E3AB82E3, 0xA900000000000089), "カード")
        self.assertEqual(decode_swift_small_string_words(0x94E79AAEE5ADA8E8, 0xAFB881E3A29DE9BB), "設定画面へ")
        self.assertIsNone(decode_swift_small_string_words(0x4B4F, 0x8200000000000000))
        self.assertIsNone(decode_swift_small_string_words(0x4B4F, 0xF200000000000000))

    def test_arc_noise_detection(self):
        self.assertTrue(is_arc_noise_line("  swift_release(v16);"))
        self.assertTrue(is_arc_noise_line("  objc_release(v19); // comment"))
        self.assertTrue(is_arc_noise_line("  _swift_beginAccess((void *)(a2 + 16), buffer, Read, nullptr);"))
        self.assertFalse(is_arc_noise_line("  v20 = objc_retain(v19);"))
        self.assertFalse(is_arc_noise_line("  objc_msgSend(v24, \"addAction:\", v29);"))

    def test_uikit_msgsend(self):
        self.assertEqual(
            annotate_uikit_msgsend("alertControllerWithTitle:message:preferredStyle:", [None, None, 1]),
            "UIAlertController(preferredStyle: UIAlertControllerStyle.alert)",
        )
        self.assertEqual(
            annotate_uikit_msgsend("actionWithTitle:style:handler:", [None, 0, None]),
            "UIAlertAction(style: UIAlertActionStyle.default)",
        )
        self.assertEqual(
            annotate_uikit_msgsend("animateWithDuration:delay:options:animations:completion:", [0x20000, None, None]),
            "UIView.animate(options: .curveEaseOut)",
        )

    def test_clean_mode_and_empty_string_no_hijack(self):
        pairs = [
            (0, 0xE000000000000000, ""),
            (0x100000000000002A, 0x8000000100004100, "すべての項目を選択しますか？"),
            (19279, 0xE200000000000000, "OK"),
            (0x94E79AAEE5ADA8E8, 0xAFB881E3A29DE9BB, "設定画面へ"),
        ]
        l1, _ = simplify_pseudocode_line(
            "  v5 = (void *)String._bridgeToObjectiveC()(a1: 0, a2: isImmortal|isASCII|isSmall);",
            pairs,
        )
        self.assertEqual(l1, '  v5 = "";')

        l2, _ = simplify_pseudocode_line(
            "  v6 = (void *)String._bridgeToObjectiveC()(a1: 0x100000000000002ALL, a2: 0x8000000100004100LL);",
            pairs,
        )
        self.assertEqual(l2, '  v6 = "すべての項目を選択しますか？";')

        l3, _ = simplify_pseudocode_line(
            "  v10 = (void *)String._bridgeToObjectiveC()(a1: 19279, a2: isImmortal|isASCII|isSmall|smallCount2);",
            pairs,
        )
        self.assertEqual(l3, '  v10 = "OK";')

        l4, _ = simplify_pseudocode_line(
            "  v15 = (void *)String._bridgeToObjectiveC()(a1: 0x94E79AAEE5ADA8E8LL, a2: 0xAFB881E3A29DE9BBLL);",
            pairs,
        )
        self.assertEqual(l4, '  v15 = "設定画面へ";')

    def test_stripped_swift_calls_large_and_small(self):
        pairs = [
            (0x1000000000000027, 0x8000000100004140, "入力内容を確認してください"),
            (19279, 0xE200000000000000, "OK"),
            (0, 0xE000000000000000, ""),
        ]
        l1, c1 = simplify_pseudocode_line(
            "    sub_100001000(a1: 0x1000000000000027LL, a2: 0x8000000100004140LL, a3: 1);",
            pairs,
        )
        self.assertTrue(c1)
        self.assertEqual(l1, '    sub_100001000("入力内容を確認してください", 1);')

        # Decimal + enum small string passed to stripped sub_XXX
        l2, c2 = simplify_pseudocode_line(
            "    sub_100001000(a1: 19279, a2: isImmortal|isASCII|isSmall|smallCount2, a3: 1);",
            pairs,
        )
        self.assertTrue(c2)
        self.assertEqual(l2, '    sub_100001000("OK", 1);')

        # Empty small string passed to stripped sub_XXX
        l3, c3 = simplify_pseudocode_line(
            "    sub_100001000(a1: 0, a2: isImmortal|isASCII|isSmall);",
            pairs,
        )
        self.assertTrue(c3)
        self.assertEqual(l3, '    sub_100001000("");')

    def test_unwrap_bug_fix_with_false_prefix(self):
        line, changed = simplify_pseudocode_line(
            "  v5 = my_objc_retain(a1) + objc_retain(v3);"
        )
        self.assertTrue(changed)
        self.assertEqual(line, "  v5 = my_objc_retain(a1) + v3;")

    def test_multiline_merge_and_simplify(self):
        lines = [
            "  v8 = objc_retainAutoreleasedReturnValue(",
            "         objc_msgSend(",
            "           (id)objc_opt_self(a1: &OBJC_CLASS_$_UIAlertController, a2: v7),",
            '           "alertControllerWithTitle:message:preferredStyle:",',
            "           v5,",
            "           v6,",
            "           1));",
            "  v9 = 0;",
        ]
        merged = try_merge_multiline_statement(lines, 0)
        self.assertIsNotNone(merged)
        merged_plain, next_i = merged
        self.assertEqual(next_i, 7)
        cleaned, changed = simplify_pseudocode_line(merged_plain)
        self.assertTrue(changed)
        self.assertEqual(
            cleaned,
            "  v8 = UIAlertController.alertControllerWithTitle(v5, message: v6, preferredStyle: 1);",
        )

    def test_tag_and_color_preservation(self):
        addr_v12 = "0000000000000042"
        addr_fn = "0000000000000099"
        # Real IDA format: COLOR_ON + COLOR_ADDR + 16hex ... COLOR_OFF + COLOR_ADDR (no trailing hex!)
        tagged = (
            COLOR_ON + COLOR_ADDR + addr_v12
            + COLOR_ON + "\x09" + "v12" + COLOR_OFF + "\x09"
            + COLOR_OFF + COLOR_ADDR
            + " = "
            + COLOR_ON + COLOR_ADDR + addr_fn
            + COLOR_ON + "\x17" + "sub_100001000" + COLOR_OFF + "\x17"
            + COLOR_OFF + COLOR_ADDR
            + "(a1: 0x1000000000000027LL, a2: 0x8000000100004140LL, a3: 1);"
        )
        lead_addr, tmap = extract_ida_tag_context(tagged)
        self.assertEqual(lead_addr, COLOR_ON + COLOR_ADDR + addr_v12)
        self.assertIn("v12", tmap)
        self.assertIn("sub_100001000", tmap)
        # Ensure COLOR_OFF + COLOR_ADDR does NOT emit trailing hex digits
        self.assertTrue(tmap["v12"].endswith(COLOR_OFF + COLOR_ADDR))
        self.assertEqual(tmap["v12"].count(addr_v12), 1)

        recolored = recolor_cleaned_line('  v12 = sub_100001000("テスト", a3: 1);', lead_addr, tmap)
        self.assertEqual(recolored.count(addr_v12), 1)
        self.assertEqual(recolored.count(addr_fn), 1)
        self.assertIn(COLOR_ON + SCOLOR_STRING + '"テスト"' + COLOR_OFF + SCOLOR_STRING, recolored)

    def test_multiline_strings_enum_flags_and_dispatch_thunk(self):
        # 1. Multi-line stripped call with TWO large Swift strings
        lines = [
            "    sub_100002000(",
            "      a1: 0x1000000000000015LL,",
            "      a2: 0x8000000100004180LL,",
            "      a3: 0x1000000000000018LL,",
            "      a4: 0x80000001000041C0LL);",
        ]
        pairs = [
            (0x1000000000000015, 0x8000000100004180, "見出しの文字列"),
            (0x1000000000000018, 0x80000001000041C0, "本文の文字列です"),
            (0xD000000000000018, 0x8000000100004200, "Monitor failed to start!"),
        ]
        merged = try_merge_multiline_statement(lines, 0)
        self.assertIsNotNone(merged)
        merged_plain, next_i = merged
        self.assertEqual(next_i, 5)
        cleaned, changed = simplify_pseudocode_line(merged_plain, pairs)
        self.assertTrue(changed)
        self.assertEqual(cleaned, '    sub_100002000("見出しの文字列", "本文の文字列です");')

        # 2. Enum-flag-prefixed Large String (isASCIIMask|isNFCMask|isTailAllocatedMask|0x18LL)
        l_enum, ch_enum = simplify_pseudocode_line(
            "    sub_100003000(a1: isASCIIMask|isNFCMask|isTailAllocatedMask|0x18LL, a2: 0x8000000100004200LL, a3: 0, a4: 12);",
            pairs,
        )
        self.assertTrue(ch_enum)
        self.assertEqual(l_enum, '    sub_100003000("Monitor failed to start!", 0, 12);')

        # 3. Swift thunk cast stripping (multi-line)
        thunk_lines = [
            "  ((void (__swiftcall *)(__int64 (__fastcall *)(), _QWORD *))`dispatch thunk of Monitor.onChange.setter`)(",
            "    a1: sub_100003400,",
            "    a2: v11);",
        ]
        m2 = try_merge_multiline_statement(thunk_lines, 0)
        self.assertIsNotNone(m2)
        c2, ch2 = simplify_pseudocode_line(m2[0], pairs)
        self.assertTrue(ch2)
        self.assertEqual(c2, "  `Monitor.onChange.setter`(sub_100003400, v11);")

        # 4. swift_retain_n and swift_errorRelease ARC hiding
        self.assertTrue(is_arc_noise_line("  swift_retain_n(object: v9, n: 2u);"))
        self.assertTrue(is_arc_noise_line("    swift_errorRelease(object: error);"))

    def test_base64_hint_and_parameter_label(self):
        pairs = [
            (0xD000000000000020, 0x8000000100004240, "L0FwcGxpY2F0aW9ucy9EZW1vcy5hcHA="),
            (0xD000000000000030, 0x8000000100004280, "c2FtcGxlOi8vb3Blbi9jb20uZXhhbXBsZS5kb2N1bWVudHM="),
            (0x304279627456475A, 0xEC0000003068585A, "ZGVtbyB0ZXh0"),
        ]
        # 1. Multi-line Data.init(base64Encoded:options:)
        lines = [
            "  v5 = `Data.init(base64Encoded:options:)`(",
            "         a1: isASCIIMask|isNFCMask|isTailAllocatedMask|0x20LL,",
            "         a2: 0x8000000100004240LL,",
            "         a3: 0);",
        ]
        merged = try_merge_multiline_statement(lines, 0)
        self.assertIsNotNone(merged)
        cleaned, changed = simplify_pseudocode_line(merged[0], pairs)
        self.assertTrue(changed)
        self.assertEqual(
            cleaned,
            '  v5 = `Data.init(base64Encoded:options:)`("L0FwcGxpY2F0aW9ucy9EZW1vcy5hcHA=", 0);  // base64 -> "/Applications/Demos.app"',
        )

        # 2. Ensure parameter label `a3:` is NOT corrupted by tag recolorization
        tagged_with_param = COLOR_ON + "\x29" + "a3:" + COLOR_OFF + "\x29" + " 0"
        lead, tmap = extract_ida_tag_context(tagged_with_param)
        self.assertNotIn("a3", tmap)
        recolored = recolor_cleaned_line(cleaned, lead, tmap)
        self.assertIn("\x01\x0c0\x02\x0c);", recolored)

    def test_split_assignments_and_cleanups(self):
        expected = "これは分割された代入を確かめる文字列です"
        raw_bytes = expected.encode("utf-8")
        ptr_base = 0x1000042C0
        mem = {ptr_base + 0x20: raw_bytes}
        len_word = (0x10 << 56) | len(raw_bytes)
        ptr_word = (0x80 << 56) | ptr_base

        def read_mem(ea, size):
            d = mem.get(ea)
            return d[:size] if (d and len(d) >= size) else None

        lines = [
            "  else",
            "  {",
            "    v4 = (void *)0x%XLL;" % ptr_word,
            "    v3 = 0x%XLL;" % len_word,
            "  }",
        ]
        rewrites = rewrite_split_swift_string_lines(lines, (), read_memory=read_mem, clean_mode=True)
        self.assertIn(2, rewrites)
        self.assertIn(3, rewrites)
        self.assertIn('"%s"' % expected, rewrites[2])
        self.assertIn("SwiftString len=%d" % len(raw_bytes), rewrites[3])

        pairs = [(len_word, ptr_word, expected), (19279, 0xE200000000000000, "OK")]
        l_ret, ch = simplify_pseudocode_line(
            "  return __PAIR128__(0x%XLL, 0x%XLL);" % (ptr_word, len_word),
            pairs,
        )
        self.assertTrue(ch)
        self.assertEqual(l_ret, '  return "%s";' % expected)

        eq_lines = ["  if ( v5 == 19279 && v6 == isImmortal|isASCII|isSmall|smallCount2 )"]
        eq_rewrites = rewrite_split_swift_string_lines(eq_lines, pairs, clean_mode=True)
        self.assertEqual(eq_rewrites[0], '  if ( (v5, v6) == "OK" )')

        blk_lines = [
            "  if ( v25 == nullptr )",
            "    __break(1u);",
            "  else",
            "  {",
            "  }",
        ]
        self.assertEqual(try_collapse_clean_block(blk_lines, 0), ("  if ( v25 == nil ) __break(1u);", 2))
        self.assertEqual(try_collapse_clean_block(blk_lines, 2), (None, 5))

        l_sup, _ = simplify_pseudocode_line('  v4 = objc_msgSendSuper2(a1: &v15, a2: "viewWillAppear:", v3 & 1);')
        self.assertEqual(l_sup, "  v4 = super.viewWillAppear(v3 & 1);")

        l_meta, _ = simplify_pseudocode_line("  v15.super_class = (Class)`type metadata accessor for SampleNavigationController`(request: a2).value;")
        self.assertEqual(l_meta, "  v15.super_class = SampleNavigationController.self;")

        l_alloc, _ = simplify_pseudocode_line(
            "  v10 = swift_allocObject(metadata: (const Swift::Metadata *)&unk_100008000, requiredSize: 0x18u, requiredAlignmentMask: 7u);"
        )
        self.assertEqual(l_alloc, "  v10 = swift_allocObject(&unk_100008000, size: 0x18u);")

        l_labels, _ = simplify_pseudocode_line("  sub_100003800(a1: v3, a2: v4, a3: 0);")
        self.assertEqual(l_labels, "  sub_100003800(v3, v4, 0);")

    def test_long_multiline_swift_call(self):
        lines = [
            "  `static SampleBanner.show(style:title:message:fill:seconds:host:)`(",
            "    self: SampleBanner_md,",
            "    a2: 2,",
            "    a3: 0x1000000000000024LL,",
            "    a4: 0x8000000100004300LL,",
            "    a5: 0,",
            "    a6: isImmortal|isASCII|isSmall,",
            "    a7: v3,",
            "    a8: v4,",
            "    a9: 1.5,",
            "    a10: 0,",
            "    a11: v5);",
        ]
        pairs = [
            (0x1000000000000024, 0x8000000100004300, "表示する内容がありません"),
            (0, 0xE000000000000000, ""),
        ]
        merged = try_merge_multiline_statement(lines, 0)
        self.assertIsNotNone(merged)
        merged_plain, next_i = merged
        self.assertEqual(next_i, 12)
        cleaned, changed = simplify_pseudocode_line(merged_plain, pairs)
        self.assertTrue(changed)
        self.assertIn('"表示する内容がありません"', cleaned)
        self.assertIn('""', cleaned)
        self.assertNotIn("0x1000000000000024LL", cleaned)
        self.assertNotIn("isImmortal|isASCII|isSmall", cleaned)

    def test_unbounded_multiline_merge(self):
        # 45-line call (no arbitrary fixed max_span limit)
        lines = ["  big_swift_call("] + ["    arg_%d," % k for k in range(43)] + ["    last_arg);"]
        merged = try_merge_multiline_statement(lines, 0)
        self.assertIsNotNone(merged)
        merged_plain, next_i = merged
        self.assertEqual(next_i, 45)
        self.assertTrue(merged_plain.startswith("  big_swift_call(arg_0,"))
        self.assertTrue(merged_plain.endswith("last_arg);"))

    def test_ivar_reversed_comparison_destroy_and_alloca(self):
        # 1. Bare OBJC_IVAR_ without cast
        l1, c1 = simplify_pseudocode_line(
            "          v16[OBJC_IVAR_$__TtC5MyApp16SampleController.isReady] = 1;"
        )
        self.assertTrue(c1)
        self.assertEqual(l1, "          v16.isReady = 1;")

        # 2. Reversed operand order in inline Swift String equality check
        pairs = [(0xD000000000000010, 0x8000000100004340, "0123456789abcdef")]
        eq_lines = ["          if ( v5 == 0xD000000000000010LL && (void *)0x8000000100004340LL == v6 )"]
        rew = rewrite_split_swift_string_lines(eq_lines, pairs, clean_mode=True)
        self.assertEqual(rew[0], '          if ( (v5, v6) == "0123456789abcdef" )')

        # 3. VWT destroy call hidden as ARC noise
        self.assertTrue(
            is_arc_noise_line("        (*(void (__fastcall **)(char *, Swift::Metadata *))(v62 + 8))(v51, v52);")
        )
        self.assertTrue(
            is_arc_noise_line("        (*(void (__fastcall **)(_QWORD *, Swift::Metadata *))(kind + 8))(v6, value);")
        )

        # 4. Swift VWT dynamic stack-alloca shortening
        l4, c4 = simplify_pseudocode_line(
            "  v6 = (__int64 *)((char *)&v56 - ((*(_QWORD *)(kind + 64) + 15LL) & 0xFFFFFFFFFFFFFFF0LL));"
        )
        self.assertTrue(c4)
        self.assertEqual(l4, "  v6 = swift_alloca(kind);")

    def clean(self, source, pairs=()):
        """Run the text passes in the order the plugin does and return the resulting text."""
        lines = source.strip("\n").split("\n")
        split = rewrite_split_swift_string_lines(lines, pairs, clean_mode=True)
        lines = [
            simplify_pseudocode_line(split.get(i, line), pairs)[0]
            for i, line in enumerate(lines)
            if not is_arc_noise_line(line)
        ]
        return "\n".join(line for line, _ in apply_clean_structural_passes(lines))

    def test_bridged_string_comparison_folds_to_its_source(self):
        # Hex-Rays may drop the argument of the bridging call.
        for argument in ("v3", ""):
            out = self.clean("""
void __fastcall f(id a1)
{
  void *v3; // x0
  __int64 v4; // x20
  void *v5; // x1
  void *v6; // x21
  char v7; // w0

  v3 = a1.title();
  v4 = `static String._unconditionallyBridgeFromObjectiveC(_:)`(%s);
  v6 = v5;
  if ( (v4, v6) == "settings" )
  {
  }
  else
  {
    v7 = `_stringCompareWithSmolCheck(_:_:expecting:)`(v4, v6, "settings", 0);
    if ( (v7 & 1) == 0 )
    {
      sub_100001000(a1);
    }
  }
  sub_100002000(a1);
}""" % argument)
            self.assertEqual(out, """void __fastcall f(id a1)
{
  void *v3; // x0

  v3 = a1.title();
  if ( v3 != "settings" )
  {
    sub_100001000(a1);
  }
  sub_100002000(a1);
}""")

    def test_aliases_and_ivar_offset_resolve_to_one_object(self):
        out = self.clean("""
void __fastcall f(__int64 a1)
{
  char *Strong; // x0
  char *v2; // x19
  __int64 v3; // x20
  char *v4; // x21
  void *v5; // x0
  void *v6; // x0

  Strong = swift_weakLoadStrong(a1 + 16);
  if ( Strong != nil )
  {
    v2 = Strong;
    v3 = OBJC_IVAR_$__TtC5MyApp4Card.badge;
    v4 = Strong;
    Strong.badge.hide();
    v5 = *(void **)&v4[v3];
    *(_QWORD *)&v4[v3] = 0;
    *(id *)&v4[v3].hide();
    v6 = *(void **)&v4[v3];
    *(_QWORD *)&v4[v3] = 0;
    Strong = v2;
  }
}""")
        self.assertEqual(out, """void __fastcall f(__int64 a1)
{
  char *Strong; // x0

  Strong = swift_weakLoadStrong(a1 + 16);
  if ( Strong != nil )
  {
    Strong.badge.hide();
    Strong.badge = nil;
    Strong.badge.hide();
    Strong.badge = nil;
  }
}""")

    def test_main_queue_async_after_folds_and_prunes_its_setup(self):
        out = self.clean("""
void __fastcall f(__int64 a1)
{
  Swift::Metadata *v2; // x0
  unsigned __int64 v3; // x8
  char *v4; // x20
  Swift::Metadata *v5; // x21
  unsigned __int64 v6; // x22
  char *v7; // x23
  char *v8; // x24
  void *v9; // x25
  void (__fastcall *v10)(char *, Swift::Metadata *); // x26
  void *v11; // x27
  _QWORD aBlock[4]; // [xsp+10h] BYREF
  __int64 (__fastcall *v12)(); // [xsp+30h]
  void *v13; // [xsp+38h]

  v2 = DispatchWorkItemFlags.self;
  v3 = v2[-1].kind;
  v4 = swift_alloca(v3);
  v5 = DispatchTime.self;
  v6 = v5[-1].kind;
  v7 = swift_alloca(v6);
  v8 = v7;
  v9 = `static OS_dispatch_queue.main.getter`(self: OS_dispatch_queue.self);
  `static DispatchTime.now()`();
  `+ infix(_:_:)`(v7, 0.25);
  v10 = *(void (__fastcall **)(char *, Swift::Metadata *))(v6 + 8);
  v10(v7, v5);
  v12 = sub_100001000;
  v13 = a1;
  aBlock[0] = _NSConcreteStackBlock;
  aBlock[1] = 1107296256;
  aBlock[2] = sub_100002000;
  aBlock[3] = &unk_100008000;
  v11 = _Block_copy(aBlock);
  `OS_dispatch_queue.asyncAfter(deadline:qos:flags:execute:)`(self: v9, v8, 0, v4, v11);
  v10(v8, v5);
}""")
        self.assertEqual(out, """void __fastcall f(__int64 a1)
{

  DispatchQueue.main.asyncAfter(deadline: .now() + 0.25, execute: sub_100001000, capture: a1);  // block thunk: sub_100002000
}""")

    def test_string_switch_folds_every_comparison_form(self):
        slow = "`_stringCompareWithSmolCheck(_:_:expecting:)`"
        large = [swift_words(text, address) for text, address in (
            ("一覧の表示を切り替える", 0x100004000), ("新しい項目を追加する", 0x100004040), ("古い項目を削除します", 0x100004080))]
        small = swift_words("設定A")
        # The last two large strings share a length word, which the compiler keeps in one variable.
        self.assertEqual(large[1][0], large[2][0])
        values = {"slow": slow, "len0": large[0][0], "ptr0": large[0][1], "len1": large[1][0],
                  "ptr1": large[1][1], "ptr2": large[2][1], "lo": small[0], "hi": small[1]}
        source = """
void __fastcall f(__int64 a1)
{
  void *v1; // x20
  void *v2; // x21
  bool v3; // zf
  __int64 v4; // [xsp+8h]
  Swift::String v5; // 0:x0.16
  Swift::String v6; // 0:x0.16
  Swift::String v7; // 0:x2.16
  Swift::String v8; // 0:x0.16
  Swift::String v9; // 0:x2.16
  Swift::String v10; // 0:x0.16
  Swift::String v11; // 0:x2.16

  v5._object = 0x%(ptr0)XLL;
  v3 = v1 == (void *)0x%(len0)XLL && (_QWORD)v2 == 0x%(ptr0)XLL;
  if ( v3
    || (v5._countAndFlagsBits = 0x%(len0)XLL,
        (%(slow)s(v5, v5, 0) & 1) != 0) )
  {
    sub_100001000(a1);
    return;
  }
  v6._object = 0x%(ptr1)XLL;
  v4 = 0x%(len1)XLL;
  if ( v1 == (void *)0x%(len1)XLL && (void *)0x%(ptr1)XLL == v2
    || (v6._countAndFlagsBits = v4,
        v7._countAndFlagsBits = (__int64)v1,
        v7._object = v2,
        (%(slow)s(v6, v7, 0) & 1) != 0) )
  {
    sub_100002000(a1);
    return;
  }
  v8._object = 0x%(ptr2)XLL;
  if ( v1 == v4 && (void *)0x%(ptr2)XLL == v2
    || (v8._countAndFlagsBits = 0x%(len1)XLL,
        v9._countAndFlagsBits = (__int64)v1,
        v9._object = v2,
        (%(slow)s(v8, v9, 0) & 1) != 0) )
  {
    v4 = sub_100003000(a1);
    sub_100003400(v4);
    return;
  }
  v10._countAndFlagsBits = 0x%(lo)XLL;
  v10._object = 0x%(hi)XLL;
  if ( (v1, v2) == "設定A"
    || (v11._countAndFlagsBits = (__int64)v1,
        v11._object = v2,
        (%(slow)s(v10, v11, 0) & 1) != 0) )
  {
    sub_100003800(a1);
  }
}""" % values
        pairs = large + [small]
        lines = source.strip("\n").split("\n")
        split = rewrite_split_swift_string_lines(lines, pairs, clean_mode=True)
        # The shared length word is a plain number, not a string of its own.
        self.assertFalse([text for text in split.values() if text.lstrip().startswith("v4 =")])

        out = self.clean(source, pairs)
        for text, callee in (("一覧の表示を切り替える", "1000"), ("新しい項目を追加する", "2000"), ("設定A", "3800")):
            self.assertIn('  if ( (v1, v2) == "%s" )\n  {\n    sub_10000%s(a1);' % (text, callee), out)
        self.assertIn('  if ( (v1, v2) == "古い項目を削除します" )\n  {\n    v4 = sub_100003000(a1);', out)
        self.assertNotIn("_stringCompareWithSmolCheck", out)
        self.assertNotIn("Swift::String v", out)

    def test_nested_string_mismatch_becomes_early_return(self):
        out = self.clean("""
void __fastcall f(__int64 a1)
{
  void *v1; // x20
  void *v2; // x21
  Swift::String v3; // 0:x0.16
  Swift::String v4; // 0:x2.16

  if ( (v1, v2) != "Summary" )
  {
    v3 = __SwiftStr("Summary");
    v4._countAndFlagsBits = (__int64)v1;
    v4._object = v2;
    if ( (`_stringCompareWithSmolCheck(_:_:expecting:)`(v3, v4, 0) & 1) == 0 )
    {
      sub_100001000(a1);
    }
  }
}""")
        self.assertIn('  if ( (v1, v2) == "Summary" )\n    return;\n  sub_100001000(a1);\n}', out)
        self.assertNotIn("_stringCompareWithSmolCheck", out)
        self.assertNotIn("Swift::String v", out)

    def test_object_creation_and_property_stores(self):
        out = self.clean("""
void __fastcall f(void *self)
{
  Swift::Metadata *CardViewController_md; // x0
  _BYTE *v2; // x20
  _QWORD *v3; // x9

  CardViewController_md = `type metadata accessor for CardViewController`(0).value;
  v2 = objc_msgSend(objc_allocWithZone(swift_getObjCClassFromMetadata(metadata: CardViewController_md)), "init");
  v3 = &v2[OBJC_IVAR_$__TtC5MyApp18CardViewController.caption];
  *(Swift::String *)v3 = Swift::String("設定画面");
  *((_BYTE *)self + OBJC_IVAR_$__TtC5MyApp4Card.isOpen) = 1;
  sub_100001000(v2);
}""")
        self.assertIn("  v2 = CardViewController.alloc().init();", out)
        self.assertIn('  v2.caption = "設定画面";', out)
        self.assertIn("  self.isOpen = 1;", out)

    def test_async_after_shows_the_object_stored_in_the_closure_context(self):
        out = self.clean("""
void __fastcall f(void *a1)
{
  Swift::Metadata *DispatchWorkItemFlags_md; // x19
  SwiftValueWitnessTable *DispatchWorkItemFlags_vwt; // x20
  char *v2; // x21
  Swift::Metadata *DispatchTime_md; // x22
  SwiftValueWitnessTable *DispatchTime_vwt; // x23
  char *v3; // x24
  char *v4; // x25
  __int64 v5; // x26
  __int64 destroy; // x27
  id *v6; // x0
  void *v7; // x28
  __int64 v8; // x0
  __int64 v9; // x0
  void *error; // x21
  char v10; // [xsp+0h] BYREF
  void **buffer; // [xsp+10h] BYREF
  __int64 v11; // [xsp+18h]
  id (__swiftcall *v12)(id __swiftself); // [xsp+20h]
  void *v13; // [xsp+28h]
  __int64 (__fastcall *v14)(); // [xsp+30h]
  id *v15; // [xsp+38h]

  DispatchWorkItemFlags_md = `type metadata accessor for DispatchWorkItemFlags`(0).value;
  DispatchWorkItemFlags_vwt = (SwiftValueWitnessTable *)DispatchWorkItemFlags_md[-1].kind;
  v2 = (char *)&v10 - ((DispatchWorkItemFlags_vwt->size + 15) & 0xFFFFFFFFFFFFFFF0LL);
  DispatchTime_md = `type metadata accessor for DispatchTime`(0).value;
  DispatchTime_vwt = (SwiftValueWitnessTable *)DispatchTime_md[-1].kind;
  v3 = (char *)&v10 - ((DispatchTime_vwt->size + 15) & 0xFFFFFFFFFFFFFFF0LL);
  v4 = v3;
  v5 = `static OS_dispatch_queue.main.getter`(self: OS_dispatch_queue.self);
  `static DispatchTime.now()`();
  `+ infix(_:_:)`(v3, 1.5);
  destroy = (__int64)DispatchTime_vwt->destroy;
  ((void (__fastcall *)(char *, Swift::Metadata *))destroy)(v3, DispatchTime_md);
  v6 = swift_allocObject(&unk_100008000, size: 0x18u);
  v6[2] = a1;
  v14 = sub_100001000;
  v15 = v6;
  buffer = _NSConcreteStackBlock;
  v11 = 1107296256;
  v12 = sub_100002000;
  v13 = &unk_100008020;
  v7 = _Block_copy(aBlock: &buffer);
  `static DispatchQoS.unspecified.getter`();
  buffer = (void **)&_swiftEmptyArrayStorage;
  sub_100003000(&qword_100008040, &`type metadata accessor for DispatchWorkItemFlags`, &`protocol conformance descriptor for DispatchWorkItemFlags`);
  v8 = sub_100003100(&unk_100008060, &unk_100008080);
  v9 = sub_100003200(&qword_1000080A0, &unk_100008060, &unk_100008080, &`protocol conformance descriptor for [A]`);
  error = __swift_get_error();
  `SetAlgebra.init<A>(_:)`(self: DispatchWorkItemFlags_md, &buffer, v8, v9, DispatchWorkItemFlags_md, error);
  `OS_dispatch_queue.asyncAfter(deadline:qos:flags:execute:)`(self: (void *)v5, v4, 0, v2, v7);
  DispatchWorkItemFlags_vwt->destroy(v2, DispatchWorkItemFlags_md);
  ((void (__fastcall *)(char *, Swift::Metadata *))destroy)(v4, DispatchTime_md);
}""")
        self.assertIn(
            "  DispatchQueue.main.asyncAfter(deadline: .now() + 1.5, execute: sub_100001000, capture: a1);"
            "  // block thunk: sub_100002000", out)
        self.assertNotIn("swift_allocObject", out)
        self.assertNotIn("_Block_copy", out)

    def test_metadata_allocation_and_underscore_ivar_forms(self):
        for source, expected in (
            (
                "  CardViewController_md = (objc_class *)`type metadata accessor for CardViewController`"
                "(request: (Swift::MetadataRequest)QoSClass_md).value;",
                "  CardViewController_md = CardViewController.self;",
            ),
            (
                "  v4 = swift_allocObject(metadata: DispatchWorkItem_md, requiredSize: LODWORD(DispatchWorkItem_md[6].kind),"
                " requiredAlignmentMask: WORD2(DispatchWorkItem_md[6].kind));",
                "  v4 = swift_allocObject(DispatchWorkItem_md);",
            ),
            ("  v5 = *(_QWORD *)((char *)self + OBJC_IVAR___SampleObject_context);", "  v5 = self.context;"),
            (
                "  *((_BYTE *)self + OBJC_IVAR____TtC5MyApp18CardViewController_mode) = dest.value_word;",
                "  self.mode = dest.value_word;",
            ),
        ):
            self.assertEqual(simplify_pseudocode_line(source)[0], expected)

    def test_unfolded_block_keeps_its_stack_fields(self):
        # The fields are read through the address of `src`, never by name.
        out = self.clean("""
void __fastcall f(id self)
{
  id *v1; // x19
  void *v2; // x20
  Swift::OpaqueValue src; // [xsp+10h] BYREF
  __int64 v3; // [xsp+18h]
  id (__swiftcall *v4)(id __swiftself); // [xsp+20h]
  void *v5; // [xsp+28h]
  __int64 (__fastcall *v6)(); // [xsp+30h]
  id *v7; // [xsp+38h]

  v1 = swift_allocObject(&unk_100008000, size: 0x18u);
  src.value_word = (unsigned __int64)_NSConcreteStackBlock;
  v3 = 1107296256;
  v4 = sub_100002000;
  v5 = &unk_100008020;
  v6 = sub_100001000;
  v7 = v1;
  v2 = _Block_copy(aBlock: &src);
  custom_run_block(v2);
}""")
        for line in ("v4 = sub_100002000;", "v6 = sub_100001000;", "v7 = v1;"):
            self.assertIn(line, out)

    def test_work_item_on_global_queue_keeps_the_item_that_is_stored(self):
        out = self.clean("""
void __fastcall f(id self)
{
  Swift::Metadata *DispatchTime_md; // x19
  SwiftValueWitnessTable *DispatchTime_vwt; // x20
  unsigned __int64 size; // x8
  char *v1; // x21
  char *v2; // x22
  Swift::Metadata *QoSClass_md; // x23
  SwiftValueWitnessTable *QoSClass_vwt; // x24
  char *v3; // x25
  void *v4; // x26
  void *v5; // x27
  __int64 v6; // x0
  void (__fastcall *destroy)(char *, Swift::Metadata *); // x28
  id *v7; // x19
  Swift::Metadata *DispatchWorkItem_md; // x0
  id *v8; // x0
  void *error; // x21
  __int64 v9; // x20
  Swift::OpaqueValue src; // [xsp+10h] BYREF
  __int64 v10; // [xsp+18h]
  id (__swiftcall *v11)(id __swiftself); // [xsp+20h]
  void *v12; // [xsp+28h]
  __int64 (__fastcall *v13)(); // [xsp+30h]
  id *v14; // [xsp+38h]

  DispatchTime_md = DispatchTime.self;
  DispatchTime_vwt = (SwiftValueWitnessTable *)DispatchTime_md[-1].kind;
  size = DispatchTime_vwt->size;
  v1 = swift_alloca(size);
  v2 = v1;
  QoSClass_md = DispatchQoS.QoSClass.self;
  QoSClass_vwt = (SwiftValueWitnessTable *)QoSClass_md[-1].kind;
  v3 = swift_alloca(QoSClass_md);
  v4 = sub_100003000(0);
  QoSClass_vwt[1].initializeWithCopy(v3, `DispatchQoS.QoSClass.default(_:)`, QoSClass_md);
  v5 = `static OS_dispatch_queue.global(qos:)`(self: v4, v3);
  v6 = ((__int64 (__fastcall *)(char *, Swift::Metadata *))QoSClass_vwt->destroy)(v3, QoSClass_md);
  `static DispatchTime.now()`(v6);
  `+ infix(_:_:)`(v1, 3.0);
  destroy = (void (__fastcall *)(char *, Swift::Metadata *))DispatchTime_vwt->destroy;
  destroy(v1, DispatchTime_md);
  v7 = swift_allocObject(&unk_100008000, size: 0x18u);
  swift_unknownObjectWeakInit(weak: v7 + 2, object: self);
  v13 = sub_100001000;
  v14 = v7;
  src.value_word = (unsigned __int64)_NSConcreteStackBlock;
  v10 = 1107296256;
  v11 = sub_100002000;
  v12 = &unk_100008020;
  _Block_copy(aBlock: &src);
  DispatchWorkItem_md = DispatchWorkItem.self;
  v8 = swift_allocObject(DispatchWorkItem_md);
  error = __swift_get_error();
  v9 = `DispatchWorkItem.init(flags:block:)`(self: v8, 0, error);
  `OS_dispatch_queue.asyncAfter(deadline:execute:)`(self: v5, v2, v9);
  destroy(v2, DispatchTime_md);
  self.pendingWork = v9;
}""")
        self.assertIn(
            "  v9 = DispatchWorkItem(block: sub_100001000, weakCapture: self);  // block thunk: sub_100002000\n"
            "  DispatchQueue.global(qos: .default).asyncAfter(deadline: .now() + 3.0, execute: v9);\n"
            "  self.pendingWork = v9;", out)
        self.assertNotIn("DispatchTime_md", out)

    def test_super_call_setup_and_ivar_offset_variable_are_resolved(self):
        out = self.clean("""
void __fastcall f(id self)
{
  __int64 v1; // x19
  objc_class *CardViewController_md; // x20
  objc_super v2; // [xsp+10h] BYREF

  CardViewController_md = CardViewController.self;
  v2.receiver = self;
  v2.super_class = CardViewController_md;
  objc_msgSendSuper2(a1: &v2, a2: "viewDidLoad");
  v1 = OBJC_IVAR____TtC5MyApp18CardViewController_mode;
  if ( *((unsigned __int8 *)self + v1) == 1 )
    sub_100001000(self);
}""")
        self.assertEqual(out, """void __fastcall f(id self)
{

  super.viewDidLoad();
  if ( self.mode == 1 )
    sub_100001000(self);
}""")

    def test_label_that_only_jumps_on_is_skipped(self):
        out = self.clean("""
__int64 __fastcall f(__int64 a1)
{
  if ( sub_100001000(a1) )
  {
    goto LABEL_2;
  }
  sub_100002000(a1);
LABEL_2:
  goto LABEL_3;
  sub_100003000(a1);
LABEL_3:
  return a1;
}""")
        self.assertIn("  if ( sub_100001000(a1) )\n    goto LABEL_3;\n  sub_100002000(a1);\n  goto LABEL_3;", out)
        self.assertNotIn("LABEL_2", out)


if __name__ == "__main__":
    unittest.main()
