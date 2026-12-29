# -*- coding: utf-8 -*-
"""Clean Mode must never show a wrong value or drop information that is still needed."""
import unittest

from swiftlens_support.core import (
    apply_clean_structural_passes,
    decode_swift_large_string_words,
    is_arc_noise_line,
    rewrite_split_swift_string_lines,
    simplify_pseudocode_line,
    try_merge_multiline_statement,
)


def run(src):
    return "\n".join(t for t, _ in apply_clean_structural_passes(src.strip("\n").split("\n")))


def simplify(line, pairs=()):
    return simplify_pseudocode_line(line, pairs)[0]


BLOCK_TAIL = """
  aBlock[0] = _NSConcreteStackBlock;
  aBlock[1] = 1107296256;
  aBlock[2] = sub_100010000;
  aBlock[3] = &unk_100008080;
  v15 = _Block_copy(aBlock);
  `static DispatchQoS.unspecified.getter`(v17);
  aBlock[0] = &_swiftEmptyArrayStorage;
  v18 = sub_100011000(&qword_100008000, &`type metadata accessor for DispatchWorkItemFlags`, &`protocol conformance descriptor for DispatchWorkItemFlags`);
  v19 = sub_100012000(&unk_100008020, &unk_100008040);
  v20 = sub_100013000();
  `SetAlgebra.init<A>(_:)`(self: value, aBlock, v19, v20, value, v18);
"""


class TestStrings(unittest.TestCase):
    PAIRS = [
        (0xD000000000000013, 0x8000000100004100, "AlphaViewController"),
        (0xD000000000000013, 0x8000000100004120, "GammaViewController"),
    ]
    CALL = "  v19 = (void *)String._bridgeToObjectiveC()(a1: 0xD000000000000013LL, a2: %s);"

    def test_same_length_strings_are_not_confused(self):
        self.assertEqual(simplify(self.CALL % "0x8000000100004120LL", self.PAIRS), '  v19 = "GammaViewController";')
        self.assertEqual(simplify(self.CALL % "0x8000000100004100LL", self.PAIRS), '  v19 = "AlphaViewController";')
        self.assertEqual(
            simplify(self.CALL % "isImmortal|0x100004120LL", self.PAIRS), '  v19 = "GammaViewController";'
        )

    def test_unknown_string_stays_raw(self):
        out = simplify(self.CALL % "0x8000000100005000LL", self.PAIRS)
        self.assertNotIn("ViewController", out)
        self.assertIn("100005000", out)
        self.assertNotIn("ViewController", simplify(self.CALL % "v7", self.PAIRS))

    def test_small_strings_with_same_prefix_and_length(self):
        def words(s):
            b = s.encode().ljust(15, b"\0")
            return int.from_bytes(b[:8], "little"), int.from_bytes(b[8:], "little") | ((0xE0 | len(s)) << 56)

        a, b = words("prefix__AA"), words("prefix__BB")
        pairs = [(a[0], a[1], "prefix__AA"), (b[0], b[1], "prefix__BB")]
        line = "  sub_1(0x%XLL, isImmortal|isASCII|isSmall|smallCount10|0x%XLL);" % (b[0], b[1] & ((1 << 56) - 1))
        self.assertEqual(simplify(line, pairs), '  sub_1("prefix__BB");')

    def test_string_literals_are_not_edited(self):
        self.assertEqual(simplify('  sub_1("(a1: 5, nullptr)", nullptr);'), '  sub_1("(a1: 5, nullptr)", nil);')


class TestSplitStrings(unittest.TestCase):
    MEM = {
        0x100004020: "設定画面を開いてください",
        0x100004060: "変更は次回の起動時に反映されます。",
        0x1000040A0: "初期値に戻します",
        0x1000040E0: "選んだ項目だけを初期値に戻します",
    }

    def read(self, ea, size):
        for start, text in self.MEM.items():
            data = text.encode() + b"\0"
            if start <= ea < start + len(data):
                return data[ea - start : ea - start + size]
        return None

    def test_truncated_text_is_not_a_string(self):
        good = decode_swift_large_string_words(0x1000000000000024, 0x8000000100004000, self.read)
        self.assertEqual(good[1], "設定画面を開いてください")
        self.assertIsNone(decode_swift_large_string_words(0x1000000000000018, 0x8000000100004000, self.read))

    def test_words_assigned_in_both_branches(self):
        lines = """
  if ( a1 == 1 )
  {
    v8 = 0x8000000100004080LL;
    v9 = 0x1000000000000030LL;
    v10 = 0x80000001000040C0LL;
    v11 = 0x1000000000000018LL;
  }
  else
  {
    v11 = 0x1000000000000024LL;
    v8 = 0x8000000100004000LL;
    v9 = 0x1000000000000033LL;
    v10 = 0x8000000100004040LL;
  }
  sub_100014000(a1: v11, a2: v8, a3: v9, a4: v10);""".strip("\n").split("\n")
        # The ctree collector may report the two words in either order.
        swapped = [(0x8000000100004080, 0x1000000000000018, "初期値に戻します")]
        self.assertEqual(
            rewrite_split_swift_string_lines(lines, swapped, read_memory=self.read),
            rewrite_split_swift_string_lines(lines, [], read_memory=self.read),
        )
        out = rewrite_split_swift_string_lines(lines, [], read_memory=self.read)
        self.assertTrue(out[2].startswith('    v8 = "初期値に戻します";'))
        self.assertTrue(out[4].startswith('    v10 = "選んだ項目だけを初期値に戻します";'))
        self.assertTrue(out[10].startswith('    v8 = "設定画面を開いてください";'))
        self.assertTrue(out[12].startswith('    v10 = "変更は次回の起動時に反映されます。";'))
        self.assertIn("0x8000000100004080LL", out[2])  # raw value stays visible
        self.assertTrue(out[5].startswith("    v11 = 0x1000000000000018LL;"))

    def test_comparison_of_struct_fields(self):
        line = "  if ( dest.value_word == 0x65757274LL && v12 == (void *)0xE400000000000000LL )"
        out = rewrite_split_swift_string_lines([line], [])
        self.assertEqual(out[0], '  if ( (dest.value_word, v12) == "true" )')


class TestCalls(unittest.TestCase):
    def test_release_of_a_call_result_is_kept(self):
        self.assertFalse(is_arc_noise_line('  objc_release(objc_msgSend(v1, "logout"));'))
        self.assertFalse(is_arc_noise_line("  objc_release((id)sub_100017000(a1: v76));"))
        self.assertFalse(is_arc_noise_line("  objc_release((id)((__int64 (__fastcall *)(id))sub_100018000)(a1: v3));"))
        self.assertFalse(is_arc_noise_line("  objc_release((*(id (__fastcall **)(id))(v5 + 16))(v3));"))
        self.assertTrue(is_arc_noise_line("  objc_release(*(id *)(v3 + 16));"))
        self.assertTrue(is_arc_noise_line("  objc_release((id)(v3 + 16));"))
        self.assertTrue(is_arc_noise_line("  objc_release(objc_retain((id)v3));"))
        self.assertTrue(is_arc_noise_line("  swift_release(object: (void *)v3);"))

    def test_call_inside_metadata_request_is_kept(self):
        out = simplify(
            "  value = `type metadata accessor for Foo`(request: (Swift::MetadataRequest)"
            'objc_msgSend(v24, "setDelegate:", x20_0)).value;'
        )
        self.assertIn("v24.setDelegate(x20_0)", out)

    def test_merging_lines_does_not_edit_strings(self):
        merged = try_merge_multiline_statement(["  sub_1(", '    "f( %@ )",', "    v1 );"], 0)
        self.assertEqual(merged[0], '  sub_1("f( %@ )", v1);')

    def test_selector_keeps_every_label(self):
        self.assertIn("setValue:forKey:", simplify('  objc_msgSend(v1, "setValue:forKey:");'))
        self.assertEqual(
            simplify('  objc_msgSend(v1, "setValue:forKey:", v2, v3);'), "  v1.setValue(v2, forKey: v3);"
        )

    def test_extra_arguments_are_kept(self):
        self.assertIn("sub_100016000(v7)", simplify('  v8 = objc_msgSend(v7, "count", sub_100016000(a1: v7));'))
        self.assertIn("v9", simplify('  objc_msgSendSuper2(&v15, "count", v9);'))


class TestStructure(unittest.TestCase):
    def test_block_captures_survive(self):
        out = run("""
void __fastcall f(__int64 a1, __int64 a2)
{
  _QWORD aBlock[5]; // [xsp+18h] [xbp-98h] BYREF
  void *v28; // [xsp+40h] [xbp-70h]
  __int64 v29; // [xsp+48h] [xbp-68h]
  void *v15; // x0

  aBlock[0] = _NSConcreteStackBlock;
  aBlock[1] = 3254779904LL;
  aBlock[2] = sub_100001000;
  aBlock[3] = &unk_1000080A0;
  aBlock[4] = a1;
  v28 = (void *)a2;
  v29 = 321;
  v15 = _Block_copy(aBlock);
  sub_100002000(v15);
}""")
        self.assertIn("v28 = (void *)a2;", out)
        self.assertIn("v29 = 321;", out)

    def test_struct_passed_by_address_keeps_fields(self):
        out = run("""
void __fastcall f(__int64 a1)
{
  __int64 v5; // [xsp+0h] [xbp-20h] BYREF
  __int64 v6; // [xsp+8h] [xbp-18h]

  v5 = 1;
  v6 = 321;
  sub_1000(&v5);
}""")
        self.assertIn("v6 = 321;", out)

    def test_string_without_a_visible_consumer(self):
        out = run("""
void __fastcall f()
{
  void *v6; // x0

  v6 = "sample.txt";
  v7 = SamplePathForFile();
  sub_1(v7);
}""")
        self.assertIn('"sample.txt"', out)

    def test_super_struct_passed_by_value(self):
        out = run("""
void __fastcall f(id self)
{
  objc_super v16; // [xsp+8h] [xbp-58h]

  v16.receiver = self;
  v16.super_class = (Class)&OBJC_CLASS_$_Foo;
  sub_100019000(v4, v16);
}""")
        self.assertIn("v16.receiver = self;", out)

    def test_ternary_operand_is_a_use(self):
        out = run("""
__int64 __fastcall f(__int64 a1)
{
  __int64 v5; // x8

  v5 = 0x1234;
  return a1 ? v5 : 0;
}""")
        self.assertIn("v5 = 0x1234;", out)

    def test_body_with_only_a_return(self):
        self.assertIn("return a1;", run("__int64 __fastcall f(__int64 a1)\n{\n  return a1;\n}"))

    def test_bridged_string_used_elsewhere(self):
        out = run("""
void __fastcall f(__int64 a1)
{
  v1 = sub_1();
  v2 = `static String._unconditionallyBridgeFromObjectiveC(_:)`(v1);
  v3 = v9;
  sub_2(v2, v3);
}""")
        self.assertIn("v2 = `static String", out)
        self.assertIn("v3 = v9;", out)

    def test_ivar_offset_in_unsupported_expression(self):
        out = run("""
void __fastcall f(id self)
{
  v9 = OBJC_IVAR_$_Foo.pinned;
  *(Class *)((char *)&self->super.isa + v9) = v2;
}""")
        self.assertIn("v9 = OBJC_IVAR_$_Foo.pinned;", out)

    def test_destroy_pointer_used_in_return(self):
        out = run("""
__int64 __fastcall f(__int64 a1)
{
  v16 = *(void (__fastcall **)(_QWORD *, Swift::Metadata *))(v7 + 8);
  v16(v8, v6);
  return ((__int64 (__fastcall *)(_QWORD *, Swift::Metadata *))v16)(v9, v6);
}""")
        self.assertIn("v16 = *(void", out)

    def test_alias_of_a_value_that_is_later_overwritten(self):
        out = run("""
__int64 __fastcall f(id a1)
{
  id v5; // x19

  v5 = a1;
  a1 = sub_1000(v7);
  return sub_2000(v5, a1);
}""")
        self.assertIn("v5 = a1;", out)
        self.assertIn("sub_2000(v5, a1)", out)

    def test_extra_or_condition_is_kept(self):
        out = run("""
void __fastcall f(__int64 a1)
{
  if ( (v1, v2) == "admin"
    || a1 == 7
    || (`_stringCompareWithSmolCheck(_:_:expecting:)`(v1, v2, "admin", 0) & 1) != 0 )
  {
    sub_1000(a1);
  }
}""")
        self.assertIn("a1 == 7", out)

    def test_loop_body_is_not_turned_into_return(self):
        out = run("""
void __fastcall f(__int64 a1)
{
  while ( sub_9(a1) )
  {
    if ( (v1, v2) != "stop" )
    {
      sub_1000(a1);
    }
  }
}""")
        self.assertNotIn("return", out)

    def test_bool_inlining_keeps_precedence_and_time(self):
        out = run("""
void __fastcall f(__int64 a1)
{
  v5 = (v1, v2) == "x";
  if ( !v5 )
    sub_1000(a1);
}""")
        self.assertIn('!((v1, v2) == "x")', out)
        out = run("""
void __fastcall f(__int64 a1)
{
  v1 = sub_1();
  v5 = (v1, v2) == "x";
  v1 = sub_3();
  if ( v5 )
    sub_2000(a1);
}""")
        self.assertIn('v5 = (v1, v2) == "x";', out)


class TestGCD(unittest.TestCase):
    HEAD = """
void __fastcall f(void *a1, void *a2)
{
  _QWORD aBlock[5]; // [xsp+18h] [xbp-98h] BYREF
  void *v28; // [xsp+40h] [xbp-70h]

  v13 = `static OS_dispatch_queue.main.getter`(self: v12);
"""

    def test_handler_is_the_closure_not_the_thunk(self):
        out = run(self.HEAD + "  aBlock[4] = sub_100015000;\n  v28 = (void *)a1;" + BLOCK_TAIL
                  + "  `OS_dispatch_queue.async(group:qos:flags:execute:)`(self: v13, 0, v11, v9, v15);\n}")
        self.assertIn(
            "DispatchQueue.main.async(execute: sub_100015000, capture: a1);  // block thunk: sub_100010000", out
        )
        self.assertNotIn("aBlock", out)

    def test_every_capture_is_visible(self):
        out = run(self.HEAD + "  v14 = swift_allocObject(&unk_100008060, size: 0x20u);\n  v14[2] = a1;\n  v14[3] = a2;\n"
                  "  aBlock[4] = sub_100015000;\n  v28 = v14;" + BLOCK_TAIL
                  + "  `OS_dispatch_queue.async(group:qos:flags:execute:)`(self: v13, 0, v11, v9, v15);\n}")
        self.assertIn("execute: sub_100015000, capture: v14)", out)
        for line in ("v14 = swift_allocObject(", "v14[2] = a1;", "v14[3] = a2;"):
            self.assertIn(line, out)

    def test_unresolved_block_is_not_folded(self):
        out = run(self.HEAD + "  aBlock[4] = a1;\n  v28 = a2;" + BLOCK_TAIL
                  + "  `OS_dispatch_queue.async(group:qos:flags:execute:)`(self: v13, 0, v11, v9, v15);\n}")
        self.assertNotIn("execute: sub_100010000", out)
        self.assertIn("aBlock[4] = a1;", out)
        self.assertIn("v28 = a2;", out)

    def test_custom_queue_and_group_are_shown(self):
        out = run(self.HEAD + "  aBlock[4] = sub_100015000;\n  v28 = (void *)a1;" + BLOCK_TAIL
                  + "  `OS_dispatch_queue.async(group:qos:flags:execute:)`(self: v77, v78, v11, v9, v15);\n}")
        self.assertNotIn("DispatchQueue.main.async", out)
        self.assertIn("v77", out)
        self.assertIn("v78", out)

    def test_values_used_later_are_kept(self):
        out = run(self.HEAD + "  aBlock[4] = sub_100015000;\n  v28 = (void *)a1;" + BLOCK_TAIL
                  + "  `OS_dispatch_queue.async(group:qos:flags:execute:)`(self: v13, 0, v11, v9, v15);\n  sub_5(v20, v13);\n}")
        self.assertIn("v20 = sub_100013000();", out)
        self.assertIn("v13 = `static OS_dispatch_queue.main.getter`", out)


class TestReviewFindings(unittest.TestCase):
    def body(self, text, decls="", sig="void __fastcall f(__int64 a1, __int64 a2)"):
        return run("%s\n{\n%s\n%s\n}" % (sig, decls, text.strip("\n")))

    def test_vtable_call_inside_release(self):
        for line in (
            "  swift_release((*(__int64 (__fastcall **)(__int64))(*(_QWORD *)v3 + 88LL))(v4));",
            "  swift_release(((__int64 (__fastcall *)(__int64))v8)(a1));",
        ):
            self.assertFalse(is_arc_noise_line(line), line)

    def test_only_destroy_witness_calls_are_hidden(self):
        out = self.body("""
  v16 = *(void (__fastcall **)(char *, __int64, Swift::Metadata *))(v7 + 16);
  ((void (__fastcall *)(char *, __int64, Swift::Metadata *))v16)(v8, a1, v6);
  sub_1(v8);""")
        self.assertIn("v16)(v8, a1, v6);", out)
        out = self.body("""
  v16 = *(void (__fastcall **)(_QWORD *, Swift::Metadata *))(v7 + 8);
  v16(sub_1(a1), v6);
  v16(v9, v6);""")
        self.assertIn("sub_1(a1)", out)

    def gcd(self, before="", between="", after="", delay=None, decls=""):
        call = "`OS_dispatch_queue.async(group:qos:flags:execute:)`(self: v13, 0, v11, v9, v15);"
        deadline = ""
        if delay:
            deadline = "  `static DispatchTime.now()`(v6);\n  `+ infix(_:_:)`(v6, %s);\n" % delay
            call = "`OS_dispatch_queue.asyncAfter(deadline:qos:flags:execute:)`(self: v13, v7, v11, v9, v15);"
        return run(
            "void __fastcall f(void *a1, void *a2)\n{\n" + decls
            + "  _QWORD aBlock[5]; // [xsp+18h] [xbp-98h] BYREF\n  void *v28; // [xsp+40h] [xbp-70h]\n\n"
            + before + "  v13 = `static OS_dispatch_queue.main.getter`(self: v12);\n" + deadline
            + "  aBlock[4] = sub_100015000;\n  v28 = a1;\n" + between + BLOCK_TAIL.strip("\n") + "\n  " + call + "\n" + after + "}"
        )

    def test_gcd_keeps_unrelated_stores(self):
        for store in (
            "self.items = &_swiftEmptyArrayStorage;",
            "qword_100009000 = &_swiftEmptyArrayStorage;",
            "*(_QWORD *)(a2 + 16) = &_swiftEmptyArrayStorage;",
        ):
            out = self.gcd(before="  %s\n" % store)
            self.assertIn(store, out)
            self.assertIn("DispatchQueue.main.async(execute: sub_100015000, capture: a1);", out)

    def test_gcd_keeps_struct_fields_read_later(self):
        out = self.gcd(
            decls="  __int64 v5; // [xsp+0h] [xbp-B0h] BYREF\n  __int64 v6; // [xsp+8h] [xbp-A8h]\n",
            before="  v5 = a1;\n  v6 = a2;\n",
            after="  sub_5(&v5);\n",
        )
        self.assertIn("v6 = a2;", out)

    def test_gcd_delay_expression_is_complete(self):
        self.assertIn("deadline: .now() + *(double *)(a1 + 16), execute: sub_100015000", self.gcd(delay="*(double *)(a1 + 16)"))

    def test_gcd_never_shows_the_thunk_when_the_scan_stops_early(self):
        out = self.gcd(between="  self.isLoading = 1;\n")
        self.assertIn("self.isLoading = 1;", out)
        self.assertNotIn("execute: sub_100010000", out)
        out = self.gcd(between="  sub_77(a1);\n")
        self.assertNotIn("execute: sub_100010000", out)
        self.assertIn("v28 = a1;", out)

    def test_extra_and_condition_is_kept(self):
        out = self.body("""
  if ( (v1, v2) != "admin" )
  {
    if ( (`_stringCompareWithSmolCheck(_:_:expecting:)`(v1, v2, "admin", 0) & 1) == 0 && (v7 & 1) == 0 )
    {
      sub_1000(a1);
    }
  }""")
        self.assertIn("(v7 & 1) == 0", out)

    def test_partial_write_blocks_alias(self):
        out = self.body("""
  result = sub_1000(a1);
  v5 = result;
  LOBYTE(result) = sub_2000(a1);
  sub_3000(v5, result);""", "  __int64 result; // x0\n  __int64 v5; // x19\n")
        self.assertIn("sub_3000(v5, result);", out)
        self.assertIn("v5 = result;", out)

    def test_parameter_overwritten_after_comparison(self):
        out = self.body("""
  v5 = (a1, a2) == "admin";
  a1 = sub_3();
  if ( v5 )
    sub_2000(a1);""")
        self.assertIn('v5 = (a1, a2) == "admin";', out)

    def test_alias_of_a_loop_value(self):
        out = self.body("""
  do
  {
    value = sub_1();
    if ( a1 )
      v5 = value;
  }
  while ( value );
  sub_2(v5);""", "  __int64 value; // x0\n  __int64 v5; // x19\n")
        self.assertIn("sub_2(v5);", out)

    def test_zero_is_not_cut_out_of_a_number(self):
        head = "  v9 = OBJC_IVAR_$_Foo.alpha;\n"
        self.assertIn("self.alpha = 0.5;", self.body(head + "  *(double *)&self[v9] = 0.5;"))
        self.assertIn("self.alpha = 0;", self.body(head + "  *(_BYTE *)&self[v9] = 0;"))
        self.assertIn("self.alpha = nil;", self.body(head + "  *(void **)&self[v9] = 0;"))

    def test_multiline_loop_header(self):
        out = self.body("""
  while ( sub_9(a1)
       && v7 )
  {
    if ( (v1, v2) != "stop" )
    {
      sub_1000(a1);
    }
  }""")
        self.assertNotIn("return", out)

    def test_bridge_source_must_match(self):
        out = self.body("""
  v20 = sub_500(a1);
  v21 = `static String._unconditionallyBridgeFromObjectiveC(_:)`(v8);
  v22 = v9;
  if ( (v21, v22) == "admin" )
  {
  }
  else
  {
    v23 = `_stringCompareWithSmolCheck(_:_:expecting:)`(v21, v22, "admin", 0);
    if ( (v23 & 1) == 0 )
    {
      sub_1000(a1);
    }
  }""")
        self.assertNotIn('v20 != "admin"', out)

    def test_x86_stack_captures(self):
        out = self.body("""
  v5 = _NSConcreteStackBlock;
  v29 = 321;
  v15 = _Block_copy(&v5);
  sub_1(v15);""", "  void *v5; // [rsp+18h] [rbp-98h] BYREF\n  __int64 v29; // [rsp+20h] [rbp-90h]\n")
        self.assertIn("v29 = 321;", out)

    def test_quote_character_constant(self):
        out = self.body("""
  v8 = a1[1];
  if ( v7 != '"' && v8 == '"' )
    sub_1(a1);""")
        self.assertIn("v8 = a1[1];", out)


if __name__ == "__main__":
    unittest.main()
