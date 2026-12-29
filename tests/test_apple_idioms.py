import struct
import unittest

from swiftlens_support.apple_idioms import fold_apple_idioms
from swiftlens_support.core import decode_swift_small_string_words, hides_last_ivar_mention


def run(text, mem=None):
    lines = text.strip("\n").split("\n")
    read = (lambda a, n: mem[a][:n] if a in mem and len(mem[a]) >= n else None) if mem else None
    return "\n".join(t for t, _ in fold_apple_idioms([(l, i) for i, l in enumerate(lines)], read))


ARRAY_BLOCK = """
void f()
{
  _QWORD v5[6]; // [xsp+0h] [xbp-60h] BYREF

  v5[0] = _NSConcreteStackBlock;
  v5[1] = 3254779904LL;
  v5[2] = sub_100001000;
  v5[3] = &unk_100008040;
  v5[4] = self;
  dispatch_sync(queue: q, block: v5);
}"""

SPLIT_BLOCK = """
void f()
{
  void **aBlock; // [xsp+20h] [xbp-90h] BYREF
  __int64 v49; // [xsp+28h] [xbp-88h]
  __int64 (__swiftcall *v50)(); // [xsp+30h] [xbp-80h]
  void *v51; // [xsp+38h] [xbp-78h]
  __int64 (__fastcall *v52)(); // [xsp+40h] [xbp-70h]

  v52 = sub_100002000;
  aBlock = _NSConcreteStackBlock;
  v49 = 1107296256;
  v50 = sub_100003000;
  v51 = &unk_100008020;
  v14 = _Block_copy(&aBlock);
}"""


class BlockTests(unittest.TestCase):
    def test_array_block_keeps_every_fact(self):
        out = run(ARRAY_BLOCK)
        self.assertIn("  v5 = ^sub_100001000;  // block: flags 0xC2000000, descriptor &unk_100008040", out)
        self.assertNotIn("NSConcrete", out)
        self.assertIn("v5[4] = self;", out)

    def test_split_locals(self):
        out = run(SPLIT_BLOCK)
        self.assertIn("  aBlock = ^sub_100003000;  // block: flags 0x42000000, descriptor &unk_100008020", out)
        self.assertIn("v52 = sub_100002000;", out)
        self.assertNotIn("v49", out)

    def test_header_word_read_elsewhere_is_not_folded(self):
        for src in (SPLIT_BLOCK.replace("(&aBlock)", "(&aBlock, v50)"), ARRAY_BLOCK.replace("block: v5)", "block: v5, v5[2])")):
            self.assertEqual(run(src), src.strip("\n"))

    def test_wrong_stack_layout_is_not_folded(self):
        src = SPLIT_BLOCK.replace("xsp+30h", "xsp+70h")
        self.assertEqual(run(src), src.strip("\n"))

    def test_interrupted_header_is_not_folded(self):
        src = ARRAY_BLOCK.replace("  v5[2] =", "LABEL_3:\n  v5[2] =")
        self.assertEqual(run(src), src.strip("\n"))


class ByrefTests(unittest.TestCase):
    def test_split_byref_keeps_forwarding_pointer(self):
        out = run("""
__int64 f()
{
  __int64 v6; // [xsp+30h] [xbp-30h] BYREF
  __int64 *v7; // [xsp+38h] [xbp-28h]
  __int64 v8; // [xsp+40h] [xbp-20h]
  int v9; // [xsp+48h] [xbp-18h]

  v6 = 0;
  v7 = &v6;
  v8 = 0x2020000000LL;
  v9 = 5;
  v3 = v7[3];
}""")
        self.assertIn("  v7 = &v6;  // __block variable: size 0x20, flags 0x20000000", out)
        self.assertNotIn("v8", out)
        self.assertNotIn("v6 = 0;", out)
        self.assertIn("v9 = 5;", out)

    def test_array_byref_with_helpers(self):
        out = run("""
void f()
{
  _QWORD v8[5]; // [xsp+60h] [xbp-70h] BYREF

  v8[0] = 0;
  v8[1] = v8;
  v8[2] = 0x3042000000LL;
  v8[3] = sub_100004000;
  v8[4] = sub_100005000;
  _Block_object_dispose(v8, 8);
}""")
        self.assertIn("  v8[1] = v8;  // __block variable: size 0x30, flags 0x42000000, copy sub_100004000, dispose sub_100005000", out)
        self.assertNotIn("v8[3]", out)

    def test_unrelated_zero_and_self_pointer(self):
        src = """
void f()
{
  __int64 v6; // [xsp+30h] [xbp-30h] BYREF
  __int64 *v7; // [xsp+38h] [xbp-28h]
  __int64 v8; // [xsp+40h] [xbp-20h]

  v6 = 0;
  v7 = &v6;
  v8 = 7;
}"""
        self.assertEqual(run(src), src.strip("\n"))


LOG = """
void f()
{
  int v10; // [xsp+0h] [xbp-40h] BYREF
  void *v11; // [xsp+4h] [xbp-3Ch]
  __int16 v12; // [xsp+Ch] [xbp-34h]
  id v13; // [xsp+Eh] [xbp-32h]

  v9 = a1.makeTag(v6);
  v10 = 138543618;
  v11 = v9;
  v12 = 2114;
  v13 = v7;
  _os_log_impl(
    dso: (void *)&_mh_execute_header,
    log: v8,
    type: OS_LOG_TYPE_DEFAULT,
    format: "%{public}@: %{public}@",
    buf: (uint8_t *)&v10,
    size: 0x16u);
  g();
}"""


class OsLogTests(unittest.TestCase):
    def test_fold(self):
        out = run(LOG)
        self.assertIn('  os_log(v8, type: OS_LOG_TYPE_DEFAULT, "%{public}@: %{public}@", v9, v7);', out)
        self.assertNotIn("138543618", out)
        self.assertIn("v9 = a1.makeTag(v6);", out)
        self.assertIn("  g();", out)

    def test_label_or_mismatch_is_not_folded(self):
        for a, b in (("  _os_log_impl(", "LABEL_8:\n  _os_log_impl("), ("size: 0x16u", "size: 0x20u"),
                     ("v12 = 2114", "v12 = 1090"), ("  g();", "  g(v11);"), ("  v11 = v9;\n", "")):
            src = LOG.replace(a, b)
            self.assertNotEqual(src, LOG)
            self.assertEqual(run(src), src.strip("\n"), b)

    def test_argument_depending_on_buffer_is_not_folded(self):
        src = LOG.replace("v13 = v7;", "v13 = v11;")
        self.assertEqual(run(src), src.strip("\n"))


def line(code, mem=None):
    return run("void f()\n{\n  %s\n}" % code, mem).split("\n")[2].strip()


class BridgeTests(unittest.TestCase):
    def test_forms(self):
        S = "String._bridgeToObjectiveC()"
        for src, want in (
            ("v = %s(s._countAndFlagsBits, s._object);" % S, "v = s as NSString;"),
            ("v = %s(self.name, self.name_hi);" % S, "v = self.name as NSString;"),
            ("v = %s(0, isImmortal|isASCII|isSmall);" % S, 'v = "" as NSString;'),
            ("v = %s(0, 0xE000000000000000LL);" % S, 'v = "" as NSString;'),
            ("v = %s(a2, a3);" % S, "v = String(a2, a3) as NSString;"),
            ("f(%s(a2, a3), 1);" % S, "f(String(a2, a3) as NSString, 1);"),
            ("v = %s(a2, a3).length();" % S, "v = (String(a2, a3) as NSString).length();"),
            ("v = Array._bridgeToObjectiveC()(v2, NSLayoutConstraint.self);", "v = v2 as [NSLayoutConstraint] as NSArray;"),
            ("v = Dictionary._bridgeToObjectiveC()(v2, &`type metadata for String`, (char *)&`type metadata for Any` + 8, &`protocol witness table for String`);",
             "v = v2 as [String: Any] as NSDictionary;"),
        ):
            self.assertEqual(line(src), want)

    def test_unknown_forms_are_untouched(self):
        for src in ("v = Array._bridgeToObjectiveC()(v2, v3);", "v = URL._bridgeToObjectiveC()();",
                    'v = "String._bridgeToObjectiveC()(a, b)";', "v = String._bridgeToObjectiveC()(a);"):
            self.assertEqual(line(src), src)


def words(text):
    b = text.encode()
    return b.ljust(15, b"\0") + bytes([(0xE0 if b.isascii() else 0xA0) | len(b)])


class ConstantStringTests(unittest.TestCase):
    def test_whole_constant(self):
        mem = {0x100008000: words("設定画面")}
        self.assertEqual(line("v4[2] = stru_100008000;", mem), 'v4[2] = stru_100008000;  // "設定画面"')
        self.assertEqual(line("v4[2] = stru_100008000;", {0x100008000: b"\1" * 16}), "v4[2] = stru_100008000;")

    def test_half_constant_completed_by_next_word(self):
        w = words("カード")
        mem = {0x100008010: b"\0" * 8 + w[:8]}
        hi = struct.unpack("<Q", w[8:])[0]
        for decl, a, b in (("char *v5", "*((_QWORD *)v5 + 5)", "*(_OWORD *)(v5 + 24)"), ("id *v5", "v5[5]", "*(_OWORD *)(v5 + 3)")):
            src = "void f()\n{\n  %s; // x22\n\n  %s = 0x%XLL;\n  v5[2] = g;\n  %s = xmmword_100008010;\n}" % (decl, a, hi, b)
            self.assertIn('xmmword_100008010;  // [+0x20] "カード"', run(src, mem))
            self.assertNotIn("カード", run(src.replace("+ 24)", "+ 32)").replace("+ 3)", "+ 4)"), mem))


class CoreFixTests(unittest.TestCase):
    def test_empty_small_string_needs_zero_payload(self):
        self.assertEqual(decode_swift_small_string_words(0, 0xE000000000000000), "")
        self.assertIsNone(decode_swift_small_string_words(0xA900000000000088, 0xE000000000000000))

    def test_property_named_only_by_an_access_check_stays_visible(self):
        access = "  swift_beginAccess(pointer: (void *)(self + OBJC_IVAR_$__TtC1a1B.titleLabel), buffer, flags: Read, pc: nil);"
        plain = "  swift_beginAccess(pointer: &self.titleLabel, buffer, flags: Read, pc: nil);"
        for a in (access, plain):
            self.assertTrue(hides_last_ivar_mention([a, "  return v3;"], 0, 1))
            self.assertFalse(hides_last_ivar_mention([a, "  v3 = self.titleLabel;"], 0, 1))
        self.assertFalse(hides_last_ivar_mention(["  swift_release(object: v3);", "  return v3;"], 0, 1))

    def test_small_string_padding_must_be_zero(self):
        self.assertIsNone(decode_swift_small_string_words(0xFFFFFFFFFFFFFF41, 0xE1FFFFFFFFFFFFFF))
        self.assertEqual(decode_swift_small_string_words(0x41, 0xE100000000000000), "A")

    def test_property_is_not_hidden_by_lines_that_do_not_show_it(self):
        def access(target):
            return "  swift_beginAccess(%s, v8, 1, 0);" % target

        for lines in (
            [access("&self.titleLabel"), "  f();", access("&self.titleLabel")],
            [access("&self.flags"), "  g(flags: 1);", '  h("flags");', "  k(); // flags"],
            [access("(char *)self + OBJC_IVAR____TtC5MyApp4Item_currentState")],
            [access("&self->currentState")],
        ):
            self.assertTrue(hides_last_ivar_mention(lines, 0, 1), lines)
        lazy = "&self.$__lazy_storage_$_state"
        self.assertFalse(hides_last_ivar_mention([access(lazy), "  f(v8, %s);" % lazy], 0, 1))


def body(text, decls="", mem=None):
    """Run on a body whose lines are given with their real indentation."""
    return run("void f()\n{\n%s\n\n%s\n}" % (decls, text), mem)


class ReviewRegressionTests(unittest.TestCase):
    def assert_same(self, src, mem=None):
        self.assertEqual(run(src, mem), src.strip("\n"))

    def test_statement_controlled_by_a_braceless_branch(self):
        store = "  v13 = v7;\n"
        src = LOG.replace(store, "").replace(
            "  v10 = 138543618;", '  if ( v20 )\n    v13 = "YES";\n  else\n    v13 = "NO";\n  v10 = 138543618;')
        self.assert_same(src)
        self.assert_same(ARRAY_BLOCK.replace("  v5[0] =", "  if ( a )\n    v5[0] ="))

    def test_byref_first_store_controlled_by_branch(self):
        self.assert_same("""
void f()
{
  _QWORD v8[4]; // [xsp+60h] [xbp-70h] BYREF

  if ( a )
    v8[0] = 0;
  v8[1] = v8;
  v8[2] = 0x2020000000LL;
}""")

    def test_call_in_witness_argument_is_kept(self):
        src = "v5 = Dictionary._bridgeToObjectiveC()(v3, Key.self, (char *)&`type metadata for Any` + 8, sub_100006000(&qword_1, &unk_1));"
        self.assertEqual(line(src), src)

    def test_log_argument_keeps_its_cast(self):
        for value in ("(char *)v3 + 8", "(int)v3", "(double)v3"):
            self.assertIn(", %s, v7);" % value, run(LOG.replace("v11 = v9;", "v11 = %s;" % value)))

    def test_log_items_that_are_not_format_arguments(self):
        precision = LOG.replace("138543618", "68157954").replace("v11 = v9", "v11 = 16").replace(
            "v12 = 2114", "v12 = 2080").replace("%{public}@: %{public}@", "%.16s").replace("0x16u", "0x12u")
        precision = precision.replace("+Ch]", "+8h]").replace("+Eh]", "+Ah]")
        self.assert_same(precision)
        star = precision.replace("%.16s", "%.*s")
        self.assertIn('"%.*s", 16, v7);', run(star))
        self.assert_same(LOG.replace("138543618", str(0x08720202)))
        self.assert_same(LOG.replace('"%{public}@: %{public}@"', '"%{public}@"'))

    def test_hidden_value_read_elsewhere(self):
        for extra in ('g("a  // b", v11);', "*(_QWORD *)v11 = 1;", "v11[2] = 5;", "v20 = v10;"):
            self.assert_same(LOG.replace("  g();", "  " + extra))
        byref = """
void f()
{
  _QWORD v8[4]; // [xsp+60h] [xbp-70h] BYREF

  v8[0] = 0;
  v8[1] = v8;
  v8[2] = 0x2020000000LL;
  v9 = v8[0];
}"""
        self.assert_same(byref)
        self.assertNotEqual(run(byref.replace("v8[0];", "v8[3];")), byref.strip("\n"))

    def test_lines_with_comments_are_not_folded(self):
        self.assert_same(LOG.replace("v13 = v7;", "v13 = v7; // see foo();"))
        self.assert_same(LOG.replace("log: v8,", "log: v8, // main log"))

    def test_half_constant_does_not_cross_control_flow_or_reassignment(self):
        w = words("カード")
        mem = {0x100008010: b"\0" * 8 + w[:8]}
        second = "*((_QWORD *)v5 + 5) = 0x%XLL;" % struct.unpack("<Q", w[8:])[0]
        first = "  *(_OWORD *)(v5 + 24) = xmmword_100008010;"
        for middle in ("  v5 = g();\n  " + second, "  if ( a )\n    " + second, "LABEL_1:\n  " + second, "  }\n  " + second):
            self.assertNotIn("カード", body(first + "\n" + middle, "  char *v5; // x22", mem), middle)
        self.assertIn("カード", body(first + "\n  g();\n  " + second, "  char *v5; // x22", mem))


class StringComparisonTests(unittest.TestCase):
    MEM = {0x100004020: b"0123456789abcdef\0"}
    SLOW = "(`_stringCompareWithSmolCheck(_:_:expecting:)`(a1: %s, a2: %s, a3: %s, a4: %s, a5: 0) & 1) != 0"
    W = ("0xD000000000000010LL", "0x8000000100004000LL")

    def cond(self, text):
        return body("  if ( %s )\n    f();" % text, mem=self.MEM).split("\n", 4)[4].rsplit("\n", 2)[0]

    def test_assignments_and_calls_before_the_comparison_are_kept(self):
        out = body("""  if ( (v28 = Strong,
        x.displayName(),
        (v30 = `bridge(_:)`()) == 0xD000000000000010LL)
    && 0x8000000100004000LL == v29
    || (`_stringCompareWithSmolCheck(_:_:expecting:)`(
          a1: v30,
          a2: v29,
          a3: isASCIIMask|isNFCMask|isTailAllocatedMask|0x10LL,
          a4: 0x8000000100004000LL,
          a5: 0)
      & 1) != 0 )
  {
    f();
  }""", mem=self.MEM)
        self.assertIn("""  if ( (v28 = Strong,
        x.displayName(),
        v30 = `bridge(_:)`(),
        (v30, v29) == "0123456789abcdef") )
  {
    f();""", out)

    def test_plain_forms(self):
        a, b = self.W
        self.assertEqual(self.cond("v1 == %s && %s == v2 || %s" % (a, b, self.SLOW % (a, b, "v1", "v2"))),
                         '  if ( (v1, v2) == "0123456789abcdef" )')
        self.assertEqual(self.cond("v1 == v3 && v2 == v4 || %s" % (self.SLOW % ("v1", "v2", "v3", "v4"))),
                         "  if ( (v1, v2) == (v3, v4) )")

    def test_anything_unproven_is_untouched(self):
        a, b = self.W
        good = "v1 == %s && %s == v2 || %s" % (a, b, self.SLOW % (a, b, "v1", "v2"))
        for x, y in (("a5: 0)", "a5: 1)"), ("a3: v1", "a3: v9"), ("!= 0", "== 0"), (" || ", " && "),
                     ("a1: 0xD000000000000010LL", "a1: 0xD000000000000011LL"), ("== v2", "== g()"), ("a4: v2", "a4: v2 = 1")):
            text = good.replace(x, y)
            self.assertNotEqual(text, good)
            self.assertEqual(self.cond(text), "  if ( %s )" % text)
        text = good.split(" || ")[0] + " || (`_stringCompareWithSmolCheck(_:_:expecting:)`(%s) & 1) != 0" % a
        self.assertEqual(self.cond(text), "  if ( %s )" % text)
        self.assertEqual(self.cond(good + " || v5"), "  if ( %s || v5 )" % good)


if __name__ == "__main__":
    unittest.main()
