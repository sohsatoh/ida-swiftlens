# -*- coding: utf-8 -*-
"""Facts about locals and calls come from the decompiler; the text is only a fallback."""
import unittest

from swiftlens_support.apple_idioms import fold_apple_idioms
from swiftlens_support.core import (
    FunctionFacts,
    Local,
    apply_clean_structural_passes,
    facts_from_text,
    simplify_pseudocode_line,
)


def function(*body, decls):
    return ["void __cdecl f(char *a1, double a2)", "{", *decls, "", *body, "}"]


def clean(lines, facts=None):
    return [t for t, _ in apply_clean_structural_passes(lines, facts)]


class TextFactsTests(unittest.TestCase):
    def test_reads_every_known_location(self):
        facts = facts_from_text(function("  g();", decls=[
            "  __int64 v1; // x8",
            "  int v2; // w9 OVERLAPPED",
            "  _QWORD v3[4]; // [xsp-20h] [xbp-A0h] BYREF",
            "  CGSize v4; // [xsp+8h] [xbp-8h]",
            "  CGSize v5; // 0:d0.8,8:d1.8",
            "  bool v6; // zf",
            "  Swift::Metadata *v7; // kr00_8",
            "  float v8; // s8",
            "  char v9; // cc",
            "  int v10; // off",
            "  __int64 v12; // t1",
            "  __int64 v11; // x0^8",
        ]))
        self.assertTrue(facts.reliable)
        self.assertEqual(facts.locals["v1"], Local("register", 8, 8, False))
        self.assertEqual(facts.locals["v2"], Local("register", 9, 4, False))
        self.assertEqual(facts.locals["v3"], Local("stack", -0x20, 32, True))
        self.assertEqual(facts.locals["v4"], Local("stack", 8, 16, False))
        self.assertEqual(facts.floats, {"a2", "v8"})

    def test_unusual_declarations(self):
        facts = facts_from_text(function("  g();", decls=[
            "  void (__fastcall **v1)(id, id); // x9",
            "  std::chrono::duration<long long, std::ratio<1, 1000>>::rep v2; // x8",
            "  $0A1B2C3D *v3; // [xsp+0h] [xbp-20h]",
            "  CGRect v4; // 0:d0.8,8:d1.8,16:d2.8,24:d3.8",
            "  Unknown v5; // [xsp+10h] [xbp-10h] BYREF",
            "  Unknown v6; // [xsp+10h] [xbp-10h]",
            "  _QWORD v7[4]; // [xsp+18h] [xbp-8h]",
        ]))
        self.assertTrue(facts.reliable)
        self.assertEqual(sorted(facts.locals), ["v%d" % i for i in range(1, 8)])
        lines = function("  g(&v5);", decls=[
            "  Unknown v5; // [xsp+10h] [xbp-10h]", "  int v6; // [xsp+10h] [xbp-10h]"])
        self.assertEqual(clean(lines)[-2], "  g(&v5);")

    def test_unknown_location_format_is_unreliable(self):
        for comment in ("", " // reg:x8", " // X8", " // {sp, 16}", " // stack 18h", " // new", " // 0:^B8.32"):
            self.assertFalse(facts_from_text(function("  g();", decls=["  __int64 v1;" + comment])).reliable)

    def test_unreadable_declaration_is_unreliable(self):
        wrapped = ["  void (__fastcall *v3)(", "        __int64); // x8"]
        for decls in (wrapped, ["  __int64 v2; // x9"] + wrapped):
            self.assertFalse(facts_from_text(function("  g();", decls=decls)).reliable)
        self.assertTrue(facts_from_text(["void f()", "{", "  g();", "}"]).reliable)


class DeadStoreTests(unittest.TestCase):
    def test_nothing_is_dropped_when_locations_are_unreadable(self):
        body = ["  v1 = a1;", "  v2 = 5;", "  g(a1);"]
        known = function(*body, decls=["  char *v1; // x8", "  __int64 v2; // x9"])
        self.assertNotIn("  v2 = 5;", clean(known))
        unknown = function(*body, decls=["  char *v1; // reg:x8", "  __int64 v2; // reg:x9"])
        self.assertEqual(clean(unknown), unknown)

    def test_every_pass_respects_unreadable_locations(self):
        for value in ('(a1, a2) == "admin"', "Foo.self", "&OBJC_IVAR____TtC3App3Foo_name", "5", "a1"):
            for comment in ("reg:x8", "x8"):
                lines = function("  v2 = %s;" % value, "  g(&v1);", decls=[
                    "  __int64 v1; // [xsp+0h] [xbp-20h] BYREF", "  __int64 v2; // " + comment])
                self.assertEqual("  v2 = %s;" % value in clean(lines), comment != "x8", (value, comment))

    def test_field_next_to_an_escaping_local_is_kept_whatever_its_value(self):
        for value in ('(a1, a2) == "admin"', "Foo.self", "&OBJC_IVAR____TtC3App3Foo_name", "5", "a1"):
            lines = function("  v1 = 1;", "  v2 = %s;" % value, "  g(&v1);", decls=[
                "  __int64 v1; // [xsp+0h] [xbp-20h] BYREF", "  __int64 v2; // [xsp+8h] [xbp-18h]"])
            self.assertEqual(clean(lines), lines)

    def test_local_overlapping_an_escaping_one_is_kept(self):
        lines = function("  v6 = v7;", "  g(&v5);", decls=[
            "  __int128 v6; // [xsp+10h] [xbp-20h] OVERLAPPED", "  __int64 v5; // [xsp+18h] [xbp-18h] BYREF",
            "  __int128 v7; // q0"])
        self.assertEqual(clean(lines), lines)

    def test_dispatch_block_is_not_folded_when_locations_are_unreadable(self):
        lines = function(
            "  v13 = `static OS_dispatch_queue.main.getter`(self: v12);",
            "  aBlock[0] = _NSConcreteStackBlock;", "  aBlock[1] = 1107296256;",
            "  aBlock[2] = sub_100010000;", "  aBlock[3] = &unk_100008080;", "  v28 = a1;",
            "  v15 = _Block_copy(aBlock);",
            "  `OS_dispatch_queue.async(group:qos:flags:execute:)`(self: v13, 0, v11, v9, v15);",
            decls=["  _QWORD aBlock[4]; // [xsp+18h] [xbp-98h] BYREF", "  void *v28; // {sp, 0x38}"])
        self.assertIn("  v28 = a1;", clean(lines))

    def test_neighbours_of_an_escaping_local_below_the_stack_pointer_are_kept(self):
        lines = function("  v1 = 1;", "  v2 = 2;", "  g(&v1);", decls=[
            "  __int64 v1; // [xsp-10h] [xbp-20h] BYREF", "  __int64 v2; // [xsp-8h] [xbp-18h]"])
        self.assertEqual(clean(lines), lines)

    def test_decompiler_facts_win_over_the_text(self):
        lines = function("  v1 = 1;", "  v2 = 2;", "  g(&v1);", decls=["  __int64 v1; // new", "  __int64 v2; // new"])
        near = {"v1": Local("stack", 0, 8, False), "v2": Local("stack", 8, 8, False)}
        far = {"v1": Local("stack", 0, 8, False), "v2": Local("stack", 64, 8, False)}
        self.assertIn("  v2 = 2;", clean(lines, FunctionFacts(frozenset(), near, True)))
        self.assertNotIn("  v2 = 2;", clean(lines, FunctionFacts(frozenset(), far, True)))

    def test_block_header_uses_decompiler_offsets(self):
        lines = function(
            "  v1 = _NSConcreteStackBlock;", "  v2 = 3254779904LL;", "  v3 = sub_100001000;", "  v4 = &unk_100008000;",
            "  g(&v1);",
            decls=["  void *v%d; // new" % i for i in (1, 2, 3, 4)],
        )
        items = [(t, i) for i, t in enumerate(lines)]
        where = {"v%d" % (i + 1): Local("stack", 8 * i, 8, False) for i in range(4)}
        self.assertIn("^sub_100001000", "\n".join(t for t, _ in fold_apple_idioms(items, None, FunctionFacts(frozenset(), where, True))))
        self.assertEqual(fold_apple_idioms(items), items)


class SendFactsTests(unittest.TestCase):
    def send(self, args, kinds):
        selector = args.split('"')[1]
        sends = {(selector, len(kinds) if kinds else 2): kinds}
        return simplify_pseudocode_line("  objc_msgSend(%s);" % args, (), (), sends)[0].strip()

    def test_argument_types_decide(self):
        self.assertEqual(
            self.send('v1, "seek:to:", v2, f(v3)', ("general", "float")), "[v1 seek:to:](v2, f(v3));"
        )
        self.assertEqual(
            self.send('v1, "animateWithDuration:animations:", v2, f(v3)', ("general", "float")),
            "v1.animateWithDuration(f(v3), animations: v2);",
        )
        self.assertEqual(self.send('v1, "seek:to:", v2, f(v3)', ("general", "general")), "v1.seek(v2, to: f(v3));")

    def test_prototype_means_selector_order(self):
        self.assertEqual(self.send('v1, "seek:to:", v2, 0.5', ("typed", "typed")), "v1.seek(v2, to: 0.5);")
        self.assertEqual(
            self.send('v1, "a:b:c:", v2, v3, 0.5', ("typed", "general", "float")), "[v1 a:b:c:](v2, v3, 0.5);"
        )

    def test_unknown_passing_keeps_the_argument_list(self):
        self.assertEqual(self.send('v1, "seek:to:", v2, v3', ("general", None)), "[v1 seek:to:](v2, v3);")

    def test_disagreeing_calls_fall_back_to_the_text(self):
        self.assertEqual(self.send('v1, "seek:to:", v2, 0.5', None), "[v1 seek:to:](v2, 0.5);")


if __name__ == "__main__":
    unittest.main()
