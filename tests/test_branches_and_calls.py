# -*- coding: utf-8 -*-
"""Hidden statements, argument order and comparisons must never change what the code says."""
import unittest

from swiftlens_support.apple_idioms import fold_apple_idioms
from swiftlens_support.core import (
    apply_clean_structural_passes,
    facts_from_text,
    is_branch_body,
    rewrite_split_swift_string_lines,
    simplify_pseudocode_line,
)


def clean(lines):
    return [t for t, _ in apply_clean_structural_passes(lines)]


def fold(lines, read=None):
    return [t for t, _ in fold_apple_idioms([(t, i) for i, t in enumerate(lines)], read)]


class BranchBodyTests(unittest.TestCase):
    def test_finds_bodies_without_braces(self):
        lines = [
            "  if ( v1 != nil )",
            "    swift_release(v1);",
            "  else",
            "    swift_release(v2);",
            "  swift_release(v3);",
            "  if ( check(v4)",
            "    || v5 )",
            "LABEL_3:",
            "    swift_release(v5);",
            "  if ( v6 )",
            "  {",
            "    swift_release(v6);",
            "  }",
            "  while ( next(v7) );",
            "  swift_release(v7);",
        ]
        self.assertEqual([i for i in range(len(lines)) if is_branch_body(lines, i) and ";" in lines[i]], [1, 3, 8])

    def test_a_call_that_wraps_is_not_a_branch(self):
        self.assertFalse(is_branch_body(["  v1 = f(", "         v2)", "  g();"], 2))

    def test_dead_store_in_a_branch_keeps_the_next_statement_unconditional(self):
        out = clean([
            "void __cdecl f(char *a1)",
            "{",
            "  __int64 v2; // x8",
            "",
            "  if ( *a1 != 0 )",
            "    v2 = 1;",
            "  else",
            "    v2 = 2;",
            "  send(a1);",
            "}",
        ])
        self.assertEqual(out[-5:], ["    v2 = 1;", "  else", "    v2 = 2;", "  send(a1);", "}"])

    def test_second_word_of_a_string_argument_is_not_dead(self):
        lines = [
            "void __cdecl f(char *a1)",
            "{",
            "  __int64 v5; // x1",
            "  unsigned __int64 v6; // x8",
            "  unsigned __int64 v7; // x2",
            "",
            "  if ( *a1 != 0 )",
            "    v5 = 1702195828;",
            "  else",
            "    v5 = 0x65736C6166LL;",
            "  if ( *a1 != 0 )",
            "    v6 = isImmortal|isASCII|isSmall|smallCount4;",
            "  else",
            "    v6 = isImmortal|isASCII|isSmall|smallCount5;",
            "  v7 = v6;",
            "  `String.append(_:)`(self: a1, other: *(Swift::String *)&v5);",
            "}",
        ]
        self.assertEqual(clean(lines), lines)


    def body(self, *lines, decls=("  __int64 v2; // x8",)):
        return clean(["void __cdecl f(char *a1, __int64 a2)", "{", *decls, "", *lines, "}"])

    def test_commented_body_is_kept(self):
        lines = ["  if ( *a1 != 0 )", "    v2 = 1;  // note", "  send(a1);"]
        self.assertEqual(self.body(*lines)[-4:-1], lines)
        self.assertTrue(is_branch_body(["  if ( v1 )", "  // note", "    swift_release(v1);"], 2))

    def test_conditional_definitions_are_not_propagated(self):
        for lines in (
            ["  if ( a2 )", "    a1 = &self.x;", "  *a1 = 1;"],
            ["  if ( a2 )", '    v2 = (v1, v3) == "Help";', "  if ( v2 )", "    send(a1);"],
            ["  if ( a2 )", "    v2 = URL.self;", "  send(v2);"],
            ["  if ( a2 )", "    v2 = size;", "  send(v2);"],
        ):
            self.assertEqual(self.body(*lines)[-len(lines) - 1 : -1], lines)

    def test_conditional_destroy_is_kept(self):
        destroy = "((void (__fastcall *)(char *, const Swift::Metadata *))v4->destroy)(v5, v6);"
        for lines in (
            ["  if ( a2 )", "    v2 = " + destroy, "  `static DispatchTime.now()`(v2);"],
            ["  if ( a2 )", "    " + destroy, "  send(a1);"],
        ):
            out = "\n".join(self.body(*lines))
            self.assertIn("destroy", out)

    def test_kept_retain_is_still_a_call(self):
        for line in ("    swift_bridgeObjectRetain(v1);", "    objc_retain(v1);"):
            self.assertEqual(simplify_pseudocode_line(line)[0], line)

    def test_conditional_exit_before_a_jump_label_falls_through(self):
        for exit_line in (["  if ( a2 )", "    return;"], ["  if ( a2 == nil ) __break(1u);"]):
            out = self.body(*exit_line, "LABEL_3:", "  goto LABEL_5;", "LABEL_4:", "  foo();", "LABEL_5:", "  bar();",
                            "  goto LABEL_3;")
            self.assertLess(out.index("  goto LABEL_5;"), out.index("LABEL_4:"))

    def test_second_word_with_other_types_and_registers(self):
        for kind, comment in (("Swift::String_optional", "x2"), ("Swift::String", "x2 OVERLAPPED"), ("Pair", "x2  // mine")):
            out = self.body(
                "  v5 = g(a1);", "  v7 = 5;", "  send(*(%s *)&v5);" % kind,
                decls=("  __int64 v5; // x1", "  __int64 v7; // " + comment),
            )
            self.assertIn("  v7 = 5;", out)


class MergedConstantTests(unittest.TestCase):
    CONDITION = "  if ( v1 == v3 && v2 == v4 )"

    def test_values_that_depend_on_the_path_are_not_decoded(self):
        help_words = ["v3 = 1886152008;", "v4 = 0xE400000000000000LL;"]
        hello_words = ["v3 = 0x6F6C6C6548LL;", "v4 = 0xE500000000000000LL;"]
        braces = ["  if ( a1 )", "  {", *help_words, "  }", "  else", "  {", *hello_words, "  }"]
        single = ["  " + w for w in help_words] + ["  if ( a1 )", "    v3 = 0x6F6C6C6548LL;", "  if ( a1 )",
                                                   "    v4 = 0xE500000000000000LL;"]
        for lines in (braces, single):
            lines = lines + [self.CONDITION]
            self.assertNotIn(len(lines) - 1, rewrite_split_swift_string_lines(lines, ()))

    def test_value_survives_blocks_that_do_not_write_it(self):
        lines = ["  v3 = 7;", "  v3 = 1886152008;", "  if ( a1 )", "  {", "    v5 = 1;", "  }", "  else", "  {",
                 "  if ( v1 == v3 && v2 == 0xE400000000000000LL )"]
        self.assertIn(8, rewrite_split_swift_string_lines(lines, ()))
        for change in ("    v3 = 2;", "    g((v3 = 2));"):
            lines[4] = change
            self.assertNotIn(8, rewrite_split_swift_string_lines(lines, ()))
        loop = lines[:2] + ["  while ( 1 )", "  {", lines[8], "    v3 = 2;", "  }"]
        self.assertNotIn(4, rewrite_split_swift_string_lines(loop, ()))

    def test_value_reassigned_in_the_same_block_is_decoded(self):
        lines = ["  v3 = 7;", "  v4 = 8;", "  v3 = 1886152008;", "  v4 = 0xE400000000000000LL;", self.CONDITION]
        self.assertEqual(rewrite_split_swift_string_lines(lines, ())[4], '  if ( (v1, v2) == "Help" )')


class ArgumentOrderTests(unittest.TestCase):
    def send(self, args, floats=()):
        return simplify_pseudocode_line("  objc_msgSend(%s);" % args, (), floats)[0].strip()

    def test_known_selector_gets_its_floats_back(self):
        self.assertEqual(
            self.send('v1, "animateWithDuration:delay:options:animations:completion:", 0x20000, v2, v3, 0.3, 0.0'),
            "v1.animateWithDuration(0.3, delay: 0.0, options: 0x20000, animations: v2, completion: v3);",
        )
        self.assertEqual(
            self.send('v1, "transitionWithView:duration:options:animations:completion:", v2, 5242880, v3, 0, v4', {"v4"}),
            "v1.transitionWithView(v2, duration: v4, options: 5242880, animations: v3, completion: 0);",
        )

    def test_selector_order_is_left_alone(self):
        self.assertEqual(
            self.send('v1, "animateWithDuration:animations:", 0.3, v2'), "v1.animateWithDuration(0.3, animations: v2);"
        )
        self.assertEqual(self.send('v1, "moveToX:y:", 1.0, 2.0'), "v1.moveToX(1.0, y: 2.0);")

    def test_unknown_selector_is_not_labelled(self):
        for args, floats in (("v2, v3, 30.0", ()), ("v2, v3, v4", {"v4"})):
            self.assertEqual(
                self.send('v1, "show:title:after:", ' + args, floats), "[v1 show:title:after:](%s);" % args
            )

    def test_floating_point_expressions(self):
        for value in ("v5 * 0.5", "-v5", "dbl_100008000", "*(double *)&v6", "COERCE_DOUBLE(v6)", "v5"):
            self.assertEqual(
                self.send('v1, "animateWithDuration:animations:", v2, ' + value, {"v5"}),
                "v1.animateWithDuration(%s, animations: v2);" % value,
            )
            self.assertEqual(
                self.send('v1, "fadeTo:name:", v2, ' + value, {"v5"}), "[v1 fadeTo:name:](v2, %s);" % value
            )
        self.assertEqual(
            self.send('v1, "initWithDuration:dampingRatio:animations:", v5 * 2.0, 0.5, v3', {"v5"}),
            "v1.initWithDuration(v5 * 2.0, dampingRatio: 0.5, animations: v3);",
        )
        self.assertEqual(self.send('v1, "show:big:", v2, v5 > 0.5', {"v5"}), "v1.show(v2, big: v5 > 0.5);")

    def test_contradicting_prototype_is_not_labelled(self):
        self.assertEqual(
            self.send('v1, "configurationWithPointSize:weight:scale:", v3, 17.0, 0.23'),
            "[v1 configurationWithPointSize:weight:scale:](v3, 17.0, 0.23);",
        )

    def test_float_locals(self):
        self.assertEqual(
            facts_from_text([
                "void __cdecl -[Panel show:after:](Panel *self, SEL a2, id a3, double a4)",
                "{",
                "  double v5; // d8",
                "  __int64 v6; // x0",
                "  float v7; // s0",
                "",
                "  v6 = f(double v9);",
                "}",
            ]).floats,
            {"a4", "v5", "v7"},
        )


class LabelTests(unittest.TestCase):
    def test_unwrapped_retain_drops_its_label(self):
        self.assertEqual(simplify_pseudocode_line("  v2 = swift_bridgeObjectRetain(value: v1);")[0], "  v2 = v1;")


SLOW = "`_stringCompareWithSmolCheck(_:_:expecting:)`"


class ComparisonTests(unittest.TestCase):
    def compare(self, first, second, tail, head="  if ( "):
        return self.both([
            "void f()", "{", "",
            head + first,
            "    %s (%s(" % (second, SLOW),
            "          a1: 1886152008,",
            "          a2: isImmortal|isASCII|isSmall|smallCount4,",
            "          a3: v1,",
            "          a4: v2,",
            "          a5: 0)",
            "      & 1) %s )" % tail,
            "    g();",
            "}",
        ])

    @staticmethod
    def both(lines):
        lines = [simplify_pseudocode_line(t)[0] for t in lines]
        return [t for t, _ in fold_apple_idioms(apply_clean_structural_passes(lines), lambda a, n: None)]

    def test_already_decoded_fast_path(self):
        self.assertEqual(self.compare('(v1, v2) == "Help"', "||", "!= 0")[3], '  if ( (v1, v2) == "Help" )')

    def test_negated_comparison(self):
        for first in ('((v1, v2) != "Help")', "(v1 != 1886152008 || v2 != 0xE400000000000000LL)"):
            out = self.compare(first, "&&", "== 0", "  else if ( ")
            self.assertEqual(out[3:5], ['  else if ( (v1, v2) != "Help" )', "    g();"])

    def test_mixed_up_comparison_is_kept(self):
        for first, op, tail in (
            ('(v1, v2) == "Hello"', "||", "!= 0"),
            ('(v1, v3) == "Help"', "||", "!= 0"),
            ('(v1, v2) == "Help"', "||", "== 0"),
            ('((v1, v2) != "Help")', "&&", "!= 0"),
            ('((v1, v2) != "Help")', "||", "== 0"),
            ('((v1, v2) == "Help")', "&&", "== 0"),
            ("(v1 != 1886152008 && v2 != 0xE400000000000000LL)", "&&", "== 0"),
        ):
            out = "\n".join(self.compare(first, op, tail))
            self.assertIn("SmolCheck", out)
            self.assertIn(first, out)

    def test_slow_path_with_lost_or_grouped_arguments(self):
        def run(slow, setup=()):
            return self.both(["void f()", "{", "", *setup, '  if ( (v1, v2) == "Help"', "    || %s & 1) != 0 )" % slow,
                              "    g();", "}"])

        fields = ["  v7._countAndFlagsBits = %s;", "  v7._object = %s;"]
        grouped = "(v8._countAndFlagsBits = (__int64)v1, v8._object = %s, (" + SLOW + "(v7, v8, 0)"
        end = "isImmortal|isASCII|isSmall|smallCount4"
        good = [f % v for f, v in zip(fields, ("1886152008", end))]
        for slow, setup in (
            ("(%s(a1: 1886152008)" % SLOW, ()),
            ("(%s(a1: v9)" % SLOW, ["  v9 = 1886152008;"]),
            ("(%s(a1: v1, a2: v2, a3: 1886152008, a4: %s, a5: 0)" % (SLOW, end), ()),
            (grouped % "v2", good),
        ):
            if slow.startswith("(v8"):
                setup = [*setup]
                slow_lines = self.both(["void f()", "{", "", *setup, '  if ( (v1, v2) == "Help"',
                                        "    || %s & 1) != 0) )" % slow, "    g();", "}"])
                self.assertIn('  if ( (v1, v2) == "Help" )', slow_lines)
            else:
                self.assertIn('  if ( (v1, v2) == "Help" )', run(slow, setup))
        for slow, setup in (
            ("(%s(a1: 1886152009)" % SLOW, ()),
            ("(%s(a1: v9)" % SLOW, ()),
            ("(%s(a1: v9)" % SLOW, ["  v9 = 1886152008;", "  v9 = 5;"]),
        ):
            self.assertIn("SmolCheck", "\n".join(run(slow, setup)))
        for value, setup in (("v3", good), ("v2", [fields[0] % "7", good[1]])):
            out = self.both(["void f()", "{", "", *setup, '  if ( (v1, v2) == "Help"',
                             "    || %s & 1) != 0) )" % (grouped % value), "    g();", "}"])
            self.assertIn("SmolCheck", "\n".join(out))

    def test_constant_operands_of_a_kept_slow_path_are_decoded(self):
        out = fold([
            "void f()", "{", "",
            "  if ( (%s(" % SLOW,
            "          a1: v1,",
            "          a2: v2,",
            "          a3: 1886152008,",
            "          a4: isImmortal|isASCII|isSmall|smallCount4,",
            "          a5: 0)",
            "      & 1) != 0 )",
            "    g();",
            "}",
        ], lambda a, n: None)
        self.assertEqual(out[6], '          a3: 1886152008,  // "Help"')


class SelectedStringTests(unittest.TestCase):
    """`c ? "a" : "b"` is compiled to one select per word."""

    TEXT = b"See all of the details"

    def read(self, address, size):
        return (self.TEXT + bytes(64))[:size] if address == 0x100004020 else None

    def select(self, *values, second="a1 != nil"):
        a, b, c, d = values
        return fold([
            "void f()", "{", "",
            "  if ( a1 != nil )", "    v1 = %s;" % a, "  else", "    v1 = %s;" % b,
            "  if ( %s )" % second, "    v2 = %s;" % c, "  else", "    v2 = %s;" % d,
            "  g(v1, v2);", "}",
        ], self.read)

    def test_both_alternatives_are_named(self):
        out = self.select("1702195828", "0x65736C6166LL",
                          "isImmortal|isASCII|isSmall|smallCount4", "isImmortal|isASCII|isSmall|smallCount5")
        self.assertEqual((out[4], out[6]), ('    v1 = 1702195828;  // "true"', '    v1 = 0x65736C6166LL;  // "false"'))

    def test_large_string_or_empty(self):
        out = self.select("0x1000000000000016LL", "0", "0x8000000100004000LL", "isImmortal|isASCII|isSmall")
        self.assertEqual((out[4], out[6]), ('    v1 = 0x1000000000000016LL;  // "See all of the details"', '    v1 = 0;  // ""'))

    def test_unrelated_values_are_not_named(self):
        small = "isImmortal|isASCII|isSmall|smallCount4"
        for out in (
            self.select("1702195828", "0x65736C6166LL", small, small, second="a1 == nil"),
            self.select("1702195828", "1", "7", "8"),
            self.select("v3", "0", "a1", "isImmortal|isASCII|isSmall"),
        ):
            self.assertNotIn("//", "\n".join(out))


if __name__ == "__main__":
    unittest.main()
