# -*- coding: utf-8 -*-
import unittest
from swiftlens_support.ios_helpers import (
    classify_security_symbol,
    generate_frida_hook_script,
    generate_swift_struct_decl,
    is_api_endpoint_string,
    is_coding_keys_type,
)


class TestIOSHelpers(unittest.TestCase):
    def test_generate_swift_struct_decl(self):
        item = {
            "kind": "class",
            "name": "UserProfile",
            "fields": ["id", "name", "isActive"],
            "field_records": [
                {"name": "id", "demangled_type": "Swift.Int"},
                {"name": "name", "demangled_type": "Swift.String"},
                {"name": "isActive", "demangled_type": "Swift.Bool"},
            ],
        }
        decl = generate_swift_struct_decl(item)
        self.assertIn("struct Swift_UserProfile {", decl)
        self.assertIn("void *isa_metadata;", decl)
        self.assertIn("int64_t id;", decl)
        self.assertIn("uint64_t name_w0;", decl)
        self.assertIn("bool isActive;", decl)

    def test_struct_decl_never_guesses_a_layout(self):
        def item(*types, **kw):
            names = ["f%d" % i for i in range(len(types))]
            return dict({"kind": "struct", "name": "S", "fields": names,
                         "field_records": [{"name": n, "mangled_type": t} for n, t in zip(names, types)]}, **kw)

        decl = generate_swift_struct_decl(item("SS", "Sb", "SaySSG", "SSSg", "SDySSSiG"))
        for text in ("uint64_t f0_w1;", "bool f1;", "void * f2;", "uint64_t f3_w1;", "void * f4;"):
            self.assertIn(text, decl)
        # The size of `SomeStruct` is not known from its name, so later offsets are not either.
        decl = generate_swift_struct_decl(item("Si", "10SomeStructV", "Si"))
        self.assertIn("int64_t f0;", decl)
        self.assertNotIn(" f2;", decl)
        self.assertIn("omitted: f1, f2", decl)
        self.assertIsNone(generate_swift_struct_decl(item("10SomeStructV", "Si")))
        self.assertIsNone(generate_swift_struct_decl(item("Si", kind="class", has_superclass=True)))

    def test_api_endpoints(self):
        self.assertTrue(is_api_endpoint_string("https://api.example.com/v1/users"))
        self.assertTrue(is_api_endpoint_string("/items/list"))
        self.assertTrue(is_api_endpoint_string("/items/archive"))
        self.assertFalse(is_api_endpoint_string("/System/Library/Frameworks/UIKit.framework/UIKit"))
        self.assertFalse(is_api_endpoint_string("hello world"))

    def test_coding_keys(self):
        self.assertTrue(is_coding_keys_type({"name": "CodingKeys"}))
        self.assertTrue(is_coding_keys_type({"name": "User.CodingKeys"}))
        self.assertFalse(is_coding_keys_type({"name": "User"}))

    def test_security_classifier(self):
        self.assertEqual(classify_security_symbol("_SecItemCopyMatching")[0], "Keychain")
        self.assertEqual(classify_security_symbol("_CCCrypt")[0], "Crypto")
        self.assertEqual(classify_security_symbol("_SecTrustEvaluateWithError")[0], "SSL/TLS")
        self.assertIsNone(classify_security_symbol("_objc_msgSend"))

    def test_frida_script_objc_and_swift(self):
        objc_script = generate_frida_hook_script("-[SampleViewController submitWithName:code:]", 0x1234)
        self.assertIn('ObjC.classes["SampleViewController"]', objc_script)
        self.assertIn('"- submitWithName:code:"', objc_script)
        self.assertIn("arg1:", objc_script)

        swift_script = generate_frida_hook_script("_$s3App9checkItemyyF", 0x4000, "MyApp", "App.checkItem()")
        self.assertIn('ptr("0x4000")', swift_script)
        self.assertIn('const moduleName = "MyApp";', swift_script)
        self.assertIn("App.checkItem()", swift_script)


if __name__ == "__main__":
    unittest.main()
