# -*- coding: utf-8 -*-
"""Pure-Python iOS (ObjC/Swift) reversing helpers."""
from __future__ import annotations

import re
from typing import Dict, Optional, Tuple

from swiftlens_support.core import sanitize_identifier

# ---------------------------------------------------------------------------
# Swift struct/class -> IDA C struct declaration generator
# ---------------------------------------------------------------------------
_SWIFT_TYPE_TO_C = {
    "Bool": "bool",
    "Swift.Bool": "bool",
    "Int": "int64_t",
    "Swift.Int": "int64_t",
    "UInt": "uint64_t",
    "Swift.UInt": "uint64_t",
    "Int8": "int8_t",
    "UInt8": "uint8_t",
    "Int16": "int16_t",
    "UInt16": "uint16_t",
    "Int32": "int32_t",
    "UInt32": "uint32_t",
    "Int64": "int64_t",
    "UInt64": "uint64_t",
    "Float": "float",
    "Double": "double",
    "CGFloat": "double",
}


_MANGLED_TO_C = {
    "Sb": "bool", "Si": "int64_t", "Su": "uint64_t", "Sf": "float", "Sd": "double",
    "s4Int8V": "int8_t", "s5UInt8V": "uint8_t", "s5Int16V": "int16_t", "s6UInt16V": "uint16_t",
    "s5Int32V": "int32_t", "s6UInt32V": "uint32_t", "s5Int64V": "int64_t", "s6UInt64V": "uint64_t",
}
_ONE_POINTER_MANGLED_RE = re.compile(r"^(?:Sa|SD|Sh)y.*G(?:Sg)?$", re.DOTALL)  # Array, Dictionary, Set


def _map_swift_field_type(record: Dict) -> Optional[Tuple[str, int]]:
    """Return `(C type, number of words)`, or None if the size of the type is not known."""
    demangled = (record.get("demangled_type") or "").strip()
    mangled = (record.get("mangled_type") or "").strip()
    if demangled in ("String", "Swift.String") or mangled in ("SS", "SSSg"):
        return "uint64_t", 2
    ctype = _SWIFT_TYPE_TO_C.get(demangled) or _MANGLED_TO_C.get(mangled)
    if ctype:
        return ctype, 1
    if _ONE_POINTER_MANGLED_RE.match(mangled):
        return "void *", 1
    return None


def generate_swift_struct_decl(type_item: Dict) -> Optional[str]:
    """Generate an IDA-compatible C struct declaration from a parsed __swift5_types item."""
    kind = type_item.get("kind")
    if kind not in ("class", "struct"):
        return None
    if type_item.get("has_superclass"):
        return None  # The fields start after an inherited part of unknown size.
    fields = type_item.get("fields") or []
    if not fields:
        return None
    raw_name = type_item.get("name") or "SwiftType"
    struct_name = "Swift_" + sanitize_identifier(raw_name, max_len=60)
    records = {r.get("name"): r for r in (type_item.get("field_records") or []) if r.get("name")}

    lines = ["struct %s {" % struct_name]
    if kind == "class":
        lines.append("  void *isa_metadata;")
        lines.append("  uint64_t refcounts;")

    used_names = {"isa_metadata", "refcounts"}
    for idx, fname in enumerate(fields):
        mapped = _map_swift_field_type(records.get(fname, {}))
        if mapped is None:
            if idx == 0:
                return None
            lines.append("  // size of the next type is unknown; omitted: %s" % ", ".join(
                sanitize_identifier(f, max_len=48) for f in fields[idx:]))
            break
        ctype, words = mapped
        cname = sanitize_identifier(fname, max_len=48)
        if cname in used_names:
            cname = "%s_%d" % (cname, idx)
        used_names.add(cname)
        if words == 2:
            lines.append("  uint64_t %s_w0; // Swift.String" % cname)
            lines.append("  uint64_t %s_w1;" % cname)
        else:
            lines.append("  %s %s;" % (ctype, cname))
    lines.append("};")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# API endpoints, CodingKeys, and Security-sensitive APIs
# ---------------------------------------------------------------------------
_API_URL_RE = re.compile(r"^https?://[^\s\"']{4,}$", re.IGNORECASE)
_API_PATH_RE = re.compile(r"^/[A-Za-z0-9_.\-]+(?:/[A-Za-z0-9_.\-:{}$]+)+$")


def is_api_endpoint_string(text: str) -> bool:
    """Return True if a string looks like an HTTP(S) URL or REST API path."""
    if not text or len(text) > 256 or " " in text:
        return False
    if _API_URL_RE.match(text):
        return True
    if _API_PATH_RE.match(text):
        lower = text.lower()
        if lower.startswith(("/system/", "/usr/", "/library/", "/var/", "/private/", "/dev/", "/applications/")):
            return False
        return True
    return False


def is_coding_keys_type(type_item: Dict) -> bool:
    """Return True if a parsed Swift context descriptor is a Codable CodingKeys enum."""
    name = (type_item.get("name") or "").strip()
    return name == "CodingKeys" or name.endswith(".CodingKeys")


_SECURITY_PATTERNS: Tuple[Tuple[str, str, str], ...] = (
    ("secitemadd", "Keychain", "Keychain item creation (SecItemAdd)"),
    ("secitemcopymatching", "Keychain", "Keychain item query (SecItemCopyMatching)"),
    ("secitemupdate", "Keychain", "Keychain item update (SecItemUpdate)"),
    ("secitemdelete", "Keychain", "Keychain item deletion (SecItemDelete)"),
    ("cccryptorcreate", "Crypto", "CommonCrypto cipher init (CCCryptorCreate)"),
    ("cccrypt", "Crypto", "CommonCrypto symmetric encryption/decryption (CCCrypt)"),
    ("cckeyderivationpbkdf", "Crypto", "PBKDF2 key derivation (CCKeyDerivationPBKDF)"),
    ("cchmac", "Crypto", "HMAC computation (CCHmac)"),
    ("cc_sha256", "Crypto", "SHA-256 hashing (CC_SHA256)"),
    ("cryptokit", "Crypto", "Swift CryptoKit usage"),
    ("sectrustevaluate", "SSL/TLS", "Certificate trust evaluation (SecTrustEvaluate*)"),
    ("sectrustcopycertificatechain", "SSL/TLS", "TLS certificate chain inspection"),
    ("urlauthenticationchallenge", "SSL/TLS", "URLSession authentication challenge (possible SSL pinning)"),
    ("nsuserdefaults", "Storage", "UserDefaults access"),
    ("lacontext", "Biometrics", "LocalAuthentication (FaceID/TouchID)"),
    ("evaluatepolicy", "Biometrics", "Biometric policy evaluation"),
    ("ptrace", "Anti-Debug", "ptrace call (possible PT_DENY_ATTACH)"),
    ("sysctl", "Anti-Debug", "sysctl call (possible debugger check)"),
)


def classify_security_symbol(name: str) -> Optional[Tuple[str, str]]:
    """Return (category, description) if symbol is security-relevant on iOS."""
    if not name:
        return None
    folded = re.sub(r"[^a-z0-9_]", "", name.lower())
    for needle, category, desc in _SECURITY_PATTERNS:
        if needle in folded:
            return category, desc
    return None


# ---------------------------------------------------------------------------
# Frida hook script generator
# ---------------------------------------------------------------------------
_OBJC_METHOD_RE = re.compile(r"^([+\-])\[([^\s\]]+)\s+([^\]]+)\]$")


def parse_objc_method_name(name: str) -> Optional[Tuple[str, str, str]]:
    """Parse '-[ClassName sel:arg:]' -> ('-', 'ClassName', 'sel:arg:')."""
    if not name:
        return None
    m = _OBJC_METHOD_RE.match(name.strip())
    if not m:
        return None
    return m.group(1), m.group(2), m.group(3)


def generate_frida_hook_script(
    func_name: str,
    rva: int,
    module_name: str = "TARGET_BINARY",
    demangled_name: Optional[str] = None,
) -> str:
    """Generate a ready-to-run Frida hook script for an ObjC method or native/Swift RVA."""
    objc = parse_objc_method_name(func_name)
    if objc:
        sign, cls_name, selector = objc
        arg_count = selector.count(":")
        arg_logs = "\n".join(
            f'      console.log("  arg{i}:", new ObjC.Object(args[{i + 2}]).toString());'
            for i in range(min(arg_count, 6))
        )
        return (
            f"// SwiftLens - Frida ObjC Hook for {sign}[{cls_name} {selector}]\n"
            "if (ObjC.available) {\n"
            f'  const cls = ObjC.classes["{cls_name}"];\n'
            f'  if (cls && cls["{sign} {selector}"]) {{\n'
            f'    Interceptor.attach(cls["{sign} {selector}"].implementation, {{\n'
            "      onEnter(args) {\n"
            f'        console.log("[+] {sign}[{cls_name} {selector}]");\n'
            '        console.log("  self:", new ObjC.Object(args[0]).toString());\n'
            f"{arg_logs}\n"
            "      },\n"
            "      onLeave(retval) {\n"
            '        console.log("  retval:", retval);\n'
            "      }\n"
            "    });\n"
            "  } else {\n"
            f'    console.log("[-] Method not found: {sign}[{cls_name} {selector}]");\n'
            "  }\n"
            "}\n"
        )

    label = demangled_name or func_name or ("sub_%X" % rva)
    return (
        "// SwiftLens - Frida Native/Swift Hook\n"
        f"// Target: {label} (RVA: 0x{rva:X})\n"
        f'const moduleName = "{module_name}";\n'
        f'const targetRva = ptr("0x{rva:X}");\n\n'
        "const mod = Process.findModuleByName(moduleName) || Process.enumerateModules()[0];\n"
        "const targetAddr = mod.base.add(targetRva);\n"
        f'console.log("[*] Hooking {label} at " + targetAddr + " (base=" + mod.base + ")");\n\n'
        "Interceptor.attach(targetAddr, {\n"
        "  onEnter(args) {\n"
        f'    console.log("[+] Enter {label}");\n'
        '    console.log("  x0=" + args[0] + " x1=" + args[1] + " x2=" + args[2] + " x3=" + args[3]);\n'
        "    // Uncomment for backtrace:\n"
        '    // console.log(Thread.backtrace(this.context, Backtracer.ACCURATE).map(DebugSymbol.fromAddress).join("\\n"));\n'
        "  },\n"
        "  onLeave(retval) {\n"
        f'    console.log("[-] Leave {label} => retval=" + retval);\n'
        "  }\n"
        "});\n"
    )
