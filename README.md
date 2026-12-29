# SwiftLens

SwiftLens makes Hex-Rays output for Swift and Objective-C binaries readable.
It recovers Swift strings, folds compiler boilerplate such as block literals and
`os_log` buffers, and hides retain/release noise while you read the pseudocode.

It works automatically: open a binary, press F5, and read.

## Example

Objective-C, as printed by Hex-Rays (declarations omitted):

```c
v4 = objc_retain(a3);
v5 = os_log_create(subsystem: "com.example.demo", category: "counter");
if ( os_log_type_enabled(oslog: v5, type: OS_LOG_TYPE_DEFAULT) )
{
  total = self->_total;
  v7 = 138543618;
  v8 = v4;
  v9 = 2048;
  v10 = total;
  _os_log_impl(
    dso: (void *)&_mh_execute_header,
    log: v5,
    type: OS_LOG_TYPE_DEFAULT,
    format: "start %{public}@ total=%ld",
    buf: (uint8_t *)&v7,
    size: 0x16u);
}
```

The same code with SwiftLens:

```c
v4 = a3;
v5 = os_log_create(subsystem: "com.example.demo", category: "counter");
if ( os_log_type_enabled(oslog: v5, type: OS_LOG_TYPE_DEFAULT) )
{
  total = self->_total;
  os_log(v5, type: OS_LOG_TYPE_DEFAULT, "start %{public}@ total=%ld", v4, total);
}
```

A Swift `switch` over a `String` becomes a list of comparisons with the real text:

```c
if ( (a1, a2) == "settings" )
{
  return 1;
}
if ( (a1, a2) == "help" )
{
  return 2;
}
```

## What it rewrites

| Pattern | Shown as |
| --- | --- |
| Swift `String` words, small and large | `v8 = "text";`, `sub_100004000("welcome")` |
| `String` comparison with its slow path | `(v1, v2) == "text"` |
| `String` constants copied from data | `v4[2] = stru_100008000;  // "text"` |
| `objc_msgSend` and typed method calls | `v2.setObject(v3, forKey: v4)` |
| Sends that mix integer and floating-point arguments | arguments in selector order, or unlabelled if the order is unknown |
| Instance variable offsets | `self.count` |
| Type metadata accessors | `URL.self` |
| `_bridgeToObjectiveC` | `name as NSString`, `v2 as [String: Any] as NSDictionary` |
| Stack block header | `block = ^sub_100004100;  // block: flags 0xC2000000, descriptor ...` |
| `__block` variable header | `v14 = &v13;  // __block variable: size 0x20, ...` |
| `os_log` buffer and call | `os_log(log, type: ..., "format", args)` |
| `DispatchQueue.asyncAfter` and similar | `DispatchQueue.main.asyncAfter(deadline: .now() + 5.0, execute: sub_...)` |
| Retain, release and access checks | hidden |

### Design rule

A rewrite happens only when the whole pattern is understood. If a value is read
somewhere else, a branch enters the middle of a pattern, or a size does not add
up, the original lines stay as they are. Calls with side effects are not removed.

Rewrites change only the displayed text. Toggle **Clean Mode** at any time
to compare with the original output.

## Installation

Requires IDA Pro 9.5 or later with the Hex-Rays decompiler. There are no other
dependencies.

With [HCLI](https://hcli.docs.hex-rays.com/), from a checkout:

```sh
git clone https://github.com/sohsatoh/ida-swiftlens.git
hcli plugin install ./ida-swiftlens
```

Manually: copy `swiftlens.py` and the `swiftlens_support` directory into
`~/.idapro/plugins/` (Windows: `%APPDATA%\Hex-Rays\IDA Pro\plugins\`) and restart IDA.

## Usage

SwiftLens starts with IDA. When the initial analysis has finished, it scans the
Swift metadata; when a function is decompiled, it cleans the pseudocode.

The actions are in **Edit > Plugins > SwiftLens**:

| Action | Shortcut |
| --- | --- |
| Analyze and annotate the current function | Ctrl+Alt+S |
| Toggle Clean Mode | Ctrl+Alt+C |
| Toggle hiding of ARC and exclusivity lines | Ctrl+Alt+F |
| Toggle inline Swift strings | |
| Scan Swift metadata and reflection strings | Ctrl+Alt+M |
| Demangle Swift symbols and annotate | |
| Resolve `objc_msgSend` cross-references in the current function | Ctrl+Alt+X |
| Import Swift structs to Local Types | |
| iOS audit overview: endpoints, `CodingKeys`, security APIs | Ctrl+Alt+A |
| Generate a Frida hook for the current function | Ctrl+Alt+H |
| Export the analysis as JSON | |
| Toggle the goto-chain simplifier | |
| Toggle automatic analysis | |
| Show status | |

### What is written to the database

The cleaned pseudocode is never stored. Automatic analysis does add comments that
start with `[SwiftLens]`, and creates string items for recovered strings. Actions
that import types or add cross-references write them when you run them. Use
**Toggle automatic analysis** to stop the automatic part.

## Limitations

- Developed and tested on arm64 iOS binaries. Other targets are not verified.
- The rewrites work on Hex-Rays text. A wrong prototype in the database, for example
  one that drops arguments, hides information before SwiftLens can see it.
- iOSHelper applies its own Swift prototypes, which can replace the ones IDA 9.5
  provides. If arguments are missing, list these names in
  `~/.idapro/ioshelper_disabled_plugins.txt`, one per line, and re-create the
  database: `SwiftTypes`, `SwiftTypesClassCall`, `SwiftPrologRewrite`, `SwiftStrings`.
- Imported structs contain only the fields whose offsets are certain. Classes with
  a superclass are skipped.

## Development

`swiftlens.py` talks to IDA. `swiftlens_support` contains the text transformations
and does not import IDA, so the tests run anywhere:

```sh
python -m unittest
```

## Credits

Written by [Soh Satoh](https://github.com/sohsatoh).

## License

[MIT](LICENSE)
