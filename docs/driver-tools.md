# Driver and printer-driver tools

Printer drivers, port monitors and print processors are request-driven: a handful of entry points dispatch to handlers. These tools
find that structure. All are read-only and are available from the **Analyze** menu, as MCP tools and to the in-app agent through
`tool_call`.

## I/O control codes: `decode_ioctl`, `find_ioctls`

A Windows IOCTL is `CTL_CODE(device type, function, method, access)` packed into 32 bits. `decode_ioctl 0x222004` splits one
(device type, function code, whether it is in the vendor range 0x800+, transfer method, access) and names the few documented codes
whose values follow from the macro. `find_ioctls` scans instruction operands for numbers shaped like IOCTLs, groups them by value
with where each is used, and ranks the functions that use the most distinct codes: those are the request dispatchers.

Ordinary constants such as sizes (`0x20000`) are not reported. By default only documented codes and vendor-range function codes are.
To also see smaller codes of one device type, pass `device_type` (`0x18` printer, `0x22` unknown) with `min_confidence=possible`.

## Function-pointer tables: `find_function_tables`

Scans the program's data for runs of pointers to function entry points: C++ vtables, COM interfaces, dispatch tables, callback arrays,
and `(index, function)` record tables such as a display or printer driver's `DRVFN` array. For each table it shows the entries by slot
(or index) and which functions reference it. A run needs at least three entries and two distinct targets, so padding and a table of
one repeated stub are ignored. Direct calls are all the call graph sees; this is how you see the indirect ones.

## Carrying names between builds: `python -m bridge.diffing`

Drivers ship in many versions; work on version 1 should not be lost on version 2.

```
python -m bridge.diffing export --attach 127.0.0.1:9876 -o v1.json        # with build 1 open
python -m bridge.diffing export --attach 127.0.0.1:9876 -o v2.json        # with build 2 open
python -m bridge.diffing match v1.json v2.json -o matches.json
python -m bridge.diffing apply matches.json --old v1.json --attach 127.0.0.1:9876 --dry-run    # with build 2 open
```

Functions are matched from position-independent fingerprints (instruction sequence, strings, imports, size, call graph), in this order,
most certain first: identical code; the same distinctive strings and imports; a fuzzy score that must clearly beat the runner-up;
then neighbours of matched functions. Matching is one-to-one and refuses ambiguous cases (identical twins are not guessed).
`apply` carries only real names onto functions that are still unnamed, at confidence 0.8 or more by default, with the old summary
as the note and a comment saying where it came from. Everything is journaled and undoable.

## Caveats

These Ghidra-facing adapters follow the documented API and are tested against a fake of Ghidra's object model and by live tests that
have not been run yet (see HANDOFF.md). The IOCTL name table is deliberately small.
