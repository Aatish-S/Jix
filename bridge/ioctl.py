"""Windows I/O control codes: decoding, recognising them among constants, and ranking the functions that dispatch on them.

An IOCTL is a 32-bit number built by the CTL_CODE macro:

    bits 31-16  device type   (FILE_DEVICE_*; vendors use 0x8000 and up)
    bits 15-14  required access (any / read / write / read+write)
    bits 13-2   function code (0-0x7FF reserved for Microsoft, 0x800+ for vendors)
    bits 1-0    transfer method (buffered / in-direct / out-direct / neither)

Driver code compares the request's control code against many such constants; finding them tells you what requests a driver
or printer port monitor handles, and the function with the most of them is its dispatcher.

Pure Python. The tables are deliberately small and only hold values that follow from the macro (device types from winioctl.h;
a few codes computed from their CTL_CODE definitions).
"""

from __future__ import annotations

from collections import defaultdict

DEVICE_TYPES = {
    0x01: "BEEP", 0x02: "CD_ROM", 0x03: "CD_ROM_FILE_SYSTEM", 0x04: "CONTROLLER", 0x05: "DATALINK", 0x06: "DFS", 0x07: "DISK",
    0x08: "DISK_FILE_SYSTEM", 0x09: "FILE_SYSTEM", 0x0A: "INPORT_PORT", 0x0B: "KEYBOARD", 0x0C: "MAILSLOT", 0x0D: "MIDI_IN",
    0x0E: "MIDI_OUT", 0x0F: "MOUSE", 0x10: "MULTI_UNC_PROVIDER", 0x11: "NAMED_PIPE", 0x12: "NETWORK", 0x13: "NETWORK_BROWSER",
    0x14: "NETWORK_FILE_SYSTEM", 0x15: "NULL", 0x16: "PARALLEL_PORT", 0x17: "PHYSICAL_NETCARD", 0x18: "PRINTER", 0x19: "SCANNER",
    0x1A: "SERIAL_MOUSE_PORT", 0x1B: "SERIAL_PORT", 0x1C: "SCREEN", 0x1D: "SOUND", 0x1E: "STREAMS", 0x1F: "TAPE",
    0x20: "TAPE_FILE_SYSTEM", 0x21: "TRANSPORT", 0x22: "UNKNOWN", 0x23: "VIDEO", 0x24: "VIRTUAL_DISK", 0x25: "WAVE_IN",
    0x26: "WAVE_OUT", 0x27: "8042_PORT", 0x28: "NETWORK_REDIRECTOR", 0x29: "BATTERY", 0x2A: "BUS_EXTENDER", 0x2B: "MODEM",
    0x2C: "VDM", 0x2D: "MASS_STORAGE", 0x2E: "SMB", 0x2F: "KS", 0x30: "CHANGER", 0x31: "SMARTCARD", 0x32: "ACPI", 0x33: "DVD",
    0x34: "FULLSCREEN_VIDEO", 0x35: "DFS_FILE_SYSTEM", 0x36: "DFS_VOLUME", 0x37: "SERENUM", 0x38: "TERMSRV", 0x39: "KSEC",
}
METHODS = ("BUFFERED", "IN_DIRECT", "OUT_DIRECT", "NEITHER")
ACCESS = ("ANY", "READ", "WRITE", "READ|WRITE")

# codes whose names follow directly from CTL_CODE(base, function, method, access) in the Windows headers
KNOWN = {
    0x00070000: "IOCTL_DISK_GET_DRIVE_GEOMETRY",
    0x002D1400: "IOCTL_STORAGE_QUERY_PROPERTY",
    0x0004D004: "IOCTL_SCSI_PASS_THROUGH",
    0x0004D014: "IOCTL_SCSI_PASS_THROUGH_DIRECT",
}


def ctl_code(device_type: int, function: int, method: int = 0, access: int = 0) -> int:
    return ((device_type & 0xFFFF) << 16) | ((access & 3) << 14) | ((function & 0xFFF) << 2) | (method & 3)


def decode(value: int) -> dict:
    """Split a control code into its fields."""
    v = value & 0xFFFFFFFF
    dt, access, func, method = v >> 16, (v >> 14) & 3, (v >> 2) & 0xFFF, v & 3
    return {
        "value": v,
        "hex": f"0x{v:08X}",
        "device_type": dt,
        "device_name": DEVICE_TYPES.get(dt, "custom (vendor)" if dt >= 0x8000 else "unknown"),
        "function": func,
        "vendor_function": func >= 0x800,
        "method": METHODS[method],
        "access": ACCESS[access],
        "name": KNOWN.get(v),
    }


def classify(value: int, device_type: int | None = None) -> str | None:
    """How likely is this number to be an IOCTL rather than an ordinary constant?

    "known"    a documented code from the table
    "likely"   function code 0x800 or more with a vendor or standard device type (what a vendor driver defines)
    "possible" only with ``device_type`` given: that device type and a non-zero function code (could be a plain number)
    None       not worth reporting
    """
    v = value & 0xFFFFFFFF
    if v in KNOWN:
        return "known"
    if v < 0x10000:
        return None
    dt, func = v >> 16, (v >> 2) & 0xFFF
    if func >= 0x800 and (dt in DEVICE_TYPES or dt >= 0x8000):
        return "likely"
    if device_type is not None and dt == device_type and func != 0:
        return "possible"
    return None


def summarize(hits: list[tuple[int, str, str | None]], min_confidence: str = "likely", device_type: int | None = None,
              max_uses: int = 6) -> dict:
    """Group (value, address, function name) hits by IOCTL value and rank the functions that handle the most distinct codes."""
    order = {"known": 3, "likely": 2, "possible": 1}
    by_value: dict[int, dict] = {}
    per_function: dict[str, set] = defaultdict(set)
    for value, address, fn in hits:
        cls = classify(value, device_type)
        if cls is None or order[cls] < order[min_confidence]:
            continue
        e = by_value.setdefault(value & 0xFFFFFFFF, {**decode(value), "confidence": cls, "uses": []})
        if len(e["uses"]) < max_uses:
            e["uses"].append({"address": address, "function": fn})
        if fn:
            per_function[fn].add(value & 0xFFFFFFFF)
    ioctls = sorted(by_value.values(), key=lambda e: (e["device_type"], e["function"], e["value"]))
    dispatchers = sorted(({"function": f, "distinct_codes": len(vs)} for f, vs in per_function.items()),
                         key=lambda d: (-d["distinct_codes"], d["function"]))
    return {"ioctls": ioctls, "dispatchers": dispatchers[:10]}
