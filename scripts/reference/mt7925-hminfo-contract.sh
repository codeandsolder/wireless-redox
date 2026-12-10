#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Reproduce the offline diagnostic dispatch observations, not live query ABI.
set -eu
exec uv run --no-project python - "$@" <<'PY'
import hashlib
import pathlib
import struct
import sys

def require(condition, message):
    if not condition:
        raise SystemExit(message)

def read_exact(path, digest, length):
    data = path.read_bytes()
    require(len(data) == length and hashlib.sha256(data).hexdigest() == digest,
            f"{path}: wrong captured region")
    print(f"{path.name}: sha256={digest}")
    return data

def region_read(data, base, address, length):
    offset = address - base
    require(0 <= offset <= len(data) and 0 <= length <= len(data)-offset,
            f"unmapped extent {address:#x}+{length:#x}")
    return data[offset:offset+length]

def name32(raw):
    name, separator, padding = raw.partition(b"\0")
    require(separator and name and not any(padding), "invalid diagnostic name")
    return name.decode("ascii")

require(len(sys.argv) == 2, "usage: mt7925-hminfo-contract.sh CAPTURE_DIRECTORY")
root = pathlib.Path(sys.argv[1])
data = read_exact(root / "02200000.bin",
                  "83879f4f7ecc02ba1ffe3747f64126a56b51acfa9c3af25d966208db485d85b5",
                  0x70000)
patch = read_exact(root / "e0000000.bin",
                   "57ededf01a7695f8dd43184387b46e63b98b8026760c65ded267a51769543c03",
                   0xb8000)

def ram(address, length):
    return region_read(data, 0x02200000, address, length)

def code(address, length):
    return region_read(patch, 0xe0000000, address, length)

# Recover the entire contiguous function table rather than searching for a
# text occurrence that could instead be a format string.
entries = []
for address in range(0x02228600, 0x02229280, 40):
    name, target, metadata = struct.unpack("<32sII", ram(address, 40))
    entries.append((name32(name), address, target, metadata))
require(len(entries) == 80, "incorrect diagnostic table extent")
print(f"diagnostic table: {len(entries)} entries, {len({entry[0] for entry in entries})} distinct names")
for name, expected in {
    "hminfo": (0x02228ec0, 0xe0040e02, 1),
    "ThermalProtAband": (0x022290a0, 0xe002d1ac, 1),
    "ThermalProtGband": (0x022290c8, 0xe002d1ac, 1),
}.items():
    matches = [entry[1:] for entry in entries if entry[0] == name]
    require(matches == [expected], f"{name}: entry differs or ambiguous")
    address, target, metadata = matches[0]
    print(f"{name}: entry={address:#010x} target={target:#010x} meta={metadata} entry_bytes={code(target, 8).hex()}")

raw = ram(0x02229384, 52)
name, *fields = struct.unpack("<32s5I", raw)
require(name32(name) == "KeepFullPwr" and fields == [2, 0x0222de00, 1, 0, 1],
        "KeepFullPwr configuration record differs")
print(f"KeepFullPwr: entry=0x02229384 fields={','.join(hex(x) for x in fields)}")
targets = struct.unpack("<5I", ram(0x02215c74, 20))
require(targets == (0xe0040e62, 0xe0040f3c, 0xe0041036, 0xe0041096, 0xe0041146),
        "hminfo selector table differs")
for selector, address in enumerate(targets):
    print(f"hminfo[{selector}]: {address:#010x} entry_bytes={code(address, 8).hex()}")
print("hminfo response tail: " + code(0xe004102c, 10).hex())
print("offline dispatch evidence only; no live query or response event qualified")
PY
