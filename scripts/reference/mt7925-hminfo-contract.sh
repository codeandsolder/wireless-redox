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
# Recover the original three-word (entry, dispatch, exit) descriptors and
# the state-specific event tables; the event index is not a host link ID.
states = tuple(struct.iter_unpack("<III", ram(0x02215e88, 7 * 12)))
require(states[2] == (0xe0045042, 0xe0044f84, 0)
        and states[4] == (0xe00442b8, 0xe0044d94, 0xe0044230),
        "hybrid-MLO state descriptors differ")
for index, (entry, dispatch, exit_) in enumerate(states):
    print(f"state[{index}]: entry={entry:#010x} dispatch={dispatch:#010x} exit={exit_:#010x}")
for table, index, state, expected in (
    (0x02215de0, 2, 2, 0xe0044fa6),
    (0x02215d90, 6, 4, 0xe0044e32),
):
    target, = struct.unpack("<I", ram(table + index * 4, 4))
    require(target == expected, f"state {state} event {index}: dispatch differs")
    print(f"state[{state}] event[{index}]: {target:#010x} entry_bytes={code(target, 8).hex()}")

# e00698cc returns the radio object itself. e00442dc compares the first
# pointer at offset zero with that object, NOT the distinct +0x2ac list.
# Report the archived sample, not a purported runtime invariant.
for index, (root,) in enumerate(struct.iter_unpack("<I", ram(0x02230104, 8))):
    if root == 0:
        print(f"radio[{index}]: absent in archive")
        continue
    head, tail = struct.unpack("<II", ram(root, 8))
    other_head, other_tail = struct.unpack("<II", ram(root + 0x2ac, 8))
    print(f"radio[{index}]: root={root:#010x} list+0={head:#010x}/{tail:#010x} "
          f"list+0x2ac={other_head:#010x}/{other_tail:#010x}")
# The timer predicate walks the original intrusive timer list (e0028d26).
# This archive is a single sample, not the live stock diagnostic captures.
# Bound the traversal by the captured RAM extent and reject malformed links
# instead of interpreting them as absence.
def u32(address):
    return struct.unpack("<I", ram(address, 4))[0]

def u16(address):
    return struct.unpack("<H", ram(address, 2))[0]

timer_head = 0x02230e8c
metric_timer = 0x02249cf8
delay_timer = 0x02249d14
current = u32(timer_head)
previous = timer_head
linked = set()
while current != timer_head:
    require(current % 4 == 0 and current not in linked,
            f"invalid timer list node {current:#010x}")
    following, preceding = struct.unpack("<II", ram(current, 8))
    require(preceding == previous, f"invalid timer backlink at {current:#010x}")
    linked.add(current)
    previous, current = current, following
require(previous == u32(timer_head + 4), "invalid timer tail")
print(f"archived timer list: head={timer_head:#010x} members={len(linked)} "
      f"metric_linked={metric_timer in linked} delay_linked={delay_timer in linked}")
gp = 0x02212800
print(f"archived HMLO gates: enabled={ram(gp + 0x1d705, 1)[0]} "
      f"schedule={ram(gp + 0x1b673, 1)[0]} precondition={ram(gp + 0x1b674, 1)[0]} "
      f"mode={ram(gp + 0x1d706, 1)[0]}")
# e0041fe6 increments the collection generation and stamps only the
# selected, group-qualified band records; the source fields may be
# overwritten by a later eligible station during the same scan.
generation = u32(0x02249cdc)
store = 0x02249af8
print(f"archived collection generation={generation}")
for band in range(3):
    index = u16(store + 0x22 + 2 * band)
    wlan = u16(store + 0x28 + 2 * band)
    stamp = u32(store + 0x30 + 4 * band)
    rf = u32(store + 0x9c + 4 * band)
    print(f"archived metric band[{band}]: generation={stamp} candidate={index} "
          f"wlan={wlan} raw_rf={rf}")
print("offline dispatch and archived state evidence only; no current device state qualified")
PY
