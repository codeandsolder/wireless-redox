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
rom = read_exact(root / "00800000-rom.bin",
                 "a2a89e1c125a253ff380f067b055c238e3c67eff6b59ceb6c10b487faa4abac3",
                 0x120000)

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
# These named one-byte configuration records point at the exact fields
# read by the throughput formatter and the band-preference comparator.
# The archive has value 100 for all three; 0..255 is the stored range,
# not a measured percentage or proof of a runtime writer invocation.
for index, band in enumerate((2, 5, 6)):
    address = 0x0222b264 + 52 * index
    name, *fields = struct.unpack("<32s5I", ram(address, 52))
    key = f"HmAlg{band}gAirTimeRatio"
    require(name32(name) == key and fields == [2, 0x02221c57 + index, 1, 0, 255],
            f"{key}: configuration record differs")
    print(f"{key}: entry={address:#010x} byte={fields[1]:#010x} "
          f"bounds={fields[3]}..{fields[4]} archived={ram(fields[1], 1)[0]}")

targets = struct.unpack("<5I", ram(0x02215c74, 20))
require(targets == (0xe0040e62, 0xe0040f3c, 0xe0041036, 0xe0041096, 0xe0041146),
        "hminfo selector table differs")
for selector, address in enumerate(targets):
    print(f"hminfo[{selector}]: {address:#010x} entry_bytes={code(address, 8).hex()}")
print("hminfo response tail: " + code(0xe004102c, 10).hex())

# Resolve original compressed EXEC.IT words through the captured dictionary,
# rather than interpreting the raw RF values as ordinary frequencies.
def pp16(address):
    half, = struct.unpack("<H", code(address, 2))
    require(half & 0xf003 == 0xa002, f"{address:#x}: not captured PP16")
    offset = ((half >> 8 & 1) << 11) | ((half >> 7 & 1) << 10) | (
        (half >> 3 & 1) << 9) | ((half >> 9 & 1) << 8) | (
        (half >> 5 & 3) << 6) | ((half >> 2 & 1) << 5) | (
        (half >> 10 & 3) << 3) | ((half >> 4 & 1) << 2)
    require(offset // 4 < 1005, "PP16 index outside captured dictionary")
    return struct.unpack_from("<I", rom, 0x1171e8 + offset)[0]

def upper(word):
    require(word & 0x7f == 0x37, "expected LUI")
    return word & 0xfffff000

def signed_imm(word):
    require(word & 0x707f == 0x13, "expected ADDI")
    value = word >> 20
    return (value ^ 0x800) - 0x800

# e0040dcc..e0040e00 uses four equality comparisons. The two middle
# values converge on the same return branch, and all others map to 3.
rf_mapping = (
    (upper(pp16(0xe0040dda)) + signed_imm(pp16(0xe0040ddc)), 0),
    (upper(pp16(0xe0040dcc)) + signed_imm(pp16(0xe0040de2)), 1),
    (upper(pp16(0xe0040dcc)) + signed_imm(struct.unpack("<I", code(0xe0040dce, 4))[0]), 1),
    (upper(pp16(0xe0040dec)) + signed_imm(pp16(0xe0040dee)), 2),
)
require(rf_mapping == ((2407000, 0), (5000000, 1), (5002500, 1), (5950000, 2)),
        "original RF selector mapping changed")
print("RF discriminator instructions e0040dcc..e0040e02: " + code(0xe0040dcc, 0x36).hex())
print("RF selector mapping: " + ", ".join(f"{raw}->{band}" for raw, band in rf_mapping))
station_format = b"WlanIdx = %d, RfBand = %d, IsLongRange = %d \n\0"
require(ram(0x022159cc, len(station_format)) == station_format,
        "station diagnostic format differs")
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
# e0029af4 returns the original twenty fixed-stride station records;
# e0041fe6 and selector 1 independently traverse those same slots.
# The producer writes candidate/WLAN/raw RF before testing its policy
# mode and BSS+0x106, then stamps the generation before metric helpers.
# Therefore a matching stamp is not an ownership or measurement receipt.
station_base = 0x02233e98
policy = ram(0x02249ccd, 1)[0]
candidates = []
for slot in range(20):
    address = station_base + 0x100 * slot
    active = ram(address + 0x18, 1)[0]
    bss = u32(address + 0xc)
    wlan = u16(address + 0x1a)
    if active and bss:
        require(bss % 4 == 0, "unaligned archived station BSS pointer")
        own_index = u16(bss + 0x22)
        rf = u32(bss + 0xc4)
        gate = ram(bss + 0x106, 1)[0]
        if own_index != slot:
            band = dict(rf_mapping).get(rf)
            if band is not None:
                candidates.append((slot, wlan, bss, rf, band, gate))
print(f"archived collection mode={policy} eligible station candidates={len(candidates)}")
for slot, wlan, bss, rf, band, gate in candidates:
    print(f"archived candidate: slot={slot} wlan={wlan} bss={bss:#010x} raw_rf={rf} "
          f"band={band} gate={gate}")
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
# Selector 2 reads raw airtime words and shifts both right by ten.
# Selector 4 reads the ratio byte and RX-rate word, multiplies in RV32,
# and performs unsigned division by 100. Neither is delivered goodput.
for band in range(3):
    tx = u32(store + 0xc8 + 0x30 * band)
    rx = u32(store + 0xd0 + 0x30 * band)
    ratio = ram(gp + 0xf278 + 0x1df + band, 1)[0]
    rate = u32(store + 0x54 + 4 * band)
    estimate = ((ratio * rate) & 0xffffffff) // 100
    print(f"archived formatter band[{band}]: tx_raw={tx} rx_raw={rx} "
          f"tx_label={tx >> 10} rx_label={rx >> 10} "
          f"ratio={ratio} rx_rate={rate} tput={estimate}")
print("offline dispatch and archived state evidence only; no current device state qualified")
PY
