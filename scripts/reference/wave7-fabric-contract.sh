#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Offline evidence decoder, not a physical DMA-fence witness.
set -eu
exec uv run --no-project python - "$@" <<'PY'
import hashlib
import pathlib
import struct
import sys


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def exact(data, expected, description):
    require(digest(data) == expected, f"{description}: unexpected SHA256")
    print(f"{description}: sha256={expected}")


def elf(data, bits, machine):
    require(data[:6] == b"\x7fELF" + bytes((bits // 32, 1)), "unexpected ELF class/encoding")
    require(struct.unpack_from("<H", data, 18)[0] == machine, "unexpected ELF machine")
    if bits == 32:
        entry, offset = struct.unpack_from("<II", data, 24)
        size, count = struct.unpack_from("<HH", data, 42)
        fmt = "<8I"
    else:
        entry, offset = struct.unpack_from("<QQ", data, 24)
        size, count = struct.unpack_from("<HH", data, 54)
        fmt = "<II6Q"
    require(size == struct.calcsize(fmt) and offset + count * size <= len(data),
            "invalid program header extent")
    segments = []
    for i in range(count):
        fields = struct.unpack_from(fmt, data, offset + i * size)
        if bits == 32:
            kind, pos, va, pa, fs, ms, flags, align = fields
        else:
            kind, flags, pos, va, pa, fs, ms, align = fields
        segments.append((kind, pos, va, pa, fs, ms))
    return entry, offset + count * size, segments


def reader(data, segments, physical=False):
    def read(address, size):
        matches = []
        for kind, offset, va, pa, fs, _ in segments:
            base = pa if physical else va
            if kind == 1 and base <= address and address + size <= base + fs:
                start = offset + address - base
                require(start + size <= len(data), "truncated load segment")
                matches.append(data[start:start + size])
        require(len(matches) == 1, f"unmapped/ambiguous address {address:#x}")
        return matches[0]
    return read


def u32(read, address):
    return struct.unpack("<I", read(address, 4))[0]


def root(path):
    mdt = path.read_bytes()
    exact(mdt, "368b3a1bd7b4a9977dd8b82e8d26a3885688afa535d6d31650ad077f5da5c3f1", "root MDT")
    entry, header_end, segments = elf(mdt, 32, 164)
    data = bytearray(max(offset + fs for _, offset, _, _, fs, _ in segments))
    data[:header_end] = mdt[:header_end]
    for i, (kind, offset, va, pa, fs, ms) in enumerate(segments):
        if kind != 1 or not fs:
            continue
        chunk = path.with_suffix(f".b{i:02}").read_bytes()
        require(len(chunk) == fs, f"invalid split segment {i}")
        data[offset:offset + fs] = chunk
        if pa <= entry < pa + ms:
            struct.pack_into("<I", data, 24, va + entry - pa)
    exact(data, "f37fd67532cd5fa9af942bbe237d234815502b6d4d85a8b5f2d1569a8d548a22", "reconstructed root")
    read = reader(data, segments)
    for i in range(6):
        print(f"pcie QDI {0x100+i:#x}: {u32(read, 0xc008fdac+i*4):#010x}")
    desc = 0xc00a98e8
    regions = u32(read, desc + 0x3c)
    for i in range(4):
        pa, va, size = struct.unpack("<QQQ", read(regions + i*32, 24))
        print(f"port1 region {i}: pa={pa:#010x} va={va:#010x} size={size:#x}")
    variants = u32(read, desc + 0x38)
    for i in range(16):
        threshold, table = struct.unpack("<II", read(variants + i*8, 8))
        if threshold == 0x53544f50:
            break
        print(f"init variant {threshold:#x} table={table:#x}")
        for j in range(256):
            region, op, off, mask, value = struct.unpack("<5I", read(table + j*20, 20))
            require(region <= 4 and 1 <= op <= 8, "unknown init bytecode")
            print(f"  {j:02}: region={region} op={op} offset={off:#x} mask={mask:#x} value={value:#x}")
            if op == 8:
                break
        else:
            raise SystemExit("unterminated init table")
    else:
        raise SystemExit("unterminated variant table")
    exact(read(0xc0011af4, 0x8e0),
          "0f246b8ab8c67504ba3716730388b4f37cff617e18eea4d7df395197dd51068b",
          "root PCIe callback code")
    print("root PARF status physical=0x00088230; endpoint snapshot address=0x1be08230")


def qsee(path):
    data = path.read_bytes()
    exact(data, "2d67ed3873ad692b6f0c51aefbc5bca2cca6c4bed0bd34b4e8351874e14968f8", "QSEE NAND")
    _, _, segments = elf(data, 64, 183)
    read = reader(data, segments)
    for fid in (8, 9, 0x12):
        jump = read(0x4a6b90e8 + fid, 1)[0]
        print(f"PSCI function {fid:#x}: dispatch={0x4a675614 + 4*jump:#010x}")
    for addr in (0x4a675de0, 0x4a662cc0):
        print(f"reset veneer {addr:#010x}: {struct.unpack('<Q', read(addr, 8))[0]:#010x}")
    print("SYSTEM_RESET/OFF share final PS_HOLD-like write at 0x004ab000; board power extent not established")


def core(path):
    data = path.read_bytes()
    _, _, segments = elf(data, 32, 164)
    physical = reader(data, segments, physical=True)

    def read(address, size):
        require(0xc0000000 <= address <= 0xc01b0000 - size, "unexpected root address")
        return physical(address - 0xc0000000 + 0x4aa00000, size)

    exact(read(0xc0011af4, 0x8e0),
          "0f246b8ab8c67504ba3716730388b4f37cff617e18eea4d7df395197dd51068b",
          "captured root PCIe callback code")
    print(f"core SHA256={digest(data)}")
    for i in range(3):
        address = 0xc0153c38 + i*0xc8
        words = struct.unpack("<50I", read(address, 0xc8))
        print(f"port {i}: va={address:#010x} descriptor={words[0]:#010x}"
              f" dbi80.initial={words[0x60//4]:#010x} dbi80.final={words[0x64//4]:#010x}"
              f" snapshot={words[0x6c//4]:#010x} root_ltssm={words[0x74//4]:#010x}"
              f" endpoint_status={words[0xbc//4]:#010x}")
    print("cached observations only; no live acknowledgement or DMA-fence witness")


if len(sys.argv) != 3 or sys.argv[1] not in ("root", "qsee", "core"):
    raise SystemExit("usage: wave7-fabric-contract.sh root|qsee|core FILE")
{"root": root, "qsee": qsee, "core": core}[sys.argv[1]](pathlib.Path(sys.argv[2]))
PY
