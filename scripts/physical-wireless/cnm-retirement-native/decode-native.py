"""Preserve original native BSS retirement observations and raw hminfo replies.

The CNM records contain captured event fields and payload, not a fabricated
RX descriptor. Host registry boundaries are captured observations, not proof
of physical producer exclusion.
"""
import ast
import hashlib
from pathlib import Path
import re
import struct
import sys

log = Path(sys.argv[1])
out = Path(sys.argv[2])
out.mkdir(parents=True, exist_ok=True)
origin_pattern = (
    r"Origin \{ epoch: Epoch \{ device: (\d+), generation: (\d+) \}, "
    r"ring: (RxMcu|RxData), serial: (\d+), stamp: Stamp \{ clock: Clock "
    r"\{ domain: (\d+), hz: (\d+) \}, ticks: (\d+) \} \}"
)
boundary_pattern = (
    r"Boundary \{ epoch: Epoch \{ device: (\d+), generation: (\d+) \}, "
    r"clock: Clock \{ domain: (\d+), hz: (\d+) \}, serial: (\d+) \}"
)
ticket_pattern = (
    r"Ticket \{ epoch: Epoch \{ device: (\d+), generation: (\d+) \}, "
    r"serial: (\d+), sequence: Sequence\((\d+)\) \}"
)

def origin(line):
    m = re.search(origin_pattern, line)
    assert m, line
    d, g, ring, s, clock, hz, ticks = m.groups()
    return int(d), int(g), ring, int(s), int(clock), int(hz), int(ticks)

def boundary(line):
    m = re.search(boundary_pattern, line)
    assert m, line
    return tuple(map(int, m.groups()))

def check_clock(identity):
    d, g, _, _, clock, hz, _ = identity
    assert (d, g, clock, hz) == (clock, 1, d, 1_000_000_000)

batches = []
batch = []
for line in log.read_text().splitlines():
    if "CNM_LAB " not in line:
        continue
    line = line.split("CNM_LAB ", 1)[1]
    if line == "COMPLETE":
        batches.append(batch)
        batch = []
    else:
        batch.append(line)
assert not batch and len(batches) == 2

rows = ["device\tgeneration\tring\tserial\tclock\thz\tticks\tphase\text\tseq\toptions\tsource\tpayload"]
for i, batch in enumerate(batches):
    device = i + 1
    stage = "install"
    active = None
    begin = None
    retired = None
    events = []
    snapshots = []
    latest = None
    for line in batch:
        if line.startswith("SNAPSHOT "):
            m = re.match(r"SNAPSHOT stage=(\d+) seq=(\d+) .* len=(\d+)$", line)
            assert m, line
            index, seq, length = map(int, m.groups())
            assert index == len(snapshots)
            identity = origin(line)
            check_clock(identity)
            assert identity[0] == device and identity[2] == "RxMcu"
            t = re.search(ticket_pattern, line)
            assert t, line
            td, tg, ts, tq = map(int, t.groups())
            assert (td, tg, tq) == (device, 1, seq)
            snapshots.append((index, seq, length, identity, ts, []))
        elif line.startswith("RAW "):
            m = re.fullmatch(r"RAW stage=(\d+) chunk=(\d+) (\[.*\])", line)
            assert m, line
            index, chunk, payload = m.groups()
            last = snapshots[-1]
            assert int(index) == last[0] and int(chunk) == len(last[-1])
            data = bytes(ast.literal_eval(payload))
            assert 0 < len(data) <= 32
            last[-1].append(data)
        elif line.startswith("EVENT "):
            identity = origin(line)
            check_clock(identity)
            assert identity[0] == device
            m = re.search(r"ext=(\d+) seq=(\d+) options=(\d+) source=(\d+) bytes=(\[.*\])$", line)
            assert m, line
            ext, seq, options, source, payload = m.groups()
            wire = tuple(map(int, (ext, seq, options, source)))
            data = bytes(ast.literal_eval(payload))
            events.append((identity, stage, wire, data))
        elif line.startswith("ACTIVE "):
            assert active is None
            active = boundary(line)
            stage = "active"
        elif line.startswith("REMOVE_BEGIN "):
            assert begin is None
            begin = boundary(line)
            stage = "remove"
        elif line.startswith("RETAINED "):
            assert retired is None
            retired = boundary(line)
            stage = "retired"
        elif line.startswith("RAW_LAST "):
            latest = origin(line)
        else:
            raise AssertionError(line)
    assert len(snapshots) == 3 and active and begin and retired
    assert all(x[:4] == (device, 1, device, 1_000_000_000) for x in (active, begin, retired))
    assert len(events) == 3 and latest == events[-1][0]
    assert [phase for _, phase, _, _ in events] == ["install", "remove", "remove"]
    assert snapshots[0][3][3] < events[0][0][3] <= active[-1] < snapshots[1][3][3] <= begin[-1]
    assert begin[-1] < events[1][0][3] < events[2][0][3] <= retired[-1] < snapshots[2][3][3]
    assert len({s[1] for s in snapshots}) == 3
    assert all(e[0][2] == "RxMcu" and e[2] == (0, 0, 6, 0) for e in events)
    # This particular experiment observed only BSS 0 present, quota zero.
    assert all(e[3] == bytes.fromhex("000000000000080000000000") for e in events)
    for identity, phase, wire, data in events:
        rows.append("\t".join(map(str, (*identity, phase, *wire, data.hex()))))
    for index, seq, length, identity, ticket, chunks in snapshots:
        packet = b"".join(chunks)
        assert len(packet) == 380 and struct.unpack_from("<H", packet)[0] == len(packet)
        assert struct.unpack_from("<H", packet, 32)[0] == 348
        assert packet[36] == 7 and packet[37] == seq and packet[38] & 6 == 2
        assert packet[48:56] == bytes.fromhex("02004c0100000103")
        assert struct.unpack_from("<H", packet, 56)[0] == length <= 320
        name = f"device-{device}-stage-{index}.bin"
        (out / name).write_bytes(struct.pack("<I", len(packet)) + packet)
        print(name, f"seq={seq} origin={identity} ticket={ticket}", hashlib.sha256(packet).hexdigest())
        print(repr(packet[60:60+length]))
    print(f"device={device} active={active[-1]} remove_begin={begin[-1]} retired={retired[-1]}")

(out / "cnm-events.tsv").write_text("\n".join(rows) + "\n")
