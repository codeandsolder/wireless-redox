"""Preserve original expected sequence independently of response wire sequence."""
from pathlib import Path
import struct
import sys

names = ("control", "global", "station-0", "station-1", "station-2",
         "airtime", "interference", "throughput")
root = Path(sys.argv[1])
for path in sorted(root.glob("*.raw")):
    probe = int(path.stem)
    raw = path.read_bytes()
    if len(raw) != 392:
        raise SystemExit(f"{path}: unexpected capture extent {len(raw)}")
    record_size, extent, expected = struct.unpack_from("<III", raw)
    packet = raw[12:]
    if record_size != extent + 8 or extent != len(packet) or not 1 <= expected <= 15:
        raise SystemExit(f"{path}: inconsistent capture record")
    if packet[37] != expected:
        raise SystemExit(f"{path}: response seq differs from original expected seq")
    # Keep the entire raw packet and separate independently captured
    # expected sequence. The Rust decoder performs all ABI/text validation.
    out = root / f"{names[probe]}.bin"
    out.write_bytes(struct.pack("<I", extent) + packet)
    (root / f"{names[probe]}.seq").write_text(f"{expected}\n")
    declared = struct.unpack_from("<H", packet, 56)[0]
    print(f"{names[probe]} expected={expected} eid={packet[36]} option={packet[38]} declared={declared}")
    print(repr(packet[60:60+min(declared,320)]))
