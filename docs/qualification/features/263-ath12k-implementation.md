# Wave 7 board and calibration software qualification (#314)

The native ath12k board_data module validates complete raw BDF images without
allocation or modification. The boot owner retains the original artifacts;
Profile binds exact immutable board/calibration bytes to the supplied chip.
Its equality is byte-exact, rather than a collision-prone firmware checksum or
a metadata-only comparison. The owner can assign an incarnation key for
downstream calibration consumers. No section-presence bit advertises a
supported RF capability.

## Static firmware evidence

Stock PD2 Hexagon disassembly (Acer, firmware/wave7/research/
20261202-full-firmware-ghidra/metadata/pd2-llvm-disassembly.txt):

- d0255b40: packed band-section lengths 0x5800, 0xe800, 0x10c00 after
  0xa000 common bytes, controlled by mask at 0x192.
- d0253f08: XOR of LE16 halfwords equals 0xffff. The declared length
  at offset 8 is retained as raw provenance; the checked extent is the
  actual mask-derived size. #263 recovered the checksum caller and a
  previously booted 6 GHz donor pair with a stale 5 GHz header word;
  see 263-ath12k-live.md.
- d02561cc and report d030bf30: version LE16 at 0x15d, reference design
  and customer bytes at 0x3e/0x3f, project LE16 at 0x40, revision at 0x11.
- d024d0e0: equal masks, checksum check, no merge if calibration version
  (LE16 at 0x159) is zero. Nonzero reference words at 0x3a and 0x3c
  are compared against the board; a mismatch is reported separately.
  d0255b7c writes the software calibration version during firmware operation;
  the artifact field is not evidence of the active running version.
- d0491bc0: 13 common metadata ranges. d024d22c combines the two LE32
  flag words at 0x185 and 0x189 with AND. A set effective bit in the
  range mask retains the original board, otherwise the calibration range
  supplies the candidate source. The crystal range is 0x66bc+0xe8
  (mask 0x80000000). Band range offsets below are relative to the packed
  band start, not fixed file offsets.

| Band | TPC offset+length / mask | RX gain offset+length / mask | Angle-of-arrival offset+length / mask |
|---|---|---|---|
| 2 GHz | 0x290+0x1170 / 0x82 | 0x1acc+0xf0 / 0x2000 | 0x3104+0x190 / 0x02000000 |
| 5 GHz | 0x632+0x2a00 / 0x41 | 0x43e2+0x168 / 0x1000 | 0x9bae+0x4b0 / 0x01000000 |
| 6 GHz | 0x5e6+0x4544 / 0x104 | 0x5f1e+0x168 / 0x4000 | 0xc65e+0x578 / 0x04000000 |

Stock PD1 has the corresponding merge function at b022acd0, and WBE PD2
at d0259cb0. The policy interface exposes statically recovered stock PD2
source selection, not an actual firmware execution receipt or a new RF
programming path.

## Original artifact qualification

The Acer source is firmware/wave7/vendor-radio/ath12k/{chip}/hw1.0,
and its WBE counterpart under wbe1.4-01734/ath12k/{chip}/hw1.0.
All eight files were transferred to Asus through SentinelX with SHA-256
verification and parsed by the native Rust inspector. Four distinct byte
identities occur; each stock/WBE pair is byte-identical.

| Chip | Artifact | Size | SHA-256 |
|---|---|---:|---|
| IPQ5332 | board.bin | 63488 | 014e88d9abf15353fc6f2659e5e60524867377e426ce4e021972fc7c1eb65a79 |
| IPQ5332 | caldata.bin | 63488 | 28fcefdec0c482d3a09fe81d03d62c6ee8ca438fe03cef4a6ae8f53b026109ac |
| QCN6432 | board.bin | 100352 | f63bb6540a01b18dd342493f7cac32573ceb5888b048a92da6600a21633f42f7 |
| QCN6432 | caldata_1.bin | 100352 | ee077ea46ebe8d9dae38af54bf4a03881742e2ac80a24a7e852f6398817e1aa5 |

| Chip | Mask | Project | Board/cal revision | Stored cal version | Crystal | TPC | RX gain | AoA |
|---|---|---|---|---|---|---|---|---|
| IPQ5332 | 1 | 0x12 | 0x26/0x10 | 1 | Cal | Board | Board | Cal |
| QCN6432 | 2 | 0x53 | 0x13/0x13 | 1 | Board | Board | Board | Cal |

Both pairs report no reference mismatch; both retain board TPC and RX
gain. The QCN6432 crystal is also retained from the board. Stock/WBE
results are identical for the same chip. No original proprietary or
device-specific bytes are committed.

Run the bounded offline inspector with the managed build setup:

```sh
cargo run --locked --offline --target-dir "$WORKER_BUILD" -p wireless-ath12k \
  --example board_data_inspect -- IPQ5332 "$BOARD" "$CALDATA"
cargo test --locked --offline --target-dir "$WORKER_BUILD" -p wireless-ath12k --test board_data
```

The focused tests exercise all seven geometries, every unsupported mask,
header truncation, actual extent mismatch, retained header metadata, checksum corruption, zero/absent
calibration, every effective skip bit and exact borrowed range identity,
reference mismatch, and a checksum collision that must not alias identities.

## Integration boundary

This tranche supplies read-only software format/provenance evidence.
The parent boot/hardware owner must retain the selected original profile,
handle errors and bind an incarnation to the calibration consumer. No
firmware upload/merge is performed here. The XOR check is not authentication.
No coefficients, chain counts, RF capabilities, hardware application,
calibration quality, or physical qualification are inferred from the layout.
