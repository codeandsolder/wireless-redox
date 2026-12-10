# Wave7 board/calibration boot integration (#263)

## Actual input contract

The native WLFW boot owner now validates the complete binary board
before any corresponding download request. It validates host calibration
against that exact acknowledged board before any calibration request.
Malformed input is not missing optional input. ELF is rejected at this
Wave7 boot boundary because no qualified raw layout decoder exists for
it; the generic container selector still identifies it correctly.
Oversized selected extents are rejected, never truncated. EEPROM
selection cannot be bypassed via skip_calibration.

The original allocation survives the completed transfer instead of being
dropped and reopened. BoardProvenance is available from the actual
firmware_boot::Boot held by the WLFW lane. It ties exact board and
attempted host-calibration blobs and their typed raw Profile to the
service Identity and actual QMI BoardIdentity. Selected::source records
container exact/default, standalone, and device/default calibration
selection. A Pending calibration is not acknowledged, and optional
missing, host acknowledged, EEPROM acknowledged, host rejected and
EEPROM rejected remain distinct. The exact attempted host allocation is
retained on optional rejection, not represented as an applied result.

Consumers must retain the origin identity and check calibration state;
stored software calibration version, statically selected merge ranges
and raw layout mask do not establish applied firmware calibration,
measured coefficients or RF capabilities. No host-side merge,
substitution, correction or coefficient programming is performed.

## Real 6 GHz donor correction

The retained, previously booted stock 6 GHz image on Asus:
`/home/jan/firmware/wave7/trials/20261130-6g160-pmu-seeded/wave7-lab-6g160-pmu-seeded-sysupgrade.bin`.
The actual root SquashFS was extracted, then four original board/caldata
files. The IPQ5332 pair hashes match #314's original stock/WBE fixtures.

| QCN6432 artifact | SHA-256 | Physical extent | Mask | Header +8 | Full LE16 XOR |
|---|---|---:|---:|---:|---:|
| board.bin | bdfdf48ff3c3859997dd4afceaa72c561d72926923138bdb20f142a28b78f811 | 0x1ac00 | 4 | 0x18800 | 0xffff |
| caldata_1.bin | 5e2cc782f6f0cd002b5243d27f99f432de3c88d72b5baa5b0544033359df0e3b | 0x1ac00 | 4 | 0x18800 | 0xffff |

The initial parser rejected both originals with Length because it
required the header word to match the packed physical extent. That
header describes the old 5 GHz template. Do not repair the original
bytes or special-case these two hashes. The actual firmware uses the
mask-derived extent:

- Stock PD2 d024d108..d024d120: equal board/cal masks; d0255b40 called
  with the mask, result passed as r1 to d0253f08 on the cal pointer.
- d0253f08..d0253f38: LE16 XOR over exactly the supplied extent;
  successful result equals 0xffff.
- d0255b40..d0255b78: 0xa000 common plus the mask-selected 0x5800,
  0xe800 and 0x10c00 band sizes.
- d0064dac..d0064e04: actual board section pointer construction from
  the mask and same lengths, with final extent in r18.
- d0064e6c..d0064e78: r18 passed to d0253f08 on the actual board
  pointer. d024d554..d024d5b8 also recomputes the checksum over the
  mask-derived extent after the selective firmware merge.

Evidence: Acer
`/home/jan/firmware/wave7/research/20261202-full-firmware-ghidra/metadata/pd2-llvm-disassembly.txt`.

Image::parse now rejects an actual byte extent that differs from the
mask-derived size, including a truncation at the stale header word.
Image::header_length returns the original raw +8 word as provenance,
not an alternative bound. The XOR is checked over the entire packed
file. This works for all seven supported masks without a donor-specific
exception. No firmware or calibration files modified.

## Tests and handoff

The 25 focused hosted tests pass (6 board-data, 9 firmware boot,
10 firmware files), including every geometry, 6 GHz stale-header
regression, truncation, corrupt data, pair mismatch, no silent
oversize truncation, stale/partial ACK, original retained allocation
and selected source, missing/EEPROM/rejected optional distinctions.

#272 package owner and #355 module owner notified. #263 was admitted
for independent implementation while retaining the external publication
gate on #311. Physical native acceptance and active firmware calibration
version reporting are still required. WMI upstream names
PDEV_CHECK_CAL_VERSION_CMD/EVENT and CHECK_CAL_VERSION service 122
were located, but the exact Wave7 event ABI and runtime owner are not
yet qualified. Do not substitute stored artifact version for the live
version, or infer physical coefficients from the raw profile.

The corrected Rust inspector accepted both extracted QCN6432 6 GHz
originals: 109568 bytes, raw header length 100352, mask 4, project
145, revision 16, stored calibration version 1 for both. The static
merge reports board crystal/TPC/RX gain and calibration AoA at
0x1665e+0x578. This is not a live firmware version or merge receipt.
No bytes were modified. The nine firmware-boot tests passed again
following test factoring; strict all-target/all-feature Clippy passed.

ARM64 Kbuild compiled both the native ath12k and adapter-check objects.
A separate build of the exact unmodified campaign base e6a2f39a,
with the same kernel, wrapper and flags, established the identical
four existing >2048-byte stack frames: RX admit_packets (2208),
UL OFDMA Request::prepare (2272), Transaction::arm (3152), and
Transaction::reserve (2112). Adapter maxima are 2208/2208 bytes
(base/candidate), portable ath12k maxima 3152/3152. No new over-limit
frame is introduced. This is an object compilation and differential
stack audit, not a passing absolute stack gate or hardware acceptance.
