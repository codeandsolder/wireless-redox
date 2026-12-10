# Wave7 channel-switch and calibration-cache qualification (#234)

## Recovered additional target observations

The original #320 decoder remains read-only. This extension decodes thirteen
additional named diagnostics per exact image, preserving distinct source sites
even if their strings are identical. These are source-qualified diagnostics,
not a claim that the current transport exports them at runtime.

| Source site | Stock IPQ5332 | Stock QCN6432 | WBE IPQ5332 ordinal | WBE QCN6432 ordinal | Words |
|---|---:|---:|---:|---:|---:|
| HAL switch summary | 658 | 660 | 687 | 690 | 5 |
| HAL switch stages | 659 | 661 | 688 | 691 | 5 |
| WAL switch stages | 4538 | 4745 | 3748 | 3951 | 9 |
| Home RRI/RFA save | 3463 | 3671 | 3291 | 3495 | 5 |
| Primary-20 RRI/RFA save | 3465 | 3673 | 3293 | 3497 | 4 |
| S2W RRI/RFA save | 3467 | 3675 | 3295 | 3499 | 5 |
| Scan RRI/RFA save | 3468 | 3676 | 3296 | 3500 | 5 |
| Channel calibration control | 7321 | 7582 | 6782 | 7036 | 7 stock / 8 WBE |
| DTIM calibration control | 7336 | 7597 | 6797 | 7051 | 3 |
| Scan calibration decision 1 | 7339 | 7600 | 6800 | 7054 | 4 |
| Scan calibration decision 2 | 7343 | 7604 | 6804 | 7058 | 4 |
| DTIM W2S FCS failure | 8478 | 8742 | 8100 | 8357 | 2 |
| Home FCS failure | 8481 | 8745 | 8104 | 8361 | 6 |

Source files and stock source lines: whal_reset.c:2489/2509,
wal_channel_change_hw.c:804, phyrf_hds_hdt.c:2225/2296/2356/2406,
phyrf_cal_sm_v3.c:1813/3744/3816/3967, phyrf_reset.c:5175/5363.
WBE adds the eighth PDET flag to the channel decision diagnostic, not to
DTIM or scan records. The two scan decisions share a format string but
are distinct source lines. RRI/RFA save metadata and calibration decisions
preserve the original signed categorical values; none of them establishes
successful restore or grants RF authorization. HAL/WAL phase observations
preserve raw words; do not assume their timebase is the same as the separate
explicitly microsecond end-to-end sites or sum phase intervals.

The source is the existing immutable firmware research on Acer, under
/home/jan/firmware/wave7/research/20261202-full-firmware-ghidra/metadata/.
The full descriptor export SHA-256 values rechecked on 2026-12-10:

- pd1-descriptors.tsv: d7bf8c74ef47d11fa4585293d3da171965ccc55437d21f89eaa28ea0069557ca
- pd2-descriptors.tsv: 18929187713df0c823813d00046f9af54aea1f3b845a7bd3312f40a3d40e944f
- wbe14-pd1-embedded.tsv: 5ef83c7d1a66b47344dc2d4ce8dcef3dec7a04535949398bf191e62e241c8e02
- wbe14-pd2-embedded.tsv: fe24c19f7456eecf3fd6882191b2ed93768f1f8988cb80646addbfdd8d33750d

The exact firmware digest namespace is already selected by diagnostic_catalog.
All 52 new site/image combinations have field and shape fixtures. These are
independently derived from descriptor exports, with synthetic argument values,
not recordings of physical switch transactions.

## Required physical and integration evidence

1. Recover actual stock and native transport access for these records, including
   the mapping from WBE embedded ordinal to live ID. Independently determine
   whether HTT stats type 76/tag 213 exists on the target before using it.
2. Collect cold, repeat and scan-return transitions under the existing RF
   authority, with original boot, radio, PHY, board, configuration, calibration,
   and capture-clock identities. Distinguish a reported save from a restored
   cache and explicit FCS failure from missing evidence.
3. Attribute timing observations to actual acknowledged channel transactions;
   use an independently measured host interval where firmware timebase is
   unresolved. Preserve failures, unknowns and collection discontinuity.
4. Production module integration and live acceptance follow #355/#311. Never
   mark this issue physically qualified from decoder fixtures or stock-only
   observations. No calibration skip or forced RF debug path is introduced.

## Stock host transport evidence (067)

Archived host module on Acer:
`/home/jan/projects/acer-wave7-firmware/Acer_Predator_T7c/rootfs-067/lib/modules/5.4.213/wifi_3_0.ko`.
SHA-256: 0e91547a5b42bfc54f9a822c33345a95e6a48e71a6dcefc0b68f1713fa29a18a.

Disassembly using `llvm-objdump -dr --disassemble-symbols=...`:

- `dp_pdev_htt_stats_dbgfs_init`: a4874 starts at 1; a4934–a4944
  increments and compares against 255. Merely finding a numeric request file
  does not establish a firmware capability.
- `dp_pdev_htt_stats_dbgfs_show`: a35b0 loads the original 16-bit type;
  a35d8 calls `dp_h2t_ext_stats_msg_send`; a35ec waits with 2000 ms timeout.
- `htt_htt_stats_print_tag`: bb7e0 bounds the dispatch at 192;
  `dp_htt_stats_print_tag`: 78558 bounds the older dispatch at 138.
  Reference tag 213 cannot enter either print dispatch. Empty debugfs text
  is not evidence that target type 76 is unsupported, nor that it succeeded.
  A raw correlated response is needed.

Stock PD1 HAL timing source: b00fcc04/b00fcc50 are the summary and stages
logging sites. b00fcbe0 and b00fcc28–b00fcc48 subtract 64-bit timestamp
pairs. b00fcbc8 calls b031e560; b031e574 reads c31:30 directly if the
clock is available (otherwise the routine returns zero). This supports
retaining original raw timing words, not assigning a microsecond unit or
treating a zero clock reading as elapsed-time evidence.

## Exact target calibration latency telemetry: HTT request 52, tag 193

The earlier stock host's tag 168 is a distinct legacy calibration profile
layout. It is not the tag emitted by the four target firmware producers.
Read the exact ELF dispatch tables (index = request minus one); entry 51
points to the following producer chain:

| Firmware | Dispatch table | Entry 51 | Wrapper | Allocator/header path | Builder |
|---|---:|---:|---:|---:|---:|
| Stock PD1 | b0427780 | b0177d20 | b0142b1c | b0142adc | b023cfbc |
| Stock PD2 | d048a8a8 | d0197e94 | d016276c | d016272c | d025f53c |
| WBE PD1 | b043a2cc | b017dbec | b01479a8 | b0147968 | b024cd04 |
| WBE PD2 | d049d014 | d0198c9c | d0162668 | d0162628 | d026a69c |

All four allocate 0x71c bytes and set TLV word 0x007180c1 (tag 193,
body 1816 bytes). The producer builders use the same structure:
two unqualified words, four counts at offset 12, four 32-byte names at
offset 28, four groups of eight 52-byte rows at offset 156 (offsets
include TLV header). Each group scans 26 possible calibration types in
ascending order and copies at most eight enabled records. There is no
claim that the other eighteen types are inactive merely because they are
not represented. Only populated group names and active rows are decoded.

Independently read name-pointer tables b045f5a8, d04c7f70, b0476c88,
d04de678 from the respective exact ELF images: all contain
COLD_BOOT_CAL, FULL_CHAN_SWITCH, SCAN_CHAN_SWITCH, DPD_SPLIT_CAL.

The stock PD1 builder b023d034–b023d0a0 emits the count and interval
statistics from source offsets 4–24, three histogram words from offsets
28–36, then last/accumulated/maximum fault statistics from 40/44/48,
and raw calibration type at output offset 48. Source b0236900–b02369e0
increments count before running the calibration, updates raw min/max,
last and sum afterward, and increments one of three bins with thresholds
interval and twice interval. The timer at b031e528 reads c31:30 then
calls an indirect conversion routine (offset 0x30); conversion units
and counter resets remain unqualified. A zero is not success, a count
is not necessarily a completed operation, and no timing/coherence or
cache-validity guarantee follows from these statistics.

The stock 067 host `htt_htt_stats_print_tag` dispatch bound is 192.
The userspace libwlanfw_htt.so dispatch is likewise bounded at 192;
SHA-256 27ea4b459d1b0a66e01fd6a211c83a05309836cc4c44dad2ab2948dd198648e5
(identical archived 006/055/067 binaries). Therefore the standard stock
printers cannot display actual tag 193. This is a producer/consumer ABI
mismatch, not evidence that the hardware fails to collect the data.

Stock transport: `dp_h2t_ext_stats_msg_send` 583f4 allocates a 32-byte
payload, 5846c/58474 encode selector in bits 16–23 and HTT command 0x10,
with a physical-device selection mask in bits 8–15. The debugfs caller
a35ac–a35d8 passes four zero configuration words. The response handler
58f38–58f98 strips a 16-byte header and sends the raw payload to
`htt_stats_msg_receive`, with length bounded by 2048 bytes including
header. The receive callback be444–be490 extracts the original 12-bit
tag and body length, and calls the text printer even for unrecognized
tags; it also reassembles TLVs spanning receive buffers. A raw capture
at that boundary, or the stock vendor event path, is needed for physical
qualification, not formatted debugfs text.

The native borrowed decoder is intentionally restricted to the four
digest-qualified producer images. It verifies tag, exact extent,
populated group names, active row counts, type bounds and ordering,
preserves original raw bytes, and never treats unused slots as readings.
No new RF commands, calibration skip or transmit authorization.
