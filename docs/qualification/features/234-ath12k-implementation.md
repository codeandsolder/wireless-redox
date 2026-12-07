# Channel-switch and calibration-cache telemetry (implementation #320, qualification #234)

## Evidence boundary

Read-only diagnostic projections; no RF authorization, calibration bypass,
configuration request, or assertion that a particular firmware supports HTT
statistics type 76. The parent qualification issue retains target integration
and physical measurements.

The upstream QCN9274 reference is Linux
[af5708ed67fc562bc45fafbd0f95789c464c0105](https://github.com/torvalds/linux/commit/af5708ed67fc562bc45fafbd0f95789c464c0105).
Source files under drivers/net/wireless/ath/ath12k:
- debugfs_htt_stats.h SHA-256 2db7058d1228897bd403d80eab3de621819f34735ada6686308042d611e1497e
- debugfs_htt_stats.c SHA-256 e9eba376b317f772d2494652698d7ef2a34586cd8b07066ef8c6784d44c018d5

Type 76, TLV tag 213, body 364 bytes: 10 records of 36 bytes,
followed by a little-endian u32 successful-switch count. Records contain
packed primary/center frequencies (MHz), PHY mode/TX mask/RX mask/switch
profile (four bytes), six microsecond durations (total, calibration, INI,
TPC+CTL, miscellaneous, CTL) and reserved u32. The prefix of min(count, 10)
records is valid, in chronological order. Do not sum module times; CTL
is already included in TPC+CTL, and overlapping work is possible. Zero
calibration duration is not proof of cache restore.

Snapshot deltas require the same boot-qualified radio and explicit counter
incarnation, strictly forward collection time in the same clock, nondecreasing
count, and consistent overlapping records. New records and lost count are
separate. Reset, ambiguous wrap, or a discontinuity requires a fresh capture
incarnation. The snapshot time is not the time of each retained switch.

## Target firmware evidence

Rechecked all four original image SHA-256 values on Acer. Source descriptor
exports:
`/home/jan/firmware/wave7/research/20261202-full-firmware-ghidra/metadata/`
(`pd1-descriptors.tsv`, `pd2-descriptors.tsv`, `wbe14-pd1-embedded.tsv`,
`wbe14-pd2-embedded.tsv`). The stock IDs are dictionary validated; WBE
values are embedded descriptor ordinals, NOT proven live log IDs.

| Diagnostic | Stock IPQ5332 | Stock QCN6432 | WBE IPQ5332 | WBE QCN6432 | Words |
|---|---:|---:|---:|---:|---:|
| RXDCO pin validation | 7398 | 7659 | 6864 | 7118 | 5 |
| Combined validation | 7403 | 7664 | 6870 | 7124 | 6 |
| Current temperature | 7481 | 7742 | 6955 | 7209 | 3 |
| Synopsis temperature | 7483 | 7744 | 6957 | 7211 | 4 |
| Calibration counts | 7372 | 7633 | 6834 | 7088 | 6 |
| Switch timing site 1 | 9527 | 9800 | 9349 | 9621 | 3 |
| Switch timing site 2 | 9530 | 9803 | 9352 | 9624 | 3 |
| PAPRD state | 7366 | 7627 | 6828 | 7082 | 8 stock / 9 WBE |

The descriptors identify phyrf_caldb_v3.c, phyrf_cal_v3.c and
wlan_vdev_schedule.c. Stock RXDCO and combined validation instruction
anchors are PD1 b0239398/b0239880 and PD2 d025b950/d025be38.
Combined validation uses categorical results (including 0, 1, 3) and
a separate temperature result. Neither category is translated into a
host cache-authorization decision. Temperature readings and saved values
are retained as raw signed words; only the named hysteresis threshold
has an explicit Celsius unit. WBE PAPRD extra currentTime is a raw u32,
not a clock-correlated timestamp.

The decoder accepts normalized words from a separately validated collector,
not a guessed DIAG transport. Its profile selects an exact image digest
and chip; it rejects mismatched identifier namespaces and argument counts.
Capture metadata retains radio, PHY, board/configuration/calibration
incarnations if known and the original timestamp. Raw firmware PHY, chain,
table, VDEV and profile IDs do not identify a host incarnation.

## Next qualification

Prove target support and wire framing for any HTT type-76 request before
adding transport dispatch. Recover the live WBE diagnostic identifier
mapping before accepting WBE ordinals as wire IDs. Correlate independently
observed cache outcomes, calibration temperature and RF configuration
across cold/repeated/scan-return switches; do not infer pass/fail from raw
categories without branch/physical evidence. Preserve regulatory and
TX authorization. No hardware commands were sent by this implementation.
