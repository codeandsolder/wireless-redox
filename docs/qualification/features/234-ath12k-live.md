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
