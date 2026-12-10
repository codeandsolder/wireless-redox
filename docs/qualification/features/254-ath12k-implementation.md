# Standalone sounding and CV/CQI interface (#324, parent #254)

The subsequent #254 target-ABI recovery supersedes the earlier
unknown nested-tag and raw-status assumptions below. See
[exact public schema and firmware evidence](254-ath12k-live.md).
The current implementation uses CV 0x490 and CQI 0x4b5, typed
completion semantics, valid-only borrowed peer samples, and a
correlated ring-configuration acknowledgement.

## Source qualification

Stock 067 host modules on Acer under
/home/jan/projects/acer-wave7-firmware/Acer_Predator_T7c/rootfs-067/lib/modules/5.4.213/.
ARM disassembly, not legacy executable comparison:

- wifi_3_0.ko 2b7c8..2b970: command 0x1d023, fixed 0x491/12,
  VDEV, packed feedback type bits 0..1, grouping 2..3, codebook 4,
  bandwidth 5..7, triggered CQI 8, repeat word; tag19 array of
  eight-byte MAC records (six address bytes and two padding bytes).
  qca_ol.ko a134..a2b4 uses a 36-byte host parameter block, three
  peer MAC slots starting at byte 17. Scope bounded to this host ABI.
- qca_ol.ko 81148 checks host service enum 0x117 (279);
  wifi_3_0.ko 245a4/245d8 maps it to firmware service 369.
  qca_ol.ko 81000..81028 registers direct-buffer module 2.
- wifi_3_0.ko 13d4..1510 interprets an encoded WMI attribute table.
  ELF .data file offset 0x130b8c, size 0x5024. Message header
  low 24 bits ID, high eight bits number of attributes. Attribute
  low 12 bits tag, bits 12..20 record extent including TLV header.
  At file offset 0x1330e4: 0201d023 3fc10491 7fc08013.
  At 0x131a84: 0201d026 3fc10492 7fc04010. Thus completion
  0x1d026, fixed 0x492/12, followed by tag16 u32 array.
  wifi_3_0.ko 2eea8..2ef44 extracts VDEV, raw status, upload
  field and up to five repeat results. qca_ol.ko 81320..81524
  distinguishes zero upload from other values; do not infer count
  or success from the nonzero field.
- DBR event 0x401c attribute table at file offset 0x13151c:
  0600401c 3fc142c2 7fc0c012 7fc34012 7fc20012 7fc24012
  7fc2c012. Fixed 20 bytes, arrays with record strides 12
  descriptor, 52 spectral, 32 CV, 36 CQI, 44 unknown.
  The table identifies the outer array tags and record strides,
  **not** CV/CQI inner tags. No guessed numeric tags in production.
- wifi_3_0.ko 30a1c..30ad4: CV seven words after TLV header:
  feedback type, parameters, average extent, differential extent,
  MAC low/high, final raw extension. Each extent has length low16
  and byte offset high16. qca_ol.ko 7eecc..7efd0 confirms
  offset/length arithmetic.
- wifi_3_0.ko 3090c..30a10: CQI common extent, three padded
  MAC addresses, flags word. Active slots bits 0..2; two-bit
  selectors at 3+2*i. Actual slot i starts at base+512*i,
  including gaps in active masks. qca_ol.ko c78d0..c796c and
  7eff8..7f168 share a callback metadata union. Mixed populated
  CV/CQI arrays cannot be assigned a unique mapping by this ABI.
- umac.ko 4a43c onward checks association and outstanding state.
  Native admission uses original shared beamforming identity and
  explicit monotonic deadline rather than inheriting stock timeout.

## Native design

Reuse #323 ring owner and exact mapping retirement; add module 2 and
per-mapping borrowed metadata tuple. Reject ambiguous arrays/counts,
malformed strides and unknown nonempty extensions before returning any
mapping. Caller supplies independently qualified CV/CQI nested tags.
Absence of metadata is not evidence of feedback. Independent status
can arrive before or after data; neither proves producer quiescence.

Command admission checks advertised service, matching radio/module,
capability dimensions, peer set and raw field widths, and leaves output
unchanged on rejection. Command-level Exchange stores bounded descriptor
inventory and raw status/repeat words. Observations require original VIF,
command generation, clock domain, peer association/channel/capability
identity and mapping extent. Duplicate cookies, stale or cancelled
observations and out-of-bounds ranges fail without recording evidence.
Retune cancellation does not release DMA. Shared beamforming owner
retains standard report semantics; no duplicate RF or DMA ownership
policy, no conversion of vendor bytes to normalized CSI.

## Tests and remaining qualification

Independent byte fixtures for command/completion, service admission,
CV ranges and sparse CQI slots, generation/deadline/peer fencing,
status/data independence, ambiguous release metadata and delivery
with original posted mapping. Existing spectral/CFR ownership and
wire fixtures retained. Test-only nested tag values 0x701/0x702 are
synthetic. Actual CV/CQI inner tags, meaning of the final 44-byte
record, raw feedback scaling, event ordering, association/RF legality,
and ring-local quiescence for continuous cookie reuse still require
target evidence. No live transmission, hardware compatibility or
successful CSI acquisition claimed by this software tranche.
