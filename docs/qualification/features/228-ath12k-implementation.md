# Qualcomm TWT dialog interface (#339)

Software qualification only. Parent #228 owns RF operation, firmware
configuration, and physical negotiation. This implementation deliberately
does not enable TWT on an unqualified radio.

## Evidence and exact stock layout

Acer Predator T7c stock 067 host modules, on Acer:
`/home/jan/projects/acer-wave7-firmware/Acer_Predator_T7c/rootfs-067/lib/modules/5.4.213/`.
wifi_3_0.ko SHA-256
`0e91547a5b42bfc54f9a822c33345a95e6a48e71a6dcefc0b68f1713fa29a18a`;
qca_ol.ko SHA-256
`4e2f8a9cdd6732a01528083a1db7956be555764706551be9c8d5dd78ba00298a`.
The original ARM encoders and completion extractors occupy 0x32bcc..0x341e8.
Extracted disassembly at
`/home/jan/analysis/wave7-twt-339-20261207/stock-host-twt.asm`
(SHA-256 baa66216b374f293a7e056e3f09441922f4a7f499f2df5195bee99c962e01920).
Independent QCN6432 stock PD2 firmware disassembly at
`/home/jan/firmware/wave7/research/20261202-full-firmware-ghidra/metadata/pd2-llvm-disassembly.txt`.

Public corroboration: Android16 tag android-16.0.0_r0.0,
kernel/google-modules/wlan/qcom/wcn6740/wlan,
fw-api/fw/wmi_unified.h (SHA-256
bdb8f463733d39c66b567ef10ac7658e1d66d932c4a7bd7f9d8873a697393faa),
fw-api/fw/wmi_tlv_defs.h
(2b070b1df6b809dfbe6656ecd939544eafbeddc2337b7f9068f5d2185b2a6cb8),
and qca-wifi-host-cmn/wmi/src/wmi_unified_twt_tlv.c.
These are semantic corroboration, not a substitute for the extended stock ABI.

All lengths below exclude the four-byte TLV header and four-byte WMI header.
Stock attribute table independently establishes every tag and size:
command rows at file offsets 132a94..132abc, 132bc8, 132bd0, 132df0;
event rows 131560..13158c, 1316a0, 1316a8, 131884, 1318a0, 13191c
(hexadecimal).

| Operation | Command ID/tag/body bytes | Event ID/tag/body bytes |
|---|---|---|
| Enable | 3e001 / 2d5 / 72 | 3e001 / 2db / 8 |
| Disable | 3e002 / 2d6 / 12 | 3e002 / 2dc / 8 |
| Add | 3e003 / 2d7 / 84 | 3e003 / 2dd / 20 |
| Delete | 3e004 / 2d8 / 24 | 3e004 / 2de / 20 |
| Pause | 3e005 / 2d9 / 16 | 3e005 / 2df / 20 |
| Resume | 3e006 / 2da / 24 | 3e006 / 2e0 / 20 |
| Invite | 3e007 / 32b / 24 | 3e007 / 32d / 20 |
| Remove | 3e008 / 32c / 24 | 3e008 / 32e / 20 |
| Nudge | 3e009 / 3ac / 28 | 3e00a / 3ad / 28 |
| Notify | — | 3e00b / 3bd / 8 |
| ACK | — | 3e00c / 3ec / 24 |

Stock add encoder 33384..33558 writes the 88-byte fixed TLV:
VDEV, MAC6 + padding, dialog ID, interval, mantissa, duration,
relative offset, flags, persistence, recommendation, min/max interval,
min/max duration, absolute 64-bit TSF, announcement timeout and three
stock extension words. The exact extensions are preserved, not assigned
invented meanings. Mantissa and interval must agree; duration is in
256-us units and <= 65280 us. Broadcast interval is 1024-us aligned.
The original host uses an eight-bit persistence and three-bit recommendation.
Resume takes a relative offset and next-TSF width, not an absolute TSF.
Stock nudge converts host microseconds to wire milliseconds, and contains
an extra word. Invite/remove contain two extra words relative to the
public mobile format. Radio policy fields are retained in exact stock order.

PD2 add handler d02efaf0..d02efd10 checks mantissa, duration geometry,
broadcast interval alignment, and rejects set bit 11 (d02efb30..34).
Do not infer the command's protection polarity from the contradictory
public comment alone. Both directions require explicitly qualified
interpretation. PD2 add completion d02efd14..d02efeb0 emits either the
fixed record alone or one array (tag 18, len 28) containing tag 39c len 24.
Nested result: flags, duration, interval, relative offset, TSF low/high.
It never establishes a host clock epoch or IEEE flow identity from a
firmware dialog handle. Multiple nested records are structurally checked;
the qualified actual result must match exactly one when present.
Fixed-only success requires independent negotiation/installation evidence.
Pause/delete/resume fixed results come from d02eff20..d02f002c.
Resume handler checks width selectors 1..3 at d02f00c0.
The examined PD2 nudge entry d02f00e8..d02f0120 logs and returns;
its existence is NOT evidence that nudge works. The wire codec is useful
for other independently qualified profiles. Invite/remove wire records
do not by themselves establish membership in the original AP broadcast
schedule; that join stays with the broadcast membership owner.

The stock service translations 154->152 requester, 155->153 responder,
176->199 broadcast are used against the existing per-boot service bitmap.
Additional stock translations 221->267, 222->268, 224->269, 225->271,
226->270 and 227->354 are retained as evidence, not silently mapped to
features whose actual semantics have not been independently qualified.

## Ownership and qualification

The adapter binds original peer registry resolution, associated state,
physical boot and the qualified shared scope. One shared authority per
dialog namespace allocates its storage slot as the firmware dialog ID
(excluding wildcard 255). This is separate from the negotiated IEEE flow.
Caller serialization and ordered event fencing are required before reuse:
the wire lacks an action generation. Prepared commands revalidate the
original pending ticket and live peer before publication. No ACK changes
agreement state. A failed completion is uncertain unless independently
qualified no-effect evidence is supplied; actual definitive success is
joined with the matching event and normalized negotiated schedule.
Resume result time requires qualified TSF evidence; nudge reports both
halves of TSF, which must agree with the qualified result. The shared
authority remains responsible for counteroffers, stale tickets,
retirement, service availability, and recovery.

Tests use literal stock wire records, malformed TLVs, full 64-bit TSF,
a real peer registry, shared authority state transitions, independent
actual outcome evidence, stale boot and peer retirement. These are
software tests, not an on-air hardware receipt.
