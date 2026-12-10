# Wave7 OBSS-PD and SRG integration (#251)

## Current qualification boundary

Portable implementation #333 is published. The original shared RF
authority and typed HTC path exist; no physical detector/TXOP power
qualification or actual ordered firmware barrier is yet established.
The generic AP owner correctly rejects unsupported SR configuration.
Do not enable it by interpreting CE completion as applied RF state.

## Original-cohort transaction ownership

RadioUpdate::begin now owns its original checked cohort in caller-supplied
storage. Every non-disable stage checks the same VDEV incarnation, exact
RF grant and context, policy/capability identity, advertisement origin and
parameters, and hardware qualification. A replacement subset or a new
policy generation cannot inherit the old stage receipts, even if it would
independently authorize identical bytes. Reordering the same cohort and
refreshing timestamps or compliant enforced power remain supported.
Storage is not a fixed-size stack array imposed by the API; use an owned
heap snapshot in the production adapter.

Hosted spatial-reuse and transport regressions passed 11+10 tests;
strict targeted all-feature Clippy passed. The new regression first
demonstrates independent authorization of a smaller cohort and revised
policy, then rejects reuse of their predecessor's receipts, and verifies
a fresh observation of the original cohort still advances. This is
software qualification, not evidence of physical SR configuration.

## Stock067 host profile

Exact X7-independent Wave7 stock proof:
wifi_3_0.ko SHA256 0e91547a5b42bfc54f9a822c33345a95e6a48e71a6dcefc0b68f1713fa29a18a,
qca_ol.ko 4e2f8a9cdd6732a01528083a1db7956be555764706551be9c8d5dd78ba00298a,
umac.ko 733d48b80b05f28bbedbb0639a8d25b79b682641c7150f0b72ca34d00f09292e.
wifi_3_0 0x17b44..17c04 emits cmd 0x40001 with TLV 0x02ef0010,
four payload words enable/min/max/VDEV. qca_ol 0x88ff8..89030 sends
cfg values +0xf4/+0xf8; umac cfg_meta_lookup_table 0x21458/0x21474
identify these unsigned fields as he_srp_srg_obss_pd_min_offset and
he_srp_srg_obss_pd_max_offset. The derived path 0x87950..8797c
passes two one-byte VAP values. CompactOffsets matches actual stock host
encoding, even though QSDK13 fw-api wmi_unified.h documents signed dBm.
This does not prove detector normalization or that both classes use
the same range. Default command input units require separate evidence.

PDEV parameter encoder 0x1c424 resolves host index through a 243-word
table via relocation 0x1c438 and load 0x1c448. Actual translation:
host 0xbb -> wire 0xbc, 0xbd -> 0xbe, 0xc5 -> 0xc6. qca_ol
0x89238..89394 modifies signed low/second byte; 0x8909c..89238
modifies bit31 non-SRG/bit30 SRG or sends zero. The six bitmap
encoder entries match the existing native codec. qca_ol 0x879e4
queries host service 160, translated to raw 162 at wifi_3_0 0x24240;
host service 205 maps to raw 249 at 0x243a0.

Reproducible extraction and original instructions:
Acer /home/jan/firmware/wave7/research/20261210-spatial-reuse-251
(inspect_stock.py, stock-abi.json, host-instructions.txt, SHA256SUMS).
The profile still needs actual target advertisement, exact applied
detector units, ordering and per-class power constraints.

## Production integration requirements

Use original per-radio process owner and retained power/producer fence.
Resolve the real firmware ordering barrier and per-class/ordinary TXOP
power enforcement; no standalone shadow controller or synthetic ACK.
Retain stage tickets through actual typed HTC reservation, CE publication
and ordered firmware processing. Cancel reservations before retry.
On a cohort/policy/capability change, complete disable or retain the
fence and recover before restarting. No live RF operation until #311
and device qualification. Verify actual mixed-BSS reuse, observed
threshold/power/packet classification, throughput and recovery.
