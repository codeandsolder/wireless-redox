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
This proves the host encoder, not target command availability or detector
normalization. Default command input units require separate evidence.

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

## Target command qualification and register witnesses

Both stock067 PD ELF images were checked against their original SHA256
identities (PD1 b8e70d08d134f678c4047706eb3471534f099b2911241adcf33efb68771df8e2,
PD2 fd962cd077de828d79fe841c1b3e2a72b8d8dadddcf44773fbb0915c19d47cf4).
The WMI dispatcher looks up 12-byte handler/command/metadata records.
An exhaustive aligned scan of nonexecutable file-backed load segments
found exactly one executable-pointer record per image for echo 0x1d001,
PDEV set-param 0x4003, and each bitmap command 0x403b..0x4040. Neither
image contains a conventional static handler record for 0x40001 or
0x40002. Runtime-created registration or a patch is not excluded.
Neither the stock host encoder nor services 162/249 establishes VDEV
support. Profile.vdev is now independently qualified Option<VdevAbi>;
None admits the PDEV program and its revocation but rejects both VDEV
enable and disable. Raw codecs remain separate from authorization.

The six bitmap commands use local firmware PDEV 1. Both PD images
agree on the following offsets from their respective WAL state and
register bases:

| Command | State low/high | Class gate | Register low/high |
| --- | --- | --- | --- |
| 0x403b SRG color | 0x218/0x21c | 0x20c | 0xc0d4/0xc0d8 |
| 0x403c SRG partial BSSID | 0x220/0x224 | 0x20c | 0xc0dc/0xc0e0 |
| 0x403d SRG color enable | 0x228/0x22c | 0x20c | 0xca10/0xca14 |
| 0x403e SRG BSSID enable | 0x238/0x23c | 0x20c | 0xca20/0xca24 |
| 0x403f non-SRG color enable | 0x230/0x234 | 0x208 | 0xca08/0xca0c |
| 0x4040 non-SRG BSSID enable | 0x240/0x244 | 0x208 | 0xca18/0xca1c |

The low word is retained; the high-word handler commits both words
when its class is enabled. Enabling replays retained maps. Disabling
zeros hardware maps without erasing retained state. Register 0xc0c8
contains non-SRG/SRG enable bits 28/27 and signed threshold fields
[7:0]/[23:16]. Enable bits are programmed before all map writes:
retain the existing producer and power fence through the whole sequence.

PDEV parameter 0xbc enters WAL command 0x5a. Contrary to the earlier
provisional interpretation, bit29 SET directly selects signed absolute
dBm bytes. Bit29 CLEAR adds trunc(10*log10(RX chainmask population))
to the signed input byte, saturating at 127. Zero mask produces no
correction but does not confer RF authorization. Both original
firmware coefficient tables and the RX-mask getter establish the
correction for population 0..16: 0,0,3,4,6,6,7,8,9,9,10,10,10,11,11,11,12.
Do not precompensate absolute-dBm commands. The legacy noise reference
and actual applied detector calibration remain separate qualifications.

PDEV parameters 0xbe and 0xc6 enter WAL commands 0x5c and 0x63.
The former swaps the first two AC bits in each halfword before storing
the two nibbles (PD2 d010d544..d010d578); the latter has deferred timer
behavior. These do not independently establish TXOP power enforcement.
Echo and the PDEV commands use direct WMI handler mode 1; HTC invokes
callbacks synchronously within the received batch. Cross-batch order,
device register completion, and timer behavior are not thereby proven.

Acer evidence directory above also contains inspect_sr_hal.py,
inspect_sr_threshold.py, inspect_sr_registration.py, their JSON maps
and instruction excerpts, sr-hal-qualification.md and SR-HAL-SHA256SUMS.
All nine files in that manifest were checked. Physical mixed-BSS
acceptance, including qualified VDEV availability if needed, remains
#423 after #311. No unsupported RF path is enabled by this change.

Hosted regression: 148 tests passed (116 CE owner, 12 spatial reuse,
10 transport, 6 VDEV, 4 echo); strict targeted all-feature Clippy
passed. Actual ARM64 wireless_ath12k.o and ath12k_adapter_check.o
compiled; stack audit 837/1286 functions, maxima 1952/2032 bytes,
respectively, both within 2048 bytes.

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

## 2026-12-11 serial validation recovery

Job 240 on main fae7df3946780d7bf2b3365eff999b5cc4f792f8 passed
whole-workspace all-target/all-feature strict Clippy and dependency
health. Test compilation aborted in the managed sccache client with
ETIMEDOUT on /api/v5/native/client/status (native distributed action);
no Rust compilation or behavioral diagnostic was emitted. Recovered
6bb56465 and merged current main at 0f348ab8 without implementation
changes. Re-ran spatial_reuse_control, ce_owner, transport and wmi_echo
successfully with the same managed wrapper and pinned nightly.
