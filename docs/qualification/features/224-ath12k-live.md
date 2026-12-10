# Qualcomm timing ingress and physical qualification (#224)

## Initial software checkpoint (historical)

Campaign main 7460beb70d92f41d66d0cf1b2eaf9a70001a2556; tested
candidate 3510e97e1322541e6603c65a086969b33733e41e. This integrates the
independent #318 decoder and shared clock conversion without introducing
a second transport or estimator.

* Both raw CE5 HTT and negotiated HTC HTT classify 0x28 in the original
  Transport receive owner. HTC credits and the negotiated TX polling pipe
  remain independent of successful timing payload decoding. The adapter
  dispatches an owned MloOffset event; malformed optional telemetry is
  informational, not a firmware recovery trigger.
* ReceivedOffset carries the actual boot and, after acknowledgement, its
  physical radio. Unacknowledged observations remain boot-only diagnostics.
  Radio identity survives unrelated outstanding commands. Binding rejects
  boot-only, stale, foreign or mismatched radio/chip/frequency evidence.
* PacketEvidence retains the exact originating descriptor format and raw
  timestamp: monitor PHY start and WLAN/BT timer (64 bits), TQM buffer
  timestamp (19 bits), and TQM rate TSF (32 bits). Names corrected in
  the later exact descriptor contract below. Qualification requires valid original fields,
  matching counter bits, boot/radio/domain and explicit reference point.
  Truncated counters need an independently qualified extension. No host
  clock substitution or invented packet boundary.

Pinned nightly through managed sccache: 119 tests passed (1 library, 104
CE owner, 7 clock telemetry, 7 HTT); strict focused Clippy passed. These
are synthetic behavioral checks, not physical producer qualification.

## Exact deployed stock consumer

Read-only observations on Wave7, 2026-12-10, kernel 6.18.64, boot
b916552d-0815-4b7b-b39b-0a49020f2117. The existing MLO AP had 2412 and
5975 MHz links. Wireless configuration SHA-256
063f67239835cc23eec6dac8202138c6f3ff53488e939b0a9c9805d6b2635671.
Both read-only leases were released. No usable /sys/class/ptp or dynamic
kprobe event interface was present. The original HTT handler was
ftrace-filterable.

The independently captured deployed stock ath12k.ko from #259, SHA-256
0305f554c045bdb7df6caf0fd8e978744bc719617d4966b7caeb6c0bf9313d30,
is retained at Asus:
/home/jan/build/wireless-redox/quality/physical-qualification-20261206/wave7-ppdu-259-20261210/stock-ath12k.ko

Reproduce: llvm-objdump -dr --start-address=0x3c940 --stop-address=0x3c9f8
on that ELF. The 0x28 comparison is at 0x3c954; pdev extraction
(bits 8:9) at 0x3c95c; relocation to ath12k_mac_get_ar_by_pdev_id
at 0x3c960. Lookup is within the original base owner. Payload words
at offsets 0,4,8,16,12,20,24,28 are stored into pdev offsets
0x408..0x424 in order. This establishes the consumer's high-before-low interpretation,
as in the packed declaration in pinned backports-7.2. **The actual
WBE producer uses the opposite ordering for the observed timing
reports; see the independent raw-beacon experiment below.** The
consumer alone does not establish producer semantics or precision.

## Physical acceptance remains gated

Reuse #259's original HTT observer instead of another ftrace module.
Handoff: https://github.com/codeandsolder/wireless-redox/issues/259#issuecomment-7585654682 .
#259 physically qualified 334 PPDU reports from both radios, not 0x28
timing reports. Requested generalized filter and preservation of original
boot/chip/arrival boottime, subject to hardware lease and baseline priority.

Production composition handoff:
https://github.com/codeandsolder/wireless-redox/issues/355#issuecomment-7585470039 .
The protocol consumer must handle MloOffset as optional informational
telemetry and retain original evidence in its own existing owner, including
the merge with the independently developed PPDU event. Do not recover
firmware merely because timing telemetry is absent or malformed.

After #311: capture actual 0x28 on both native radios; compare simultaneous
global/TSF references, measure sign, offset direction, frequency, wrap,
subclock offset, compensation cadence/application, uncertainty, and reset
incarnations. Qualify packet reference points and counter extension against
the same physical clock owner. The independent WMI 0x5012/0x5005 evidence
is useful for cross-checking, but auto low-word-only reports are not
full timestamps. No calibrated mapping, native physical acceptance or PHC
is asserted until these observations pass. Publication remains behind
the coordinator's #311 gate.

## Owned WMI snapshot path and observer preparation — 2026-12-10

Candidate 4aa26912e80377be874bb1c9f8cbf56b0e6b2ed3 integrates the
independently recovered WMI 0x5005 event, fixed TLV 0x18b (56-byte
payload). Explicit mode carries full 64-bit TSF and QTimer; automatic
mode carries only low 32-bit words. Nonzero automatic high words or an
unknown mode leave interpretation unavailable, without losing original
words, selectors or header. TQM and hardware-state words remain raw.
The source evidence, including service 372 and 0x5012 action 4, is at
https://app.notion.com/p/42df74be902081d59bece2666566ad71 .
No command issuance or request/response association is inferred.
The selected WMI endpoint and acknowledged radio establish origin;
early or other-endpoint reports are boot-only. HTC credit processing
and unrelated control transactions remain independent.
Production handoff: https://github.com/codeandsolder/wireless-redox/issues/355#issuecomment-7586450475 .

All 124 focused host tests passed (1 library, 106 CE owner, 10 clock
telemetry, 7 HTT). Both exact-kernel AArch64 objects compiled on the
managed toolchain. Stack scanning found only the same baseline violations:
UL OFDMA prepare 2272, arm 3152, reserve 2112 bytes; RX skb admit_packets
2208 bytes. No new violation. Reports:
https://github.com/codeandsolder/wireless-redox/issues/252#issuecomment-7586288124
and https://github.com/codeandsolder/wireless-redox/issues/357#issuecomment-7586449668 .

The #259 exact-stock observer from 0c3dc5f05ce4bd13cd7ea9713791cd0cd324f371
was reused outside the worktree, preserving original code and format.
Original source SHA-256 45aa9f1aeef14b4c0d7a0dfcfca04942d9854e29649be3f450aab44fde3f27ae.
Add MLO_OFFSET_MESSAGE=0x28 alongside PPDU_MESSAGE; accept either;
apply the 16-byte minimum only to PPDU, retaining short timing
reports, with the original upper bound and ownership checks unchanged.
Extended source SHA-256 daadf1db37528f5d7c37f81676d1dd0c20971f4d44cee3e5ec228fa68162069c.
Built with OpenWrt GCC 14.4.0 toolchain-c0e63334e4 against stock
6.18.64 Module.symvers SHA-256
deb03395fd135a8bc0327ab85b73c9c7886a3a33fcb9fcaed51ac5530a20814b.
Verified transfer to Asus:
 /home/jan/build/wireless-redox/quality/physical-qualification-20261206/wave7-clock-224-20261210/observer.ko
SHA-256 bb0695462cb615641f80f47c45e15c13e4fec680981206ee5c6ec3efcf559aec.
Handoff https://github.com/codeandsolder/wireless-redox/issues/259#issuecomment-7586633883 .
The extended module has not been loaded. Fresh exact FIT, export,
layout and live-symbol preflight under the Wave7 lease is mandatory.
At 13:01 UTC the device was reserved by #354 with #271 queued.


## Physical producer and independent beacon qualification — 2026-12-10

### Current conclusion (supersedes the consumer-only ordering assumption)

The exact deployed WBE producer emits the observed 0x28 integer offset
LOW word then HIGH word. For IPQ5332 on this stock boot the offset is a
positive local TSF minus WLAN global displacement of 1,475,309,339,838 us.
The independent QCN6432 PPDU start field already equals its transmitted
beacon TSF: do not add the IPQ offset to it. Do not equate the separate
32-bit PPDU report-header timestamp with either full start field.

The binding now fixes OffsetFormat { order, encoding, sense } for the
exact firmware boot and clock pair. Raw offset words are retained;
offset_us_bits requires explicit order. Correction/uncertainty are
per-observation, independent of the producer format. No compatibility
default and no format guessing. Signedness for negative reports,
fractional offset clocks, compensation, RF reference-point precision
and reset/rebinding qualification remain unresolved.

### Receipts and observations

Scoped Asus receipt root:
 /home/jan/build/wireless-redox/quality/physical-qualification-20261206/wave7-clock-224-20261210

Exact observer bb0695462cb615641f80f47c45e15c13e4fec680981206ee5c6ec3efcf559aec
passed fresh FIT, module ABI, exports and live-symbol checks; Wave7 boot
b916552d-0815-4b7b-b39b-0a49020f2117. The first two 10-second captures
(passive-10s/reports.bin SHA-256
d7a05b645f0be0864b7e25f502ecc74c09aa97815da85ba2fb10cf731a805c73;
passive-repeat/reports.bin
fc08d8719a7a64a0d87ecef6e4fb41d2b78b80b60e27af7e2ac9245e8aad5844)
contain 613 reports, 593 PPDU plus 20 exact 32-byte timing reports
from IPQ5332 only, all loss counters zero. Both members produced PPDU.
PDEV mask 1/chip 0/MAC 160 MHz, constant words 3..7
[0x7f4a04be, 0x157, 83, 0, 0]. Global sync increased 136,005,243 us
over arrival delta 136,005,244,524 ns (apparent rate -0.0112 ppm;
not a calibrated host cross-timestamp). Ten reports in each window.
No QCN 0x28 in these windows is not proof of absent capability.

Initial Wyse passive scan needed temporary NM management suspension
because managed scans returned EBUSY. The unprivileged NM request
failed; the authorized sudo NM command succeeded, with restoration.
A fresh 2412 MHz scan showed a plausible TSF magnitude, but subsequent
dual-band scans demonstrated stale TSF despite advancing BSS last-seen.
Do not use cached scan TSF for exact correlation.

### Raw beacon experiment (decisive evidence)

Wave7 + Wyse lease 3MSj0xuQ, original stock observer and temporary
passive monitor on disconnected Wyse; no AP configuration change.
Both original device boot IDs unchanged, Wyse boot
0ce82a44-d3c4-4309-bc87-4470ee15b528. Observer unloaded, temporary monitor
and remote scratch removed, original NM-managed/disconnected interface
restored, wired management intact. NM's ephemeral scan/P2P MAC may
change normally; no profile change. All leases released.

beacon-monitor/htt/reports.bin SHA-256
d9ee8e56b36ab90666049b77591e1eabae6f61bd23d7719a85c1847e6045433e:
388 total, 378 PPDU plus 10 timing (all IPQ), zero unknown sources,
rejections, capacity losses or binding changes.
beacon-monitor/wyse-frames.txt SHA-256
bc36440b82133c98a285e16b76f016436004cb05dec4f87d526be40697ec1cd3:
30 original 2412 MHz and 29 original 5975 MHz beacon fixed prefixes.
Capture helper beacon-witness.rs SHA-256
37b876855cb4f341a8498debf63d07d01ef465ac85d29a5fbf067f1546aab6f8,
built using pinned managed sccache; source + scripts retained in
receipt root. No payload or unrelated BSS capture retained.

Offline replay: cd beacon-monitor; uv run --no-project python
verify-beacon-clock.py (script SHA-256
32a773912af3540b1623464905994d7047f8cc73892c189b6523cb37c0d4120e).
Complete stream validated, unique exact matches by original member,
frequency, WBE tag 1 frame control 0x0080, tag 0 embedded PPDU ID and
full 64-bit start (low at payload+28, high at +52).
195 candidate beacon PPDUs; all 59 received frames uniquely match
distinct reports, no nearest-neighbor tolerance.

| Radio | Matching relationship | Exact unique pairs |
| --- | --- | --- |
| IPQ5332 2412 | beacon TSF = start64 + 1475309339838 us | 30/30 |
| QCN6432 5975 | beacon TSF = start64 | 29/29 |

First timing record byte 5320, arrival 21739621242907 ns, raw global
2119756818; SHA256 4becad3d1e94e6623371011876f590b68f35858971f85acd19091cbafb78f6bb.
First IPQ match: PPDU192 byte 6712 (392 bytes), start 2119908167,
beacon TSF 1477429248005, SHA256
56af99ca4e1c00b2f1dbe7bbce8047d3f77c919e8d2461c93cb2b32039874fac.
First QCN: PPDU2097374 byte 40444 (392 bytes), start and beacon TSF
1477432729604, SHA256
8ced08e4249507bbc66fec227dba266f9d298bcb16d2d920b83f281a0d0b2d2f.
Original fixed beacon prefixes and HTT report in regression tests.
Replay result SHA-256 4f4961b10def27e17d7aead28c8487c36f7ccefa79c6418c452832d65e6e4c40.

Independent coarse router-minus-Wyse boottime interval
[20567.420,20568.290] s; 59/59 raw beacon observations compatible
with low-first positive displacement at that coarse bracket. Exact
PPDU/beacon match uses no host timestamp or fitted tolerance; it
qualifies integer timestamp relationship for those beacon producers
on this boot, not sub-microsecond accuracy, arbitrary data-frame
boundaries, independent QCN HTT offset support or native driver.

### Integration and checks

Code checkpoint 6fcae232846239ca8b0c45b7480095ccf2cb97e6.
126 focused tests passed (1 library, 106 CE owner, 12 clock, 7 HTT),
strict focused Clippy passed. One additional test of original HTT and
both original beacon prefixes passed and strict clock-test Clippy
passed; aggregate 127 behavior checks. Actual AArch64 crate and adapter
compiled at 6fcae232; exactly the same four pre-existing stack
violations already reported to #252/#357, no new violation.
#259 handoff https://github.com/codeandsolder/wireless-redox/issues/259#issuecomment-7588010640 ;
#355 https://github.com/codeandsolder/wireless-redox/issues/355#issuecomment-7588011442 ;
#342 https://github.com/codeandsolder/wireless-redox/issues/342#issuecomment-7588012501 .
Integrate WBE PPDU full-start evidence with original per-member owner
after #259 composition, no duplicate parser. Native #311 gate
remains; direct native timing, QTimer/TQM snapshot service admission,
negative/wrap/reset behavior, fractional offset and actual RX/data TX
boundary and uncertainty remain to be demonstrated before PHC exposure.

### Separate report-header timestamp

The same capture has 97 IPQ and 98 QCN full common beacon reports.
Subtract the member-qualified local TSF start from the original
32-bit report-header timestamp modulo 2^32:
- IPQ: 811..991 us (median 876), FES 559 us, PHY TX 546 us.
- QCN: 788..892 us (median 833), FES 521 us, PHY TX 508 us.

All deltas are after the reported FES, with variable residuals.
The header is compatible with a low-32 local TSF report-time
observation on both chips, not the original PPDU start or a fixed
RF-end correction. Its precise reference remains unqualified.
Handoff https://github.com/codeandsolder/wireless-redox/issues/259#issuecomment-7588227490 .

### Producer instruction qualification and explicit snapshot admission

All four recovered original producers (WBE 1.4 IPQ/QCN and OEM
stock067 IPQ/QCN) encode the frequency in the high 16 bits, not
bits 13..28 of the packed host declaration. The observed header
0x00a00128 therefore reports 160 MHz, not 1280 MHz.
WBE IPQ sender b010afb8..b010afe8 and QCN d0126474..d01264a4
shift 0x100 by the local index, OR chip shifted by 10, and OR the
HAL MAC table entry +0x3c shifted by 16. Stock IPQ
b0107a38..b0107ab8 and QCN d01273d8..d0127458 independently do
the same, checking the local index <=1, chip <=3 and frequency
<=0xffff. WBE IPQ HAL initializer b0074ce0 writes 0xa0 to +0x3c;
QCN d007bc70 writes 0xf0. QCN dynamic setter d007be78..d007bebc
computes 160+80*index for indices 0..2. The QCN active frequency
has not been observed through 0x28. Treat the one-hot HTT mask as
independent from the acknowledged WMI PDEV identity.

WBE IPQ sender b010b00c/b010b018 writes the offset low then high
from context +0/+4. QCN d01264c8/d01264d4 agrees. Offset clocks
come from unsigned halfword context +8 (MAC base+0x212f8 read at
b006d440, then truncated to 16 bits). Compensation microseconds
are a signed halfword (+0x20): b010adf8..b010ae04 explicitly
selects +1/-1 according to drift sign, and b010ae0c zeros +0x22.
The signed clock field is packed to ten bits at b010b02c..b010b040;
its physical sign semantics are not yet established. The period is
serialized as the full software word (+0xc), b010b050..b010b054;
the hardware write b006d4f8..b006d518 inserts only the low 22 bits.
Retain both the raw word and register projection. The captured 83
clock ticks at 160 MHz would represent 518.75 ns if they are applied
at that reported rate; their actual application and measurement
uncertainty remain unqualified. No automatic fractional correction.

Original disassembly receipt root (Acer):
/home/jan/firmware/wave7/research/20261202-full-firmware-ghidra/metadata
Files wbe14-pd1-llvm-disassembly.txt, wbe14-pd2-llvm-disassembly.txt,
pd1-llvm-disassembly.txt, pd2-llvm-disassembly.txt.
WBE image q6_fw1.b02 SHA256
e6393d201ab084f11bb891efe558e6431d50bdc259b9e8c1b22e54323c0f1f3c;
q6_fw2.b02 SHA256
5048f644f4c8a7aae0ff24ab362ceb86ede2cd9fd12a813cb6ebbbb4540d0fd1.

Explicit WMI action 4 (command 0x5012, TLV 0x18a) now uses the
existing transport and CE credit reservation/publication path.
Original service bit 372, ready physical radio, exact VDEV incarnation
in Started/Up and no transition are required both at preparation and
publication. Raw generic send cannot bypass admission. No pending
exclusive response lane: the event 0x5005 is an independently owned
observation, not a completion receipt. Native physical service
admission and actual captured snapshot remain outstanding.

Final validation at 6b080cc7: 130 focused behavior checks (1 library,
108 CE owner, 14 clock telemetry, 7 HTT), strict Clippy passes on
all four targets. Actual AArch64 at f7fcce17 (subsequent change
test-only): 764 crate and 1178 adapter functions, exactly the four
existing stack violations, no new violation. Binding::observe 256 B,
Transport::check_snapshot_target 528 B,
Transport::prepare_clock_snapshot 128 B.

## 2026-12-10 — independent completion ring and coarse counter qualification

Reuse #259 simultaneous original HTT and WBM receipt:
wave7-ppdu-259-20261210/wbm-traffic/traffic/capture/reports.bin,
SHA256 47dc5a40e90d5e4d5e7c47f06ce02fd2a6ef22e3f7d6cb6cf1bb98ae47f90d85.
621 records; 50 valid TQM status observations, each with a unique
low24 PPDU common candidate in this bounded capture. All 50
came from QCN6432 physical ring128; 37 candidates are QCN and
13 IPQ. Ring and transmitting radio cannot be conflated. No
historical packet ownership or full-ID wrap witness is inferred.

Offline independent replay in the existing #224 receipt directory:
completion-replay/replay.py SHA256
99679650730331c660390c778d90df5bc26ee4b4742b0f309509ab3d46b05254;
completion-replay/replay.txt SHA256
8c14981d2633f35441d87bce57a59109c8dc5a7948a990d2f15f74145b49a439.
Original status field 19-bit coarse counter advances 9525 counts
over 9753484 us of WBM rate TSF and 9753487797 ns of host arrival.
Apparent rate 1023.98782 us/count; consistent with nominal 1024 us
per count (976.5625 Hz), not 1 us or 1000 us. Nominal wrap period
536870912 us. The 19-bit counter minus floor(rate TSF/1024),
modulo 2^19, is 140349 or 140350 for 42/50; the remaining eight
are earlier by 2..29 counts relative to 140350. Therefore do not
assume the two fields sample the same event or same epoch. Maximum
adjacent rate-TSF delta versus host arrival delta discrepancy 83708 ns.

QCN rate TSF minus common start = 169 us in all 37 candidates;
PHY durations 94/98 us and FES 288/292 us. The rate field is not
the common start or FES end. IPQ difference modulo32 is
1669808258 for 12/13 and 1669808190 once; previous physical
offset cannot be reused across stock driver rebind/firmware epochs.
Need contemporaneous 0x28 and WBM/PPDU capture to distinguish
member clock versus ring clock and qualify reference instant.

API now retains CompletionRing (validated TX destination from
the original hardware inventory, physical ID and boot), distinct
from PacketSource::Radio. CompletionObservation::qualify applies
to a single original ring observation with independently qualified
domain, field, extended raw count and exact coordinate scale.
No ring-wide assumption or promotion to a PacketTimestamp. A
radio-local PacketBinding rejects TQM fields. CounterCoordinate
represents non-integer hardware frequencies exactly in an integer-Hz
shared coordinate: 1024 ticks/count in a 1 MHz domain for the
observed nominal coarse rate, without rounding 976.5625 Hz.
The scale is independently qualified, not a physical rate default;
changing it requires a new qualified counter/clock incarnation.
Checked multiplication rejects overflow, original raw low bits
checked before scaling, scaled anchor and clock checked separately.
Synthetic 19-bit rollover checks exact 1024000 ns increments,
both original status fixtures retain raw fields/ring, and foreign
boot/ring/field/clock, invalid detail/rate, overflow are rejected.
18 focused clock tests and strict Clippy passed at 7fd92973.
No new physical capture or hardware mutation in this pass.
Actual AArch64 at 7fd92973: both objects compiled, 766 crate
functions and 1178 adapter functions; unchanged four existing
stack violations, no new violation. CompletionRing::new 16 B,
CompletionObservation::qualify 176 B, PacketBinding::new 288 B,
PacketBinding::qualify 368 B.

Full focused regression at 592269c8: 134 passed (1 library,
108 CE owner, 18 clock telemetry, 7 HTT). No PR open.
A simultaneous stock observer for HTT 0x28/0x1d and WBM was
prepared from #259 checkpoint 379ddd1: only extend the HTT filter
and permit short 0x28 records for validation. Exact archived stock
kernel Kbuild 6.18.64, Module.symvers SHA256
deb03395fd135a8bc0327ab85b73c9c7886a3a33fcb9fcaed51ac5530a20814b;
OpenWrt GCC 14.4.0 toolchain-c0e63334e4 through managed sccache,
-Werror=frame-larger-than=2048, build passed.
Receipt root wave7-clock-224-20261210/combined-capture:
source SHA256 f7429e2b586575475e832d2f88073275b80e9ce5e8e8a12f9ed240a1a06b60d5,
module SHA256 2cc7c343cd7cc35f578bc937614c969e51b9b8b07f87c761b299b186a1df493a.
Exact #259 capture harness retained, with a distinct temporary
Wyse connection name. Fresh live ABI and stock FIT preflight required
under lease before any module load. Acquisition raced with #404
explicit-port negative-control lease on Wave7; canceled queued
request so critical cold-boot qualification proceeds. No module
loaded and no hardware changed. Removed regenerable build outputs;
retained one exact observer candidate and its source for the next
qualified window.

## 2026-12-10 — snapshot freshness and paired clock admission

The four firmware producers disprove any inference of a joint capture from
mode 0 alone. Stock PD1 b0297c84..b0297d0c, PD2
d02baebc..d02baf48; WBE1.4 PD1 b02abdf0..b02abe84,
PD2 d02cb238..d02cb2d0 (archived exact disassemblies on Acer,
20261202-full-firmware-ghidra/metadata). Action 3 stores only the
TSF pair at cache+0, then jumps to the same explicit emitter.
Action 4 stores TSF at cache+0, QTimer at +8, and TQM at +16.
When the VDEV active bit (halfword+0x1a bit0) is clear, action 4
uses a zero TSF while still refreshing QTimer/TQM. Neither action
is echoed in the event. In all four action-4 paths TQM is a single
32-bit register read zero-extended into the two wire words
(0xe5a3c4c4 PD1; gp-relative hardware base +0xa3c4c4 PD2).
The raw hardware state is read at emission rather than with the
cached counter pair: stock PD2 d02bafbc..d02bafd8 calculates
~register & 1 at base+0xb42078. It is not a joint validity proof.

Stock PD2 QTimer getter d0344150 reads c31:30 then invokes a
platform callback (table+0x30); WBE1.4 PD2 d0356ff4 and PD1
b0331ee4 read c31:30 and use a cached fixed-point multiplier.
WBE PD2 multiplier setup d0356f5c..d0356ff0 reads a platform
frequency callback (+0x28), invokes unsigned 64-bit division
d0368d60 with numerator 500000*2^32 (microsecond branch) or
500*2^32 (other branch) and the returned frequency, then caches
the result. The sample path performs the multiplication/shift
by 31. This supports a scaled time representation rather than
assuming raw 19.2-MHz ticks. The actual callback rate, runtime
scale and capture skew remain to be measured; do not hardcode
either Hz or 1 MHz from this static result. The identical
TQM register is explicitly shifted right 10 for local-frame
metadata on WBE PD2 d0170060..d017006c and PD1 b01552e0..b01552ec,
consistent with the prior coarse 1024-us evidence, but not a
proof of the WBM hardware completion field's phase.

SnapshotBinding fixes the original radio boot, negotiated WMI
endpoint and raw VDEV/TSF/MAC selectors, independently qualified
TSF/QTimer domains, and exact QTimer scale for the incarnation.
SnapshotMeasurement requires externally established freshness
of both fields and capture-time uncertainty intervals. It
preserves the original full 64-bit explicit coordinates, or
checks both independently extended automatic low words; no
extension from a zero high word or stale cached value is inferred.
Unknown/malformed modes, stale/boot-only origin, wrong endpoint
or selector, mismatched domain/scale/anchor and reused clock
identity are rejected. Result retains original ReceivedSnapshot,
Pair and measurement, never a request receipt or packet owner.
This is the checked conversion of already-qualified evidence,
not a new source of physical qualification.

Validation at d8952a78: 140 focused checks (1 library, 108 CE owner,
24 clock telemetry, 7 HTT), strict Clippy on all four targets passed.
Both AArch64 objects compiled: 768 crate and 1178 adapter functions,
the same four existing stack violations and no new ones.
SnapshotBinding::observe 432 B; validate_snapshot_counter 80 B.

## 2026-12-10 — QSDK13 contract and actual native controller

Recovered the previous checkpoint 6e926177 after the coordinator
removed its expired worktree/remote ref. Clean merge onto current
campaign base 45e2c335; new checkpoint 5c20ca3b preserved the history.

Reuse #254's independent QSDK13 firmware API acquisition (pinned
d6cea55b254ce1d500d7c44b569825b5af2ec6fe; Acer
/home/jan/firmware/wave7/research/20261210-dbr-sounding).
htt.h SHA256 a796ed3e9c9cd4d3c377ed244b705a9f621238a4cd994e707c81434c5dc38
lines 21048..21134 and host-cmn dp_types.h:4048
confirm PDEV bits 8..9, chip bits 10..11, reserved bits 12..15,
frequency 16..31, low/high offset order, sub-us tick offset,
compensation wire extent and 22-bit compensation period in us
(nominal documented units; live compensation not yet qualified).
The old three-bit extraction incorrectly promoted reserved bit12
into the chip identity. Corrected and tested all 64 combinations
of four chip IDs and 16 reserved nibbles, preserving raw words.
Binding rejects chip index >=4. Public host consumer dp_htt.c and
dp_main.c:9123 confirm low-first unsigned storage/getter, not proof
of offset sign or sub-us application across all physical epochs.

wmi_unified.h SHA256
7b12309fd029e6ae66c66ff7863cb23e7f1a76de797f20e22f6db656482e7651
lines 32666..32755 names the two trailing command words period(ms)
and flags (periodic-only; action4 still zeroes both). Event fields
+28 tsf_id_valid, +40/+44 WLAN global TSF low/high, +56 use_tqm_timer.
The public union names mode1 UL delay (legacy mac_id_valid);
the exact examined WBE producers emit mode1 through their automatic
TSF report routine. Do not equate public mode name with capture
freshness or a packet boundary. Original full words preserved.

Exact explicit producer writes tsf_id_valid = 1 iff TSF selector <=1
and the associated context exists (e.g. stock PD2 d02bafdc..d02bb000).
Mode1 WBE producers b027924c..b0279264 and d029a588..d029a5a0
write VDEV, MAC, mode1, TSF/QTimer low words and zero highs,
but do not write tsf_id or tsf_id_valid. Independent explicit route
requires validity word exactly1 and matching TSF+MAC; automatic
route matches only its original MAC and VDEV under independent
clock qualification, never the uninitialized explicit selectors.
No mode crossover. WLAN-global raw words and use_tqm_timer now
named accessors; neither treated as valid or initialized by default.
Synthetic tests use distinct route variants and vary every original
selector/validity field, retaining uninitialized words for diagnostics.

Native kernel htc::Controller::prepare_clock_snapshot maps the
checked transport action4 frame via the already negotiated WMI pipe,
original admission/credit reservation, outside-lock streaming DMA
mapping and finish_mapping. Pending has no lifecycle ticket;
original Controller::publish/cancel retain CE transaction semantics
and the transport's publication-time revalidation. No timeout,
request matching or new transport. The #355 composition can consume
this method directly and route MloOffset/ClockSnapshot informational
events; it must not treat a received event as an ACK. Existing CE
behavior tests cover publish/rollback/foreign VDEV and credits.
Persistent shared probe belongs to #263/#355; a temporary retained
function pointer in our isolated worktree instantiates the exact
controller for codegen, reverted after the build.
142 focused host checks (1 library, 108 CE, 26 clock, 7 HTT) and
strict Clippy passed after selector changes.
Actual AArch64 at 2ccf28cf: both exact-kernel objects compiled,
769 crate and 1180 adapter functions; unchanged four baseline stack
violations only. Explicit instantiated Controller::prepare_clock_snapshot
672 B, SnapshotBinding::observe 432 B, validate_snapshot_counter 80 B.
Temporary probe pointer reverted. Old checkpoint 6e926177 verified
reachable from remote archive/campaign-checkpoints; no lost work.

## Cold-boot physical sign and simultaneous mixed timing capture

2026-12-10 17:28–17:34 Warsaw, lease.k1GIuYRp held Wave7 and Wyse.
#404 restored the full stock environment and released its recovery
hold; new stock boot 87e02a38-c145-4658-9f71-588a8d781dff,
kernel 6.18.64. No bootloader or RF configuration modification.
Exact fresh FIT/ABI preflight passed. Candidate SHA256
2cc7c343cd7cc35f578bc937614c969e51b9b8b07f87c761b299b186a1df493a.
All receipts under physical-qualification-20261206/
wave7-clock-224-20261210/combined-capture/run-1728 on Asus.

Traffic capture traffic/capture/reports.bin SHA256
f3f46cfb10b9091cc4eb451af04ecc3c782146305eaf5cbfffbd8ab01f17f832:
823 records, four loss counters zero. 746 PPDU (IPQ174/QCN572),
10 IPQ 0x28 and 67 WBM (IPQ ring128 8, QCN ring128 58/ring131 1).
120/120 source-bound ICMP, original stock AP and Wyse management/
network state restored. 50 valid TQM entries, all QCN ring128,
each with one 24-bit PPDU-ID candidate (41 QCN, 9 IPQ). Candidate
attribution remains diagnostic, not terminal ownership.

All 10 IPQ offsets identical words 3..7
[0xffe062a2,0xffffffff,59,0,0]; signed low/high offset -2071902 us,
MAC160MHz, PDEV mask1, chip0. Independent beacon-monitor capture
beacons/htt/reports.bin SHA256
2674cead983e58f1a9143410bcc967919c4ab5e1a3e612b4834979d82657d5f0:
306 records, four loss counters zero, 296 PPDU and 10 identical
offset reports. Exact 30/30 IPQ beacon timestamp = original global
PPDU start -2071902 us; 30/30 QCN beacon timestamp = original local
PPDU start. First IPQ TSF611942405 and PPDU614014307; first QCN
TSF and PPDU615014404. Original first timing payload at 6256,
PPDU records at 4912 and 30928. Exact raw 36-byte beacon prefixes,
SHA256s and matches in beacons/verify-beacon-clock.txt. Combined
with earlier positive epoch, establishes two's-complement
low-first local-minus-global integer displacement for both
observed WBE boots. No fractional correction or precision claim.
QCN no 0x28 in either window; do not infer missing support.

After IPQ integer-domain correction, nine unique IPQ PPDU candidates'
WBM rateTSF minus start =178 us (5) or207 us (4), versus QCN169 us
(41). Relative to PHY duration, IPQ residual 48..52 us; QCN71/75
us. Earlier QCN169 us repeats across reset. Coarse buffer
counter minus floor(rateTSF/1024) modulo19 clustered 57668..57670
in 41 QCN candidates, versus 140349/140350 in old capture; IPQ
7/9 clustered 57667..57670, two earlier by 95 and 564 counts.
No fixed phase or single transmitter identity follows from the
ring. Need independent register/reference and buffer
timestamp provenance, plus the rate-TSF capture boundary. Host arrival minus global report 46625559..
46625583 us in traffic, 46625558..46625572 us in beacons; this is
an uncalibrated arrival relationship, not a simultaneous host
cross-timestamp. QCN PPDU start is consistent with the IPQ local
TSF timescale but separate domain identity remains mandatory.

50f0677d regression replays original raw offset and independent
beacon bytes; both physical sign fixtures use the same signed
format, different boot and clock incarnations, rejects both
cross-boot directions. 27 clock tests and strict Clippy passed.
Wave7 and Wyse restored and lease released. Native #311 and
explicit snapshot exchange, fractional offset, RX/data timestamp
boundary, calibrated host correlation remain required.

## 2026-12-10 — fractional arithmetic and bounded clock fitting

3032b72f replaces the single integer/symmetric correction with an
explicit FractionalTreatment and inclusive residual nanosecond interval.
QSDK13 documents dword5 as sub-us MAC clock ticks, and exact WBE
producer reads the unsigned halfword from MAC+0x212f8. The two
physical boot receipts contain 83 and 59 at 160 MHz, respectively:
exact magnitudes 518.75 ns and 368.75 ns. These are rational unit
conversions, not measured error or actual applied corrections.
When the magnitude interpretation is independently established,
Add/Subtract enclose the exact signed value using floor/ceil of
1000*ticks/MHz; EitherDirectionOrApplied encloses both signs and
zero. External retains the entirely independently qualified residual
interval without interpreting the raw tick field. Reject zero rate,
non-sub-us raw magnitude under the sub-us interpretation, and
arithmetic overflow. Other synchronization error, timer phase,
counter quantization and sampling skew must be independently bounded
by the caller. No default sign, application, or uncertainty.

OffsetTracker owns the exact boot/radio/domain Binding and a shared
mac80211 Estimator over caller-supplied storage. It admits the first
qualified report, does not count repeated identical synchronization
coordinates again, rejects differing samples for the same sync
coordinate as inconsistent, and rejects out-of-order or foreign
boot reports without mutating the window. Uses the shared estimator
for all affine slope/offset/validity calculations; no duplicate
fitter, clock-source inference, or extrapolation outside the
qualified limits. Retire the tracker to recover its sample storage;
a new incarnation starts a new window. Native htc::clock_telemetry::
OffsetWindow preallocates sample slots and pairwise workspace in
process context from the independently chosen capacity and first
qualified report, admits typed observations without allocation,
and fits in process context outside ingress/CE locks. Composition
must serialize ordered observations; no new transport or timer.

Independent replay: cold-boot beacon receipt 2674cead original
timing payloads at 6256, 15004, 85060. Fit three original
synchronization reports with explicitly test-only 10 ppm affine
limit, zero residual wander, zero gross outliers, 1s minimum span,
zero extrapolation, +/-1000ns residual and either-direction-or-
already-applied fractional magnitude. Hold out original IPQ PPDU
59 payload at 15520, full start 615243107, and independent beacon
prefix 80000000ffffffffffff705a6f5abb16705a6f5abb16b07305408c240000000064003104
with TSF613171205. Fitted projection encloses the independent
TSF; outside validity rejected. This tests algorithm and original
integer clock relationship, not physical sub-us calibration or
oscillator limits. Exact sign/rounding at multiple reported rates,
conflicting/duplicate/out-of-order/foreign observations and
arithmetic overflow covered. 32 focused clock checks and strict
Clippy passed on the first implementation. Final full host and
actual native codegen qualification below.

Final validation at d8aac5c7: 148 host checks (1 library, 108 CE,
32 clock, 7 HTT), strict Clippy on all four targets passed.
The first kernel compile found the adapter allocation error type
mismatch; corrected to preserve AllocError. Exact AArch64 crate and
adapter objects compiled (770 and 1185 functions), unchanged four
baseline stack violations only. Instantiated OffsetWindow::allocate
1600 B, observe 768 B, fit 320 B; shared estimator push 288 B,
fit_slope 336 B, fit_offset 240 B; Correction::bounds 16 B,
Binding::observe 432 B. Temporary shared codegen pointers reverted.
#404 has Wave7 under a recovery hold; no physical mutation this turn.

## 2026-12-10 — exact descriptor timestamp meanings and bounded extension

b32f57cd corrects the interpretation of previously captured raw values.
Reused the exact QSDK13 firmware API tree pinned at
d6cea55b254ce1d500d7c44b569825b5af2ec6fe from #254. Retrieved
and verified all selected original Git blob IDs against its tree,
retained under Acer /home/jan/firmware/wave7/research/20261210-clock-224.
Source:
https://github.com/CodeLinaro-mirror/qsdk_platform_vendor_qcom-opensource_wlan_fw-api/tree/d6cea55b254ce1d500d7c44b569825b5af2ec6fe/hw

Both chips' exact descriptor definitions:
* QCA5332 wbm_release_ring_tx.h blob
  0e2a8211a401d575680bace646ae3eb885078925, lines 675..694,889..908;
  QCN6432 blob 493349ea00c746743bd530cb6400880443e6fe85,
  lines 659..678,886..905. Word4 bits31:13 are BUFFER_TIMESTAMP
  copied from TX_MSDU_DETAILS for this frame, only valid with
  SW_release_details_valid. UMCMN TX_TIMESTAMP_RESOLUTION_SELECT
  chooses resolution; header mentions 1024 us on older chips.
  Exact QCA/QCN generated UMCMN register offset +0x168, mask0xf,
  POR0xa (wcss_seq_hwioreg_umac.h lines36783..36799 / 37335..37351
  in prior #254 acquisition). Prior observed 1024-us slope remains
  consistent, not measured current register configuration. The field
  does NOT imply completion time; variable earlier count values
  are compatible with retained buffer metadata, not necessarily
  event-time or clock error. Rename TqmStatus.buffer_timestamp and
  PacketField::TqmBufferTimestamp, no compatibility aliases.
* WBM word6 is low32 PPDU_TRANSMISSION_TSF; exact tx_rate_stats_info.h
  blobs 4a8549b1d9516ad01fa44cbdaede3b750f9a3e81 and
  b46492f421051791ce27669ba1f3594ca99c6d05. HWSCH configuration
  selects start or finish. The observed 169/178/207 us relative
  timing differences cannot establish the configuration or an exact
  RF boundary by themselves. tx_fes_status_start_ppdu.h (QCA
  5a37bda3187b22107f9a3a7ecd7b7e4ac11a930c, QCN
  edbf9095aaaff1f6aa91331c1a14302da9186747) calls its own timestamp
  a global timer at start of protection transmission; do not
  conflate this with HTT common PPDU start without producer evidence.
* Both tlv_tag_def.h assign RX_PPDU_START=192 and
  RXPCU_PPDU_END_INFO=313. rx_ppdu_start.h QCA blob
  5e4b161d60f5a98dd3092c3fff34a0d8b5a119f3 lines116..154,
  QCN beef101ceebda3aa97e27cbd3da6dc180bfb3d79 lines107..145:
  words2/3 are PHY-captured PPDU start on the medium; word4 is
  independent MAC timer at PHY rx_frame assertion. Decode and
  retain the previously discarded word4 as rxframe_assert_timestamp,
  with PacketField::MonitorRxFrameAssert (32 bits).
* rxpcu_ppdu_end_info.h QCA blob
  362fe5de470be0c122475c20fc157fd50cef1250 lines194..215,
  QCN 00b1430707d21b4f8ad7f1f495f49dc32c07f309 lines185..206:
  words0/1 are the 64-bit one-us WLAN/BT timer, not the
  beacon-adjusted TSF. Timing.wb_timestamp and
  PacketField::MonitorWbTimestamp replace the incorrect TSFT
  label. Binding refuses TSF semantics and a scale inconsistent
  with one-us counts. Radiotap TSFT is MAC TSF at start of MPDU;
  neither this WB value nor PPDU-start alone meets that contract.
  Removed the incorrect export; raw values remain in telemetry.
  Behavior test feeds the actual original tag formats through
  the monitor accumulator and verifies no radiotap TSFT bit,
  unchanged other metadata, and both original timestamp fields.
  No fallback timestamp invented.

Shared mac80211 Counter::resolve(raw,width,inclusive count window)
uniquely solves modular congruence without advancing counter state
or relying on arrival ordering/nearest wrap. Works for every width
1..64, arbitrary non-wrapping window, rejects empty/malformed windows,
no matching count, multiple candidates, and unrepresentable wraps.
Exhaustive enumeration oracle for every small-width raw value and
many windows, plus full-width/u64 boundaries, exhausted range,
overflow, and original 19-/32-bit WBM replay with explicitly test-only
reference windows. CounterCoordinate::resolve uses the shared
resolver and checked exact scale. CounterReference separately
retains qualified domain, original count bounds, exact scale and
residual interval. CompletionObservation::from_reference does not
infer a transmitter, clock or boundary from ring or PPDU ID;
project() requires matching semantic mapping domain and validity.
PacketBinding fixes the original radio field, domain and scale,
qualify retains the exact CounterCoordinate, and from_reference
handles narrow and full fields with the same shared resolver.
SnapshotBinding::from_references checks each independently qualified
domain/scale and resolves both full-width or both automatic low-word
coordinates using their own windows; either ambiguous counter blocks
admission, no cross-counter extension or guessed high word. The
existing freshness, VDEV/selector, boot and publication checks remain.

Full host regression b32f57cd: 197 checks passed (1 ath12k library,
108 CE, 40 clock telemetry, 7 HTT, 16 monitor MPDU, 6 monitor
telemetry, 6 WBM, 5 mac80211 library, 8 shared clock correlation).
Strict Clippy passed for the same selected targets. No hardware
mutation: #404's recovery hold cleared, but #360 now owns both
Wave7 and Wyse for physical beacon RX descriptor qualification.
Original raw physical evidence remains valid; interpretation corrected.
Actual exact-kernel AArch64 at b32f57cd: all three objects compiled.
Shared mac80211: 447 functions, max 1744 B, stack gate passed.
Ath12k: 779 functions; adapter: 1178; same four previously recorded
baseline violations, no new ones. Counter::resolve 16 B,
CounterCoordinate/PacketEvidence resolve 48 B each,
SnapshotBinding::from_references 416 B and qualify_measurement 432 B,
CompletionObservation::from_reference 320 B and project 208 B,
PacketBinding::from_reference 224 B. No temporary probe changes.

## 2026-12-10: direct TQM reference cross-timestamps, third stock boot

Wave7 stock boot 8f9239ba-03c9-42f5-bebc-9d798beebadd,
6.18.64, original FIT 59e930b46ec0d0d173c91be1951fe3efc61e6c3a11816556686ad57941920e4e,
core 0305f554c045bdb7df6caf0fd8e978744bc719617d4966b7caeb6c0bf9313d30,
plugin 8d1ba9898861aa194c10f86e9f798effa846c5160ac216c1d0ab22431b3a9bf3.
Both stock members advertise service 372 in WMI services version 1,
limit 462; receipt files ahb-c000000.wifi.services and
ahb-soc@0:wifi.services. No public stock debugfs TSF request interface
was available; no private WMI entrypoint invoked. Service evidence
does not qualify actual action-4 request/response behavior.

Physical receipt root on Asus:
 /home/jan/build/wireless-redox/quality/physical-qualification-20261206/wave7-clock-224-20261210/stock-1915
* first/reports.bin SHA256 5cb682f7657c7b95e2eb3a88ff5a93ac6fde37fbcf633a058cb8bf77db1ed36c:
  303 records, zero loss. Ten IPQ offset reports with signed
  local-minus-global -2075208 us, 105 fractional ticks at 160 MHz
  (656.25 ns); full global coordinates 4437365988..4446366361 us.
  fcc37394 tests original high words, not synthetic rollover.
  Prior two-boot independent air-beacon evidence remains 119/119;
  no independent air witness on this third boot.
* Pinned QSDK13 tree d6cea55b254ce1d500d7c44b569825b5af2ec6fe,
  QCA5332 and QCN6432 wcss_seq_hwioreg_umac.h:
  TQM reference timestamp UMAC 0xa00000 + TQM 0x3c000 + 0x4c4
  = 0xa3c4c4, full 32-bit read-only (ATTR1), QCA lines29801..29813,
  QCN30307..30319. Buffer resolution UMAC+0x40000+0x168 =
  0xa40168, mask 0xf, POR0xa. MXI timestamp words at
  0xa301ac/b0 (QCA lines1991..2009), 0xa301b4/b8 (QCN1968..1986).
* register-observer source SHA256
  26da11bb97c3e12efa7f39d2b66e78a4cd8297b59f38a93f01e3ec8497b769e6;
  exact kernel candidate SHA256
  d062ef2d626cf44834d1bf70a08f839f52c27678484fe01d6301348dbb59d9eb.
  Fresh original image ABI preflight; stock original HIF functions
  core offsets 0x4bff8/0x454b8, verify device driver/module pin,
  hardware revision, pdev, original HIF pointer and fixed mapping
  (IPQ direct mapping, QCN static UMAC window3), no writes or window
  changes. One register batch per member/sec in original active HTT
  receive path. WRPPDU3 source 0x40000000|member payload 72 bytes
  (<Q4I4Q4I), retaining complete before/after TQM and MXI read brackets,
  resolution, aperture validation and MXI high-low-high words. The TQM
  bracket encloses exactly the original reference read and uses
  ktime_get_boottime_ns. Independent full receiver/owner checks remain.
* register-first/reports.bin SHA256
  f63a56b23cefe04278fcf089d4be94251756a9334e4f0c19d4f5e328e6203757
  (329 records), register-repeat/reports.bin SHA256
  7ad2dbff0eb89e54f775dc0a180bb28f6d99de66d6ccf2375c0e3346ab3e838e
  (324 records). Both loss-free, 20 reads/member total, all valid
  resolution 0xa. Direct TQM brackets IPQ 625..833 ns, QCN
  1583..2000 ns. Over 134.254502/134.348800 s, raw reference
  advances 134254502/134348800 counts. Endpoint rate intervals
  using brackets alone (not quantization or host frequency uncertainty):
  IPQ 999999.993311..1000000.004171 Hz,
  QCN 999999.985255..1000000.009446 Hz.
  These support nominal 1 MHz relative to host boottime, not absolute
  calibrated oscillator accuracy. Under nominal rate and assumed
  +/-1000 ns source residual, host-minus-raw-reference intervals:
  IPQ [4284613112520,4284613114252] ns,
  QCN [4284613113979,4284613116625] ns; intersection 273 ns wide.
  Compatible phases within this observation window, not proof of
  shared counter identity or absolute epoch. Keep separate boot/device
  domains. MXI apparent rates ~841/4149 Hz and under traffic
  ~949/4724 Hz, not a qualified common timebase.
  Replay script replay-registers.py SHA256
  f4ff930564e2764a5a9157f24fbbff20bd16690eecaf451129eaa8393673a6be;
  combined replay SHA256
  1b50fc46d0ce861449a12d6eabd0e7dcac850737e6706b83b9c129b48f8407ac.
* traffic-run/traffic/capture/reports.bin SHA256
  ec4b57beb568989c31b5ed7f46797cbfc665bc8bd33fe61f65137aadaac5c9e4:
  637 records (541 PPDU, 10 MLO, 66 WBM, 20 direct register),
  zero loss, 120/120 ICMP. Both members resolution 0xa throughout
  reads. Brackets IPQ625..792ns, QCN1625..2500ns.
  50 valid TQM status records, 46 inside direct reference brackets,
  all QCN ring128 (38 QCN and 8 IPQ PPDU candidates; not ownership).
  With nominal 1 MHz and assumed +/-1us quantization, intersect both
  reference intervals at each receipt. For all 46, lower and upper
  give identical (floor(reference/1024)-buffer19) mod 2^19:
  22 at 2, 19 at 3, one each 5,7,8,17,19.
  Strong contemporaneous evidence of phase/scale compatibility
  with direct TQM reference and 1024-us bins, without fitted extra
  phase shift. Not proof of exact stamping event, lifetime < one
  wrap, transmitter, or RF completion semantics. Four unbracketed
  records excluded. replay-buffer-reference.py SHA256
  e3fb8d7cdad1aa0ca521b4d1db842c228a1097a91367278259608a83bf06cdc7;
  traffic-run/buffer-reference-replay.txt SHA256
  973ccd27c35f6f5dd917cbbc51496598f0423db893de6513e0756e938a7d00ac.
* Total 1593 original records in four lossless captures, 60 direct
  read batches. Both leases released, original stock AP/Wyse restored,
  no router configuration writes or reset.

Implementation ff3e22c4: shared Class::DeviceCounter{device,counter}
distinct from radio and firmware WLAN-global classes. Ranging/FTM
continue to require correct scope; no implicit equivalence.
TqmReferenceRead reads original resolution, then host-before,
TQM reference, host-after, through existing powered mapping only.
TqmReferenceBinding checks boot, semantic device/host domains,
nominal 1 MHz reference, selector, caller's max bracket, exact
unique extended32 reference interval and explicit residual.
Full raw all-ones is a valid count, not a read-failure sentinel.
Mapping::sample_tqm_reference uses fixed existing HIF mapping and
Linux BootTime; runtime must serialize against power/reset.
Direct reference does not depend on firmware event arrival.
No independent lifetime bound or implicit buffer conversion exposed.
Tests fit held-out original reference brackets for each device
and project original WBM fields using explicitly test-only age<100ms,
nominal floor quantization and residual assumptions. Actual native
runtime ownership, WMI snapshot request, TX/RX boundary and fractional
phase/skew qualification remain before #410. No PHC advertisement.

Final validation at e2d48248: 272 host tests passed, zero failures;
strict Clippy passed for the same selected targets (ath12k, mac80211,
MT7925 including ranging/FTM). Actual exact-kernel AArch64: all three
objects compiled; shared mac80211 448 functions/max 1744 B, ath12k
780 functions, adapter 1179 functions. New TqmReferenceBinding::observe
416 B, native Mapping::sample_tqm_reference 96 B. No new stack
violations; global gate still reports the same four baseline frames
(three UL OFDMA, one RX skb). Temporary forced-codegen probe restored.

## 2026-12-10 — live reference continuity and buffer occurrence resolver

Recovered f8ace246 onto d570e969 in fe0bc4d8, retaining both original
calibration-version and WMI snapshot event paths. 83a5c469 implements
Counter::forward_window using bounded host elapsed time, relative rate,
and signed endpoint residuals; outward interval scaling followed by
integer count intersection. TqmReferenceTracker begins a fresh clock
coordinate at the first raw count, extends later counts with explicit
continuity constraints, rejects foreign boots, wrong resolution,
overlapping brackets, expired gaps and ambiguous wraps. Duplicate
reads and valid repeated counts retain the last independent continuity
anchor; advancing that anchor could accumulate unbounded quantization
slack. Original per-member 134s physical capture replay and multiwrap
and repeated-count adversarial tests pass. No automatic reanchoring
after failure or assumed oscillator/quantization policy.

Runtime::sample_tqm_reference borrows the original HIF lifetime and
resource locks, returns only copied hardware evidence. ReferenceWindow
preallocates slots and pairwise scratch in process context and observes
and fits without allocations or ownership locks. Persistent codegen
probe 76c6f4de instantiates actual Owner::with_runtime sampling plus
allocate/observe/fit; no independent HIF or timer owner.

805efbf5 adds shared Counter::occurrence_window: intersect exact
representable scaled counts with occurrence interval minus independent
stamping residual. Arbitrary signed intervals, nonwrapping coordinate,
rates and scales; enumeration oracle covers fractional tick periods.
TqmBufferBinding verifies exact boot, ring, semantic mapping pair,
scale and field; source age interval explicitly bounds all queue and
delivery delay, and stamp residual retains phase and quantization.
The scaled buffer period must divide the raw 32-bit reference period
for the initial arbitrary raw reference epoch; otherwise an independent
absolute coordinate is necessary. No inferred buffer lifetime, phase,
transmitter or RF boundary. Original mixed capture replay uses explicit
test-only 100ms age bound, 1024-us bins, and independently specified
residual. Rejects ambiguous lifetime, foreign evidence, invalid scale
and negative age. No hardware mutation.

Final at 805efbf5: all 277 selected ath12k/mac80211/MT7925 host
regression checks passed, strict Clippy clean. Exact-kernel AArch64
objects compiled; shared mac80211 451 functions max1744 B, ath12k
803 functions max1952 B, both pass. Adapter 1230 functions retains
existing rx_skb::admit_packets 2208 B violation; three prior OFDMA
violations resolved on newer main. Native sample96 B,
ReferenceWindow allocate1152/observe1120/fit320 B,
TqmReferenceBinding validate336/observe288 B, TqmBufferBinding
observe352 B. No new stack violation. #259 typed PPDU remains
separate pending validator repair (job 000000202); #355 composition
must consume the original owner API. Native #311, physical WMI
exchange, calibrated fractional phase and RX/PPDU boundaries remain.

## 2026-12-10 — original long-baseline wrap and implementation publication

917904fe preserves latest chronological observation separately from the
last independent extended count. Repeated counts never advance the
estimator or independent continuity anchor; a later read must satisfy
both the earliest independent and latest same-count bracket. Reject
out-of-order and inconsistent observations without changing either
anchor. Original 98-minute replay and expired-horizon rejection added.

Same recorded stock boot 8f9239ba-03c9-42f5-bebc-9d798beebadd.
Fresh exact FIT/ABI preflight, original observer candidate and fixed
HIF mapping, read-only capture, stock restored, lease released.
Receipt root stock-1915/long-baseline-2112 on Asus:
capture/reports.bin SHA256
37a45667095471326c0eb5dad1a04d9134a901e3bd67e77409b52c4247ca6573
354 records, zero losses, 324 PPDU (113 IPQ/211 QCN), 10 IPQ
0x28 and 20 direct register batches. Resolution 0xa on both.
Latest IPQ TQM brackets 583..667 ns; QCN 1625..2250 ns.
Total third-boot evidence across five captures: 1947 records, 80
direct register batches, 50 IPQ offset reports with unchanged
signed -2075208 us, 105 fractional ticks, zero compensation.
No additional air witness or WMI request. Both retain independent
physical counter identities.

Exact rational independent replay of four WRPPDU3 receipts:
long-baseline-2112/replay-long-baseline.py SHA256
f30b0f39ca26b45fb7ef69d941ff0c32860167291e2b05b48354eb330fc49f1b;
long-baseline-2112/long-baseline.txt SHA256
1ade87abec8f4012263095358abb3f6aea0c74b4cc69144066fe0b4ec74d2320.
40 direct samples/member, every unique extended count resolved using
explicit test-only continuity, relative rate ±1000 ppb, endpoint
residual ±1000 ns. Same recorded kernel boot and restored original
binding do not prove continuous hardware counter operation between
separated windows; the qualified tracker requires that independently.
IPQ first raw873194610, last2463462504, elapsed host5885235192598 ns,
one wrap, extended last6758429800, advance5885235190 counts.
QCN first873193774, last2463359278, elapsed5885132802431 ns,
one wrap, extended last6758326574, advance5885132800 counts.
All-pair necessary source/host rate intervals under those residual
assumptions: IPQ -0.780958..-0.164991 ppb; QCN
-0.969779..+0.032971 ppb. Exact nominal phase intersection for all
40 IPQ reads is empty by 970 ns; QCN intersection 194 ns.
These are conditional relative-rate observations, not absolute
calibration, constant affine fit proof, or rated oscillator limits.
The sparse original replay exercises both wrap extensions and fits
an uncertainty envelope; a short 150s continuity policy rejects
the actual long gap before any mutation. No inference of reset
from time alone. Host-arrival minus firmware-global remains an
uncalibrated delivery relationship; passive long window 45664412138..
45664424636 ns, prior traffic max45668509065 ns. No simultaneous
firmware-to-host measurement inferred from that difference.

278 selected regression tests, strict Clippy passed at 917904fe.
Exact AArch64: all three objects compile; mac80211 max1744 B and
ath12k max1952 B, adapter existing RX admission2208 B only.
ReferenceWindow allocate1216/observe1152/fit320 B, native read96 B.
No new violation. Reconciled current main 407fa1f9 in 2e4c759b,
no merge conflict. The live scheduler now separates implementation
#224 (no unmet dependencies) from actual native physical acceptance
#410 (requires merged #224 and #311). Submit implementation to
the original serial validator, do not claim #410, do not advertise
PHC. Typed PPDU #259 and concrete group composition #355 retain
separate ownership. Actual native WMI exchange, fractional phase,
calibrated TX/RX boundaries, device continuity and userspace PHC
semantics remain physical/upper integration requirements.

## 2026-12-10 — independent combined clock/PPDU integration preview

Branch integration/clock-ppdu-20261210 is a separate preview, not
an alternative publication gate. Both original serial candidates
remain under the coordinator: #224 job 228 source 4b0f5b90,
#259 job 230 source 99a25b8d. e43adb68 merges those exact sources,
preserving both distinct original typed events, native CE5 versus
negotiated HTC framing/credit handling, and all independent CE tests.
a29d04fa removes duplicate payload conversion helpers.
9d785153 updates the PPDU regression to the corrected original WBM
buffer_timestamp name. No duplicate clock or PPDU parser or accounting.
05539279 reconciles published WMI echo main 96fcc41a, preserving
its original receipt ownership, tests and native codegen probe;
d71ce625 factors the enlarged ingress conversion.

c8f8ad1e adds PacketField::PpduStart and PacketEvidence::ppdu_start
from LocalReport's validated common/physical ingress. The full64
start is extracted only when the original high word exists, distinct
from the 32-bit report-header timestamp. Exact one-microsecond raw
count scale is checked at PacketBinding construction. No automatic
clock-domain selection or RF boundary from a physical radio selector.
Transport::inspect_wbe_ppdu checks original boot, active published
subscription and independent wire/physical route before returning
LocalReport; existing peer-specific lookup reuses it. Controller::
inspect_wbe_ppdu_start parses the explicitly selected WBE profile,
then copies value-only evidence under original ingress admission;
no peer lock, raw MMIO owner, hardware mutation or allocation in
the new path. Original protocol.receive receives the exact controller
boot separately from Event and CpuPacket. Qualification and mapping
fit happen outside ingress ownership. The original boot remains
mandatory; a later generation cannot reuse the evidence.

Original full PPDU regression fixtures (all 392 bytes, extracted
from verified capture envelopes, not regenerated from expected values):
- Positive receipt beacon-monitor/htt/reports.bin SHA256
  d9ee8e56b36ab90666049b77591e1eabae6f61bd23d7719a85c1847e6045433e:
  IPQ payload6712 PPDU192 SHA256
  56af99ca4e1c00b2f1dbe7bbce8047d3f77c919e8d2461c93cb2b32039874fac;
  QCN payload40444 PPDU2097374 SHA256
  8ced08e4249507bbc66fec227dba266f9d298bcb16d2d920b83f281a0d0b2d2f.
- Negative receipt combined-capture/run-1728/beacons/htt/reports.bin
  SHA256 2674cead983e58f1a9143410bcc967919c4ab5e1a3e612b4834979d82657d5f0:
  IPQ payload4912 PPDU47 SHA256
  4c4894be98562b20816f4f1ebd1dd00a7caf49cf1746d90bafffc0dbd25c3d6f;
  QCN payload30928 PPDU2097239 SHA256
  57ad12295964fbc36cad6fec2afcbcc982a19a90cacfbc2dd8936d645d337ba3;
  held-out IPQ payload15520 PPDU59 SHA256
  71355044739ab78d0fee31a3ebe601fdc456e383db3b09d26a3e73a386a12dae.
  a4f7c949 and 49c1264f replace previously manually decoded start
  integers with actual typed PPDU evidence; fitted mapping projects
  original held-out packet via Mapping::project_packet under explicit
  test-only clock uncertainty bounds and Boundary::Unknown.

3085cafe/26ed8756 adds bounded clock_beacon_replay diagnostic,
explicitly scoped to the independently observed WBE integer-offset
profile and one associated capture/witness receipt. Uses the single
Capture/LocalReport/PacketEvidence/Beacon decoder chain, independently
supplied BSSIDs and frequencies, actual raw low-first offset field,
explicit IPQ/QCN distinction, unique match and duplicate rejection.
Offline source IDs are only receipt-local placeholders, not actual
hardware incarnations. No host arrival proximity, fitted correction,
fractional compensation or RF boundary inferred. Original replay:
positive 388 records/10 offsets, +1475309339838 us, 195 candidate
beacons, 30 IPQ +29 QCN unique matches; negative 306 records/10
offsets, -2071902 us, 194 candidate beacons, 30+30 unique matches.
All 119 previously independently observed air matches reproduce
through the Rust path, no new physical capture. Output receipts:
stock-1915/ppdu-decoder-replay/beacon-monitor-typed-beacons.txt
SHA256 36c7da79ddd119624de1c1e2d21527c410dd6db296493fe78edd3890d902a6c5,
combined-capture-run-1728-beacons-typed-beacons.txt SHA256
676a66509ad5be9d2bbc4422793387a034aef99212f72af8aec6cb3fedd824e4.
Invocation:
cargo run -p wireless-ath12k --example clock_beacon_replay -- CAPTURE WITNESS 2412 705a6f5abb16 5975 4e5a6f5abb16

Pre-echo integration at 9d785153: 324 focused tests passed.
42 latest clock tests + one replay example test and strict Clippy
passed before held-out and echo reconciliation. Exact AArch64 at
c8f8ad1e: shared MAC 451 frames max1744 B, ath12k 848 frames
max1952 B, adapter1269 frames max2208 B (unchanged existing
rx_skb::admit_packets issue #357). New transport inspect48 B,
user inspect1120 B, native controller start/user inspect464 B.
No new violation. Final combined echo regression/ARM64 checks
recorded separately below. Native #311/#410 remain actual hardware
gates; no PHC advertisement or calibrated fractional-phase claim.

Final combined echo regression/ARM64 checks (2026-12-10, Warsaw):
- Main 96fcc41a merged at 05539279; dispatch reconciliation d71ce625.
  Pinned nightly managed sccache focused host suite: 331 passing tests,
  strict Clippy -D warnings passed. Includes held-out original beacon
  mapping. Additional interleaved PPDU/offset/snapshot/echo ingress test
  at 48926152 separately passed, including strict ce_owner Clippy
  (332 total distinct focused regressions).
- Exact AArch64 object rebuild: shared MAC 451 functions/max1744 B,
  ath12k 854/max1952 B, adapter 1273/max2208 B; sole oversized frame
  remains pre-existing rx_skb::admit_packets (#357). Transport original
  PPDU inspect48 B/user1120 B; native controller start/user464 B.
- Integration preview is not a serial queue publication or hardware
  qualification. Handoffs: #224 comment 7601568971, #259 comment
  7601569772, #355 comment 7601570681. No hardware operations or
  coordinator-owned queue mutations. Retain the preview branch for
  reconciliation of the independently queued candidates.

## 2026-12-10 23:13 Warsaw — serial publication recovery

Job 228 failed on two shared-file merge conflicts after WMI echo
publication. Official recover reassigned the original source 4b0f5b90
to wr-clock-reconcile-20261210-2300. 6bdd9bdd reconciles main 354483c1,
preserving all original clock and echo regression bodies;
5a1d1e15 factors the combined ingress conversion with a single
payload extent constructor. Pinned nightly managed sccache: 319
focused host regressions and strict Clippy passed (job_03baace0ae54).
Independent #259 recovery is under wr-ppdu-reconcile-20261210-2253;
combined integration preview 88161332 remains available for follow-on.
The previously observed RX admission 2208-byte frame is addressed by
main 1ac19063 (published in 9f396afc with #249). The current #224
candidate merges cleanly with that main. The #249 exact full stack
audit reports 2781 functions, maximum 2032/2048 bytes.
No Wave7 operation: the critical #404 owner has its active and held
hardware lease. Do not equate implementation publication with #410.

Exact target rebuild at 2f4f5dec on main 9f396afc with published
bounded RX split: all five AArch64 objects pass the 2048-byte stack
gate. IEEE80211 69 frames/max544 B, cfg80211 225/max1456 B,
mac80211 452/max1744 B, ath12k 861/max1952 B, adapter
1299/max2032 B (2906 total). Actual kernel stack audit succeeded
(job_bee6cdaacceb); the previous RX2208 B violation is resolved.
Original 319 hosted tests and strict Clippy at 5a1d1e15 passed.
Re-submit through original serial validator, no physical acceptance
claim. #259 recovered source 32c8d7b0 is queued independently.

## 2026-12-10 23:45 Warsaw — complete original reference corpus replay

Combined integration preview reconciled exact #224 recovery 6c352718
and #259 recovery 32c8d7b0 with main 939f209a (calibration, MU-EDCA,
bounded RX stack fix, MT7925 FTM engine). Merges 3e3dabd4, b311fd73,
661eb767, efef0c10 preserve all independent typed ingress and tests;
414 focused host regressions and strict Clippy passed (job_18ea55f5960e).
#259 separate worker recovered the strict format-argument failure at
1df9a759, brought into preview as 4e63de86; #224 queued job237.

a82476c3 introduces clock_reference_replay, using the original
Capture decoder, TqmReferenceTracker, TqmBufferBinding and exact
CompletionObservation projection rather than an independent wrap or
affine implementation. Bounded input files and reference count,
explicit chronological continuity, original aperture-valid and
unchanged selector observations; independent receipt-local member
identities; no inferred hardware generation or transmitter. WbmRecord
timing_evidence uses its private status-only decode and the same
PacketEvidence::tqm validation, never exposing the omitted DMA
address/cookie. Original IPQ/QCN status fixtures check exact raw
buffer/rate TSF values, both same QCN physical ring, invalid-detail
and internal-error rejection (868b5838). 12 integration tests and
strict Clippy passed (job_fdf02ab94b44).

Complete replay of four original captures, source hashes and
original boot in the earlier long-baseline record:
clock_reference_replay 6000000000000 1000 1000 100000000 CAPTURE...
(6,000s gap, +/-1000ppb device/host rate, +/-1000ns reference
residual, 100ms buffer age, 1024-us scale with 0..1023999ns
stamping residual, all explicit test hypotheses).
40 independent original reads per physical member, one raw32
wrap each; IPQ final6758429800, QCN6758326574. Fitted host/source
relative drift integer envelope IPQ[0,1]ppb, QCN[-1,1]ppb; opposite
orientation from earlier source/host necessary rational intervals.
Original WBM 7 IPQ firmware-status only; QCN 59 total, 9 firmware
status only, 50 valid TQM entries projected, 0 outside horizon,
0 unresolved. All 50 consistent with stated hypotheses; coarse
modular age 2..19 bins, not calibrated packet lifetime or RF end.
Longer independently fitted horizon includes four valid observations
outside the previous short receipt. Output receipt:
stock-1915/ppdu-decoder-replay/typed-reference-long-baseline.txt
SHA256 b29df05c00ff720e40c4538126d94f737027d59cec10779bef8e11147e717784.

Compact regression fixture (fb8960c5) retains all 146 exact original
register and WBM record headers and payloads, original order, from
the same four hash-verified WRPPDU3 receipts. Only the envelope
count is regenerated after selecting these records; this is a
synthetic selection of original bytes, not a physical capture.
tests/fixtures/wbe-clock-register-wbm-long-baseline.bin, 9992 bytes,
SHA256 dd9f9f0029e62b6fa243cfeef3cf82f5cc1b55a84f9c0fa65eb7808eb3824c3e.
40 IPQ register, 40 QCN register, 7 IPQ WBM, 59 QCN WBM.
Regression checks original interior extended coordinates and actual
host read brackets, expired short continuity, exact 50/50 projection
and incompatible 1ms age (436257b6); final verification below.
No physical operation, no inferred calibrated absolute timing.

Final combined verification: exact full ARM64 stack audit passed
(job_fe8ba0018fa6), 2924 functions across five objects:
IEEE80211 69/max544 B, cfg80211 225/max1456 B, mac80211
452/max1744 B, ath12k 874/max1952 B, adapter1304/max2032 B.
Native controller PPDU-start/user inspect464 B, direct TQM
reference read96 B. No oversized frame remains. Final original
146-record replay regression and strict example Clippy passed
(job_18e22a9c9a24), including exact 50/50 projection, original
bracket overlap and rejection of all 50 under incompatible 1ms
maximum age. 416 distinct focused tests (414 earlier combined,
one new WBM evidence regression, one new corpus regression).
Latest main cfd26211 changes only CI workflow pins since prior
main939f209a. Preview remains separate from serial publication.
## 2026-12-11 00:35 Warsaw — strict-lint publication recovery

Recovered failed serial validator job 237 on main ba42384f, exact
implementation candidate dddb5ee28038d7c084b62884ea0e0216dc18c43a.
Instance reference-resolution APIs now use resolve_reference(s), with
explicit must-use reasons and borrowed Mapping parameters. All-target,
all-feature strict Clippy for ath12k/mac80211/mt7925 passed. 220 focused
host tests passed (9 binaries), including CE ownership, clock telemetry,
clock correlation, WBM, monitor MPDU/telemetry, echo and calibration.
Actual 6.18.64 AArch64 Kbuild passed: ath12k 861 functions max 1952 B,
adapter 1299 max 2032 B, mac80211 454 max 1744 B, limit 2048 B.
Exact receipts: quality/clock-recovery-20261211-0009 on Asus.
No hardware changes. This is implementation publication, not #410
physical acceptance.
