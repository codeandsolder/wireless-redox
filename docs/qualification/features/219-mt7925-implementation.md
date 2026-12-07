# MT7925 FTM evidence and software interface (#321, parent #219)

Status (2026-12-07): recovered internal timing-input prefix, RAM diagnostic structures and
classic FTM feedback storage/serialization scale; implemented read-only
typed decoding, diagnostic wire correlation and explicit projection to
the common ranging observations. The normal host FTM MCU
request/result/abort ABI and capability negotiation are **not established**.
No command is sent by this module; no capability is advertised.

## Evidence provenance

Acer: `/home/jan/analysis/mt792x-20261202/wyse/full-capture-20261202/`,
RAM build 20260813113118, patch 20260813113015a.

| Captured region | SHA-256 |
| --- | --- |
| 02200000.bin | 83879f4f7ecc02ba1ffe3747f64126a56b51acfa9c3af25d966208db485d85b5 |
| e0000000.bin | 57ededf01a7695f8dd43184387b46e63b98b8026760c65ded267a51769543c03 |
| 00400000.bin | c3af38ed6227eea5b09776dd58c71992c93f206e1199e4d1d819b9b1e017a0fd |

Earlier idle data-region capture:
`/home/jan/analysis/mt792x-20261202/wyse/regions/02200000.bin`,
SHA-256 a559fee37a1f61b1304d24828d1fbf400fe764a3778c41203696d6e9d195deed.
Both 458752-byte data regions contain state 1, selector 255, role 0;
all decoded peer and timing-workspace fields (including the outgoing
tokens and received remote feedback) are zero. Neither capture
contains an active ranging exchange. The regression fixture preserves
exactly those decoded bytes, not a fictional active hardware trace.

Disassembly exports and reproducible headless scripts:
`pp16-analysis/ftm-321-20261207/` in the full capture directory.
Original analysis project: `pp16-analysis/cnm-followup/ghidra-raw/MT7925PP16Raw`.
The analysis-only PP16 decoder retains unresolved EXEC.IT dictionary
instructions, so the surrounding ordinary instructions establish offsets
and some arithmetic, not the complete algorithm.

## Recovered structure and call chain

- State-name table 0x0221a758, 18 entries (NULLBOT, IDLE, INITIATOR,
  SCAN, INITIATOR_REQ_CHANNEL, INITIATOR_SET_CHANNEL, INITIATOR_NEGO,
  INITIATOR_BURST, INITIATOR_MEASURE, INITIATOR_SCHEDULE,
  INITIATOR_TERMINATE, RESPONDER, RESPONDER_SCHEDULE, RESPONDER_MEASURE,
  TM_DONE, INITIATOR_SEARCH, INITIATOR_INACTIVE, INITIATOR_LISTEN).
  FSM 0xe00a90cc reads/writes global state at 0x02267e48,
  uses the 14-entry table at 0x0221a488. Role at 0x02267a34
  (2 initiator, 1 responder), selector at 0x02267e4c. Separate dual
  17-entry dispatch tables at 0x0221a4c0 / 0x0221a504.
- Peer context base 0x022677d8, 0x200-byte initialization at 0xe00a8682.
  Active byte +0, selector +8, address +0x2a; lookup by address at
  0xe00a86b6 and by selector at 0xe00a86ec. Pending selector +0xa8,
  committed-pair validity +0xa9, pending bookkeeping +0xaf.
- Receive-side dispatch 0xe0098c66/0xe0098c6c selects internal type 4
  and calls 0xe0086156 -> 0xe0061392. This is not host MCU command 4.
  The latter calls metadata parser 0xe0060d00, then timing computation
  0xe00607da at 0xe0061436. The same original input pointer is passed to
  both. The parser reads flags +2, words +6/+8, copies address from
  +0x0c (2 bytes) and +0x10 (4 bytes); when flags bit 10 is set it
  reads the optional halfword +0x0e. The writer loads +5, +0x14
  (32 bits), +0x18 (16 bits), and +0x1c (32 bits). Therefore a
  40-byte prefix is independently decodable: the intervening helper
  at 0xe00613e4 receives the same original input pointer as a1.
  At 0xe0060c62–0xe0060c82 it reads input +0x24 as a word,
  +0x26 as a halfword and +0x27 as a byte, storing the four
  original bytes in workspace +0x151..+0x154. The meaning of
  those four lanes is not yet independently established. Neither
  complete descriptor size nor a host MCU event envelope has
  been established.
- Hardware workspace base 0x0225d994, cleared for 0x180 bytes by
  0xe0060e72. Address +0x119, status +0x114, selector +0x126,
  pair-ready byte +0x14a. At 0xe00608e0–0xe0060908 the writer compares
  existing low words and stores two pairs of low32/high16 at
  +0x13c/+0x140 and +0x144/+0x148, setting ready=1.
- Consumer 0xe00aa070 checks the peer (address in initiator mode, selector
  otherwise), full-width ordering against the previous peer values,
  role-dependent ordering and status. At 0xe00aa17a it requires matching
  pending selector and ready==1. It copies prior stored values to
  +0xd2/+0xd4 and +0xd8/+0xdc, then copies workspace +0x144/+0x148
  to peer +0xb4/+0xb2 (first), workspace +0x13c/+0x140
  to peer +0xbc/+0xb8 (second). It sets +0xa9 and can clear it when
  consistency checks fail; then clears pending selector and flag.
  0xe00a8710 has an alternate callback with the same selector/ready
  checks and pair layout. No independent previous-pair validity is proven.
- The writer performs signed correction and role/mode-dependent processing:
  0xe0060830–0xe0060938 includes signed coefficients, shifts, and
  carry/borrow propagation; 0xe006093a–0xe0060a70 includes multiplying
  a split value by 25, signed correction, a 200-derived term, and
  other offsets. It also conditionally adds/subtracts table-selected
  values at 0xe006087c–0xe00608de. This is evidence against assuming
  the stored values are uncorrected raw counters. The oscillator, physical accuracy and correction key remain unknown.
  The nominal reporting scale is established below.
  Internal hardware register helpers are in 0xe00ac810–0xe00acab8;
  there is no reason to expose or write their MMIO through this decoder.

The indexed names and active/valid/selector checks are not equivalent to
nl80211 capability or actual successful FTM traffic. The diagnostic
command handler `diag_ftm` at 0xe00a9f58 is a distinct internal
configuration/diagnostic route.

## Normal host ABI remains unresolved

Related MT6897 vendor headers/source (Acer
`/home/jan/build/wave7/mt7925-scan-source/vendor-mt6897/`) define
unified RTT command/event 0x5d with query/start-stop and capability,
result, done tags. These are useful leads, not verified MT7925 ABI.
Reference hashes:

- nic_uni_cmd_event.h: 498b64a9901ac3721bd49e9d6be0466d9767737e8fb28610cd3f53add2bcdcad
- wlan_lib.h: 0a178d65b6bb3a9787c25f10050e41232c05d2d1b64939bf28bf15238dd0c41d
- nic_uni_cmd_event.c: 7d13a754c28dee9dd28ec2e70d1b70a5a3ec0b14ac35f28ceba5452abdc5f23b

The captured patch has not established that command/event family,
a capability response, or a request/result/abort exchange. No codec
for an unverified host protocol is registered, and no experimental
command or RF configuration is issued. Do not equate 48-bit storage
with the 1 ps unit in the standard on-air FTM frame; the nominal
reporting conversion is recovered below.

## Native interface

`wireless_mt7925::ftm` implements the checked receive-record prefix and
revision-specific RAM capture decoder. It retains raw flags, future state
codes, input ticks, current and previous stored pairs, and workspace
values separately. The workspace readiness gate is not proof of commit.
The only projection to shared `ranging::Observation` requires a
committed peer pair, matching peer address and both local and global
selector, exact interface/link/peer identity, explicit local role pair,
48-bit counter, original exchange identity and external
uncertainty/correction evidence. Unknown correction provenance is
preserved, so shared calibrated qualification rejects it. A snapshot
cannot establish event freshness, exchange identity or deduplication;
the existing session owner must establish these independently. There is
no second session or counter implementation.

Focused behavior tests cover both archived idle snapshots' decoded bytes,
truncation, split-word carry boundaries, original receive prefix and
optional field, distinct prior/current/workspace pairs, readiness,
identity/clock/role rejection and unknown provenance, modular 48-bit reporting conversion and raw remote
feedback comparison with an independently constructed IEEE frame. Active samples
are synthetic layout fixtures, not measured distance or firmware parity.

## Remaining scope

1. Recover verified MT7925 host command dispatcher and actual capability,
   request, result, abort and completion messages. Match by firmware
   revision and captured bytes rather than the related-chip header alone.
2. Establish the actual counter rate and correction-stage uncertainty
   (nominal reporting conversion now recovered), qualify timestamp roles
   and bind to exact
   exchange/radio/channel/session identity. Only then qualify via the
   shared arithmetic in #262.
3. Parent #219 owns cooperative known-distance hardware qualification,
   production PMSR integration and capability advertisement.

## Windows host-driver cross-check (2026-12-07)

Official Microsoft Update Catalog entry `a51d5654-965a-4cfb-9cc2-e06eb3a7cb5c`
identifies MediaTek Wi-Fi 7 MT7925 Wireless LAN Card, version 26.40.3.70,
PCI VEN_14C3 DEV_7925 SUBSYS_E0FF17AA. The CAB includes the driver and
MT7925/0717 INF device matches. This is a separate September 2026 driver
and firmware distribution, not the August captured firmware's exact build.

- Catalog: https://www.catalog.update.microsoft.com/ScopedViewInline.aspx?updateid=a51d5654-965a-4cfb-9cc2-e06eb3a7cb5c
- CAB SHA-256: `972f3801b472a095d09e5d653b39332f4285e6f9b55e7641b92560e897134ca2`
- `mtkwecx.sys` SHA-256: `5d6fdf9ae826a22ee2f504a6a23ac800372e0d2e3f8207184b06cd59696c63e2`
- Acer artifact directory: `ftm-321-20261207/windows-driver` beneath the captured firmware's `pp16-analysis` directory.
- `ExportWindowsFtm.java` and `ExportDispatch.java` generate `ftm-xrefs.txt` and `dispatch.txt` from the saved Ghidra project. `extract_wdi_table.py` validates the PE hash and exports `wdi-task-table.txt` directly from its file-backed sections.

The FTM names are not evidence of an implemented WDI operation:
`0x14008cd94` names task `0x88`, `0x14007ad6c` names completion
`0x40050089`, and `0x14008d078` classifies `0x88` as a task.
The ordinary request handler at `0x140081b80` routes classified tasks to
`0x14008d820` (log name `MTCxTaskSendCommand`). This iterates a table
at `0x140297d70`, stride `0x76`, count u16 at `0x1402984d0`.
The file-initialized table contains 16 records, IDs
`09 0a 11 04 06 07 5a 0b 08 64 05 0e 0f 66 69 ff`.
There is no `0x88` entry. The no-match branch at ordinary IRQL completes
the request with `0xc0000001` (unsuccessful). Thus the static ordinary
WDI dispatch does not expose an FTM handler. This does not exclude
runtime table changes, a separate vendor-specific path, another driver
revision or the firmware's internal timing implementation.

Evidence hashes:

- `wdi-task-table.txt`: `e414581807044525cd32f5c9686654cc8e8522001c03e38f8028bca1ddf632c6`
- `dispatch.txt`: `ed2f4c2ab0cf881a8b0752f87925be04e1e5029e01c4850ca7eaaa899ad8c530`
- `ftm-xrefs.txt`: `ddb24fb5615d5c7428167bf0c4bea5256a5ba8ba80c997257c21cb3799145037`

No Windows binary was executed. Do not copy the OS-level task identifier
or the related MT6897 RTT identifier into the native MCU command enum.

## Recovered classic FTM wire representation (2026-12-07 follow-up)

The responder TX function at 0xe00a8ad6 is reached by the action-frame
send path 0xe00a8d38 -> 0xe00a8e80 (the responder FSM measurement step
at 0xe00a9442 calls it with the responder selector). It writes Public
Action category 4 and FTM response action 33 at frame +24/+25
(0xe00a8b4c–0xe00a8b56). It copies peer bytes +0xb0/+0xb1 to current
dialog and follow-up token fields +26/+27. It clears the committed-valid
flag before serializing; consequently a RAM capture after transmission
need not retain a valid local measurement.

The two timestamp fields are serialized from peer +0xb4/+0xb2 and
+0xbc/+0xb8 respectively. At 0xe00a8b6e the multiplier is **250**;
0xe00a8b7e–0xe00a8bb4 and 0xe00a8bb8–0xe00a8bee multiply the low
32-bit lane, add the carry to the multiplied high lane, and store
six consecutive bytes at frame +28 and +34. The repeated opaque
PP16 ID 0x2db occupies the high-byte extraction slot; its complete
dictionary encoding is not independently recovered. The surrounding
mul/mulhu and byte stores, matched to the standard 48-bit field layout
and the inverse receive-side lane assembly below, establish the nominal
multiplication and modulo 2^48. The standard FTM reporting tick is
1 ps (IEEE 802.11-2020 §9.6.7.33 and 802.11-2016 Eq. 9-4), so this
path implies **250 ps per stored tick** (4 GHz nominal effective
reporting rate). This is a reporting conversion, not an oscillator measurement
or physical uncertainty bound. The original source counter and fine
interpolation/calibration stages still need independent qualification.
This corrects the earlier draft-based 25 ns interpretation. Actual
AX200 relative intervals of about 115 µs and MT7925 workspace
differences of about 456,000 counts are consistent with this scale,
but do not establish matched or committed timestamp pairs.
Both error words in this TX path are explicitly set to zero
(0xe00a8bf2–0xe00a8c06), i.e. *unknown*, not zero error.

The receiver at 0xe00a9c20 checks action 33, finds the peer by transmitter
address (frame +10) and scatters the original frame fields as follows:

| Frame offset | Peer offset | Meaning |
| --- | --- | --- |
| 26 | 0x108 | Current dialog token |
| 27 | 0x109 | Follow-up token |
| 28–31 | 0x10c | Remote TOD low 32 bits |
| 32–33 | 0x10a | Remote TOD high 16 bits |
| 34–37 | 0x114 | Remote TOA low 32 bits |
| 38–39 | 0x110 | Remote TOA high 16 bits |
| 40–41 | 0x118 | Original TOD error word |
| 42–43 | 0x11a | Original TOA error word |

The error words are copied only after peer selector +8 matches the
global selector +0x474 (0xe00a9cdc–0xe00a9d04). The incoming fields are
not the locally measured T2/T3. The native diagnostic decoder preserves
these independent sources and uses the existing checked FTM parser
to compare an independently captured frame, including source address,
original tokens, all timestamp bytes and both error words. Equality
does not establish freshness, exchange identity or calibration.
A zero follow-up token remains absent feedback; reserved bytes are
still comparable for diagnostics.

The initiator estimator at 0xe00a9a48 checks the local committed flag
and received dialog/follow-up bookkeeping, rejects repeated values,
then subtracts the two remote **low 32-bit** words and two local
**low 32-bit** words. It uses absolute signed differences and the
constant 250 before subtracting and halving (opaque PP16 0x1e5 occurs
at the scaling operation). It updates the saved remote fields and
counts samples; positive estimates are accumulated for the first four
samples and subsequent estimates are accepted only in a narrow
window around the current value (0xe00a9bf0–0xe00a9c0e). This is
useful evidence about the original design, not an appropriate
replacement for the native shared signed, full-width modular estimator.
The consumer at 0xe00aa110–0xe00aa15c applies opposite ordering checks
in initiator and responder modes. The responder wire builder establishes
the first value as TOD and the second as TOA for that path; the
native observation adapter continues requiring explicit independent
role provenance rather than guessing based on numeric order alone.

Artifacts on Acer: `ftm-321-20261207/host-dispatch/` under the original
capture analysis. Headless scripts ExportFtmResponse.java,
ExportFtmPeerRx.java, ExportFtmAir.java, ExportFtmCallers.java; direct
call candidate scanner scan_direct_calls.py (halfword scanning yields
false positives; compare actual decoded instruction boundaries).

- response.txt SHA-256 b67daa7c22a1932d1b886527d753a95b28edbd63544d1c94639ac343bdb968d7
- peer-rx.txt SHA-256 44f82ef16d61cb5441c8622bff55a8f0114c2d360f58e3b4c4fb23f10a5bfed7
- air.txt SHA-256 32c50608820bb70d441804260a1aedd2659431c847c8aa4c748c1cd170ebf85b
- callers.txt SHA-256 0842eb40305bfe2ba477a21a20121f6e87bc7be4e0d2bafce50299d9c76484d8

## September image cross-reference

Extracted MT7925 patch and RAM payloads from the official Windows
26.40.3.70 distribution's MTK- container on Acer (windows-driver/firmware).
RAM build 20260919161358, SHA-256
c7552f9dbfb0c72e048ae8752fd484196f3a1d71b7a59c95097f7467fbeb1523;
patch build 20260919161218, SHA-256
1c0849e58068ba5af378ca760ccd765f0a55e3525157621a64b03207e5dce546.
All four downloadable RAM regions retain identical load addresses,
lengths and encryption flags to the August build (0x0090d000/0x12d90/0x21,
0x02212800/0x5d7d0/0x01, 0x00404000/0x7fd0/0x01,
0xe0026c00/0x913d0/0x01). The 0x00404000 payload is byte-identical.
Other encrypted payloads differ. The September image omits the August
non-download 0x4a340 region. No decrypted September code is available
from this distribution; unchanged region geometry does not establish
unchanged object offsets or MCU command support.

Eight focused behavioral regressions and strict Clippy pass. The
new scale is exposed only as nominal diagnostic conversion and raw
received fields are kept separate from local observation qualification.

## Confirmed action dispatch and TX token lifecycle

The direct call at 0xe00867bc enters 0xe00a9f0e. That dispatcher
checks the receive object, combines its +0x40 halfword and +0x35 byte
for a length gate, then loads the frame pointer from +0x38 and reads
frame byte +25. Action 32 invokes 0xe00a96ce; action 33 invokes
0xe00a9c20. Both recognized paths subsequently call 0xe0028a48 with
the original receive object and argument 1. This establishes separate
firmware-side management action request/response entry points, not
an MCU host command interface. The category gate in the outer receive
path is not independently established by this slice.

The TX completion routine at 0xe00a9e12 checks the global FSM state
13 and peer ownership. At 0xe00a9e64–0xe00a9ee2 it conditionally fills
peer +0xa8 from completion object +0x3f, then examines status bits
16–19. The flagged paths set peer +0x15c and clear +0xa8. Only the
unflagged path copies the current dialog byte +0xb0 to follow-up
+0xb1; all paths in this branch increment +0xb0 modulo 256. At
0xe00a9ee6 it optionally invokes the internal timing routine and
then transitions through state 12. Do not equate this byte-level
bookkeeping with proof of valid, calibrated host-visible measurement.

Reproduction: Acer `host-dispatch/ExportFtmActionDispatch.java` and
`action-dispatch.txt`, SHA-256
526856baea2d9bceef61755785cdb310d12036d24a9867c4b3c6921fcce87441.

## Diagnostic host dispatch boundary (2026-12-07 follow-up)

Captured data region has two distinct chip-config registries. The
40-byte diagnostic table at 0x02228600 has 80 entries (u16 count
at 0x0222e1ba); the 52-byte config-value table at 0x02229280 has
253 entries (u16 count at 0x0222e1bc). The `ftm` entry at
0x02228dd0 contains handler 0xe00a9f58 and metadata byte 7.
Both captures have the identical entry. The dispatch loop at
0xe00a4bb8–0xe00a4bc6 uses the first base and count. The path
0xe00a5406–0xe00a54c8 compares the textual name, checks argument
metadata and invokes the per-entry function pointer from record
+0x20. It logs the original name `wsysCfgChipUniCmd` at
0xe00a54a8; the alternate table is scanned at 0xe00a4b92–0xe00a4ba4.
The response branch 0xe00a54fe–0xe00a5536 allocates 0x15c bytes,
writes tag 2, length 0x14c, and uses event ID 7. These agree with
the chip configuration event in the related source, not a dedicated
FTM report event. The existing MT7925 host driver uses unified
command 0x0e, tag 2 for textual chip config. Do not treat the
diagnostic command as the standard ranging request/capability/result
protocol. The origin of the normal 0x0e dispatcher in ROM/patch is
not established. No command was sent.

The RX metadata extension and exact global peer/interface/link
ownership checks are now implemented and covered by focused tests.

### Initiator estimator diagnostic state

The two idle captures have zero in all of the following fields. The
read-only decoder now retains them independently from committed
local timestamps and received remote reports:

| Peer offset | Width | Interpretation |
| --- | --- | --- |
| 0xaa | 16 | Frame-count field used for burst termination |
| 0xac | 16 | Remaining bursts, decremented at a burst boundary |
| 0x128/0x129 | 8 each | Last processed remote dialog/follow-up |
| 0x12a/0x12c | 16/32 | Last processed remote TOD high/low |
| 0x130/0x134 | 16/32 | Last processed remote TOA high/low |
| 0x160 | 32 | Raw estimator output |
| 0x170 | 32 | Frames processed, including invalid estimates |
| 0x174 | 32 | Accepted positive/in-window estimator samples |
| 0x178 | 32 | Initial four-sample sum |

Evidence: 0xe00a9960–0xe00a99f2, 0xe00a9aa0–0xe00a9b00,
0xe00a9b36–0xe00a9b68 and 0xe00a9bf0–0xe00a9c0e.
The historical remote fields are copied on the common path after
the invalid branch, so they do not prove an accepted measurement.
The internal estimator can retain a nonzero stale output or counters
when the current local pair is invalid; the native measurement
projection never uses this output as a calibrated distance.

Reproduction: Acer analysis folder named above; hashes of the
additional disassembly evidence:
- host-dispatch/chip-dispatch.txt: 5f6541b111346dcb13aebb0dbb8d1a2545a682185b6b501ee6f79862a06a4da0
- host-dispatch/chip-table.txt: 77d982b6793577658fdfeb465d1c9c2402d8cfac1d9555e265f51700c751996a
- timing.txt: f15fa1e76b20e1a0827b0f82b309a252a40b1b0334366e90086059747fe652e6
- helpers.txt: ed295a0efadd6f81fbdf80db6d7f398cf742ea82289acf8cacea6d07b36bf511

Nine focused regressions pass after extending the decoder and
ownership checks. No transport command or RF measurement was issued.

## NAN ranging host-interface cross-check (2026-12-07)

Actual upstream MT7925 code pinned to Linux commit
`292ac9b693fa0ccb541abb54c60a8507507ce364` defines unified NAN
command/event ID 0x56 (`mt76_connac_mcu.h`). The `UPDATE_CRB` command
(tag 10, `mt7925/nan.h`) includes `is_use_ranging` and a separate
`comm_ranging_timeline`. Both actual callers in `mt7925/nan.c`
(lines 992 and 1148 in this revision) explicitly set
`is_use_ranging = false`. Its incoming event enum lists tags
19, 39, 43, 59, and 60, not a ranging-completion event.
This establishes a reserved NAN ranging configuration shape, not an
implemented FTM operation or standalone RTT command ABI.

The related MT6897 vendor header defines NAN command tags 14
(`RANGING_REPORT_DISC`) and 15 (`FTM_PARAM`), and event tags 12
(`FTM_DONE`) and 13 (`RANGING_BY_DISC`). These are search leads only:
none is established as supported on this MT7925 firmware. The captured
MT7925 strings `wifi/custom/feature/nan/nan_discovery.c` and
`wifi/open_core/wificore/mlm/nan_txm.c` do not independently establish a
ranging command path. A halfword-aligned candidate scan found 60 direct
calls to the recovered unified-event constructor at 0xe002eed4; none
had an immediate `addi a1,zero,0x56` or `addi a1,zero,0x5d` within the
preceding 96 bytes. This limited negative check does not exclude
indirect callers, PP16 instructions, register-computed IDs or ROM code.
No experimental commands were sent.

Source and scan artifacts: Acer FTM analysis directory above,
`host-dispatch/upstream-nan/` (pinned source files and `sources.sha256`),
`host-dispatch/event-call-candidates.txt` (generated by
`scan_direct_calls.py e0000000.bin e0000000 e002eed4 e002eed8`).

- `nan.c`: d351523a801685bd7b3de89873244217be27f01fabf69c8428cd116f9d9a6faf
- `nan.h`: e2f0606143a77329e091b970fb34f911f7063695a840b8eba131a7181da7efac
- `mt76_connac_mcu.h`: 505e2b6fe31c08448d777b4891bf0ab92b71144325934ddc8d2ea0abe51d9842

The normal MCU request/capability/result/abort interface remains
unresolved. Prefer obtaining actual host-side exchanges or recovering
missing ROM/indirect dispatch code to further speculative tag mapping.

## Negotiation parameter storage and independent correlation

The response parser at 0xe00a9d92–0xe00a9dde recognizes element ID
0xce (206) and scatters the nine FTM Parameters payload bytes into
peer +0x52, +0x53, +0x54, +0x56..+0x5b. The byte at +0x55 is
alignment, not part of the element. The request handler at
0xe00a979e–0xe00a97f8 uses the same destination layout, then may
replace the upper nibble at +0x53 (0xe00a984c–0xe00a986e).
The responder also has separate global parameter configuration
at control +0x282..+0x28b, used by the outgoing response builder.
Therefore the peer bytes are retained parameter state rather than
proof of immutable original request fields or negotiated validity.
Both archived idle captures contain zero in all these bytes.

The native diagnostic decoder reconstructs the nine bytes without
interpreting the padding or inventing a validity flag. A checked
comparison against the original FTM response uses the shared IEEE
element iterator and existing fixed-feedback/peer identity gate.
Missing or duplicate element 206, invalid length, malformed trailing
elements, foreign peer or differing payload bytes reject correlation.
The comparison never claims negotiated state or measurement freshness.

## Host dispatch negative evidence, expanded

The pinned Windows driver's task table now has additional static
cross-reference evidence. The table is in writable .data, but all
discovered count references are reads, and discovered table uses are
reads or address computations. Deferred task processing at
0x14008d0e0 uses the same 0x76-byte records, compares the task ID and
requires a nonnull callback before invocation. It does not have a
separate FTM dispatch path. 0x140084534 allocates parameter buffers
using the same table/count; 0x14006475c frees task buffers in a
hardcoded 16-iteration loop. This is stronger evidence that the
normal 16-entry WDI dispatcher lacks task 0x88, not a proof that
all runtime writes or vendor-specific paths are impossible.

A complete inventory of archived client-kernel-trace.txt files in
Acer's 20261120-secondary-ap-guard8/client-validation/ tree counted
22,947 valid mt7925_lab_mcu_rx records, 0 malformed, across 38 files
(34 with recorded events). Observed EIDs: 0x01, 0x0b, 0x0c, 0x0e,
0x12, 0x27, 0x29, 0x2d, 0x35, 0x41, 0x53. Every record had ext_eid
zero. No 0x56 or 0x5d event was observed. These were networking,
scan, recovery, and throughput experiments, not dedicated FTM/NAN
workloads; this does not demonstrate absence of firmware capability.

Reproducibility, under the original FTM analysis folder:
- windows-driver/ExportTaskTableRefs.java, task-table-refs.txt:
  SHA-256 9652befcb9454b2a6712d6339fcbd55ff97b2bc0610781c8f709d37c3fc2700f
- windows-driver/task-table-users.txt (ExportDispatch.java):
  SHA-256 e300276721aadbaf55f5febd52ec2f03e0803ebb1bb2c3f91596b0807c9c8982
- host-dispatch/audit_host_events.py, mcu-event-inventory.json
  (per-input hashes, counts and signatures):
  SHA-256 2f9211f5b519283d0f695515ea7d177af2ef239ffde242689df86804416f6097

Ten focused behavioral regressions pass. Normal dedicated MCU
request/result/abort/capability protocol remains unresolved.
