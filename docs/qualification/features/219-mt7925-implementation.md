# MT7925 FTM evidence and software interface (#321, parent #219)

Status (2026-12-07): recovered internal timing-input prefix and RAM
diagnostic structures; implemented read-only typed decoding and explicit
projection to the common ranging observations. The normal host FTM MCU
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
all decoded peer and timing-workspace fields are zero. Neither capture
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
  32-byte prefix is independently decodable, but neither full descriptor
  size nor a host MCU event envelope has been established.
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
  the stored values are uncorrected raw counters. The physical unit,
  oscillator, role-to-value mapping and correction key remain unknown.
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
with the 100 ps unit in the standard on-air FTM frame.

## Native interface

`wireless_mt7925::ftm` implements the checked receive-record prefix and
revision-specific RAM capture decoder. It retains raw flags, future state
codes, input ticks, current and previous stored pairs, and workspace
values separately. The workspace readiness gate is not proof of commit.
The only projection to shared `ranging::Observation` requires a
committed peer pair, matching peer address and selector, explicit
local role pair, 48-bit counter, original exchange identity and external
uncertainty/correction evidence. Unknown correction provenance is
preserved, so shared calibrated qualification rejects it. A snapshot
cannot establish event freshness, exchange identity or deduplication;
the existing session owner must establish these independently. There is
no second session or counter implementation.

Focused behavior tests cover both archived idle snapshots' decoded bytes,
truncation, split-word carry boundaries, original receive prefix and
optional field, distinct prior/current/workspace pairs, readiness,
identity/clock/role rejection and unknown provenance. Active samples
are synthetic layout fixtures, not measured distance or firmware parity.

## Remaining scope

1. Recover verified MT7925 host command dispatcher and actual capability,
   request, result, abort and completion messages. Match by firmware
   revision and captured bytes rather than the related-chip header alone.
2. Establish original counter frequency/units and timestamp roles;
   identify correction stages and uncertainty, and bind to exact
   exchange/radio/channel/session identity. Only then qualify via the
   shared arithmetic in #262.
3. Parent #219 owns cooperative known-distance hardware qualification,
   production PMSR integration and capability advertisement.
