# SAWF service-policy software phase (#337, parent #226)

## Implementation

The native shared MAC service-policy authority remains the admission, accepted-contract,
and terminal-observation owner. The ath12k adapter projects admitted firmware-delegated
entries into typed wire commands and decodes observed queue mappings. It checks the
original live associated peer, link, boot, and shared interface/peer incarnation.
Host-delegated flows do not use these commands.

- Class create/disable are SoC-wide operations, not per-flow ownership. The platform
  class owner must reserve the class, prevent incompatible sharing, and retire every
  consumer before disable.
- The class namespace is 1..128 in shared policy, 0..127 on the wire. The TID
  field is the requested TID, not proof of actual firmware assignment.
- Class interval and delay are exactly representable milliseconds; rate units and
  optional lifetime wire units require image-specific qualification. No automatic
  stock host rate inflation, guessed rate scale, or silently rounded target.
- Uplink peer latency uses relative add/subtract. The original owner must serialize
  it with peer retirement, retain the original projected operation, and reconcile or
  fence uncertain sends. Subtraction is based on the actually accepted contract,
  never a desired-only/unknown installation.
- Default-queue map/unmap is peer-wide, not per-TID programming. The queue owner
  must serialize queries and fence older peer epochs. Missing report entries and
  explicitly unmapped queues are distinct.
- Dynamic queue reports decode both recovered queue-index layouts. They preserve
  firmware-remapped TID and original words separately from the shared classified
  flow. Neither class acceptance, rate, delay nor actual service follows from
  receiving a queue-map report.
- Feature qualification and physical publication remain with the existing platform
  and transport owners; a successful encode/send is not an applied receipt.

## Static evidence: stock Wave7 host / PD2 firmware

Host modules:
'/home/jan/projects/acer-wave7-firmware/Acer_Predator_T7c/rootfs-067/lib/modules/5.4.213'.

SHA256:
- wifi_3_0.ko: 0e91547a5b42bfc54f9a822c33345a95e6a48e71a6dcefc0b68f1713fa29a18a
- qca_ol.ko: 4e2f8a9cdd6732a01528083a1db7956be555764706551be9c8d5dd78ba00298a
- umac.ko: 733d48b80b05f28bbedbb0639a8d25b79b682641c7150f0b72ca34d00f09292e

Firmware disassembly:
'/home/jan/firmware/wave7/research/20261202-full-firmware-ghidra/metadata/pd2-llvm-disassembly.txt'.

### WMI class table

wifi_3_0 send_sawf_create_cmd_tlv .text 0x2f3d0..0x2f68c:
command 0x49001, fixed TLV 0x040a0038, 60-byte payload (64 with WMI header).
Offsets in fixed TLV including TLV header:

| Offset | Field |
|---|---|
| 0x04 | zero-based service class |
| 0x08 | minimum throughput |
| 0x0c | maximum throughput |
| 0x10 | burst |
| 0x14 | service interval |
| 0x18 | delay bound |
| 0x1c | lifetime |
| 0x20 | priority |
| 0x24 | requested TID |
| 0x28 | loss |
| 0x2c | low-four-bit disabled scheduler mask |
| 0x30, 0x34, 0x38 | extensions |

Fields are LE u32. Stock encoder transforms unset min/burst/lifetime/loss to
zero while max/interval/delay/priority retain all-ones sentinel, and does not
initialize the final three extension words on the observed path. Native initializes
these to zero; only qualify a profile for which disabled extensions are appropriate.
PD2 d0293688..d02936ac actually consumes these words; they are not padding.

umac wlan_validate_sawf_params 0x235c64..0x235e80 establishes stock host
bounds: rate 10,485,760, burst 16,777,216, interval/delay/lifetime/loss 10,000,
priority 127, ordinary TID 0..7, field-specific unset sentinel.
These are host ABI limits, not independently established RF hardware maxima.
umac ieee80211_add_service_class 0xb0f68..0xb0fa4 converts SCS interval
and delay from microseconds by division by 1000. No corresponding proof
of lifetime units. wifi_3_0 0x2f594..0x2f5b4 applies a 1.5x minimum-rate
boost; native deliberately does not inherit it. Shared admission accounts
for the exact demand. Trace argument order at 0x2f5b8..0x2f618.

PD2 handler d0293560..d02936ac confirms 128 indices and 40-byte class records.
d02935fc branches past explicit TID processing for nonzero class indices;
index zero takes the explicit TID or heuristic branch. All indices can be
encoded; no submitted class is considered evidence that firmware assigned
the requested TID. Halfword storage of interval/delay/lifetime/priority is
visible at d02935c8..d02935e4. WBE strings also contain class bounds diagnostics,
but the adapter does not infer a WBE ABI from these alone.

Disable: 0x2a9f4..0x2aa98, command 0x49002, TLV 0x040b0004, one class
index word. qca_ol 0x80c30 and 0x7f1b0 send class configuration across SoCs
through their WMI handles. No per-class command-acceptance ACK recovered.

### WMI uplink service change

wifi_3_0 config_peer_latency_info_cmd_tlv 0x2b974..0x2bb84; qca_ol
target_if_sawf_ul_svc_update_params 0x96a44..0x96b7c. WMI 0x47002, fixed
0x03b90004 with PDEV, array 0x0012 length 36*n, each item 0x03ba0020.
One-item message is 52 bytes including WMI header.

Item offsets (including TLV header): +4/+8 peer MAC, +0xc interval,
+0x10 burst, +0x14 delay, +0x18 unspecified stock write (zero on qualified
native path), +0x1c minimum throughput, +0x20 control. Control TID bits
0..7, AC bits 8..9, UL bit 11, relative change bits 12..13 (1 add, 2
subtract), SAWF UL SCS bit 20. Native projects the qualified UL SCS path,
not unrelated DL modes. PDEV/peer come from the original registry binding.

PD2 trace d0243968 and d0243b78 confirm burst/interval and min-throughput/
delay order; d0243a60..d0243a84 adds or saturating-subtracts burst. Thus a
replayed send is not idempotent. d0243b0c and d0243b38..d0243b40 expose
16-bit interval/rate/delay storage; d0243ba0 packs interval and burst into
an alternate halfword path. A qualified maximum burst is required rather
than inferring one universal width. The peer rate/interval/delay scales
require separate confirmation from captures and target interpretation.
Aggregate burst accounting and admission remain with original owners.

### HTT queue mapping

wifi_3_0 H2T map/unmap/report at 0x96bc8..0x96bec,
0x96e18..0x96e3c, 0x97068..0x97090:
- map 0x1c / unmap 0x1d: class index bits 8..15, peer bits 16..31.
- report 0x1e: TID mask bits 8..15, peer bits 16..31, second word zero.
- T2H 0x2d (dispatch 0x55da0 -> 0x577e4 -> report consumer 0x971b0):
  peer in upper half of header, each record low byte TID, next byte zero-based
  class; 0xff unmapped. Duplicate/out-of-range records rejected.
- T2H 0x2e (dispatch 0x55da4 -> 0x577f8 -> 0x97984): first-word peer upper
  half and queue type bits 8..15; second-word firmware TID bits 0..3, host
  TID bits 4..7. dp_htt_sawf_get_host_queue 0x969a8..0x96abc selects
  group layout 0 (bits 11..14, groups 2/3) or banked layout 1
  (2*bits 8..9 + bit 10). Host queue = host TID + 8*group.
  0x97fb8..0x98004 consumes the 16 service slots 16..31, queue types 2/3,
  and remapped TID. Other queue groups are not native service-slot evidence.
  MLO secondary-peer redirection, if applicable, must be performed by the
  original peer owner, not inferred from a raw numeric peer ID.

### Capability and qualification boundary

WMI_SERVICE_VDEV_LATENCY_CONFIG raw bit 135 is known independently from
the local Linux definitions. It is not proof of SAWF class-table or
peer-latency support. Stock wifi_3_0 extract_msdu_idx_qtype_map_service_ready_ext2_tlv
0x15530..0x155ac reads parsed EXT2 array pointer +0x60/count +0x64,
eight-byte records with index bits 0..7 and qtype bits 8..15 in the word
following the TLV header. It checks index == record position. qca_ol
0x6a168..0x6a294 allocates and populates the per-SoC queue-type table.
The exact nested EXT2 record tag and SAWF enable capability identifiers
remain unresolved; do not identify a table by a coincidental eight-byte
record shape. Qualification requires the exact original profile, positive
capability evidence and negotiated queue layout. No feature is automatically
enabled from this static code. Parent #226 owns capture/handshake,
class lifetime, global queue ownership, asynchronous publication and
measured latency/drop/goodput qualification on the actual device.

## Validation

Tests exercise independent literal wire expectations, real shared admission
and peer registry lifetimes, field representability, desired-vs-accepted
removal, missing-vs-unmapped reports, both dynamic queue layouts and remapped
TID, malformed/foreign reports, and unknown installation outcomes. No C
library parity or oracle. No live hardware action in this software phase.
