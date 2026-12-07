# WSI topology-load publication (#242, software phase #330)

## Result

The native ath12k WSI load owner projects a complete committed association
snapshot into absolute ingress/egress counts per physical chip. It uses
the existing peer registry and platform inventory, not a second peer
registry or the PMLO traffic/airtime telemetry. Each qualified radio has
its own ordered WMI publication ticket. A transport submission receipt is
not an acknowledgement that a firmware selector was applied.

The transport command is WMI 0x4051. The 16-byte fixed-TLV body is little
endian: 0x04b1000c, converted firmware PDEV, ingress count, egress count,
all u32. The native codec also includes the four-byte WMI message header
(20 bytes total). PDEV is not a descriptor slot, WSI position, or
hardware-link ID. The recovered target PDEV range is 0..=1. The common raw
service bitmap ID is 388, not the stock host enum 285. Every chip in the
original physical group must advertise it, and the complete original
discovered radio inventory and qualified firmware profile must be supplied.

## Recovered counting semantics

Stock Wave 7 host 067 ARM modules on Acer:
'/home/jan/projects/acer-wave7-firmware/Acer_Predator_T7c/rootfs-067/lib/modules/5.4.213/'.
SHA256:

- umac.ko: 733d48b80b05f28bbedbb0639a8d25b79b682641c7150f0b72ca34d00f09292e
- qca_ol.ko: 4e2f8a9cdd6732a01528083a1db7956be555764706551be9c8d5dd78ba00298a
- wifi_3_0.ko: 0e91547a5b42bfc54f9a822c33345a95e6a48e71a6dcefc0b68f1713fa29a18a

Evidence (module .text addresses):

- wifi_3_0 0x2b6e0..0x2b7c4 builds the fixed command; 0x2b74c converts
  PDEV, followed by the two counts. qca_ol 0x9afbc..0x9b0a0 supplies the
  counts; its trace at 0x9b048 names ingress and egress.
- qca_ol 0x67b50..0x67b64 tests host enum 285. wifi_3_0 service map
  0x245d4/0x24618 maps it to raw bit 388. The umac support helper
  0x2cbc10..0x2cbc84 intersects all participating chips' capability.
- umac 0x2c30e8..0x2c35d8 handles add/delete (callers
  0x2c35dc/0x2c37b0). Primary chip comes from the ML-peer byte at +0x86;
  0x2c31a4..0x2c3208 resolves its WSI group position. The per-link
  selection at 0x2c3230..0x2c338c checks the original link record,
  capability and WSI group, including an eligibility byte at +0x13.
  Its full semantic name is not established; the native input therefore
  requires the actual qualified participating-link set, not a guess
  based on transient residency, TID state, throughput or airtime.
- At 0x2c33d4..0x2c342c, any eligible link increments/decrements the
  primary chip's egress count once (including a same-chip eligible set).
  At 0x2c3460..0x2c35b8, forward cyclic WSI position differences select
  intermediate chips for ingress contributions. For the existing native
  maximum of three chips, a destination two forward hops away contributes
  one ingress to the intervening chip. Same-chip and adjacent destinations
  have no intermediate ingress. Multiple eligible radios on the same
  chip do not create multiple contributions for the MLD. Reverse paths
  wrap in the existing ordered physical inventory, skipping absent slots.
  This reduction is qualified for the native one-to-three-chip geometry,
  not an extrapolation of the stock algorithm to larger WSI groups.
- umac 0x2c2f60..0x2c30d8 sends the same chip counts to each radio and
  clears its dirty state on successful command send. 0x2c3a70/0x2c3a98
  nest block/allow; 0x2c39d0..0x2c3a24 removes the previous contribution
  and adds the reconfigured one. Native code instead recomputes from a
  complete committed snapshot, preventing double increments or lost
  decrements on retries, peer changes or partial sends.

These are association-derived topology counts, not counters of traffic,
bytes, time, or measured WSI utilization.

## Firmware-specific selector semantics

Stored disassembly on Acer:
'/home/jan/firmware/wave7/research/20261202-full-firmware-ghidra/metadata/'.

Stock 067 PD2 handler 0xd0285a3c..0xd0285ab4 checks PDEV <= 1, reads ingress
and egress at body offsets +8/+12, and calls 0xd01d7e50 only when the
internal feature flag is set. PD1 equivalent helper
0xb01b79c0..0xb01b79f0 and PD2 helper 0xd01d7e50..0xd01d7e80 atomically
store Boolean 1 if both count words are nonzero, otherwise 0, at object
+0x11a4. The stock debug descriptor names the result
'host_driven_ml_mpdu_profile' (PD1 xref 0xb0263298; PD2 0xd0285a98).

WBE 1.4 retains the two count fields but has a different selector path:
PD1 0xb0277e70..0xb0277edc calls 0xb01bfdd8, and PD2
0xd029909c..0xd0299104 calls 0xd01db178. Both helpers check the radio
object byte +0x154 and internal feature gate, then select 2 when
both ingress and egress are nonzero, otherwise 0. They store a halfword
at object +0x120e plus twice the selected index (PD1 0xb01bfe04..0xb01bfe28,
PD2 0xd01db1a4..0xd01db1c8). The subsequent helper
0xb01568e4..0xb0156920 / 0xd0171664..0xd01716a0 conditionally writes
that same halfword into a second indexed object at +0x2ce. The WBE debug
descriptor now contains only PDEV, ingress and egress (PD1 descriptor
0xb056ee50, xref 0xb0277ec8; PD2 descriptor 0xd05ede60, xref 0xd02990f4).
It no longer includes the stock Boolean.

The codec shares the recovered count layout; the explicit firmware
profiles preserve the distinct *conditional* selector values. No runtime
capability is inferred solely from static code, a host version string,
or a successful transport submit. The caller must qualify the original
image, raw service map and platform/radio ownership before constructing
the owner. Actual firmware acceptance, internal gate state, downstream
profile effects and RF performance require live qualification in #242.

## Native integration contract

- Build the owner from the original immutable physical inventory in WSI
  order, full per-chip service advertisements, and exact boot-qualified
  radio identities. Retain all original radio lanes.
- The existing association and primary-migration owners supply each
  committed MLD exactly once, with its current primary incarnation and
  qualified participating hardware-link bitset. Serialize snapshot
  creation with their commits. The registry revalidates the primary,
  original live routes, association state, hardware-link membership,
  boot and PDEV identities. Caller owns completeness and the eligibility
  policy, not a new independent registry.
- Observe increasing topology revisions, including empty snapshots to
  clear all counts. Invalid snapshots are rejected without changing
  desired or submitted state. During reconfiguration nest block/allow
  and supply a fresh committed revision before final allow.
- Reserve a dirty radio command and validate its exact ticket immediately
  before publishing on its original ordered transport lane. If an
  observation supersedes an unsent reservation, cancel it as not submitted.
  Each outstanding reservation retains its original words and revision;
  a definitely submitted older command cannot confirm a newer snapshot.
  Rejection leaves earlier submitted words intact. Retry absolute dirty
  counts only, never compensate or repeat a known-successful delta.
- Uncertain submission closes admission; recovery must join the original
  group-wide transport/producer fence, then construct a fresh incarnation.
  Do not release or reinterpret a reservation just because a firmware
  restart or topology revision happened. A submitted revision only
  identifies completed transport publication of the current values to
  every original radio; it does not report firmware application.

## Verification scope

Independent native tests use the actual peer registry creation,
association, mapping, activation and retirement paths; literal WMI
message bytes; raw service bitmap parsing; one/two/three-chip topology;
two radios on one chip; wrapped paths; primary/link reconfiguration;
complete deletion; duplicate and stale identities; capability
intersection; nested blocks; known partial publication and retries;
outdated tickets, unknown outcomes and group-wide fencing. No legacy
driver execution or parity test. Hardware integration/qualification is
the parent issue's responsibility.
