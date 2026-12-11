# PPE direct switching: native integration checkpoint

## Ownership implemented

The PPE instance owns one original dedicated TX cookie pool, VP inventory,
seven ring resources, and hardware backend. The dedicated pool is reserved
before immutable WLAN PPT/SPT publication and excluded from ordinary TCL
directories. Its capacity is derived from the admitted EDMA node; the four
ordinary TCL ranges remain unchanged, and shared RX ranges follow the
maximum combined TX prefix. A Linux group can issue each PPE pool once;
SPT release refuses an outstanding issued pool until it is handed back
under the full group drain witness.

Registration and activation are separate: acquire original ring cursors,
prefill the globally owned EDMA RXFILL ring, then activate. Each refill
batch validates all inputs and installs packet owners before staging and
publishing a prefix once. Ambiguous publication retains consumed inputs.
EDMA buffers belong to the instance, not a VP. The two shared data rings
have 32-byte descriptors, dedicated WLAN WBM release 32-byte descriptors,
and EDMA RXFILL/TXCMPL 16-byte descriptors. EDMA RXDESC preheader and
TXDESC secondary arrays each have 32-byte entries and must match their
corresponding primary ring counts. Exact DMA domain ranges and
same-domain overlaps are checked before exposure.

WLAN WBM returns TX owners from the dedicated pool. EDMA TXCMPL returns
original WLAN RX owners through the group's conversion directory, including
partner radios. The native implementation resolves a numeric converted
identity, not a kernel pointer or raw cookie. It requires the original
refill owner's qualified shared EDMA mapping and rejects a conversion
directory that cannot be represented in 32 bits, including a nonzero
upper completion opaque word. No host receive event
is invented for hardware-forwarded traffic. The adapter returns refill
debt to the original radio and joins the cleanup receipt outside its
cookie lock.

Scoped EDMA restart preserves the original TX pool and allocation serials.
Whole-group reset permanently retires it. An ambiguous EDMA RX completion
requires the exact full WLAN group drain witness, not a local fence alone.
Physical producer fences and host cleanup must both complete before
resource release. Ordinary RX results do not carry the added EDMA mapping
provenance; it remains in the published slot. See commits 64e48139,
86e1ea0a, ac958b8f, 475d599b, e03ad99b and 7ea69372.

## Original EDMA owner

Read-only disassembly of Wave 7 stock 0.6.7 modules (Acer stock rootfs
`Acer_Predator_T7c/rootfs-067/lib/modules/5.4.213/`):

* qca-nss-dp.ko SHA-256 84208acd9cd39710cc0797bd1713b1f58ed02514652093f53616412b6c1ecb3e.
* qca-nss-ppe-ds.ko SHA-256 a5af50a69bed780568cb37f19dbc8274da81e3a38a09301c3de9b933024c30b0.
* qca-nss-ppe-vp.ko SHA-256 1a56f4400aba52b86158fb844c6fe95b319de069a4c6ae3898dd0e6eae8a8e78.

The DS wrapper obtains `nss_dp_ppeds_get_ops` from qca-nss-dp.
The wrapper at 0x1070 calls 0x1f60, returning the relocated .data ops
table at 0x708. Its slot offsets and function addresses are:

| Slot | Function | Address |
| --- | --- | --- |
| 0x00 | alloc | 0xc8e0 |
| 0x04 | register | 0xcbfc |
| 0x08 | start | 0xc60c |
| 0x0c | refill | 0xdda0 |
| 0x10 | stop | 0xd770 |
| 0x14 | free | 0xcac0 |
| 0x18 | get_ppe_queues | 0xc15c |
| 0x1c | set_rx_cons | 0xc43c |
| 0x20 | set_tx_prod | 0xc348 |
| 0x24 | get_tx_cons | 0xc0d4 |
| 0x28 | get_rx_prod | 0xc0a4 |
| 0x2c | get_rxfill_cons | 0xc100 |
| 0x30 | set_rxfill_prod | 0xc130 |
| 0x34 | enable_rx_reap_intr | 0xc05c |
| 0x38 | service_status_update | 0xdb24 |

Registration initializes both shared primary arrays at 32 bytes per entry
(0xccdc..0xcd04), allocates RXFILL/TXCMPL with 16-byte entries
(0xccbc..0xcccc, 0xcd08..0xcd28), and allocates 32-byte secondary
and preheader arrays rounded up to 64-byte alignment
(0xcfac..0xcfcc, 0xd040..0xd060). Secondary/preheader base registers
are programmed at 0xd26c..0xd288 and 0xd42c..0xd44c. It
requests three IRQs (0xce04/0xce9c/0xcf30), installs NAPI paths
(0xce40/0xcedc/0xcf6c), and maps PPE queues (0xd544).
The DS wrapper cancels its polling timer before invoking EDMA stop
(0xc98/0xde0 before 0xcac/0xe2c).

Stock EDMA stop 0xd770..0xda80 closes TXDESC enable at relative
0x1010 + id*0x1000 and reads back; clears RXDESC enable at 0x39018,
sets disable request bit 0 at 0x39020, polls 0x39024 nonzero;
clears RXFILL enable at 0x2901c, sets disable request bit 0 at
0x29020, polls 0x29024 nonzero. RX and refill interrupt masks at
0x99004 and 0x31004 respectively are cleared, with conditional
synchronize_irq/napi_disable calls. All listed registers are relative
to the EDMA register base and ring index stride; native ppe_regs.h
places EDMA at 0xb00000 relative to qcom_ppe regmap. Stock's polling
and delay sequence is evidence of its shutdown procedure, not proof
of a complete fabric fence. Native implementation must use bounded,
configurable waits and join all relevant callback/IRQ/NAPI paths.
A WLAN-only shutdown or one register acknowledgement cannot authorize
release of shared allocations.

## Additional stock datapath evidence

Stock wifi_3_0.ko SHA-256
0e91547a5b42bfc54f9a822c33345a95e6a48e71a6dcefc0b68f1713fa29a18a.

* PPE cookie allocation: dp_ppeds_attach_soc_be at 0xd6d98 reads the
  configured descriptor count (wlan_cfg_get_dp_soc_ppeds_num_tx_desc,
  0x886d8, configuration +0x2c4). 0xd6da0/0xd6da8 selects pool 15,
  type 2; 0xd6dc0 calls dp_hw_cookie_conversion_attach. At
  0xca4cc..0xca4e0 SPT count is ceil(descriptors/512), with 4096-byte
  pages. Type 2 uses PPT byte base zero in stock. Native placement after
  ordinary pools is a software ownership choice, not a verified
  requirement of the hardware; qualify table programming on target.
* Global TX fill: dp_ppeds_get_batched_tx_desc 0xd4d14 obtains the SoC
  from the instance handle, with no VP argument. 0xd5034..0xd50b4
  allocates and maps buffers; 0xd5070/0xd5074 applies headroom.
  0xd50b8..0xd50d4 returns 12-byte records containing cookie/identity,
  zero and mapped data address. 0xd50f4 orders the stores. Single
  release callback 0xd3fd4 is a stock no-op, not an ownership policy.
* RXFILL: EDMA 0xdda0 fills before start; wrapper refill at 0xfc4
  precedes start at 0x104c. Runtime NAPI 0xdc20..0xdda0 uses masked
  power-of-two indices and helper 0xdb74..0xdc18. The latter writes
  four little-endian words: data DMA address, usable length shifted
  left 16, low opaque cookie, high opaque word zero, then a barrier
  and producer publication at 0xdc08/0xdc10. Native edma_rx.h and
  edma_tx.h also define 16-byte fill/completion descriptors.
* EDMA TXCMPL: edma_ppeds_txcomp_napi_poll at 0xc530 calls helper
  0xc1e0..0xc348, which passes word zero of the completion to the
  wrapper's ppe_ds_reo2ppe_tx_cmpl callback (0x3c). WLAN
  dp_ppeds_release_rx_desc at 0xd43c8..0xd45b4 loads the 32-bit
  value (0xd4448) and calls dp_rx_desc_ppeds_cookie_2_va (0xcfb80)
  at 0xd4450. That stock 32-bit helper treats the converted value
  as a descriptor pointer. The original chip/pool is recovered at
  0xd4474/0xd4478 and the originating SoC replenished at
  0xd451c/0xd4550. Native uses the original group numeric conversion
  directory instead of pointer identities. The remaining EDMA
  completion words have not been qualified; the backend must prove
  terminal status before returning a record.

## Native integration boundary

OpenWrt commit b19209b5b216a538c148bc3f1275dd8ae27f6334 adds
`edma_ds.c/.h` and resource admission, via patches 0503 and 0504.
Verified in the package worker's pinned tree 229c913dd9. The Wave 7
DTS describes two `qcom,ppeds-map` nodes:
`<1 1 1 1 32 8>, <2 2 2 2 40 8>` (RXFILL, TXCMPL, RXDESC,
TXDESC, first queue, count). Native EDMA validates disjoint rings,
queues and named level-high IRQs (rxfill, txcmpl, rxdesc). TXDESC has
no dedicated IRQ. Resources are intentionally inactive; the native
owner now has a consumer resource-acquisition API in OpenWrt PR #63,
with inactive registration and RXFILL staging in merged PR #65,
group-held lifetime in #66, and local start/stop, runtime refill,
completion and peer-cursor exchange in #67. The actual WLAN-side
activation and a qualified bilateral fabric fence remain open.
These tuples do not qualify assignment of a specific node to either
physical WLAN device, or WLAN direct-switch MSI routing.

The next cross-repository implementation must extend the existing
native EDMA owner, not create a second register or DMA owner:

1. Exclusive node leases and original EDMA DMA device access are
   implemented in merged OpenWrt PR #63 (patch 0510, main ceeca092fa). The consumer selects
   an admitted node explicitly; managed device links and devres preserve
   supplier lifetime. Four local descriptor arrays and both shared primaries are allocated
   transactionally with 32-bit DMA extent and alignment validation
   (merged PR #64, patches 0511/0512, main a1a29f1d93).
   Physical WLAN identity, firmware and interrupt routing remain to be
   qualified.
2. Inactive registration and initial RXFILL (#65, 0513), group-held
   provider lifetime (#66, 0514), and local runtime ring operations
   (#67, 0515) are merged. The native WLAN adapter binds these APIs
   to the original lease and geometry; the WLAN SRNG and packet-owner
   runtime, and production callback scheduling, remain to integrate.
3. Close ingress and steering, stop both engines, join interrupts,
   deferred callbacks and packet cleanup; retain partial initialization
   on uncertainty. Qualify actual fabric exclusion and reset behavior.
4. Allocate/release VP and search resources with Linux bridge, VLAN,
   firewall, controlled-port and crypto admission. Route transitions
   must coordinate peer migration and ordinary-path recovery.

The group reservation, dedicated Linux SPT directory, one-time TX
pool issuance and handback, and original RX claim/debt integration are
implemented as inactive adapter paths. The actual provider must call
the reservation interface before the first WLAN cookie initialization,
retain the issued pool across scoped restarts, and hand it back during
the whole-group release barrier. The shared RX page-pool mode now supplies real dual mappings when the
qualified EDMA domain was reserved before cookie initialization. Ordinary
page pools remain unchanged. The production frontend must select and
retain the qualified provider domain.
No physical forwarding was enabled or hardware state changed here.

## Validation and remaining shared DMA boundary

The existing OpenWrt HAL qualification independently establishes both
32-byte primary strides. The PPE-to-TCL overlay is decoded from the
pinned HAL definition; an ordinary REO destination overlay is not
assumed for REO-to-PPE. Rust checkpoints eeb17ca9 and a20a195f: 56
regression tests passed, strict Clippy for seven affected suites passed,
20 final PPE tests passed, ARM64 Linux 6.18.64 production-toolchain
Kbuild succeeded for wireless_ath12k.o and ath12k_adapter_check.o.

OpenWrt PR #63: https://github.com/codeandsolder/openwrt-acer-wave-7/pull/63
Provider fault injection and 285834 resource admission cases passed;
ARM64 qcom-ppe.o compiled and linked with all five exported APIs.

Both engines must access the same physical backing, not merely equal
numeric DMA addresses. Linux 6.18.64 direct DMA can select SWIOTLB bounce
buffers even without an IOMMU. dma_need_sync() cannot distinguish a
legitimate noncoherent direct mapping from a bounce mapping; extracting
coherent pages via dma_get_sgtable() for a streaming alias is not a
valid solution. The actual shared-ring and packet mapping acquisition
must prove non-bounced backing on both devices, maintain DMA-domain
ownership, and qualify inter-engine ordering. OpenWrt [PR #64](https://github.com/codeandsolder/openwrt-acer-wave-7/pull/64)
implements `dma_map_page_no_bounce()` for direct and IOMMU DMA and
fails unknown DMA backends; ordinary streaming mappings are unchanged.
The provider acquires two ordinary zeroed RAM allocations (not coherent
aliases), maps each to both original devices, rejects unequal addresses,
and rolls back both mappings before freeing each page. All six EDMA
arrays are prepared transactionally with no hardware publication. DMA
core mapping.o and composite qcom-ppe.o compiled/linked using the
production ARM64 toolchain. Actual-source direct/IOMMU dispatch and
provider fault-injection fixtures passed, including every shared-page
allocation/mapping failure. The target kernel has CONFIG_ZONE_DMA32=y
and CONFIG_SWIOTLB=y; IOMMU is not configured on this target, so the
IOMMU branch is fixture-tested rather than target-built.

## Stock feature admission evidence

Stock Wave 7 0.5.5 and 0.6.7 `ini/internal/QCN6432_i.ini` both set
`ppe_ds_enable=0`, `dp_reo2ppe_ring=2048`, `dp_ppe2tcl_ring=2048`,
`dp_ppeds_tx_desc_hotlist_len=256`, and `dp_ppeds_tx_desc=0x2000`.
The 0.6.7 SHA-256 is
15962ea1aa511bbd6176e6a34002f0ea9b006654827769353eedba15e4a57e36.
`QCA5332_i.ini` explicitly says PPEDS not supported and sets enable=0
(SHA-256 6fd33ac95d30b3c629fe546a67a9f18e2a3be4df5463417fa59a63ddb559a7df).
`global.ini` sets ppeds_wifi_soc_cfg=0xff; this is not a hardware
activation witness. The startup script qcawificfg80211.sh:1914-1915
can override that global selector. Board-default DTS has active
IPQ5332 wifi@c0000000 and active QCN6432 wifi4@f00000, while the
second QCN6432 node and both QCN9224 nodes are disabled. The two
EDMA node tuples do not by themselves establish radio assignment.
These are configuration/geometry evidence only. Do not assume stock
firmware ever activated the path, or that IPQ5332 supports it.

## Shared packet ownership and whole-group retirement (7100f07d)

The Linux RX pool now selects an unmapped recyclable-page pool when a
qualified EDMA domain was reserved before cookie initialization. Each
allocation uses DMA32 ordinary RAM, maps the identical 2048-byte RX
window (128-byte aligned headroom) on both original devices using
`dma_map_page_no_bounce()` and DMA_BIDIRECTIONAL, and requires identical
32-bit device addresses. A failed second map, address mismatch, or
invalid extent unwinds the exact successful mappings in reverse order.
Ordinary WLAN and monitor pools retain their persistent page-pool DMA
mapping. The shared mode unmaps both device views before CPU packet
access or return to the recycler. RX ownership receives the EDMA view
from the actual page owner, not a second independently asserted address.
The EDMA completion path drops that original owner before issuing the
cleanup receipt and replenishes its original radio.

The shared domain is obtained from the original provider lease; all
participating reservations must name the same device and boot identity.
The provider binding and managed device link must outlive the group.
The original dedicated TX pool retains its exact WLAN inventory, EDMA
boot and conversion range across scoped restarts. Group retirement now
requires a noncloneable GroupFence per issued PPE pool, including pools
never adopted by a producer or returned after a scoped fence. The
receipt permanently prevents restarting that pool; a fence cannot be
issued while a running or fault-retaining owner remains exposed or while
completion cleanup is outstanding. Only then may group RX retirement
begin. Pool return also checks the receipt and exact original inventory.
The frontend must still obtain genuine bilateral hardware/callback
exclusion and join these receipts in its group shutdown sequence.

Validation: 59 tests across seven affected Rust suites, strict Clippy,
and actual-source shared-page DMA fixture (all mapping-failure rollback
paths, alignment/aperture rejection, same-page/offset/direction, reverse
unmap) passed. The fixture uses `sccache gcc` and the real helper bodies.
PR #64 supplies the new kernel DMA API; the ARM64 object qualification
uses a private declaration overlay on the earlier package kernel, not
an assertion that the full patched kernel/module is deployed.

Remaining physical registration evidence: stock EDMA registration
`qca-nss-dp.ko` (0.6.7) maps TXDESC->TXCMPL in packed 5-bit fields at
0x8c..0xa0 (six fields per register; 0xd0f4..0xd128), RXDESC->RXFILL in
packed 3-bit fields at 0x14..0x1c (ten fields per register;
0xd164..0xd1a0), and queue->RXDESC in packed bytes beginning at 0xb9000
(0xd1a4..0xd24c). A native implementation must update only leased
fields and serialize these shared mapping registers with the original
EDMA owner. These observations are not a physical activation witness.

ARM64 Linux 6.18.64 Kbuild passed for `wireless_ath12k.o`,
`ath12k_adapter_check.o`, and `probe_helper.o` with the declaration
overlay and managed production toolchain. Standalone stack audit still
reports the existing UL OFDMA frames (3152, 2272, 2112 bytes; #405) and
2208-byte `rx_skb::admit_packets` probe frame, also present in earlier
campaign logs (`wr-native-20261210-0603/restart-stack.txt`). These are
outside the PPE change. PPE-specific non-generic emitted functions peak
at 272 bytes; inactive generic paths are not fully codegen-qualified by
this probe. No actual provider-backed frontend has been activated.


## Inactive EDMA registration and refill provider (OpenWrt PR #65)

PR #64 merged at a1a29f1d93ff839c3b7a68d6e2f46f5af2197b76.
[PR #65](https://github.com/codeandsolder/openwrt-acer-wave-7/pull/65),
merged at 0035e6677f, adds patch 0513 to
that original EDMA driver. No separate MMIO owner is introduced.

Registration accepts only leased, prepared, disabled, empty rings with
zero bases/sizes and masked IRQs. It validates original producer and
consumer indices without assuming zero, snapshots each affected field,
programs six arrays and the leased queue/return mappings, and verifies
all writes by readback. The dirty prefix includes the attempted write,
even on an ambiguous error; restore is reverse-order and masked, so
unrelated fields survive. Failed restoration retains allocations while
the lease is live. For never-enabled devres teardown, a restore failure
poisons the exact node until provider reprobe; its private arrays may be
freed only because no engine or IRQ was enabled. Active teardown must
replace that assumption with a genuine bilateral fence.

Stock registration evidence: qca-nss-dp.ko 0.6.7 at d250..d2c8
(TXDESC bases/count), d2cc..d39c (TXCMPL, opaque return, timer 150),
d3a0..d408 (RXFILL), d40c..d4b8 (RXDESC, timer 1000), d4c8..d544
(PPE queue bitmap). In addition to the EDMA QID2RID bytes, the original
PPE backpressure bitmap is at 0x42a000 + 0x40*RXDESC + 4*(queue/32)
relative to PPE regmap, with one bit per queue. The provider serializes
shared register changes and masks only fields in the leased inventory.

The RXFILL API queries actual producer/consumer indices, bounds capacity
with one empty slot, stages an exact prefix into the original coherent
16-byte descriptor array, and orders stores before publishing the
wrapped producer index. A successful write is checked by readback; an
ambiguous write closes registration and retains the undo record. The
inactive consumer index must remain unchanged. No engine starts, no IRQ
is requested or enabled, and no WLAN ring is published by this API.

Validation: actual-source provider fixture covers all 66 register reads
and 21 writes (including post-write errors), lost writes, neighboring
field preservation, failed restore/retry, poisoned inactive unbind,
RXFILL wraparound, full ring, partial prefix and ambiguous doorbell.
ARM64 Linux 6.18.64 production-toolchain composite qcom-ppe.o compiled
and linked using a private declaration overlay for merged #64. Patch
applies with zero fuzz. Not a deployed-kernel or physical DMA witness.

Remaining activation boundary: stock start c60c..c8c8 enables RXDESC
and clears its disable request, then RXFILL, then TXDESC. Stock stop
d770..da80 clears TXDESC enable and polls it, then requests RXDESC
and RXFILL disable and polls DONE; it masks and joins callbacks. TXDESC
enable readback alone is not proof of outstanding DMA fabric exclusion.
Do not enable a node until the frontend can close ingress/steering,
exclude both actual producer domains, join callbacks and retire packet
ownership. Do not globally reset EDMA beneath ordinary Ethernet users.
Physical radio/node assignment and MSI remain unqualified; #311 remains
the baseline prerequisite.


## Provider lifetime and runtime ring operations (2026-12-10)

* OpenWrt [#66](https://github.com/codeandsolder/openwrt-acer-wave-7/pull/66)
  merged at 5c3d23904a8971ce9de21125028ee25e752c0896 (0514).
  A group hold pins the original provider module, both device identities
  and the heap-backed node lease. Unexpected unbind with a group-held
  lease closes operations and quarantines the DS domain across reprobe,
  retaining DMA backing. Scoped ring retirement does not release the
  group hold. The original provider stamps a binding generation.
* Native commit 5ab12c6a binds the group-owned lease to the exact
  dedicated cookie-pool inventory: transactional issue, exact handback,
  and release after group drain. The previous ARM64 exact adapter
  build passed.
* OpenWrt [#67](https://github.com/codeandsolder/openwrt-acer-wave-7/pull/67)
  merged at fd850442bedaaaf8f7a5c90ad9e9f9891cf2ed77 (0515).
  Group-held registration and prefill are prerequisites to local
  poll-only EDMA start. Exposure is latched before the first enable
  write, including ambiguous errors. Stop closes runtime operations
  and attempts each independent leased control, retaining on failure.
  RXDESC/RXFILL disable acknowledgement and TXDESC enable-clear
  observations are expressly local observations, not fabric fences.
  Scoped retirement additionally requires externally established
  bilateral exclusion, callback join and packet-owner retirement.
  It aligns writable cursors to final hardware-owned indices, retaining
  snapshots across partial restore rather than rewinding hardware.
* Runtime refill admits space only after the hardware consumer has
  advanced within the previous published prefix. TXCMPL copies all
  four words after producer observation and a DMA read barrier,
  rejects nonzero opaque-high or MORE bit 30, and only returns the
  completion after a checked consumer write. Status words remain
  available to the caller. An uncertain advance retains the packet.
  Stock qca-nss-dp.ko c208 reads producer, c2cc copies opaque word
  zero, c324 advances consumer, c338 calls release callback; stock
  release is terminal even for a reported transmit error.
* The shared ring exchange validates both host advances against
  the last returned peer observation and both actual hardware
  advances against the prior published host cursors, including wrap
  and one-empty-slot capacity. A partial write closes both directions;
  no returned observation is published on failure. Stock EDMA
  c0a4/c0d4 read RXDESC producer/TXDESC consumer and c348/c43c
  write TXDESC producer/RXDESC consumer. No CPU access to the shared
  descriptor pages is required.
* Native commit fa970bbe binds start, stop, stop observation, peer
  exchange and completion to the same retained provider lease. It
  converts entry indices to WLAN DWORD offsets and validates all
  registration indices against retained ring geometry. Scoped retire
  clears geometry only after successful provider retirement.
  The local stop operation cannot implement Backend::fenced.

Validation: #66 and #67 passed all required hosted checks. #67
actual-source fixture passed 72 read and 24 write registration faults,
15 ambiguous start cases, five stop faults, eight completion faults,
six invalid cursor advances and ten exchange I/O faults, in addition
to normal wrap, refill, restart and lifetime cases. ARM64 composite
qcom-ppe.o compiled/linked; all five new symbols exported. Native
wireless_ath12k.o, ath12k_adapter_check.o, probe_helper.o built using
the managed production toolchain and private DMA declaration overlay.
37 focused Rust tests passed (12 cookie_hw, 23 ppe_direct_switch,
2 rx_owner). This validates implementation and ABI compilation,
not live forwarding or full active frontend code generation.

## WLAN-side physical SRNG identity and halt evidence

Pinned backports-7.2.tar.zst SHA-256
6ec76a4cb0988b5382b2fc5053610a56ada90b8ef6a5a4f2807cd433badb9454.
The archive is available in Acer's acer-wave7-openwrt-current/dl.
OpenWrt patch 780 and stock qca_ol.ko (0.6.7)
hw_srng_table_6432 (.data 0x9818, 0x3f0 bytes, 36-byte entries)
agree on the two actual shared-ring register blocks:

| Ring | Physical ID | Base register | HP register | WLAN direction |
| --- | ---: | --- | --- | --- |
| REO2PPE | 10 | 0xa38938 | 0xa3b090 | Destination |
| PPE2TCL | 30 | 0xa44c58 | 0xa46038 | Source |
| WBM2SW6 | 134 | 0xa350d8 | 0xa370f8 | Destination |

The first two are stock table entries 21/22 (0x9b0c/0x9b30),
eight DWORDs, one ring each. WBM2SW6 is index 6 of stock table
entry 13 (0x99e8: start ID 128, eight rings, eight DWORDs, base
0xa34e08, HP 0xa370c8, strides 0x78/8). It is **not**
WBM_PPE_RELEASE ID 123: stock table entry 23 has no local
register block; upstream HAL identifies it as a different source
ring. The physical ID and direction distinction must survive
native ring planning. Stock wifi_3_0.ko dp_soc_srng_init_be
0xca2c0 registers the provider, 0xca308 initializes type 21 using
the second returned index, 0xca390 initializes type 22 using the
first, and 0xca410 initializes type 13 with ring index 6. The stock
release ring therefore does not collide with ordinary WBM2SW0..3,5.
Do not infer the SW6 cookie-conversion enable field or MSI from
ordinary-ring arithmetic alone.

The shared primaries are already mapped streaming DMA pages when
WLAN initialization begins. The ordinary srng_hw::Plan::initialize
CPU-zeroes ring and remote words and assumes initial zero cursors;
it must not be used unchanged for the external shared primaries.
Use the original provider's initialized backing and agreed initial
index (converted to DWORDs); initialize only the WLAN-owned
writeback words and registers before enabling the matching ring.
Retain all mappings on partial programming. The common external-ring
initialization and actual WLAN pointer owners are implemented below.

Stock qca_ol.ko QCN6432 halt functions:
0xf0164 get, 0xf0aec set, 0xf0d00 reset, 0xf0f14 done.
All access device-relative 0xa44020; get masks bit 10 (0x400),
set RMW sets bit 10, reset clears it, done extracts bit 18
(0x40000). The stock accesses use its established window routing
and barriers; native must serialize the RMW through its original
MMIO owner and distinguish request from acknowledged halt.
hal_reo_config_reo2ppe_dest_info_6432 0xf0040 writes 0x2000 to
0xa38cf0; do not treat that write as a halt/fence. Stock
wifi_3_0.ko dp_ppeds_stop_soc_be 0xd6684 sets stop admission at
0xd66c8, conditionally disables NAPI at 0xd66f8, calls
ppe_ds_wlan_instance_stop at 0xd6710, then resets descriptors
outside UMAC reset. qca-nss-ppe-ds.ko b6c..cf8 closes polling,
c98 cancels its timer, cac calls original EDMA stop.
This is evidence of local control and callback sequence, not a
complete hardware fabric fence. The WLAN halt bit does not prove
REO producer exclusion, completion of all posted DMA or EDMA
fabric exclusion. No physical hardware was modified.

## Native WLAN SRNG ownership and cursor exchange

Commit 2a2e9fa93d5a309f6917853a66666820c2c59570 implements
poll-only QCN6432 SRNG setup on the original UMAC mapping. The
stock qca_ol.ko hal_srng_setup_idx at 0xcce04..0xcce3c computes
ring register addresses; 0xcce98 indexes the RDP table by physical
ring ID times four and 0xccec4..0xccecc scales the initial index
by descriptor stride in words. The stock CPU zero and optional
cache maintenance at 0xcce40/0xcce6c/0xcce88 are not appropriate
for the already streaming-mapped native provider pages.

ExternalPlan reuses the ordinary validated SRNG programming sequence,
initializing HP/TP and the coherent RDP word to the agreed empty DWORD
cursor without accessing the external descriptor backing. WlanPlan
checks all three ring geometries, the QCN6432 identity, and original
RDP table bounds and disjointness before programming. Poll-only setup
explicitly clears the MSI enable. WBM2SW6 alone receives a fresh local
coherent descriptor allocation and zero initial cursor.

The ce/ppe.rs child of the existing CE/UMAC mapping owner binds the
three RDP slots once per WLAN boot and retains the WBM allocation
through scoped restarts. It refuses already-enabled rings, latches
exposure before programming, verifies register writes, and checks the
fixed-window selector and boot. It reads actual WLAN hardware cursor
writebacks with DMA ordering, obtains validated original EDMA peer
observations, checks the previous host-owned cursor pair, and publishes
only changed values with checked readback. A partially published pair
is not reusable. WBM completion consumption copies one descriptor,
checks its released tail and resolves terminals through only the
original dedicated PPE TX directory, never an ordinary TX pool.
GroupLease retains this WLAN owner alongside the exclusive EDMA lease,
checks original consumer device identity and boot, derives WBM geometry
from the retained allocation, and binds the dedicated directory during
TX pool issuance. Start orders WLAN setup before EDMA enable; ambiguous
setup or cursor publication closes producer admission. Retirement of
shared mappings still requires an externally established bilateral
fence; scoped retirement disables WLAN SRNGs after exclusion and keeps
the local allocation and RDP claim until the whole-group drain.

Final focused validation (508d5216): 25 PPE tests and eight CE tests
passed, strict affected Clippy passed without suppressions, and managed
production ARM64 kernel objects passed with the private DMA declaration
overlay. The adapter object emits the five new InitIo methods with
16–80 byte stack frames; inactive higher-level methods are not fully
code-generated. Tests check the
physical register blocks and RDP slots, nonzero cursors, exact zeroed
regions, MSI disable, barrier order, rejected foreign geometry and
failure at every attempted initialization operation. This is not a
live forwarding test or evidence of active frontend code generation.

Additional cookie conversion evidence: QCN6432 stock qca_ol.ko
hal_cookie_conversion_reg_cfg_generic_be at 0xef06c..0xef0c4 packs
config bytes +6 bits 4..7 into register bits 7..4, and byte +7 bits
0..3 into register bits 3..0; global enable comes from +4 bit 0
and is written at bit 8. The direct write at 0xef0d0..0xef0e0
addresses 0xa34094; the fixed-window variants write the same value.
Stock wifi_3_0.ko dp_soc_init_be at 0xcab4c..0xcabb0 forces byte
+6 high nibble 0xf, byte +7 low bits 0..2 set and bit 3 clear,
and global enable. Thus stock programs 0x1fe at 0xa34094,
including bit 7, regardless of PPE being enabled. Pinned upstream
wifi7/hal.h directly identifies SW0..4 bits 1..5 and global bit 8;
patch 733 extends SW5 to bit 6. Bit 7 for SW6 is strongly supported
by this sequence but the stock aggregate write does not independently
name that field or demonstrate active converted PPE traffic. Do not
modify ordinary cookie policy or claim live qualification from it.

## Native local controls and original TX page ownership

Commits fb29fe5c and 27915c9f implement local TCL halt and scoped
WBM2SW6 conversion control using the existing fixed UMAC Mapping.
Claim requires both halt bits clear and global conversion already
active. The control preserves the original SW6 bit, latches each
potential write before publication, checks readback and restores only
its owned fields after the complete scoped fence and disabled rings.
A lost request with stale DONE cannot be immediately reissued. A
local observation distinguishes never requested, pending and both
request/acknowledgment observed. EDMA and WLAN stop requests are both
attempted even if either returns an error. Refill and completion
publication failures also fault the original producer admission.
These observations are not a replacement for fabric exclusion.

The native dedicated TX cookie pool now has a concrete Page owner.
GroupLease retains the exact original prepublished cookie binding,
directory and a separate shared page pool sized by that binding.
Each unpublished TX buffer comes from the same transactional,
non-bouncing dual-device mapping helper as shared RX; both views
must identify the same original 32-bit DMA window. The caller must
qualify the payload extent/headroom. The original shared allocator
is retired before releasing the EDMA provider hold; outstanding
page owners keep the hold alive. Scoped restarts preserve the pool
and original WLAN completion ring. No independent TX descriptor
allocation or external DMA address is accepted.

Validation of 27915c9f: all 25 direct-switch and four local-control
tests passed on the final source, with strict affected Clippy clean.
The control tests inject faults before/after writes and lost writes,
verify preservation of unrelated fields and original SW6 state,
retry partial restore and reject inherited/stale halt acknowledgments.
ARM64 Linux 6.18.64 production-toolchain wireless_ath12k.o,
ath12k_adapter_check.o and probe_helper.o passed using the existing
private DMA API declaration overlay. Both emitted ControlIo methods
have 32-byte stack frames; inactive higher-level methods are not
fully code-generated. These are software/object checks, not physical
forwarding or joined hardware fence evidence.

## Local VP register and search mapping evidence

Stock QCN6432 qca_ol.ko hal_tx_set_ppe_vp_entry_6432 at
0xeb284..0xeb2c4 computes (0x291065 + index) * 4, i.e. the 32-entry
VP table at 0xa44194 + 4 * index. The adjacent eight-entry AST
search override table is at 0xa44214 + 4 * index, independently
established by hal_ppeds_cfg_ast_override_map_reg_6432 at
0xeb3b8..0xeb3e8. Both use the same fixed UMAC window.
Stock wifi_3_0.ko dp_tx_ppeds_cfg_astidx_cache_mapping at
0xd4a54..0xd4a70 packs the 16-bit VDEV field at +58 into bits 0..19
and the low four bits of the VDEV field at +56 into bits 20..23;
disabling supplies zero. It obtains the search slot from the
allocated VP profile (0xd4a74..0xd4a98). Profile word packing at
0xd3f38..0xd3fb4 confirms the existing portable Profile encoding.
The VDEV fields must be traced to the live peer mapping before
using them as qualified AST index/hash evidence. Do not infer the
external VP allocator or bridge policy from these local registers.

Remaining: concrete frontend Backend/scheduling, qualified physical
radio/node and interrupt routing, live SW6 cookie conversion,
actual joined bilateral DMA/callback fence, dedicated TX refill
runtime, original PPE external VP allocator and bridge admission,
and live forwarding under #311/#354/#355. No capability
advertisement or hardware activation.

## Original external VP reservation and local register lifetime

Implementation d5e15f91 and a4af353c, provider OpenWrt PR #68
(418cdb8b3f). Stock qca-nss-ppe-vp.ko SHA256
1a56f4400aba52b86158fb844c6fe95b319de069a4c6ae3898dd0e6eae8a8e78:
base_alloc_vp compares against 63 at 0x260 and subtracts 64 at
0x28c. External VP namespace is 64..255. Stock allocation is more
than a number: iface_alloc 0xb08, vp_init 0xb94, port_num_from_dev
0xbe4, MAC 0xc3c, MTU 0xc9c, unicast queue 0xcf8, clear counters
0xd48, base allocation 0xdd0. qca-nss-ppe-ds.ko passes the original
node's queue (0x578..0x584, 0x5c4) to ppe_vp_alloc at 0x5c8.

Stock qca-nss-ppe.ko vp_init uses port_alloc at 0x1cfb8, optional
physical-port mapping 0x1d028, L3 interface allocation 0x1d084,
TTL handling 0x1d0d8, attachment 0x1d10c, iface binding 0x1d1bc/0x1d1c8.
port_alloc sets invalid VSI behavior (0x15a68), promiscuity (0x15ab4),
learning (0x15afc), station move (0x15b44), VP state (0x15bb4),
counters (0x15c18), QoS (0x15c80). Stock qca-ssdk.ko
adpt_appe_vport_state_check_set 0x2cb68..0x2cb9c maps four booleans
to L2 VP table word 1 bits 28..31, but their semantics are not yet
qualified. The physical-port mapping at 0x2c9ac is accompanied by
queue profile copying at 0x2ca04/0x2ca28. Current native ppe_bridge_init
has CPU-only VSI membership and explicitly lacks switchdev support.
Do not treat an inactive external VP reservation as a forwarding port.

The original provider now reserves external numbers across both nodes,
with per-node 32-slot limits, exact VDEV incarnation and non-repeating
serial. It rejects duplicate VDEVs and stale/foreign releases; group
retirement refuses outstanding reservations. No external forwarding
register is written. Native GroupLease retains the exact token and
binds the portable Port before any WLAN write. Local register journal
preserves original VP low 30 bits and AST low 24 bits, retains ambiguous
writes, verifies readback, restores only owned bits after the real fence,
and retries without releasing the provider token prematurely. Whole-group
retirement restores local tables before returning provider reservations.
The AST override value is a 16-bit index plus 4-bit hash at bit 20;
actual peer-derived values still require qualification.

Validation: 29 direct-switch + 4 WLAN control tests passed; strict
Clippy passed after the documentation correction. Actual-source provider
fixture passed 64 simultaneous cross-node reservations, quota, exhaustion,
stale/foreign release, untouched output, stop and retirement checks,
plus existing register and DMA fault cases. ARM64 composite qcom-ppe.o
linked and exported both reservation symbols. This is inactive resource
ownership, not bridge admission or physical forwarding. Remaining:
actual external queue/VSI/FDB configuration and admission, frontend
Backend scheduling/refill, live node and conversion qualification, joined
bilateral fence and physical baseline #311. No device activation.

Final ARM64 adapter object rebuild after provider-token integration
passed against the same production Linux 6.18.64 toolchain and private
DMA declaration overlay. This checks compilation, not a fully activated
backend. Temporary object trees and provider fixture outputs removed.

## Concrete process-context PPE runtime and retained HIF handback

OpenWrt PR #68 merged at 37a79458ab9572e1f187f05b070db2f20b04d313.
The original provider, not a second Linux DMA owner, supplies all node
and external VP reservations. Wireless implementation 9559f31d connects
it to the portable Owner through NodeBackend. Each live service pass
borrows the original powered Mapping and exact NodeIdentity route
controller; neither a dynamic selector nor an independent MMIO mapping
is retained. Reset service is a separate irreversible path requiring
physical invalidation of the old WLAN boot and Quiesced evidence. It
never accesses the old WLAN MMIO and still requires independent EDMA
stop and route/fabric/callback fencing.

The runtime first allocates its private bookkeeping, checks exact
shared directory identity, original TX binding and group inventory,
and only then transfers the existing lease and pool. It registers
inactive rings and populates the entire usable RXFILL ring in bounded
prefixes before start. Refill allocates after obtaining ring space,
tracks clean shortage independently of errors, and publishes only the
allocated prefix. Ambiguous publication retains original packet
owners. A process-context pass holds the original group admission
through shared cursor exchange, both terminal streams, packet cleanup,
RX debt and refill. Every WBM record, including nonterminal records,
uses one unit of the TX record budget; it cannot conceal unbounded work.
An idle poll is not permission to stop servicing a poll-only node.

The HIF retains a Node before any fallible PPE preparation, including
partial WLAN ring allocation or provider preparation. Whole-group
retirement requires every issued node's permanent fence receipt;
never-registered nodes seal their original empty TX pool. The node
retains that receipt on failed group acceptance. After shared RX drain,
the exact original lease and pool are returned together; failed return
retains the pair for retry. Ordinary radio resource release refuses an
outstanding PPE node. No new lock or packet registry is introduced.

Integration boundary: #355 must supply the actual HIF callsites and
periodic process-context scheduling, a physically qualified node/radio
configuration and route controller. #354 must supply real bilateral
fabric/producer and callback exclusion. RouteControl intentionally has
no implementation that substitutes local halt or firmware enqueue
for a physical fence. External queue/VSI/bridge admission and peer AST
qualification remain required, as does physical baseline #311. No
hardware activation or advertised capability follows from this work.

## RX refill and external VP queue ownership

PPE-only RX traffic must not depend on ordinary WLAN NAPI interrupts to
replenish its originating RXDMA pool. ac4eb826 services the original
group's RX refill debt under the admitted process-context pass, using
the same origin worker lease as ordinary refill, with separately reported
WLAN refill progress. Completion backlog remains immediate when allocation
reports a clean shortage.

OpenWrt PR #69 (a4d90bf5a5) extends the original provider's reservation
with queue ownership. Stock qca-ssdk.ko SHA256
5829156f0bfd9cb2021d267e73fa91950a23234e209720195fa639d0eaf4484b,
adpt_hppe_ucast_queue_base_profile_set at 0x15cb4, uses destination
index (source_profile << 8) + port at 0x15d30..0x15d3c, queue bits
4..11 and profile bits 0..3 at 0x15d44/0x15d50. The table writer at
0x7a3c8..0x7a3d4 addresses 0x810000 + 16 * index. CPU and service-code
families begin at indices 1024 and 2048 respectively.
Stock qca-nss-ppe.ko SHA256
da3391defcc3f0c677bec9235d41cf27fa256c9ea4585de3fc11db6920c861a3,
ppe_drv_port_ucast_queue_set at 0x14bdc, chooses an output profile
according to port type and flags; 0x14ca0 uses the exact VP and queue.
Stock ppe_ds_wlan_vp_alloc obtains the original node queue from ops[0x18]
at 0x578..0x584 and passes it to ppe_vp_alloc at 0x5c4..0x5c8.

The native provider deliberately allocates profiles 12..15 (one per
possible node), not an assumed stock profile number. Native physical
port profiles equal their port indices and ordinary EDMA RSS uses
profile zero. Registration rejects an overlapping physical-port
namespace or an unrepresentable queue span. Each node journals all 16
priority and 256 hash offsets, clamps priority to its leased queue
count, sets hash offsets to zero, and restores original masked fields.
VP preparation snapshots and programs the exact reserved destination
in all four source profiles, without touching CPU/service-code rows.
Release restores the original fields before discarding the token;
ambiguous writes and failed restoration retain ownership for retry.
The Rust adapter performs provider preparation while the original
route lock holds both ingress directions closed, before installing
the local WLAN destination. Retirement still requires the real fence.

Actual-source fixture: 616 registration reads and 296 writes fault
injected, all VP-row snapshot/write/readback failures, failed rollback,
failed release retry and simultaneous two-node queue isolation/scoped
retirement passed. No forwarding activation, physical bridge/FDB/VSI
or peer AST qualification is implied. Physical #311, #354 and #355
remain required.

## Exclusive queue backpressure and bridge evidence

OpenWrt PR #69 merged at a124ed6eacbcc9b1ae74050185b9fbb85063d74d.
PR #70 (ef9dccf4f5) corrects the native PPE default ring-zero
backpressure bitmap, which includes the leased direct-switch queues
although ordinary IPQ5332 RX rings are 12..15. Registration transfers
only the leased queue bits across all 24 rows to the designated
RX ring, preserving all other queue bits and journaling exact prior
fields. This also handles preexisting stale associations beyond ring
zero. Two simultaneous nodes can retire independently without
reintroducing stale mappings for the still-live node. The larger
non-DMA journal uses kvzalloc/kvfree. Actual-source provider tests
pass 662 registration reads and 319 writes fault-injected, the VP
failure/retry cases and concurrent-node scoped retirement. The ARM64
provider composite builds and exports qcom_ppe_ds_vp_prepare.

Stock SSDK (same hash above) adpt_hppe_port_vsi_set at 0x5570 reads
hppe_l3_vp_port_tbl_get (0x55b4), sets valid and a six-bit VSI in
byte 5 of the row (word 1 bits 9..15), or clears both for 0xffff,
and calls the table setter at 0x55ec. The getters/setters at
0x77cc4/0x77ce4 bound port to 255 and access 0x204000 + 16 * port.
The distinct APPE virtual-port membership operation at 0x2c5a4
writes remap bitmap words 2..7, not just the physical port bitmap.
Stock PPE ppe_drv_port_vsi_attach at 0x13b68 references bridge/VLAN
VSI ownership before fal_ip_port_intf_set (0x13d10) and
ppe_port_vsi_set (0x13d58); ppe_drv_vp_init at 0x1cf18 allocates a
port and L3 interface and attaches both to the interface owner.
Thus queue preparation alone cannot admit forwarding: a real Linux
bridge/FDB/VSI owner, with L3 association and exact route closure,
is required. Native bridge initialization currently admits only the
CPU member. Do not equate installing a raw VSI or VP row with an
admitted Linux bridge route. The AST search-register journal is
implemented locally but must be reached through a port-incarnation
update transaction that closes and drains both ingress directions,
revalidates the live peer's metadata under the route lock, and does
not reopen forwarding itself. HIF scheduling and bilateral fence
qualification remain separate #355/#354 integration requirements.

## Station BSS AST transaction and peer-route evidence

OpenWrt PR #70 merged at 899e9f431b81dde04503ffe9469f45eb3200dcc3.
Wireless checkpoints edb7c777 and b04ab584 bind the search register to
an exact port incarnation, original live registry link, association/TX
revision and committed station VDEV TX configuration. A BSS address
change, reassociation, or VDEV TX revision change invalidates the
request even when the numeric AST and hash remain unchanged. The owner
closes both directions, joins the route drain, and revalidates the
original registry and VDEV under the group then transport ingress locks
and upper route exclusion through the synchronous MMIO callback.
Superseded requests clear the override and stay closed. Detach cancels
pending updates and retains the original drain/restore obligation.
Successful AST installation does not independently publish a route.

Stock wifi_3_0.ko (hash above) map2 decoder at 0x56c4c/0x56c54,
0x56ce4 and 0x56d0c..0x56d1c passes the index from byte 10 and
16-bit hash from byte 12 to dp_rx_peer_map_handler. Map3 at
0x56ea8/0x56edc/0x56ee8..0x56ef4 passes the index in word 3 bits
0..15 and hash in bits 16..19. The handler retains the arguments at
0x601c0/0x601ec and writes the BSS hash/index into VDEV offsets
56/58 at 0x60b3c/0x60b40, then calls the SoC cache callback at
0x60b44..0x60b5c. dp_tx_ppeds_cfg_astidx_cache_mapping (0xd4964)
checks the internal station role at 0xd4a34..0xd4a38, takes the
cached index/hash at 0xd4a58/0xd4a5c, packs index and low hash nibble
at bits 20..23, or clears the word, and uses the allocated profile
at 0xd4a74..0xd4a98. Old HTT map without metadata cannot qualify
an AST. Internal DP role 3 is not the firmware WMI VDEV kind value.

Stock qca_ol.ko SHA-256
4e2f8a9cdd6732a01528083a1db7956be555764706551be9c8d5dd78ba00298a:
target_if_peer_set_ppeds_default_routing at 0x646bc takes the exact
VDEV reference (0x64720), obtains its PDEV WMI handle (0x64788),
serializes the link MAC and routing arguments (0x647e0..0x64814),
and dispatches at 0x64818 via the operation at 0xa39c0. In
wifi_3_0.ko the helper at 0xc87d8 reads the peer's priority selector
(+0x2f8), checks wlan_cfg_is_rx_flow_tag_enabled, passes service
code 12, and uses the inverse flow-tag flag and enable=true at
0xc8814..0xc8844. dp_peer_setup_ppeds_be at 0xcabec also enumerates
original link peers for the MLD path. peer_ppe_ds_param_send_tlv
at 0x16d58 allocates the 32-byte payload, encodes TLV 0x3ea/28,
selects mode 0 (disabled), 1 (enabled without flow tag), or 2
(enabled with flow tag), then sends WMI 0x601f at 0x16e4c. The
sender return alone establishes command enqueue, not hardware
route closure or a bilateral DMA fence.

The native route authority must prepare/publish against the original
peer/VDEV revision and endpoint, under the group/transport locks;
never send a stale prepared enable after a peer or VDEV transition.
The upper route owner must exclude policy changes and provide the
real bridge/VLAN/FDB/controlled-port/key admission and closure. No
new physical route authority or alternative transport owner was
introduced in this checkpoint. The first 34-test AST suite and
strict Clippy passed. The callback ARM64 codegen probe passed with
maximum frames 2032 bytes (1356 adapter functions) and 1952 bytes
(845 ath12k functions), prior to the final BSS-specific refinement.

The BSS-specific codegen build also passed: 1355 adapter functions
(maximum 2032 bytes), 845 ath12k functions (maximum 1952 bytes),
with the instantiated Runtime::poll_ast frame at 944 bytes. This
used the production ARM64 Linux 6.18.64 toolchain and a temporary
adapter probe with used function pointers for attach, ast_selection,
begin_ast, poll_ast, detach, poll_detach and poll, to prevent dead-code
elimination from hiding these paths. No competing worker's tracked
probe source was modified. The BSSID-change regression passed;
the test was then split into independent VDEV qualification and drain
lifecycle regressions to satisfy strict Clippy's function-length lint.

## Typed PPE peer-route publication (2026-12-11)

The recovered direct-switch ownership series now reserves the stock peer
route command through the original boot transport, rather than allowing
the generic WMI path to emit command 0x601f. The mapped command has a
36-byte WMI message (32-byte TLV payload including its header) and an
8-byte HTC header. The peer address and VDEV are derived from the exact
live registry entry, not caller-provided wire identities.

The portable owner lends a RoutePort from its actual retained VP state.
Preparation captures its incarnation and AST revision along with the
peer association/TX revision and committed VDEV configuration. The CE
submission revalidates all of them under the original peer and ingress
locks. Only the exact armed reservation may publish in a single CE
submission; ordinary WMI, mixed batches and unrelated commands cannot
consume it. Failed CE staging retains the original credit reservation
and mapped packet. Physical application or route drain is not inferred
from successful CE publication. The command scope stays occupied until
the callback returns, including after the doorbell.

AST update, detach and global stop callbacks receive closing permits,
which authorize only ordinary-path publication. The existing upper
controller must serialize actual bridge/VLAN/FDB, controlled-port/key,
RF, both producer and callback exclusion. Disable is permitted after RF
revocation while the original committed VDEV and peer still exist;
normal route closure must therefore precede VDEV/peer teardown. A
faulted or closed transport requires the original physical recovery
fence instead. Whole-node closure also covers ambiguous or partially
allocated provider resources, not just the enumerated VP slots.

The checked-in target probe instantiates the actual native HTC mapping
and publication, runtime issuance, preparation, prime/start/stop,
attach/AST/detach/poll, and group fence/return paths. The original host
fixture is shared between the PPE and CE suites, so command admission
tests exercise the same portable VP owner and real transport/CE logic.
The concrete upper RouteControl implementation and physical
qualification still belong to the production composition and hardware
acceptance, and no new hardware capability is advertised here.

## Recovered implementation qualification (2026-12-11)

The final pre-reconciliation revision b337e69582f9f9d7412c226c9e9ba4e4ac322fdc
passes strict focused Clippy and 217 hosted regressions (12 ath12k suites).
The five scoped route cases exercise the original CE owner, exact
reservation, failed staging and retry, mixed/foreign submission,
AST/closure invalidation, RF revocation, and station BSS AST
qualification. A station search slot must have a current BSS AST for
the same link being enabled; an installed AST for a different link
cannot authorize the route. A VDEV configuration revision invalidates
the prepared enable and the stale AST, but not ordinary-path shutdown.

The target build uses the pinned Linux 6.18.64 production ARM64
toolchain, with all original PPE callback paths instantiated and
-Zemit-stack-sizes. The frame audit covers 3072 functions: 1424 adapter
(max 2032 bytes), 895 ath12k (1952), 232 cfg80211 (1456), 452 mac80211
(1744), 69 ieee80211 (544). No oversized frames. The original oversized
runtime construction, retirement and route preparation paths were
reduced structurally: eliminate redundant ring geometry from the
backend, extract retained ownership fields in place on retirement,
borrow the ready radio configuration, and separate peer projection
from frame/reservation construction. The preceding f06a8d1c build
measured 1744, 528 and 1248 bytes respectively for these paths.

The actual-source shared page DMA fixture passes exact shared mapping
window checks, mapping failure rollback, and reverse retirement
(fixture SHA-256
4b74478e2553e57cf7efd6d727d4044ef4382454da1574949e599de0fe084485).
Receipts, exact revisions, stack summaries and object digests are
retained in the campaign's wave7-ppe-20261211-0156 admission directory;
compiled scratch is disposable.

The OpenWrt provider at 338c42890510caca08b980ac8e72e3d0dbf502e8
includes the VP, queue and backpressure resource transactions, but
ppe_bridge_init still gives its VSIs only CPU membership and explicitly
defers forwarding configuration to switchdev. This is a missing
implementation, not a physical-test result. Track the real Linux
bridge/VLAN/FDB/flow, controlled-port/key and route closure authority
and corresponding provider implementation in #441; #421 is the
physical acceptance of that combined direct-switch path. Neither
issue is a prerequisite for baseline native Wi-Fi operation (#311).
The PPE resource and command ownership implementation can be validated
and published independently without advertising hardware offload.

Reconciliation with published SMPS at 85194450ead03f1550c0eb66fcd115cb84113705
retains both armed scopes in the direct publication guard and both
exact CE submission checks. The production ARM64 build at that code
revision passes the combined 3088-frame audit: 1431 adapter (2032 B),
904 ath12k (1952 B), 232 cfg80211 (1456 B), 452 mac80211 (1744 B),
69 ieee80211 (544 B). The object digests were verified before removing
342 MB of regenerable scratch; the evidence files remain.
The reconciled hosted CE/PPE/SMPS subset also passes 179/179 tests:
133 CE owner, 35 PPE, four PPE WLAN control, seven SMPS control.

## Python-policy and peer-priority reconciliation (2026-12-11)

The serial candidate job 260 stopped at the Python policy gate because
the original actual-source C fixture runner was a Python script outside
CI tooling. Commit 0fc9d981 shares the exact two kernel DMA functions and
the common RX window constants in kernel/probe/rx_page_shared.inc,
included by both probe_helper.c and the C fixture. The Bash runner
scripts/physical-wireless/test-ppe-shared-pages.sh accepts an existing
scratch parent, compiles through the managed sccache, executes the
fixture and removes its temporary outputs. No source extraction, copied
implementation or policy exemption. ShellCheck and the complete DMA
fixture passed.

Reconciliation b2bcb649 with published #238 retains both typed route
and priority owners, uses a common exclusive scope predicate and
rejects unrelated direct retirement before any credit/owner mutation.
The separate lifecycle regression at efbcd916 verifies the direct
publish and cancel rejection, unchanged credit accounting, original
DMA owner, and successful cancellation after the scope is closed.
Strict all-target/all-feature Clippy for ath12k/mac80211 and 211
focused tests passed: 142 CE, 12 cookie, 8 peer priority, 1 priority
integration, 35 PPE, 4 PPE WLAN control, 2 RX owner and 7 SMPS.

Native ARM64 Rust objects passed the 3107-frame audit (1440 adapter,
914 ath12k, 452 mac80211, 232 cfg80211, 69 ieee80211), max 2032 B.
The older retained diagnostic kernel does not contain the required
published OpenWrt no-bounce DMA API; its actual helper build correctly
rejects the missing declaration. The native C dependency is
OpenWrt 338c42890510caca08b980ac8e72e3d0dbf502e8,
patch 0511-dma-add-non-bouncing-page-mapping.patch, SHA256
2523b1fa52aa05a6e081484d36887e66a40e07b339a9f9320b773f5429435e0c.
Do not replace it with ordinary dma_map_page or weaken the shared
backing contract. Use the actual provider patch set for production;
the separate fourth coldboot A/B image must remain unchanged.

Exact efbcd916 native C check succeeded with patch 0511 in a private
copy-on-write copy of the retained Linux 6.18.64 kernel. Actual Kbuild
compiled kernel/dma/mapping.o and probe_helper.o for AArch64: the former
exports dma_map_page_no_bounce, the latter imports that exact symbol
and defines both original shared-page entry points. CONFIG_ZONE_DMA32
and CONFIG_SWIOTLB are enabled. This is native object compilation
and symbol qualification, not a fully linked production image or
physical DMA admission. Baseline kernel and packaging source were
not modified. The shared validator command reruns the C fixture
alongside the focused Rust suite on the final merge.
