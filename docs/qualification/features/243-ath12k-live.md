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
with inactive registration and RXFILL staging in OpenWrt PR #65;
active start/stop and a qualified fabric fence remain open.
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
2. Inactive ring registration, original initial indices and ordered
   RXFILL publication are implemented in PR #65 (patch 0513). Active
   producer/consumer exchange and completion callbacks remain to integrate.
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
commit 03068daadb36e3f5050e42c8bfd96e9a70c2942d, adds patch 0513 to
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
