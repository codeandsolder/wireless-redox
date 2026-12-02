# Native wireless stack

Design all three layers together; migrate complete ownership domains.
No stable internal C ABI, no legacy fallback; retain the C implementation as
a differential oracle only. Kernel-facing adapters must isolate unsafe code.

| Layer | Responsibility |
| --- | --- |
| ieee80211 | Shared wire codecs, serial arithmetic, channel primitives and capabilities; no_std and independent of Linux |
| cfg80211 | Regulatory/channel/scan state, wiphy and native nl80211 request/notification handling; preserve the UAPI |
| mac80211 | Packet scheduling, station/link lifetime, keys and security, MLME, reordering and AQL |
| ath12k | Qualcomm firmware transport/protocol, DMA rings, REO/TX/RX, hardware profiles and device/recovery lifecycle |
| kernel adapters | Native Linux packet ownership, page pool, NAPI, DMA, IRQ, netlink, QMI and remoteproc |

Only create a crate/module when it contains real implementation. Start with
wire formats, then typed ring and firmware codecs and native MAC state. Prove
Kbuild integration on the exact OpenWrt configuration early. Pure logic must
be reusable from host tests and Kbuild without Cargo in the target kernel.

## Invariants

* Explicit DMA ownership, direction, mapping extent, owning device and barriers;
  no reclamation until confirmed hardware quiescence. Publish descriptors only
  once their cookie/packet/credit ownership is recorded.
* Distinguish source-ring descriptor consumption from packet or REO status
  completion. Keep pending status slots until the matching command number
  and tag arrive; one status per firmware command and reset-time drain are
  required because the wire number contains no generation.
* REO queue allocation identity includes boot and monotonic allocation
  serial; delayed retirement must not clear a replacement lookup. Confirm
  deletion, then every 128-byte cache-line invalidation descending, base
  last; missing status requires recovery, not reclamation.
* The kernel ring adapter supplies single-copy remote reads, DMA acquire
  and ordered MMIO/shared-memory doorbells. Stage operations must not
  independently publish the ring; queue and command owner state must be
  installed before publication.
* Resolve WBM terminal evidence before touching any TX owner. Validate converted
  addresses against programmed SPT geometry; never cast a device-returned value
  to a host pointer. Keep original packet, DMA and accounting metadata together.
  Transfer published owners once, in consecutive pool-lock runs with no nested
  locks, then retire mappings and deliver status outside the lock.
* Preserve mac80211 scheduling and AQL credit lifetime through station/link removal.
* Native Rust state and references for station/link/MLD objects, not shared C
  struct layouts; callback contexts determine allowed allocation and locks.
* Preserve Qualcomm Q6 root/UserPD lifecycle and reserved memory contracts;
  QCN6432 is a hybrid platform device, not a conventional Linux PCI endpoint.
* Preserve firmware capability intersection, offload, regulatory enforcement and
  existing nl80211 UAPI. No additional packet copying.
* Use C differential evidence, malformed input/failure tests, ring simulation,
  and then same-firmware same-config A/B hardware tests.

Full reference audit and work packages are in Notion:
https://app.notion.com/p/429f74be902081e3a0f6ee35bf6a6e54
https://app.notion.com/p/429f74be902081bebc85f76653452793
The expanded native wireless scope supersedes the earlier driver-only proposal.

## Firmware VDEV ownership

A VDEV lane is bound to the boot and allocated VIF incarnation. Reserve and
encode first, publish only on transport acceptance, and correlate the expected
firmware event before advancing acknowledged transitions. Create, up and down
are submission-only commands; the lane does not itself authorize data traffic.
Channel restart requires an up VDEV; beacon/CSA policy and up refresh remain
caller responsibilities. A missing or failed firmware completion fences the
incarnation until recovery; deleting an ID does not replace the device's
obligation to drain peer, event and DMA owners before reusing it.

HTC owns one device-local registry, sized by the accepted WMI resource plan
(17 VDEVs in the default Wave 7 profile, nine in the reduced profile). VIF
incarnations never repeat within a boot. MLO partner VDEV numbers may repeat
across physical devices; the hardware link identifies the partner radio.
The negotiated primary WMI endpoint and initialized LMAC are required before
allocation. Runtime command preparation reserves both the VDEV transition and
HTC credits; descriptor failure preserves both owners, cancellation releases
both, and the CE publication batch advances the validated lanes before its
single doorbell. The typed ingress receipt includes the original incarnation
and command serial. A failed start or exact published timeout closes the boot
for recovery; unapplied reservations can still be cancelled. ID reuse requires
an explicit drain from the platform after terminal firmware deletion.

The peer registry reserves an exact VIF incarnation before encoding a peer
create; the HTT map is not admissible before committed descriptor publication.
Deletion closes packet admission before command preparation and retains peer
and MLD IDs until both HTT unmap and address-qualified WMI response have
arrived and dependent owners are drained. Unexpected unmap or timeout leaves
an uncertain owner fenced until physical-producer shutdown. Peer and VDEV publication are
serialized with the group registry across descriptor staging and the CE
doorbell. Peer commands reserve both group operation and device-local HTC
credits; cancellation releases both, while a failed descriptor batch retains
both. The same group registry resolves typed HTT and WMI peer receipts. Association
commands encode the full legacy/HT/VHT/HE/EHT and MLO parameter sequence;
the group verifies IEEE, firmware-logical and physical link identities before
publication. Association confirmation belongs to the exact published ticket,
not a radio-wide completion. A firmware-allocated MLD waits for both WMI
confirmation and the group HTT MLD map, in either order. Published association
updates retain partner VIF/peer dependencies until completion or group shutdown;
rate changes do not withdraw a previously active receive path.
VDEV deletion and reuse require the group to have no dependent links; deletion
rechecks this dependency at publication. The kernel HTC adapter acquires the
group registry before the device ingress and CE pipe locks, maps DMA outside
these locks and dispatches callbacks after release. The Linux group adapter owns a single IRQ-save lock and allocation-backed
registry shared by all HTC controllers. Create the authority from the fixed
physical boot inventory before starting firmware. Install its storage only
after every member provides an acknowledged WMI resource plan. The link slot
budget is the smaller of the requested and reported peer capacities, while
the per-device lookup table spans the programmed 2,048-entry QREF namespace.
The MLD lookup is group-wide. Allocate or replace buffers in process context,
outside the group lock. An epoch retires only after every physical producer
is fenced and every station/link owner and mapping has drained. The canonical physical inventory preserves the three physical WSI device indices
independently of firmware chip IDs, discovery order and the eight REO source links.
QMI discovery, peer ownership, RX routing and SPT allocation all require the
exact same boot inventory. Recovery closes admission, masks and joins producers,
fences DMA and drains device-local owners across the whole inventory before
issuing DevicesDrained for group-wide owner retirement. Only successful group
drainage issues GroupDrained for shared SPT and platform resource release.
After all releases, Restart carries the exact old and successor inventories;
each epoch advances once without wrap, retaining descriptor indices and
monotonic station/link generations across memory profile changes. Platform
registration must supply the actual shutdown, drainage and resource operations.
