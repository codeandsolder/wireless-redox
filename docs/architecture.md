# Native wireless stack

Design all three layers together; migrate complete ownership domains.
No stable internal C ABI, no legacy fallback; retain the C implementation as
a source and interface provenance reference only. Kernel-facing adapters must isolate unsafe code.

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

## Production shared registration

The production module owns one `kernel/adapter/production_core.rs::Registration`
and passes cloned `Core` handles to its concrete bus frontends. Do not register
a second native family or a legacy cfg80211 wiphy for a device owned by this
registration. A module supporting both hardware families uses tagged concrete
profile, frontend, work and completion types; physical device/firmware owners
remain in their respective drivers.

The portable `cfg80211::runtime::production::Router` owns the device slots,
native inventory routing and dispatch/event tickets. Initialize and reserve
a profile/frontend using `Core::reserve`, prepare the original device using
`preparing`, then publish after endpoint setup has succeeded. Before publication,
failed preparation can return its original profile and frontend through
`cancel`. The discovery revision lives in the inventory, not in the router;
increment it for visible changes, including driver-owned report changes.
Multipart cursors contain only the original namespace, identities and
revision, and advance after successful netlink append. BSS cursors additionally
bind the real cache generation.

Implement `Control` and `Frontend` against the original native owners, not
duplicated MLME/scan/AP/key state. The policy advertises only genuinely
implemented and qualified commands. Reserve and validate under the common
process-context mutex. `Reservation::connection_request` and `scan_plan`
transfer the original checked request allocation to the existing native
connection and scan authorities; rejected downstream admission restores the
original buffer. Other operations consume the checked typed command and
reserve the actual key, AP, management, RF or packet authority. Return
`Accepted::Execute` with owned submission work when external execution is
necessary. The kernel `Execute` implementation runs outside the mutex and
returns an actual completion; `Control::complete` joins its original ticket.
A successful command submission is not an implicit firmware/air ACK. Use
`Core::live` for serialized control ingress, `terminal` for joining existing
owners after close. Neither method permits invoking blocking driver callbacks
while holding the common mutex. Data-path NAPI/IRQ and descriptor publication
use the original per-link/queue gates and locks, not this process-context lock.

For native notifications, reserve and encode using `Core::notify`. The event
receipt pins the original frontend during unlocked transport delivery. The
owner decides whether a failed delivery requires retry or definitive discard.
If joining fails, the returned error retains both the event receipt and actual
delivery result; `finish_notification` rejoins them without republishing.
The transport's exact namespace/socket checks remain authoritative.

For removal, stop new ingress with `Core::close`, close child endpoint/link
admission, join the actual physical and native producer work, then call
`retire`. It refuses retirement while dispatch/event tickets, frontend owners
or inventory children survive. Socket release is delivered to the retained
frontend with the original socket incarnation. At module teardown, close family
admission, unregister bus devices, join their original callbacks and producers
(including the global policy owner's workers), verify `Core::empty`, then drop
the registration. The transport joins outstanding netlink callbacks and
prevents further publication during unregister. The module must retain its
normal kernel lifetime pins until all external producers are joined; the
registration destructor cannot itself drain physical firmware or DMA work.

Qualification: the `WIRELESS_REDOX_PRODUCTION_TEST=1` Kbuild target links
the actual production registration with a management-only frontend that
exposes no RF/data capability. `scripts/production-core-client.sh` exercises
unmodified iw in an isolated kernel guest: discover, create a P2P device,
list, delete, unload. Host tests additionally execute the original scan/RF
and split-MLME authorities through the production router and check their
terminal ownership. Concrete physical frontend implementations, including
key/AP/packet execution, are the driver integration tasks #265 and #266;
the guest does not establish physical throughput or hardware recovery.

## Native Linux Ethernet registration

Both production bus frontends use the common
`kernel/adapter/native_netdev.rs` registration, not a Linux C wiphy.
Register one module-owned `Notifier` and retain it across all endpoints.
Reserve the original `InterfaceId` with `InterfaceRegistration` in the
inventory before any Linux registration. The reservation has no ifindex;
only the actual Linux allocator can assign it. Execute
`native_netdev::Registered::register` outside Core, RTNL, endpoint and
hardware locks, retaining the original namespace and parent device.
It creates a real Ethernet netdev with the shared endpoint FIFO and callback
owner. Linux's assigned index and actual name (including a resolved name
pattern) return with that original registration.

Under Core serialization call `Registered::publish` to check the exact
reserved role/radio/address, bind the actual namespace-qualified ifindex and
publish the inventory. This then opens only administrative admission;
the endpoint remains carrier-off until qualified association/port admission.
The actual ndo_open rejects a reserved device even between RTNL registration
and native publication. On failure unregister outside Core before canceling
the hidden inventory owner. A closing interface retains its ifindex until
final drainage; management interfaces never bind one.

The common endpoint's callback/lock contract is RTNL, endpoint transition,
then native control; no driver may acquire RTNL or the transition mutex
under Core/hardware locks. The `native_netdev::Control` callbacks receive
the exact native InterfaceId. Administrative up reserves/commits the original
activation. Down fences data and control admission before joining the host
worker and receive publication; `host_drained` is a host receipt only, not a
firmware/DMA completion. Keep original physical owners until their own
drain receipts arrive. No worker or callback being joined may wait on the
joining caller's lock. Association activation and deactivation also run
outside the native command gate. Close the native interface, retain the
registration through actual Linux unregister, then retire only after both
host and physical work are joined. Drop the registration outside Core and
RTNL; do not drop a live child from a locked frontend destructor.

Linux rename callbacks copy the actual current name under RTNL; the frontend
updates the discovery revision when a published report changes. Native
netdevs currently qualify initial namespace only and set netns_immutable.
Hostapd can confirm the assigned BSSID through SIOCSIFHWADDR. The native
netdev rejects a different address through either ioctl or RTNL. This
Ethernet path also excludes monitor registration and unqualified hardware
offloads. Station, P2P client and IBSS cannot
join a bridge without a separately qualified four-address operation.
The old C wireless registration bridge is isolated in the diagnostic
adapter; production composites use generic netdev glue without legacy
cfg80211 or ieee80211 imports.

The `WIRELESS_REDOX_NATIVE_NETDEV_TEST=1` composition runs actual
`iw` and `ip` in a disposable kernel guest with
`scripts/native-netdev-client.sh`. It exercises actual auto-assigned names
and ifindices, early ndo_open rejection, rollback on name collision, native
discovery, administrative cycles without data activation, rename, namespace
isolation, removal while up, recreation and module teardown. Independent
subscribers check the native config multicast and RTNL link events for
both incarnations. Interface events use the existing production event
receipt/transport path; deletion retains the original view and generation
through notification. The fixture exposes no RF or association capability.
Physical bring-up and throughput remain the concrete bus frontend tasks.
