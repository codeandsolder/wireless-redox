# Wave7 native datapath

## Station TX transaction (issue #357)

The station bridge retains the scheduler reservation while mapping the
original skb. A reusable process-context staging allocation separates
RF admission, physical-peer qualification and DMA mapping. The caller
must serialize the shared station, key and RF state through publication.
A physical route is checked again under the controller's original peer
and ingress locks. AQL arming precedes the descriptor doorbell; a failed
unpublished transaction returns the original skb and reservation.
Once the accounting callback indicates possible visibility, only the
original physical terminal or fenced recovery path may retire it.

The station terminal joins the complete physical owner, not a TSO
segment. It discharges AQL with unmeasured airtime, preserves actual ACK
evidence and returns the original skb for status or disposal.

The current Ethernet offload path qualifies only the supported
single-link station route and exact hardware key authority. Clear
control-port traffic after key installation needs the actual native
WiFi/HTT firmware exception, not an Ethernet descriptor with invented
crypto metadata. AP and STA runtime producer integration, the remaining
RX delivery and control/status path, and physical qualification are
still part of #357.

## Target build evidence

On the Wave7 ARM64 Linux 6.18.64 target, the station transaction and
existing adapter code were instantiated together on the published
#265 foundation (199cb71). The new compile-only fixture is
`kernel/probe/wave7_datapath_check.rs`. Integration into the shared
probe requires declaring the Wave7 datapath and fixture modules, and
adding `-Zemit-stack-sizes` to the ath12k adapter object's Rust flags.
Those shared probe files remain with the #266 owner for coordination.

With these declarations, the actual target object compiled and
`kernel/probe/check-stack.sh 2048 ath12k_adapter_check.o` passed:
1,205 functions, maximum frame 2,032 bytes. The new physical TX
publication path is at most 1,952 bytes. The existing RX admission
frame was reduced by separating single-MSDU and aggregate scratch;
ordinary single-MSDU admission still needs no new allocation.

This is code-generation evidence, not a physical traffic result.

## Scheduler producer and deferred delivery checkpoint

The station cursor now executes bounded AC rounds against the original
shared scheduler; the resolver returns the actual live link for the selected
route. It tries qualified physical rings without remapping a private skb,
requeues only definite never-visible backpressure, retires failed originals
with their status owner, and releases every selected queue. A lost private
physical owner requires group recovery, and empty staging activity must not
obstruct the fence. The common endpoint accepts the original normalized skb
into the shared queue, while netlink control requests commit their actual
cookies through the same gate.

Deferred RX captures the original endpoint activation, verifies it matches
the actual inventory activation, revalidates the live physical peer, key
epoch and authenticated proof, and checks current controlled-port admission
for every delivered frame. Process-context Ethernet uses netif_rx, retaining
the exact endpoint through enqueue; netlink traffic retains the original
encoded destination without Ethernet fallback. Terminal TX status uses the
original CPU-owned linear skb, retains pre-send failures, and never retries
an attempted multicast (which may partially succeed).

Actual target object qualification on bc474a1 with both the endpoint and
genlink adapters instantiated: 1,242 functions, maximum frame 2,032 bytes,
2,048-byte limit. No physical traffic claim. The production frontend must
supply real link resolution, worker wakeups and the original namespace;
AP/control integration and native-WiFi clear EAPOL exception remain.

## Published-foundation reconciliation

#266 published at 182f06d and #334 at 9b000ed. The Wave7 candidate
uses the actual common link queue index and WMM classification (including
the original skb priority), exact endpoint activation, native pairwise
key table and common bounded control-port status queue. Reserve a
notification credit before acceptance and commit only after successful
scheduler enqueue. Requalify the retained netlink request under the
current association and check its actual Ethernet bytes. Before terminal
completion or cancellation, match the reserved route/cookie. Original
linear skb storage backs status encoding; the common frontend event
transaction must send outside its control lock and finish exactly once
after transport. No second status owner or allocator is needed.

Upstream scatter control-port RX encoding is retained. The final candidate
on 9b000ed passed ARM64 ath12k adapter object code generation with 1,257
functions and maximum 2,032-byte stack frame (2,048-byte limit). The
compile-only probe includes genl and netdev adapters and uses the managed
cache. No installable production module or physical traffic is claimed.

## Recovered datapath, clear control exception and fenced retirement (2026-12-08)

Recovered e4048ee onto c7803ec without conflicts (ecf7d05).
The clear EAPOL path constructs the original AP/STA three-address native
802.11 MPDU with the appropriate DS bits, SNAP and optional QoS control.
The original Ethernet skb is retained unchanged until retirement;
only the exceptional native frame and its extension are separately mapped.
Normal Ethernet TX remains on the existing DMA path. The original boot-scoped
Ethernet bank and peer route are retained, and the per-packet TCL metadata
sets VALID_HTT and TO_FW. The 72-byte MSDU extension overrides RAW/OPEN;
its aligned 32-byte HTT trailer has the no-encryption flag, host descriptor
pool, and zero remaining words. Reference: pinned Linux 6.18.64
ath12k/dp_tx.c (extension, HTT metadata and different-encapsulation branches),
hal_desc.h and dp.h. Actual firmware assignment of raw-frame sequence
numbers is not inferred from Ethernet encapsulation. A device-qualified
raw sequence owner or an original host-assigned sequence is required;
non-QoS uses the original interface sequence owner, not a new counter.

Terminal retirement preserves original boot identity and rejects foreign
quiescence proofs. A genuine WBM completion and a fence-aborted packet are
distinct even when neither has positive ACK evidence. Aggregates preserve
whether any constituent required fenced retirement. Shared station AQL uses
discard_after_fence for aborted owners and complete for WBM terminal owners.

Focused host evidence: 103 ce_owner tests (including exact EAPOL descriptor,
AP/STA framing, QoS/non-QoS, original Ethernet bytes), two tx_aggregate
tests, seven ul_ofdma tests; strict affected Clippy passed. Actual ARM64
6.18.64 adapter object: 1,269 functions, max 2,032 bytes. The entire ath12k
object: 760 functions, max 1,952 bytes. Shared MAC: 446 functions, max 1,744
bytes. All pass the 2,048-byte limit. Enabling stack metadata for the whole
ath12k crate exposed 3,152-byte UL OFDMA arm and two other oversized frames.
Reserve/revalidate now visit individual qualified members rather than
copying a second full Prepared snapshot; tests reject a changed non-wire
member rate admission before permitting the original unchanged request.
The publication call boundary also avoids excess inlined stack scratch.
The source is ee19617; compile-only declarations and stack metadata flags
were applied only in scratch, not to another worker's Kbuild ownership.

Remaining: concrete #355/#356 module and control composition, real deferred
terminal/credit work and AP TX/PS wiring, raw EAPOL sequence ownership and
physical behavior verification. No hardware traffic or installable Wave7
module claimed. #361's queued dc17a9b changes the common endpoint Submission
and credit/TX statistics contract; reconcile the Wave7 producer against the
actual publication order, using deferred acceptance and terminal accounting
rather than counting shared enqueue as a physical transmission.

## Combined AP/STA ownership and split producer recovery

Recovered 2fec48d's common AP scheduler, role-specific route receipts,
intrusive allocation-free terminal list and firmware clear-control exception.
DataCharge erases the role type without erasing the original route, ticket
or boot. Failed shared terminal/status joins retain the original owner.
RX delivers bounded whole-MPDU batches with exact endpoint activation and
out-of-Core control transport. The restored TX pump plans under Core, stages
and unmaps private DMA outside Core, and revalidates the original publication
before the physical doorbell. Staging retains an owned admission lease.
Producer join precedes the physical fence. No separate packet queue,
authorization database or scheduler credit is introduced.

164 focused host tests passed (MAC runtime, AP runtime TX, terminal,
cfg80211 dispatch, ath12k RX delivery, TX aggregate and CE owner).
Linux 6.18.64 ARM64 combined compile-only object qualification at e46b703:
adapter 1380 functions, maximum 2032 bytes; MAC 446, maximum 1744;
ath12k 762, maximum 1952. All 2588 functions pass the 2048-byte limit.
The isolated build incorporated the #355-owned admission API (9b66bde)
and UL OFDMA stack correction (e9d7272), plus temporary probe module
declarations, lifetime annotations and stack instrumentation. These
qualification-only changes are not a second implementation.

Remaining: actual #355/#356 module and control-owner integration,
AP physical dequeue/link projection and control-port bindings, #361
deferred endpoint acceptance/terminal statistics, hardware fence and RF
qualification. Station-only producer selection defers a selected AP route;
the combined AP/STA physical producer must resolve both original roles.
No installable module or physical traffic result is claimed.

## Original AP port, group traffic and retained frontend attachments

Current source dd838fb (recovered on 10122f3) supersedes the earlier
station-only and incomplete AP snapshots. The actual AP Port from #356
is the sole authorization owner. MAC AP Link borrows it and verifies its
association, key scope and negotiated policy against the original peer
at enqueue, reservation, preparation, arm and RX admission. The station
and AP use the same protection helpers. Deferred RX retains exact
logical association incarnation in addition to the hardware binding.

ap_owner::Owner holds the original pairwise table in KeyStorage<KBox<_>>,
not a mirrored key table or epoch cache. The full table initially
produced a 4320-byte registration frame and 2320-byte retirement frame.
Only the allocation handle now moves through the scheduler. The original
PS station, Port and physical peer stay with control. Retain the data
owner until all scheduler and terminal/status owners join; retirement
returns the original allocated keys for ordered physical destruction.
Status Queue::owns_peer fences the exact association's notifications.

GroupSource identifies the actual AP link and self peer/link, without
an AID or remote association. Group registers a shared interface-owned
queue only against an acknowledged firmware-buffered BSS start; it
retains BeaconIdentity so a later start of the same link cannot arm
an old reservation. group_owner::Owner retains the queue and original
netdev counters; it borrows the AP frontend's sole local GTK table
and selected epoch (None on an open BSS). Close, drain and retire the
original queue, and join terminal accounting before destroying the
owner. Host-managed DTIM remains in the original AP PS owner and
cannot use this firmware-buffered path. Group packets are ordinary
Ethernet, not control-port status requests.

Pinned backports-7.2 ath12k/mac.c ath12k_mac_set_key programs the AP
self peer with WMI_KEY_GROUP and tracks mcast_keyidx on install.
wifi7/dp_tx.c uses ordinary AP destination lookup for group traffic
without arsta, not the per-peer multicast override. The Ethernet
descriptor has no explicit per-packet GTK index. The current physical
path qualifies one exact selected live GTK (or no key for an open BSS);
multiple simultaneously live GTKs require actual firmware selection
evidence. The shared MAC does support rotation, invalidates a prepared
publication when the selected epoch changes, and retains the original
skb for a definite retry. No assumption of default-key programming
or host PN ownership is made.

Evidence: 172 focused host tests passed on ada4142; the final 23
runtime/AP runtime tests passed on dd838fb, exercising mixed STA,
AP-unicast and group scheduling, stable allocation, foreign port/key
rejection, GTK installation/selection change during private mapping,
host DTIM exclusion, stop/start fencing and exact terminal ownership.
The actual ARM64 Linux 6.18.64 compile-only object at 4552414 (same
production source as dd838fb) retained all three roles and both concrete
attachment APIs. Stack instrumentation: adapter 1428 functions max
2032 bytes; MAC 448 max 1744; ath12k 762 max 1952. Total 2638 checked,
all <=2048. Role-specific preparation boundaries remove the previous
2368-byte combined preparation frame. No lint suppression introduced.

The isolated qualification applies the #355-owned OwnedActivity and
UL OFDMA bounded-stack changes (earlier handoff e9d7272), #361 job 169
dc17a9b common endpoint/netdev deferred submission API, and temporary
probe declarations/stack flags. Publication must reconcile these real
prerequisites, not rely on the scratch patch or duplicate them.
#355/#356 must attach the actual control owners, terminal/credit and RX
callbacks; a production module and RF traffic are not yet qualified.

## Live publication changes and cross-driver integration

A live private publication whose protection or sequence/aggregation policy
changes now reports PublicationChanged (EAGAIN at the cfg80211 boundary).
A different reservation or receipt remains Stale. Wave7 checks and arms the
exact shared publication before physical metadata comparison, rolls back
only a definitely private arm, and requeues the original skb with its
reservation credit returned. Tests exercise fresh reservation after PTK
and GTK rotation, not merely error classification. No ambiguous visible
packet is retried. Station arm also accepts a renewed RF grant only when
Grant::extends proves unchanged authority and nondecreasing expiry.
Actual revocation continues to fence admission.

58c36a5: 60 focused tests; the final changed runtime/AP TX suite is
23/23, strict Clippy passes, ARM64 2642 frames max 2032/2048 bytes.
f77f27b: 10/10 cfg80211 runtime tests (including expiry-only renewal).

Detached combined qualification used f77f27b, main 78c2679 (DFS
persistence), #355 2ace677, #356 50adb9b and queued #361 dc17a9b.
The three #356 conflicts in cfg80211 runtime/ap.rs, mac80211 ap/port.rs
and runtime/tx.rs retain the #357 versions, including the original sole
Port and the common policy helpers. The #361 runtime/tx.rs conflict
also retains #357's role-neutral terminal receipts. Three assertions in
#361's station-drain test must compare control.erase(); MT7925's terminal
accounting must convert route.station() before extracting the connection,
retaining the faulted packet on a foreign role. The combined data_peer
tx_identity_for rejects disassociating as well as closing, drained and
retired peers. These fixes belong in the eventual merged sources, not a
second independent owner. The earlier #355 OwnedActivity delta is still
needed; UL OFDMA correction is already present in 2ace677. Probe
declarations and stack instrumentation were qualification-only.

80/80 combined focused host tests passed (MAC runtime, AP runtime TX,
AP port, key update, cfg runtime, dispatch, endpoint, AP station intent).
Actual Linux 6.18.64 ARM64 combined adapter object build:
ath12k adapter 1439 frames max 2016, MT7925 adapter 1380 max 2016,
mac80211 448 max 1744, ath12k 802 max 1952, mt7925 319 max 1072 bytes.
All 4388 measured frames pass the 2048-byte gate. These are adapter
fixtures, not proof of an installable production module or RF traffic.

MT7925's existing native batch cancellation delivers never-visible
terminal packets on every failed publish, including a changed live
policy. The new EAGAIN semantic therefore needs explicit original
packet requeue at the MT7925 batch cancellation boundary; do not
convert a failed/ambiguous native cancellation into a retry. The
Wave7 producer already implements this distinction. The #356 actual
frontend must attach the sole AP port, physical peer, scheduler owner,
PS state and the original GTK table (including open BSS with no GTK).
The production entry/physical fence remains with #355/#354.

## Concrete station attachment and shared unicast storage (2026-12-08)

Recovered a9afea9 on published DFS foundation 22a9444 without conflicts
(70cfe3e). The station_owner::Owner takes the accepted original
Connection<RequestBuffer>, MLME station, sequence sources, VDEV,
physical peer and endpoint counters. It derives security from the
accepted association request, validates its activation, legacy link,
local address and physical peer generation, and allocates the original
pairwise and receive-only remote GTK tables before registering the MAC
peer. key_tables() borrows both original tables for programming and RX;
select_key() selects only a pairwise epoch. populate() preserves exact
queue receipts even on partial allocation; bind() derives LinkBinding
from a fully populated original route and the real RF grant. link()
projects the common producer's StationLink. The original MLME and
physical peer remain frontend-owned. Close, drain and retire only after
the original deferred RX, physical TX and notification joins. Retirement
returns the original key allocations, not reconstructed tables.

The AP and STA attachments share unicast::Owners, stable key allocation,
queue allocation, and terminal accounting; group remains an interface
queue, not an invented associated peer. The actual boxed crypto::Key
type is instantiated for both unicast roles in the ARM64 probe.
178742b implements ownership and d99bc91 separates station preparation
(2144-byte combined frame eliminated) and derives policy from the
accepted connection. The regression at 3b1ba13 verifies that a live
receive-only GTK at the PTK index cannot authorize TX, the real PTK
authorizes and retires the packet, and both original table allocations
and epochs survive retirement.

70 focused host tests (69 on the initial attachment and 17/17 runtime
tests after adding the regression, replacing the earlier 16/16 runtime
result). Final affected strict Clippy, examples, all targets and format
pass. Actual Linux 6.18.64 ARM64 probe at d99bc91: adapter 1448 frames
max 2032 bytes, MAC 448 max 1744, ath12k 766 max 1952, all 2662 within
2048. This qualification uses the isolated #355 OwnedActivity/stack
fixes, #361 deferred endpoint/netdev ABI and probe declarations/flags.
The earlier combined two-driver result is separate evidence. No
installable module or physical traffic is claimed by this object build.

Publication order explicitly includes #361 because Wave7 consumes its
shared deferred endpoint ABI; no duplicate implementation or artificial
compatibility layer is introduced. Actual module/control attachment and
fence remain dependent on #355/#356/#354, and full physical traffic on
#311. The validator must reconcile the published interfaces and run the
target qualification on the actual combined source.

3579c29 registers the actual Wave7 probe and per-object stack metadata
in the submitted source, including the owned Prepared/PreparedTso API
migration. Thus serial validation can build the merged candidate directly
without a scratch prerequisite or probe overlay. The #355 owner was
notified of the limited overlapping probe/Kbuild scope; publication
remains ordered after #355, #356 and #361.

## Cross-driver queued-source reconciliation (2026-12-09)

The independent qualification checkpoint combines published a5583a4,
queued #356 9532178, #361 dc17a9b, and #357 6939366. It is not a
replacement for the serial queue or authorization to merge these jobs
out of order. Resolve the four conflicts as in c93d129: retain #357
runtime/ap.rs and runtime/tx.rs, combine its ap/port.rs matches/admit
helpers with #356 group_epoch, and retain #356's superset ap_port tests.
Group registration retains the original full PortPolicy, and group
admission uses the same group_epoch as AP control, comparing the exact
returned epoch with the original selected epoch. No live GTK plus no
default may silently become cleartext. The physical peer rejects TX
during disassociation, and MT7925 terminal accounting resolves the
original station route before looking up its counters. Foreign roles
retain the faulted packet rather than attributing it to another netdev.

452e262 implements MT7925 replan after EAGAIN from the shared batch
publication gate: only after successful native cancel_staged (including
private PID release and original CPU owner recovery) may deferred
retirement requeue that exact original reservation. Cancel::Requeue
restores FIFO position and returns its AQL credit; the original netlink
cookie remains awaiting, without a false TX terminal. If admission
closed meanwhile, the original packet returns for a never-visible
terminal. Failed or ambiguous cancellation still requires recovery.
c2a17be tests reverse staged cancellation, FIFO order, original skb
identity, status ownership and concurrent closure; it also exercises
open BSS clear-to-GTK transition with absent default and changed
publication epoch. Native ring tests separately exercise actual
pre-doorbell cancellation and rejection of ambiguous cancellation.

102/102 focused tests passed (MAC runtime/AP TX/AP port, cfg runtime/
dispatch/endpoint, MT7925 behavior_datapath/ring). Strict affected
Clippy for mac80211/cfg80211/ath12k/mt7925, all targets/features and
examples, format and source policy passed. No new suppressions.
Actual ARM64 Linux 6.18.64 compile-only fixtures: Wave7 adapter 1597
frames max 2016, MT7925 adapter 1386 max 2016, MAC 448 max 1744,
ath12k 802 max 1952, mt7925 319 max 1072 bytes; all 4552 frames pass
2048. The target build required the existing #355-owned
platform_lifecycle.rs delta from 9b66bde and ul_ofdma.rs delta from
e9d7272, applied only in scratch and reverted afterward. These
prerequisites remain owned by #355; the remote checkpoint contains
only the queued sources, merge resolution, retry correction and tests.
No RF traffic or installable production module is claimed here.
