# Wave7 production module

## Physical RF ownership

The immutable Acer Wave 7 RF selection belongs to the original platform
binding, not the QMI board-data identity. The package's two device-tree
profiles select opposite GPIO 49/50 values and matching calibration
firmware. The IPQ5332 integrated radio is connected to 2.4 GHz; QCN6432
board 0x53 is connected to 5 GHz, and board 0x91 is connected to 6 GHz.
A missing or unknown QCN6432 selector fails platform preparation before
the original UserPD is acquired. The bound device must be a platform
device on the acer,wave7 machine. The C boundary only reads the exact
single-cell DT property; native Rust owns the RF policy.

Binding retains Wave7Rf, from which the chip and physical band are
derived. Exact callback and assembly identities include that RF choice.
The boot-scoped wiphy inventory intersects the connected band with the
original firmware PHY capabilities; it cannot advertise the disconnected
front end. The selected RF path does not confer regulatory admission.

Pinned backports 7.2 (OpenWrt revision
cddc97c3999149e28f42fe0a2f5ede28868d7506), ath12k/qmi.c and
ath12k/core.c, use the correlated QMI target identity for board-data
lookup and QMI transfer file ID. Do not substitute the DT selector for
that identity. The OpenWrt native package verifies the matching physical
firmware/calibration manifest separately.

## Actual router evidence

Read-only leased observation on 2026-12-08, stock ath12k, Linux 6.18.64,
boot a0a58c7e-3367-47f1-b2ce-6817babc4ff1:
- Root compatible: acer,wave7 qcom,ipq5332.
- QCN6432 DT qcom,board_id: 00000091 (big-endian).
- QCN6432 QMI board ID: 0xff; IPQ5332 QMI board ID: 0xffffffff.
- Operating links: 2412 MHz / 20 MHz and 5975 MHz / 160 MHz.

Both leases were released after read-only inspection. This is physical
evidence of the board identity distinction, not native driver RF
qualification.

## Original group composition

Binding owns the chip-specific host advertisement. IPQ5332 advertises
QDSS configuration-missing; QCN6432 supplies the actual root DT model
(up to 64 bytes). WLFW retains the real memory mode, and a fresh normal
boot does not claim completed calibration or an internal sleep clock.

The original platform group prepares private member owners before
publication. BootControl routes asynchronous failures to the physical
group coordinator; it does not join the notifying WLFW worker.
Publications and GroupRecovery share the same group inventory and
registration slots. The concrete fence and upper owners must establish
producer drainage and hardware quiescence before retiring the group.

Physical spectrum ranges use the shared IEEE 802.11 union of occupied
20 MHz intervals, preserving gaps rather than advertising a continuous
min/max envelope. Both hardware families use this shared helper.

The production Kbuild excludes the legacy netdev helper and emits stack
sizes for all five Rust objects. The production qualification script
requires a clean committed source tree and checks the actual linked
ARM64 module, native-only target configuration, OF aliases, imports,
entry/exit symbols, ABI release and stack bounds. The exact qualified
module bytes and receipts are retained for physical qualification.

## Regulatory ownership

The module retains the original signed regulatory database and verified
world domain before native family registration. The database is verified
against the pinned kernel trust anchors and parsed in native Rust; no
unchecked substitute or guessed country is accepted. Global discovery
and RF policy are distinct projections of the same original ordered
rules. Radio capabilities are additionally restricted to the connected
physical band and acknowledged firmware PHY, without widening the
physical restrictions in the live report.

Wave7's firmware-managed domain is not replaced by the global world
domain. Per-radio policy preserves original regulatory rule alternatives,
passive receive, and exact firmware-programmed scan geometry. Weather
radar CAC is scoped to affected channels. A user country transition must
notify the original per-radio owner and revoke obsolete admission before
changing the global report. Persistent DFS primitives from #376 are now
in the base; #377 must connect their actual storage and radar ownership
to the production radio lifecycle.


Read-only stock Wave7 evidence (2026-12-08, Linux 6.18.64, boot
a0a58c7e-3367-47f1-b2ce-6817babc4ff1): the global PL DFS-ETSI
domain contains seven rules, while self-managed phy#9 has eight.
The global 5470–5725 MHz rule reports 26 dBm and 0 ms CAC; the
firmware domain splits 5490–5590, 5590–5650, and 5650–5710 MHz,
each at 30 dBm, with 600000 ms CAC only on the middle interval.
The connected MLD remained on 2412 MHz / 20 MHz and 5975 MHz /
160 MHz. These are stock report observations, not a native grant,
a new firmware transaction, or evidence that arbitrary listed RF
power is authorized. The lease was released with no configuration
changes. Raw log SHA-256:
e5b24d50a42937c2ce21569a555a25bf4f0d63439f0a24189bef33c3049bc096.

The common global controller now distinguishes user, cell-base and indoor
hints. Country work retains the same authenticated database allocation and
materializes the country outside Core; completion reaches the current original
frontend slots across namespaces, including reserved and closing owners.
Newer successful requests supersede older pending results; failed lookups
preserve the current policy. An identical country and provenance is a no-op
for RF policy and discovery revision, not another grant invalidation. Indoor
assertions are bound to the exact owning socket incarnation; withdrawal
removes indoor evidence without inventing outdoor evidence. Cellular hints
require a live supporting frontend at both reservation and completion.

Wave7 Family now constructs the verified controller rather than accepting
an unrelated global owner. A frontend implements RadioPolicy against its
original physical authority; Owner::invalidate_policy closes grants and
network evidence synchronously without allocation or time failure, retaining
producer tickets and radar history. Hardware work runs on the frontend's
joined worker; failed scheduling must fault and close admission. A new
frontend can inspect the same global snapshot while privately preparing
its registration. No shadow inventory or manufactured firmware acknowledgement.
Self-managed firmware-domain reports stay separate. The existing MT7925
initial registration uses NoGlobal until its actual frontend is connected.

The shared router borrows decoded commands and isolates work reservation in
a separate frame, matching #360's independently developed stack fix. Native
MT7925 ARM64 module frame maximum dropped from 2672 to 1920 bytes; driver
object maximum 1072 bytes. Production-core, native-netdev, and regdb ARM64
fixture frames were 1744, 1760, and 784 bytes respectively. The probe/MT7925
Kbuild does not emit stack metadata for the standalone cfg80211 crate;
these are measured object maxima, not a full composite stack qualification.

An isolated native Linux 6.18.64 x86 guest using the existing Wyse-qualified
kernel and unmodified iw exercised actual generic-netlink country operations
with the fixture country loader: world -> JP -> world, unknown ZZ rejection
preserving JP, unchanged private PL domain, and clean frontend/module drain.
The real signed loader and world controller compile in the ARM64 regdb
fixture; this guest does not claim actual Wave7 firmware programming.
The final focused regression suite passes 166 tests and strict affected
Clippy, including current-slot routing, supersession, same-country no-op,
exact indoor ownership and actual RF grant invalidation. Concrete hardware
RadioPolicy callbacks and physical qualification remain integration work.

## Partial startup recovery

Private preflight, retained preboot registrations, and irreversible
firmware ingress are separate states. A failed retain or lookup keeps
the exact original group until rollback. The QRTR lookup registers
each original socket but its worker leaves datagrams queued; only
successful activation after all members connect enables the firmware
command path. Activation wakes every member before the first physical
boot call, because one UserPD can start the shared root. A rejected
activation leaves ingress unopened. An admitted activation is
irreversible, even if cancellation prevents the first boot call.

Preboot rollback closes the shared gate first, detaches and joins the
original QRTR/HIF wake and remoteproc notifier registrations, verifies
the children and shared root are offline, and reverts the retained
platform resources to private destruction. A failed rollback retains
the original group and may be retried. No Quiesced or GroupDrained
receipt is issued by this path. It does not read powered DMA registers.
After successful activation, recovery closes admission, joins all
submission producers and native callbacks, halts powered DMA before
firmware shutdown, establishes actual group isolation, and only then
drains and releases resources.

Eleven lifecycle tests exercise all startup failure and cancellation
boundaries, retry at every preboot rollback operation, and the complete
physical recovery path after activation. ARM64 instantiated adapter and
production object compilation pass against Linux 6.18.64. Production
object frames are within 2048 bytes. The instantiated adapter probe now
emits stack-size metadata and exposes an existing 2208-byte RX admission
frame in rx_skb::admit_packets; #357 owns that reserved source and has
the exact measurement (issue comment 7515834403).

## Checkpoint qualification

Recovered regression suite: 306 passed, one pre-existing ignored fixture.
Post-merge focused suite covering recovery, WSI, primary migration and
regulatory/DFS integration: 190 passed. Strict affected Clippy passed,
including the DFS store crate. The original UL OFDMA streaming
revalidation fix keeps its previously reproduced 3152-byte ARM64 stack
frame below the 2048-byte target bound. Native ARM64 object compilation
against prepared Linux 6.18.64 succeeds: module 1968, ath12k 1952,
mac80211 1744, cfg80211 1456, ieee80211 544 bytes maximum. Managed
sccache and pinned nightly used.


The preboot rollback checkpoint ce3619e was reconciled with native DFS
requests and radar events (main 4c7deea). At merge 315d1bc all 152
focused ath12k/cfg80211 tests passed, including lifecycle, firmware boot,
WLFW, WMI regulation, dispatch, production, regulatory database, replies,
policy and constraint tests.

## Integration boundary

The archived 933c924 shared PHY/wiphy report, verified regulatory
database and per-radio policy changes have been reconciled with current
main. The concrete module still requires the actual DMA fence (#354),
upper AP/STA control (#356), and packet/completion ownership (#357).
No dummy fence, unconnected upper or legacy fallback is permitted.
The present checkpoint is object-qualified, not a linked or physically
bound native module.


The group retains executable module text until its physical owners have
been successfully retired. Package teardown must explicitly unbind the
devices before rmmod; a failed non-fallible unbind may leave the module
pinned for recovery. #272 owns package integration and was notified.

## Firmware-domain reporting and WLFW retirement

The original acknowledged firmware scan program now materializes its
selected source rules and the corresponding nl80211 regulatory reply
together. The private domain carries the exact radio, control ticket,
firmware revision, alpha2 and DFS region. It preserves rule ordering,
explicit or resolved automatic bandwidth, antenna/EIRP units, signed
PSD, and CAC duration. The frontend must validate domain_current and
publish the original wiphy identity under the same policy gate. Disabled
rows and restrictions not represented by the regulatory-rule ABI remain
in actual channel policy; the report itself grants no RF admission.

Closing WLFW now closes normal dispatch and joins both worker items and
the QRTR/HIF wake callbacks without destroying the original socket.
Retirement uses that same lane, socket, boot and service incarnation.
If WLAN ON was already published, it first waits for the correlated
original response using its unchanged deadline. It publishes only the
single WLAN OFF transaction, accepts only the correlated response, and
does not dispatch startup indications or extend deadlines. An unstarted
member does not send ON or claim an OFF acknowledgment. Rejected,
expired or uncertain publication cannot certify shutdown. The physical
backend receives this original retirement owner during HaltPoweredDma;
StopFirmware finishes the service only after the backend completes its
powered operation. An OFF acknowledgment alone does not establish a DMA
fence. The typed Off witness from #354 must be returned directly by the
original lane when those changes are integrated.

Qualification: 43 focused tests passed (WLFW, firmware boot, platform
lifecycle, firmware regulatory and regulatory replies); strict affected
Clippy passed. Native ARM64 module objects and the instantiated adapter
probe plus QRTR helper compiled against Linux 6.18.64. All five production
object frame maxima remain within 2048 bytes. Physical OFF, CE halt and
group-isolation qualification require the actual #354 backend; this
checkpoint is not a physically bound module.

## Single installed native RF policy and discovery

The native regulatory transaction retains its original independent host
and board sources (including ordered versus conjunctive rule semantics)
and the board channel inventory narrowed by the actual boot-derived PHY.
OFDM/HT/VHT, HE and EHT widths are intersected independently; a supported
HE width does not confer the same VHT width. Unconnected channels and
unsupported 80+80 are excluded. Detector and power evidence are not
inferred from service bits.

The completed scan program exposes an exact ProgramIdentity (physical
radio, publication ticket and rule revision). Owner::native_policy
materializes the original selected firmware rules, the same private
domain report, retained independent sources and programmed channel list
into NativePolicy. Install this in wireless_core::Rf<NativePolicy>.
The frontend checks NativePolicy::current_policy against the actual
controller and revalidates the original publication identity at RF
publication. A regulatory event must invalidate admission synchronously,
retaining producer ownership until physical drain. A later same-country
program cannot make the previous identity current again.

Published::with_report and Published::private_regulatory borrow this
same authority, not separately supplied channel rows or a global-domain
substitute. The report retains immutable physical capabilities and shows
only current primary-channel constraints, independent power/PSD limits
and actual DFS history. Expired/replaced policy leaves channels closed;
stronger ETSI CAC requirements invalidate insufficient previous credit,
and retained NOP remains visible even if the new rule omits DFS. Wider
channel flags are primary constraints, not evidence that an entire
wide channel is usable or an RF grant. Exact occupied-spectrum,
waveform, client/AFC and board evidence remain mandatory at admission.

Qualification at d2df5d7: 255 focused regressions (103 CE-owner, 11
platform lifecycle, 10 radio-profile, 13 WMI regulatory, 32 dispatch,
20 production, 55 regulatory, 6 constraints, 5 regulatory replies).
Strict affected Clippy passes. Wave7 and MT7925 production ARM64 objects
compile against Linux 6.18.64, with maximum frames of 1968 and 1920
bytes respectively; all measured production Rust objects remain within
2048. Instantiated adapter probe compiles; its existing unrelated
rx_skb::admit_packets frame remains 2208 bytes (#357). This is
object-level qualification: actual Wave7 RF programming, physical
fence and upper frontend composition still require #354/#356/#357.

## Radar ingress publication fence

Radar handoff now closes RF publication in the original HTC transport
lock before the event reaches an asynchronous frontend callback. It
carries an exact boot/PDEV receipt with monotonically increasing host
sequence, independent of the raw firmware timestamp. Multiple reports
cannot collapse into one bit: completing a later report, duplicating a
receipt or supplying another boot's receipt is rejected. The sequence
fits the existing reservation padding; exhaustion faults the boot
instead of permitting reuse.

The gate blocks new or staged data, management, beacon, VDEV RF start,
scan start, monitor activation and RF spatial-reuse publication while
any report is pending. The existing typed reservation and TCL route
also retain the original observation revision, so completing a report
cannot resurrect a command or descriptor prepared before it. Teardown
commands, credit return and unrelated firmware startup control remain
available. No country change or new scan-list programming is required
merely to process radar. Passive capture delivery is not a new RF
transmit permission.

The original frontend must retain the observation and receipt, including
events before wiphy publication, and enqueue its actual RF/DFS owner
work. Concurrent callback delivery can be reordered by the receipt's
serial within the same boot. Complete in order through
Controller::complete_radar only after the actual exclusion, affected
producer stop and required durable journal commit have succeeded.
Queue failure or inability to establish these conditions requires
original epoch recovery, not an artificial completion. The temporary
radio-wide publication gate avoids relying on unqualified firmware
detector geometry; the eventual persistent DFS authority owns exact
affected-context exclusion. NativePolicy::current uses the original
program identity and pending-radar gate; the retained rule domain itself
does not change. Actual autonomous RF shutdown and persistent exclusion
remain the responsibility of #377 and the concrete frontend.

At 0da9ef8: 248 focused regressions pass, including original radar
wire/boot/credit behavior, out-of-order and foreign completions,
pending and already-completed handoff rejection of staged commands,
TCL route revalidation and active VDEV shutdown. Strict all-target
all-feature ath12k/cfg80211 Clippy passes. Instantiated ARM64 adapter
and all five Wave7 production objects compile; production frames
1968/1952/1744/1456/544 bytes (module/ath12k/mac80211/cfg80211/ieee80211).
The previously documented 2208-byte unrelated RX admission probe frame
remains #357's responsibility. The new factory-identity and DFS
reboot qualifications from main cb3c9c5 are merged into this branch.
No live Wave7 RF qualification is implied.

## Serialized HTC callback delivery

The shared allocation-free FIFO now lives in wireless_ieee80211 and
both the MT7925 mailbox and HTC use its original optional-slot storage
contract. Serial adds a single draining owner, not a second FIFO. The
first enqueue claims dispatch; the final empty observation releases the
claim under the same queue lock. push_from reserves a vacancy before
invoking a constructor that may consume a physical owner.

The HTC adapter preallocates 1280 delivery slots from the complete CE
destination-ring inventory. It queues the original CPU packet, validated
ingress disposition, and original management-TX retirement in the
order the original ingress lock admits them. Dispatch runs outside the
peer, ingress, delivery, and management locks; a concurrent producer
cannot overtake the current callback. No cross-pipe hardware ordering is
assumed. This is a synchronous CE callback drainer, not an additional
process worker; the protocol's existing nonblocking enqueue contract
still applies. Fault notification from hard IRQ can close the group
independently of normal event delivery.

Refill can replenish CE entries while delivery is active; a full queue
therefore faults the original group before decoding or consuming the
incoming completion. The original management table, outstanding
physical owners, and accepted queued terminal deliveries remain
available for recovery. No completion or radar exclusion is synthesized.
Terminal ingress events close admission immediately under serialization.
The HIF callback join also verifies the queue is empty and no active
drainer remains, before retiring management or datapath ownership.
Ordered radar receipts no longer need callback-side reordering within
this ingress stream, but actual exclusion and journal completion still
belong to the frontend.

70108e9: 254 focused regressions pass, including shared FIFO original
owner retention on overflow, active-drainer handoff across an empty
queue, and MT7925 mailbox regressions. Strict all-target/all-feature
Clippy passes for ieee80211, ath12k, cfg80211, and mt7925. ARM64 Wave7
and MT7925 production objects compile and pass 2048-byte stack checks.
The instantiated adapter also compiles. Splitting controller construction
out of HIF preparation resolved the new 2176-byte frame; the known
unrelated RX admission frame remains 2208 bytes (#357). This is
host-regression and instantiated object qualification, not a live RF test.

## 2026-12-10: paired recovery and common module registration

The group recovery cursor now makes both powered DMA halt and final DMA
fence mandatory **group** operations. Neither can be implemented as a
sequence of independently acknowledged device shutdowns. The backend
borrows the original sparse inventory of physical members (including
their platform, remoteproc, resources and retained HIF) on each attempt.
Only successful completion of the final whole-group fence permits the
quiesced witness and subsequent owner drain. A failed operation retains
the original owners. This supersedes the earlier per-device DMA barrier
description.

The joined WLFW retirement service provides a typed, original boot/chip
qualified WLAN OFF acknowledgement through PoweredMember::stop_wlan.
Unstarted mode is explicitly not evidence that firmware never accessed
memory. A backend can use an independently qualified physical reset path
for crashed or partially started firmware, but cannot fabricate OFF.
The physical #354 backend still needs to implement the paired barriers.

Wave7 and MT7925 use the common kernel/adapter/family.rs Handles,
Registration and Module owners. Family/notifier registration precedes
slot publication and physical bus registration; teardown and rollback
reverse that order. The real MT7925 module and native netdev fixture use
this implementation, rather than a second registration path.

### Evidence

- d72bac33573598ab0bf040e06d02926ec66d02a1: paired recovery and typed OFF;
  f26b6bb6c55fea92a275716f1b6e30ebfee6c96f: common family lifecycle.
- 320 focused host tests passed; ath12k strict all-target/all-feature
  Clippy passed. ARM64 production objects pass the 2048-byte stack limit
  (Wave7 1968, MT7925 1920 maximum module frames). The standalone Wave7
  adapter probe still has the known 2208-byte RX frame; combined below
  includes the submitted correction.
- Native Linux 6.18.64 guest: real iw/ip registration, administrative
  state, rename, delete, event delivery and clean unload passed
  (NATIVE NETDEV CLIENT PASS). No physical RF test claimed.
- Separate candidate integration/wave7-native-20261210 at
  47cb0712aa7c8a13daa22af0823e691b802b33fe combines this checkpoint
  with exact pending submissions #356 (9532178), #357 (6939366)
  and #361 (dc17a9b). It reconciles six merge conflicts, the borrowed
  command interface, AP port/group-key authority, role-neutral terminal
  receipts, station-role validation and the shared family-handle clone.
  AP TX rejects a disassociating peer and cannot fall back to cleartext
  with a live unselected GTK. A regression retains the original packet
  across preparation, key installation, rejection and keyed completion.
  107 combined focused tests plus the new GTK regression passed.
  Both ARM64 adapter probes maximum 2016 bytes; shared ath12k 1952,
  mac80211 1744 and mt7925 1072 bytes. 4655 measured functions.
  Candidate preserved for the serial validator, not independently
  merged to main or submitted as another campaign job.

The qualified #354 paired CE, common UMAC host-source, TCL and RXDMA
gates are important physical evidence but not a full fence. WBM
aggregate and MLO ring ownership plus interconnect drain remain open.
Do not publish a physical module or claim physical quiescence from the
partial barriers.

## Original boot publication and private rollback (2026-12-10)

The WLFW `BootControl` is now the sole per-member publication owner.
After HIF runtime becomes available it captures the original acknowledged
physical profile, clones the original controller without retaining the HIF
mutex, allocates the real private frontend, reserves its exact Core ID,
binds its original producers, attaches the Linux projection, and publishes.
`RuntimeUpper` supplies actual host capabilities and original callback routes;
it must not allocate another registration. Failure before reservation retains
private input; failure after reservation retains the original group slot.
One group `Publications`/`GroupRecovery` pair owns recovery, including partial
bindings. A successful upper drain is never repeated if a later owner
retirement fails and is retried.

Shared Core now closes the original frontend even if initialization failed
before publication. `PrivateClosing` remains invisible, rejects late
preparation, publication, attachment and terminal userspace admission, and
requires complete original frontend drainage before cancellation. Use
`Phase::is_private()` for both private phases. Actual Linux projection
removal is gated on the same readiness check as logical cancellation.

Checkpoint `2934e915b9ca94082625ee7d134d89f4fe68aeb0`:
21 hosted production-runtime tests and strict cfg80211 all-target/all-feature
Clippy passed. Exact native 6.18.64 Wyse-kernel KVM production-core module
passed actual iw lifecycle, private failure before and after projection,
retained worker rejection and retirement, and clean unload. x86 core and
mac80211 frame maxima 1688/1688 B. ARM64 core/Wave7 module/ath12k objects
1744/1968/1952 B, respectively; MT7925 production module 1920 B. Probe
modpost reports existing non-allocatable
.stack_sizes metadata warnings, not unresolved imports or objtool failures.
The generic Wave7 publication path is compiled but not yet instantiated by
a concrete production upper; no physical RF acceptance follows from this.
#354 remains the real physical DMA-fence prerequisite. No competing
implementation of pending #356/#357/#361 was introduced.

## Qualified successor preparation after runtime faults

The original Linux group binding and its callback tokens now survive
successful firmware recovery. BootProgress records the exact current
inventory members that have actually published native runtime wiphys.
Only a fully published group may automatically attempt a successor:
initial startup failure or a failed successor startup retires without
looping. Faults and readiness from older epochs cannot affect the new
gate. An unbind permanently closes the queue and joins the original
worker before releasing a Linux binding; it cannot start a successor.

A successor requires the complete original OwnedRecovery cursor to
reach Retired, including the paired physical fence and every release
barrier. Restart borrows the retired shared owner instead of moving
the entire recovery graph onto the kernel stack. The original shared
peer authority advances its generation from that exact proof. Fresh
private physical resources are acquired from the retained still-bound
Linux devices; topology, RF selector, descriptor slot and device
identity must match. Binding callback tokens remain unchanged.
A failed reacquisition does not open firmware ingress.

Frontend has a mandatory physical-group Persistent owner, initialized
once and borrowed during each boot preparation. The concrete upper
must return drained regulatory history (including any DeferredJournal
and its original History), non-reusable identities and other durable
authorities to this owner before dropping the old frontend. A failed
preparation must retain this state. It is not boot-local DMA ownership,
and an empty history or new deferred NOP is not an acceptable restart.
This is the contract for the pending concrete upper / #377, not an
assertion that their physical journal attachment is implemented.

Command receipts now join before the upper producer workers, preventing
accepted commands from creating staging ownership after the upper join.
The production Kbuild links the original probe_helper.c datapath ABI
from #395 rather than copying the boundary.

Qualification: 32 focused hosted peer/group/lifecycle tests, including
sparse readiness, failed physical fence, original detach tokens,
wrong RF replacement and stale restart proofs; strict ath12k all-target
all-feature Clippy passed. Exact ARM64 6.18.64 instantiated restart
path frames: State::restart 1088 B, Worker::restart 160 B,
Worker::startup 128 B. The only isolated fixture violation is the
previously identified 2208 B RX admission frame corrected by queued
#357. Production Rust object maxima (module/ath12k/mac80211/cfg80211/
ieee80211) are 1968/1952/1744/1456/544 B, respectively. The actual
production Kbuild helper object defines 28 global functions and all
35 imported symbols resolve uniquely in target Module.symvers.
The retained diagnostic target lacks the signed-regdb verifier Kconfig,
so full production composite linkage is not qualified here.
Physical backend #354 and concrete production upper remain required;
no native physical restart or RF success is claimed.

The separate combined candidate 4d5d7c6b85f0f83400293b91b10a7fe61131566b
incorporates the exact pending #356/#357/#361 implementations and the
latest published measurement/DFS changes. The #361 terminal-drain
phase check must also use is_private(), not just Reserved; corrected
in aa30d697. The candidate passed 92 hosted regression tests.
Both actual ARM64 adapter fixtures compile with maximum 2016 B;
ath12k/mac80211/mt7925 objects peak at 1952/1744/1072 B. All 4667
measured frames pass 2048 B. This is separate integration evidence,
not publication of the pending submissions or a physical boot.

## Single physical admission barrier and factory journal ownership

The platform worker allocates exactly one group Admission per boot epoch.
PendingGroup::seal receives that original Arc; WLFW passes it to datapath
and HTC and ReadyGroup::admission exposes the same gate to upper owners.
A platform fault or unbind therefore closes firmware/transport/shared DMA
admission immediately, before the queued recovery can take the state lock.
The local per-radio producer gates still close and join at retirement.
Readiness reports cannot qualify a closed group.

The native module registration owns DFS broker registration alongside the
family and physical bus. It reads the validated Wave7 factory ART identity
before bus registration and publishes Services with the family handles.
Services allocates nonwrapping module-wide radio identities and derives
exclusive journal keys from the real chip's factory identity. QCN6432
physical history includes the 88 primary channels across both external
RF switch positions; IPQ5332 has 14. Current selected band is only the
active capability projection, never the persistence inventory. The caller
must supply qualified detector exposure candidates and non-occupancy time.
Initial recovery belongs in the preboot persistent owner, outside Core,
WLFW and HIF locks. Preserve its Ready/Deferred token and original history
through all successor boots. Deferred retry transfers the same token and
history on every failure, including identity exhaustion. The production
Kbuild links the original DFS broker helper and factory MTD identity ABI;
qualification checks MTD configuration and its exported symbols.

The original preallocated ordered HTC delivery queue now transfers its
single drain obligation to one delayed work item per physical controller.
CE handlers no longer call upper receive/rejected/management callbacks
inline. HIF joins CE and NAPI, releases its mutex, and flushes the original
ordered worker before declaring callbacks joined. Fenced management table
retirement also runs outside the HIF mutex. Upper handlers may join shared
Core receipts in process context but must not take HIF/WLFW/RTNL/wiphy or
monitor locks or wait for another event on their own queue. IRQ fault and
monitor signals remain nonblocking. Queue overflow still closes the
original group before consuming the unretained management completion.

Qualification: 32 focused hosted radio-profile/group/lifecycle tests and
strict all-feature/all-target ath12k Clippy passed. Exact native 6.18.64
x86 KVM module linked and tested with the actual DFS daemon; six guest
boots, including abrupt loss and qualified clock, passed. Eleven runtime
checks use the same production Services implementation with a synthetic
factory record: deferred initial 6 GHz selection, exclusive same-chip
5 GHz key, independent integrated key, original token on unavailable
retry, recovered retained journal, fresh runtime identity and unchanged
journal after switch. No live RF, real ART reading, or physical fence is
claimed by this guest. ARM64 original adapter and production module
objects compile; full native module registration still requires #354
and concrete upper composition. No diagnostic frontend was substituted.

Combined integration candidate 50567969d7669aa6baf9d7b78f96b83d31009a5f
incorporates the exact pending #356/#357/#361 implementations and the
new service/HTC changes. The #357 status path now also checks
Phase::is_private(), including PrivateClosing. All seven ARM64 objects
emit compiler stack metadata: 4996 frames, maximum adapter frame 2016 B;
ath12k/mac80211/cfg80211/ieee80211/mt7925 maxima 1952/1744/1456/544/1072 B.
Candidate pushed, scratch worktree removed, 88 MiB regenerable outputs
removed; original evidence logs retained. This is separate integration
qualification, not publication or a live hardware test.

## Concrete native discovery frontend

The original boot graph now supplies a concrete Upper, Protocol and
Device in wave7_native.rs and wave7_protocol.rs. BootControl captures
the original qualified PHY/MAC profile, reserves the shared Core
wiphy privately, binds its exact member and publishes it. Discovery
is intentionally roleless: Common permits an empty role mask, no
interface creation or RF grants are accepted, all channels are
reported disabled, and private regulatory authority is unavailable.
The real signed global regdb remains the sole global country owner.

Member callbacks retain the same physical-epoch admission Arc and
exact boot identity. TX metadata is uninhabited until real producers
exist. Original RX fragments are returned to their original idle
ring; the discovery frontend retains no RX, monitor or REO owners.
Unexpected radar and unowned role-specific terminal observations
halt the group without an automatic successor; the original
physical recovery cursor still performs all retirement barriers.
A later terminal fault can revoke a pending automatic restart.
Group retirement marks its exact members only after the actual
DevicesDrained proof. Persistent retains the original family and
Services across firmware epochs; #377 must attach actual recovered
History and Ready/Deferred journal before enabling a detector or
RF operation. Discovery has no detector or journal mutation.

Native<B> is the concrete platform Frontend, and Module<B> the
module owner. The sole remaining type parameter is the actual
qualified physical Backend implementing recovery::Platform and
acquiring the exact original resources for the boot. The real
module! entry must instantiate that backend after #354; neither
a synthetic backend nor firmware OFF qualifies a physical fence.
WIRELESS_REDOX_COMPOSITION_CHECK=1 instantiates the actual upper,
boot path, callbacks and shared family against target kernel APIs
without registering hardware or replacing the fence.

Commits 6e32f210, 0a63572e, 75c51daa, 0a3ee051. Hosted cfg80211
dispatch/inventory/production/radio_report/runtime: 78/78 pass;
strict all-target/all-feature Clippy passes. Final exact native
6.18.64 x86 KVM guest passes the production Core lifecycle with
actual iw: redox-discovery shows no interface modes, a disabled
2412 MHz channel, only get_wiphy/get_interface, rejects managed
interface creation with EOPNOTSUPP, creates no interface, and
emits the correct add/remove events alongside the existing
roleful test radio. No physical RF or firmware boot in this guest.

Actual ARM64 composition object: 1087 functions, max 2016 B.
Physical member preparation, HIF allocation, firmware profile
capture, WLFW registration and dispatch command families were
split to avoid oversized frames. Combined candidate
b4c46b519b1591cc981f640b0009900ccfa7cd93 preserves pending
#356/#357/#361 ownership, reconciling the TX charge accessor with
the queued completion node implementation. All eight compiled
objects and 6095 measured frames pass the 2048 B limit (combined
composition 2032 B, both adapters 2016 B, shared objects at most
1952 B). This is object/stack qualification, not a fully linked
physical module or hardware qualification. Actual final module
linkage still requires #354 and the target's signed-regdb verifier
configuration. Logs: native-discovery-final-tests.log,
native-discovery-final-clippy.log, native-discovery-production-final.log,
discovery-guest-final.log, native-discovery-stack.log,
combined-native-discovery.log, combined-discovery-stack.log.

## Persistent preboot history and publication admission (2026-12-10)

The persistent physical-group owner now actually reserves each original
factory journal key and retains recovered history across firmware epochs.
The original radio identity is independent of the firmware boot ID and is
used by the published inventory. Sparse slot membership, complete group
identity, device, node and RF selection must match on every successor.
The external physical inventory includes both RF switch positions.

Journal preboot recovery loads known history immediately. Missing,
invalid or unavailable storage retains an exclusive unresolved owner,
not an empty history or a guessed detector inventory. Qualification
requires the real detector candidates and NOP, preserves the original
monotonic observation time, and returns the owner on failure. Deferred
recovery still cannot overwrite a valid journal without resolving it.
The persistent owner is constructed before firmware boot outside Core,
WLFW and HIF locks. #377 must attach it to the actual RF policy and
radar owner before granting RF authority.

After attaching the private wiphy projection, publication acquires a
new lease from the original shared epoch admission. A fault during the
sleepable preparation can therefore refuse the commit; the private
projection remains with the same recovery owner. WLFW invalidation
closes the shared admission before the recovery notification.

Commits bed72f88, d496eddb, 9d9086c5, e635c565. Hosted platform
lifecycle/group, radio profile and WLFW tests: 40/40. Actual x86 guest
DFS journal qualification: six boots including abrupt loss, qualified
clock and eleven Wave7 persistent preboot checks. Sparse successor and
wrong RF, node, incomplete/foreign group, duplicate physical keys,
original NOP origin, unavailable-to-known recovery and unchanged
retained journal tested. The script now requires the new marker for
every guest boot. Synthetic factory record, not physical RF evidence.
The combined candidate c51e91218eeef485b33f329eb37f8de69aaaf001 has
6103 frames across eight objects, max 2032 bytes; both adapters max
2016 bytes. No physical qualification or final module linkage claimed.

The resumed claim lost its expanded historical scope: scheduler
checkpoint rejected 113 inherited paths from the old branch. The old
125-file scope intersects current #354 and #360 claims; do not extend
it blindly. Direct GitHub push preserves the complete implementation,
combined integration is pushed, and coordinator must reconcile scope
before queue publication. No PRs open and no hardware lease acquired.

## Late journal qualification and upper runtime locking (2026-12-10)

An unresolved preboot lease no longer caches storage availability.
Qualification validates the exact physical candidate inventory, then
reobserves storage under the original exclusive key. A valid late
journal is recovered using the original unexposed radio identity.
A newly confirmed missing/invalid journal preserves the original
monotonic NOP origin; unavailable storage retains a deferred owner.
Allocation or recovery failure returns the same lease. This avoids
both needless deferral after a late daemon start and treating a lost
daemon as writable storage. Immediate prepare makes one observation.

Upper runtime passes are serialized by a separate sleepable mutex.
The lower WLFW group state is checked for an activated, sealed exact
member and complete enabled datapath, then released before calling
the upper layer. Upper registration can borrow HIF/lower group state
without recursively acquiring the original lower mutex. Faults close
the original shared admission immediately; the upper commit still
reenters admission. Recovery closes admission and synchronizes with
the upper gate before visiting publication slots.

Discovery no longer unconditionally publishes PDEV DFS PHY-error
offload from generic HIF startup. The typed command remains available
to the qualified RF owner; its CE publication is not proof of detector
activation or CAC. The actual RF owner must explicitly perform its
configuration with the qualified persistent history.

Commits c6449bb5 and bf757665. Real DFS module/daemon KVM qualification
passed six boots, including crash/reload and qualified clock, with
eleven late-known and eleven late-missing checks. The first run exposed
a fixture identity collision, corrected by separating unrelated test
radio identities. Actual production ARM64 composite and DFS test module
compiled against the retained OpenWrt kernel; 2776 measured frames
maximum 2016 bytes before the runtime changes. The final standalone
runtime composite has 2641 measured frames, maximum 2016 bytes.
All 35 focused hosted platform group/lifecycle, WLFW, runtime-start and
WMI DFS tests passed. The new upper mutex path is compile-qualified,
not exercised on live WLFW hardware. Exact kernel input hashes retained.

Logs: dfs-kvm.log, dfs-kvm-fixture-collision.log, arm64-production.log,
arm64-probe.log, arm64-stack.log, hosted-runtime.log, arm64-runtime.log,
arm64-runtime-stack.log in worker build wr-native-20261210-0951.
The scheduler still rejects registration of the inherited scope; the
complete worker branch is pushed and the combined integration branch
is separately maintained. Physical fence remains #354.

## Joined pre-OFF diagnostic transport (2026-12-10)

The original joined WLFW socket now supplies typed firmware diagnostic
transactions to the physical fence via PoweredMember::diagnostic. The
original service, boot identity and deadline are retained; ordinary
receive and publication remain closed. Exactly one diagnostic may be
outstanding, its exact reply must be consumed before OFF, and stale
replies cannot satisfy another transaction. An ambiguous send or timeout
faults the original lane rather than opening another socket or retrying
an uncertain write. This transport does not establish physical idleness.

The original #354 diagnostic command codec (295571ea, extended by
4c2330aa) is imported rather than independently reimplemented. The
joined-lane tests exercise the typed MLO local-enable command; actual
ring geometry, occupancy, state-machine checks and physical fence
qualification remain the responsibility of #354. The current #354
source merges cleanly with the codec import.

The shared QRTR retirement receive path uses the original socket's wait
queue and remaining absolute deadline rather than a 10 ms retry loop.
The first actual KVM guest exposed an uninterruptible wait that did not
wake on Linux socket callbacks. The corrected interruptible wait passed
all six guest markers: queued data, delayed wake, empty-queue deadline,
original socket identity, unload, and guest completion. A delayed packet
woke after about 52 ms; the empty queue waited about 108 ms for a 100 ms
deadline. The test uses two real kernel-local QRTR sockets, not a physical
radio or simulated socket. The retained x86 kernel has QRTR disabled in
its configuration, so the exact pinned kernel QRTR sources were built
as an isolated external module and loaded with the test module.

Focused hosted qualification: 23/23 tests passed (8 firmware boot,
5 diagnostic codec, 10 WLFW). The final combined ARM64 composite
with the MLO codec compiled against the retained production OpenWrt
kernel; 2714 measured frames, maximum 2032 bytes (2048-byte limit).
316 kernel imports resolve uniquely in the target Module.symvers;
the remaining __this_module is the expected final module-entry
dependency. The composite is not a finished loadable module.

Commits: c0cdb6e6, 50e68143, 51269bfa, 5dee5105, 6f63e081, e0cef74c.
Reproduce the guest with scripts/qrtr-retirement-qualification.sh
and the WIRELESS_REDOX_QRTR_RETIREMENT_TEST=1 Kbuild selection.
Evidence in worker build wr-native-20261210-0951:
diagnostic-mlo-hosted.log, diagnostic-mlo-clippy-final.log,
arm64-mlo-combined.log, arm64-mlo-combined-stack.log,
diagnostic-combined-imports.txt, qrtr-kernel.log, x86-qrtr-test.log,
qrtr-guest-uninterruptible.log, qrtr-guest.log,
qrtr-qualification-sha256.txt. No hardware lease used.

## Physical fence integration qualification (2026-12-10, 11:09 CET)

The combined integration branch incorporates the original #354 through
4e9d6dce, not an independent hardware fence. The joined retirement
transport now exports diagnostic_origin and requires that exact service
identity on every diagnostic (0b3d88e1). The socket and firmware lane
must agree, all group producers must have drained, and no diagnostic
may be outstanding. Retirement checks an abandoned diagnostic's
absolute deadline before returning Busy (ef17def7). Timeout faults
the original lane; no new firmware identity is synthesized.

Combined-only changes (requiring #354's types):
* 7487a957 transfers the initialized HIF host-source stop plan exactly
  once after close/join, including successful UMAC initialization before
  cursor binding. Missing initialization is not an empty DMA inventory.
  The original plan survives failure in the physical backend.
  Production Kbuild includes the original fence helper and Rust stages;
  code-generation checks instantiate actual CE, host-source, TCL,
  RXDMA0, WBM MLO, TQM, REO and GCC observation entry points.
* df77e2b1 removes redundant full SRNG initialization plans from stop
  witnesses, retaining the actual register geometry, DMA extents and
  cursor. be9b75a7 validates borrowed paired RXDMA geometry separately
  rather than constructing duplicate endpoint arrays. Both were handed
  to #354 for publication. HIF transfer/allocator frames decreased
  from 2816 to 80/1232 bytes; RXDMA Session::new from 2736 to 640 bytes,
  with the separate validation helper at 1632 bytes.
* a2ca39bb preserves the inherited whole-MPDU ownership tests while
  replacing unwrap/panic lint violations, handed to #357.

Combined 34d7361740e3a47f810dbd0a0097a16a4f244a6e: 109 original
focused tests, three FIFO tests, and one additional abandoned-ticket
test passed (113 distinct tests in 17 suites; affected suites rerun
after fixes). Final strict all-target/all-feature ath12k Clippy passed.
The real target ARM64 composite passed all 2826 measured stack frames,
maximum 2032 bytes. 323 kernel imports resolve uniquely, with only
__this_module remaining for final module entry. Retained OpenWrt
configuration, kernel configuration, Module.symvers and libkernel.rmeta
hashes all verified unchanged. Logs: fence-final-wlfw.log,
fence-final-clippy.log, arm64-fence-final-stack.log,
fence-combined-imports.txt and fence-scope.json.

The inherited scheduler scope is now reconciled: all 134 changed files
were registered before this documentation commit, with zero unregistered
overlaps. Worker checkpoint succeeded. This supersedes the earlier
scope blocker. The remaining substantive dependency is #354's actual
physical quiescence proof; do not instantiate a pretend backend or
claim that the composite is a loadable module. No physical lease used.

## Retained powered-stop composition and restart intent (2026-12-10, 11:32 CET)

Worker commits 3ae979a6 and 9bb5fbd9 consolidate restart permission
in the exact BootProgress epoch. A terminal original fault revokes
permission even while private successor resources are acquired; stale
faults cannot change it, and late readiness cannot upgrade a startup
failure. The final successor commit rechecks original intent, queue
and drained admission together. A completed runtime fault that closes
admission during the final startup handoff keeps its recovery intent;
actual device/backend startup errors remain terminal. Two new behavior
tests cover revocation and incomplete-startup/late-readiness rejection.

Combined bc1498eded75f6a16314d1f65dbd59e00451c72b merges #354's
unified per-chip peer admission and parser observer through 46b10856,
retaining the compact borrowed validation from the preceding turn.
Combined-only 5eb2e8a0 and ce86747e introduce the actual native
wave7_pre_off adapter:

* PoweredMember::split borrows the original joined service/HIF/resources
  independently of the mutable platform backend. Pair validates the
  exact two-member inventory and common root, in physical chip order.
* PoweredStops is retained before any physical write. It transfers both
  original HIF source plans once, retaining a transferred first plan on
  second-member failure. The original paired service identities persist
  across every retry. Remoteproc epoch checks bracket blocking QMI
  exchanges without holding the transition locks while awaiting firmware.
* Both TQM prefetch gates are sampled before either write; attempted
  writes are retained and require actual readback rather than blind
  repetition. RXDMA/REO then TQM use the unified source-first peer session.
  Exact OFF receipts are retained separately. Host-accessible gates are
  independently observed before/after each OFF; RXDMA is not inferred.
* The same cursor drives the existing paired CE, host-source, TCL,
  RXDMA0 and WBM MLO admission stages, rechecking original held peer
  gates between stages. No restore path or fabricated DMA fence.
* WLFW OFF requires drained group admission, not merely a closed gate.

Final focused hosted qualification 66/66 tests in seven suites;
strict ath12k all-target/all-feature Clippy passed. Production OpenWrt
ARM64 composite passed 2855 measured frames, maximum 2032 bytes.
PoweredStops::halt 304 bytes, largest new prepare_family 1824 bytes.
323 target kernel imports resolve uniquely, with only __this_module
remaining. Four pinned target inputs unchanged. First platform-worker
adapter check 1719 frames max 2016 bytes; final adapter rebuild logs
are retained separately. All build output from this worker uses the
existing sccache and pinned toolchain.

Evidence: powered-stops-hosted.log, powered-stops-clippy.log,
arm64-powered-final.log, arm64-powered-final-stack.log,
arm64-restart-final-probe.log, arm64-restart-final-probe-stack.log,
pre-off-imports.txt. New adapter scope registered to #355.
Handoff to #354: issue comment 7582966513. #354's mode 19 and mode 20
stock hardware receipts qualify peer closure and separate parser flush,
but aggregate UMAC idle still reads 0x14 and fabric isolation remains
unproven. The actual native powered-stop path is code-generated,
not yet exercised on physical hardware. Final concrete Platform/module
entry still requires #354's independent physical fence. No hardware
lease used by #355 this turn.

## Joined REO cache command retirement and physical topology (2026-12-10, 12:19 CET)

Worker 6591190c restricts native probe to the qualified Wave7 physical
pair before resource acquisition: IPQ5332 controller plus QCN6432
companion, independent of probe order. The generic topology validator
still supports other frontends; native admission does not silently
assume that an arbitrary topology can use the Wave7 physical fence.
The target ipq5332-acer-wave7.dts contains the corresponding controller
and two-chip graph. Focused worker topology/lifecycle tests: 24/24.

Combined integration f03b775a63deb63dc6176dd2629b2be9ef11f7e0
incorporates #354's entire-cache wire command and actual mode-21
receipts (f360adb0, a3272afe), preserving existing block-ack and queue
statistics behavior. The native joined HIF path now owns the exact
retirement command and status correlation:

* REO retirement prevents ordinary staging, publishing and completion.
  Prior queue owners remain retained, even when their exact statuses
  have been observed. The retirement command can reuse a slot only
  after the original source is fully consumed and the slot's old
  status ownership is resolved.
* The original attempt, publication time, absolute deadline and
  terminal status are retained; timeout or a failed hardware status
  cannot generate another publication. Private descriptor write
  failure may retry the same uncommitted command without moving the
  source cursor or changing its deadline.
* Joined original Radio/HIF and command/status ring owners are used
  directly. Both admissions are drained. Remoteproc group locking
  covers bounded hardware accesses, not the inter-step wait.
  A partially initiated flush cannot be bypassed by OFF.
* The separate Owner::flush_reo operation is intentionally not called
  by mandatory PoweredStops::halt: both actual mode-21 stock radios
  returned execution failure (status 0x08000001, tag 287, command 1).
  Command transport is proven, cache invalidation is not. The original
  failure receipt is exercised by the native retirement regression.
  No software receipt is a substitute for independent physical idle
  and fabric isolation.

Combined strict all-target/all-feature Clippy passed; 55/55 focused
hosted tests passed in seven suites. Actual production ARM64 composite
passed 2870 measured frames, max 2032/2048 bytes; flush_reo 528,
command step 384 and status polling 336 bytes. All 323 external target
kernel imports resolve uniquely; only __this_module remains. Pinned
target inputs unchanged. Platform-adapter rebuild evidence retained
separately. Handoff #354 comment 7583800450. Combined-only shared-source
work is not a worker-scope bypass or a serial-validator publication.
No physical lease used by #355; #354 physical quiescence remains the
blocking dependency for concrete native module entry.

Evidence: reo-retirement-last-hosted.log, reo-retirement-last-clippy.log,
wave7-topology-hosted.log, arm64-reo-retirement-merged.log,
arm64-reo-retirement-merged-stack.log, reo-retirement-imports.txt,
arm64-topology-probe.log and its stack report.

Final supplementary platform-adapter rebuild hit the 600-second
job timeout while compiling wireless_ath12k.o; no new adapter stack
result was produced. Production composite, input verification and
hosted qualification above completed successfully. Do not treat
the supplementary adapter attempt as a passing qualification.

## Paired parser cache-1 hold (2026-12-10, 12:49 CET)

Combined integration 9e7a096496a5fd9773f659416ad5afd59bb3d537
contains the actual original powered mode-20 parser cache request
(9a8f3b2b, 1b5dc846), both members' original control and status
readback, and the mode-22 negative aggregate-idle receipt (ca269a29).
It is not a new independent physical fence.

* The retained WBM parser session samples both exact boot
  baselines (control 4, status 0x420) before any request, and
  records each attempt before the original powered write. It
  requires actual first-member request readback before publishing
  the second. Ambiguous writes are not repeated. The original
  absolute 50ms deadline derives from the physical poll budget;
  a previously successful request can be reobserved after that
  deadline, but a newly late completion cannot extend it.
* The original fixed-window MMIO adapter writes only cache-1
  request (4 -> 5), preserving cache-2 disable, with an ordered
  readback and original epoch checks. No forced acknowledgement.
* PoweredStops::flush_parser drives the retained request after
  existing CE, host-source, TCL, RXDMA0, WBM and firmware peer
  barriers. Both local barriers and WBM admission are reverified
  before and after each bounded step under the original group
  transition locks; peer readbacks bracket each step. No lock is
  held over the inter-step wait. The original completed parser
  pair is reverified before and after read-only idle observation.
* A previously observed parser gate loss is terminal to that
  session. The actual mode-20 captured result (5, 0xc20 on both)
  and restored states are replayed in the native regression.
  No mandatory parser stage or aggregate-idle witness is inferred.
* Mode 22 (worker #354) reached common FSM 0x11, raw interface
  0x0063000f, error zero, on both original radios. There was no
  later sampled transition through 2000 polls. WBM aggregate
  0x174fff, sequence 0, actual idle signals 0x14 remained.
  Stock restoration succeeded. Downstream handshake and independent
  fabric isolation remain the actual critical path.

Strict all-target/all-feature ath12k Clippy passed. Final focused
tests 28/28 in four suites, including five retained parser tests.
Actual production ARM64 composite passed 2889 stack frames,
maximum 2032/2048 bytes. flush_parser 160, parser_step_group 208,
paired idle observation 400, portable advance 192 bytes.
All 323 external target kernel imports resolve uniquely (only
__this_module remains); all four pinned target inputs unchanged.
Separate supplementary platform-adapter build passed 1719 frames,
maximum 2016 bytes; supersedes the earlier adapter timeout.
Handoff #354 comment 7584810368.

The original claim expired during the independent combined build.
New worker wr-native-20261210-1247 reclaims #355 on main 7460beb7,
merges exact previous e7c5f8ff into 90f441f8 with no conflicts or
unclaimed paths, and checkpoints successfully. No previously
published work was lost. Combined shared-source integration is
separate from serial validator publication. No #355 hardware lease
or native hardware execution this turn; no concrete module entry
until #354 qualifies the final physical isolation.

Evidence retained under the preceding worker's build directory:
parser-final-clippy.log, parser-final-hosted.log, arm64-parser.log,
arm64-parser-stack.log, parser-imports.txt, arm64-parser-probe.log,
arm64-parser-probe-stack.log, reclaimed-paths.txt and scope.

## 2026-12-10 — boot-local RF custody and cold-boot-only diagnostic

### Persistent custody

The module-wide factory-keyed service retains the original journal lease
and non-copy RF history in each physical group slot. The complete sparse
inventory and a newly admitted boot gate issue exact BootRadio handles;
the previous gate must be drained and every checked-out authority returned.
ActiveRf transfers the original history into the actual common RF authority,
not a new ticket domain. Return requires closure, no outstanding grants or
network owners, and no pending durable checkpoint. Failure restores the
original slot and policy. Deferred missing storage preserves the conservative
monotonic NOP and ticket serials; a late valid journal obtains a fresh
identity before wiphy publication. Hardware publication must remain covered
by the original group admission lease. The discovery frontend has no RF
grants; #377 consumes this interface when composing qualified control.

Isolated real kernel/daemon qualification passed all scenarios with 11
RF-transfer markers, including original key exclusivity, late recovery,
same-installation tickets, incomplete ownership, pending checkpoint refusal,
and repeated boot/reload. Logs are retained under the #355 worker build
directory: dfs-transfer-x86.log, dfs-transfer-daemon.log, dfs-transfer-kvm.log.

### Separate #404 diagnostic lifetime

The actual module entry is built with WIRELESS_REDOX_COLD_BOOT=1 and is named
wireless_ath12k_coldboot_native. It uses the same native Wave7 discovery graph,
physical binding, HIF, WLFW, pinned remoteproc and module owners as the
production composition. It does not supply a successful physical fence.
The common recovery cursor is irreversibly capped before powered DMA
retirement: after any exposed startup, only original software closure, mask
and join can execute; no DMA ownership drain, firmware stop, release or
successor is permitted. Unexpected Linux removal cannot return and therefore
cannot acknowledge the loss of the original device/DMA configuration.
Ordinary sysfs bind/unbind attributes are suppressed. Before the first boot,
autonomous remoteproc recovery is disabled on each exact original child/root.

The kernel rejects non-Wave7 boards, missing /chosen
wireless-redox,coldboot-diagnostic marker, enabled module unload, watchdog,
magic SysRq, kexec core, crash dump, OF dynamic changes, debugfs, or nonzero
panic timeout. The marker is image identity, NOT a reset witness. Read-only
sysfs (including other parent/remoteproc driver controls), no warm reboot,
and externally verified full-system cold reset/power removal are independent
mandatory #404 image/harness/operator admission conditions. This diagnostic
does not weaken the production fence contract, nor authorize RF or AP roles
that the current discovery frontend has not implemented.

Hosted group/lifecycle tests: 25/25, including successful startup, partial
connection and boot failure, failure/retry of the software mask barrier,
and refusal of subsequent advance, rollback, restart or second startup
after the cold-boot retention boundary.

Combined source b422395bd852a0e9b4f8d5a0b23038598c2d281f built and linked the
actual ARM64 coldboot module on the retained ordinary OpenWrt target.
The ordinary target is a codegen/link control only, deliberately rejected
by coldboot admission (its vermagic includes mod_unload). All 2845 measured
frames <=2032 bytes; 328 external imports uniquely resolved; complete
module ELF ARM64, name wireless_ath12k_coldboot_native, build ID
29dbba1608e12e5d704892cabd7345525e511ce6, SHA256
96914442f63ebb199c9ec89a86a2d5dd4c660dd1c4e58a77ee423d1fba0b0b4f.
The exact dedicated #404 image/module is built and admitted by #272/#404,
not inferred from this ordinary-config control. No physical native boot
receipt yet. #272 handoff comment 7586407440, #404 comment 7586408131,
#377 comment 7586322470. The independent physical fence work remains #354.

Production composition codegen additionally instantiated the real
NativePolicy RF checkout/return. Its original 2608-byte checkout frame
was split (8b699c48) into 1168-byte checkout and 976-byte authority
construction frames. All 2907 measured frames now pass (max 2032 bytes),
combined source d1f07064a67dd7a86c085e1372b4aaf2c2cf0440. This later
change is not reachable in the roleless diagnostic and does not change
the already handed-off diagnostic source pin.

## 2026-12-10 — native startup deadline correction and observations

The original WLFW timer used queue_delayed_work_on even when a prior
command deadline remained pending. A fast QMI completion can replace a
10-second command deadline with an earlier HTC readiness or refill
deadline; queueing an already pending timer does not move it. Use the
existing ownership-correct irq_lock::reschedule (mod_delayed_work_on)
under the original closed gate. The original timer owns exactly one Arc
per queued callback; a replaced pending delay retains that owner.

Actual startup transition logs now identify the original physical boot
and service: remoteproc boot/running, WLFW lookup/connected/phase
(with elapsed monotonic time), HTC ready, HIF stage, and native wiphy
published with original radio/wiphy identities and roles. Stage reports
do not repeat for changed refill deadlines. These observations record
actual transitions; the diagnostic harness still independently verifies
the exact image, original bindings and native wiphy inventory.

The real ARM64 coldboot module linked at combined 2df91560aad808b8fad1c998c1dcb90977b284db
on the retained ordinary OpenWrt target; all 2851 frames passed,
maximum 2032 bytes. The dedicated image worker may use this source pin
if the earlier exact diagnostic artifact has not already been built.
Do not infer physical operation from the ordinary-target link.

The real x86 kernel QRTR/workqueue guest passed all seven markers:
RESCHEDULE, QUEUED, WAKE, DEADLINE, ORIGINAL SOCKET, UNLOAD, GUEST.
The actual shared delayed-work primitive was exercised with a pending
10-second deadline moved to 10ms; completion had to occur before 2s,
exactly one callback had to run, and the original Arc owner had to
be destroyed after synchronous flush. The original QRTR transport was
rebuilt as an external module against the unchanged retained guest
kernel, using CONFIG_QRTR=m for that module only. Evidence:
qrtr-timer-kernel.log, qrtr-timer-x86.log, qrtr-timer-kvm.log,
arm64-startup-trace.log, arm64-startup-trace-stack.log.

## 2026-12-10 — bounded asynchronous startup and real firmware replay

A monotonic Wait owner bounds unsolicited QRTR service, peer capability,
memory request/ready, firmware-ready and HIF group barrier waits.
Each wait has one absolute deadline; irrelevant packets and wakes cannot
renew it. Phase transitions replace it; a satisfied HIF barrier wins over
a stale timer. The WLFW lane identifies the wait only when no command is
in flight. Existing command, HTC and refill clocks remain independent.
The existing delayed-work timer selects the earliest deadline. Expiry
invalidates the group rather than retrying or claiming a physical fence.
The read-only startup_wait_ms parameter defaults to 60000 ms and must
be nonzero before family registration. No polling was introduced.

Final focused tests: 138/138 (105 CE owner, 8 firmware boot, 3 wait,
10 transport, 12 WLFW), strict Clippy passed. Combined fe1c4673501e7f5502b581b043ce7af1a5a45ed3
linked the complete ARM64 coldboot module on the retained ordinary
OpenWrt target: 2855 measured frames, maximum 2048 bytes. modinfo
confirms the uint parameter. This is a link/stack control, not an
admissible image; retain the exact #404 b422395b source pin mid-build.

The new firmware_selection_inspect example uses the production Selector,
Transfer and Session against an extracted firmware root. Each encoded
QMI data TLV must match the selected immutable file bytes, with correlated
local ACKs advancing the transfer extent. Actual stock Wave7 identities
(IPQ5332 PD1 c000000.wifi chip 0 board 0xffffffff; QCN6432 PD2
soc@0:wifi chip 0 board 0xff) are in nandroot-trial-20261109/openwrt-capture.txt.
The unchanged retained OpenWrt root from wr-package-20261210-0713 was used.

IPQ5332: regulatory 25656 bytes / 5 segments, board 63488 / 11,
calibration 63488 / 11 (152632 bytes / 27 total).
QCN6432: INI 691 / 1, regulatory 25656 / 5, board 100352 / 17,
calibration 100352 / 17 (227051 bytes / 40 total).
Both offline runs passed: 379683 bytes, 67 exact encoded segments.
Example strict Clippy passed. This checks one retained package root,
not both RF image variants or a real firmware ACK. Worker evidence:
firmware-selection-inputs.sha256, firmware-selection-ipq.log,
firmware-selection-qcn.log, firmware-selection-clippy.log,
startup-wait-final-tests.log, startup-wait-final-clippy.log,
arm64-startup-waits-final.log, arm64-startup-waits-final-stack.log,
startup-waits-module-evidence.txt.

## 2026-12-10 — fair WLFW dispatch and group memory admission

The serialized WLFW worker now drives one advancement after each
nonblocking receive, including unrelated QRTR messages. An empty
receive with no possible advancement sleeps; a stopped owner never
advances. Budget exhaustion reschedules the original worker, without
a second command lane. A test completes actual Discovery, then floods
it with 129 unrelated datagrams; the original Lane publishes exactly
one PHY command during the first bounded pass, without waiting for
the socket to empty. Other tests cover idle progress and stopping.
The original group admission lease also covers physical mapping and
zeroing of shared firmware memory before publication of the QMI grant.

Before firmware ingress opens, PendingGroup checks the actual fixed
reservations of every newly admitted member against every original
member. Private DDR/M3 may not overlap other private or shared
reservations. Two supplied MLO reservations must describe exactly
the same physical extent. A nonparticipant may omit MLO. Existing
firmware request layout checks remain authoritative after startup.

Actual retained 5 GHz and 6 GHz image DTBs were inspected by exact
binary node identity and phandle (not ambiguous fdtget path matching:
the unqualified wifi node can match wifi@c000000). Both match mode 2,
IPQ DDR 0x4a900000+0x2100000, M3 0x4ca00000+0x100000,
BDF 0x4bd00000; QCN DDR 0x4ce00000+0xe00000,
M3 0x4dc00000+0x100000, BDF 0x4ce00000; exact common MLO
0x4e000000+0x900000. All reserved regions are no-map. Both variants
pass the cross-member geometry checks. DTB SHA256s:
5 GHz ea9466820067177c2442e4924874b25996a8fa490705e5abfad26214fc526c32
6 GHz 8c61958ee56c064deec60f377bcf29d44818befa5d24cc92a82ac6afbc36226c.

Device-specific probe diagnostics identify the original acquisition
stage (including deferred dependencies), physical RF/QRTR identity
and firmware manifest MLO evidence. Group admission logs actual
boot, group, slot and whether the physical inventory is complete.
They complement the existing firmware/HIF/wiphy stage traces.

Final hosted results: 37/37 dispatch/lifecycle tests and 20/20
resource/group/memory tests, both strict Clippy invocations passed.
Combined source 0bc4ac6b4b2c65fca5a0331ace32e52432883134 linked the actual
ARM64 coldboot module on the retained ordinary OpenWrt target,
2862 measured frames, maximum 2048 bytes. The target's mod_unload
vermagic deliberately makes this a nonadmissible link control.
The independently running #404 negative trial and exact diagnostic
image at b422395b are not repinned. Evidence in worker build:
fair-pass-tests.log, fair-pass-clippy.log, group-memory-tests.log,
group-memory-clippy.log, group-memory-actual-dtb.log,
arm64-fair-pass-final.log, arm64-fair-pass-final-stack.log.

## 2026-12-10 — production OF identity and original MSI inventory

Recovered predecessor 678b801fa7d3ba5c846132287ce66631ecc7bbc6
from its expired claim into wr-wave7-compose-20261210-1540. The
production module exports the exact probe OF_IDS table at its module
entry, not in the reusable platform adapter (ac8e0763). Actual ARM64
production object contains both qcom,ipq5332-wifi and qcom,qcn6432-wifi
and a 600-byte modpost device table. Coldboot object contains no
OF alias table. This is object qualification, not a loaded module.

The complete original QCN6432 MSI allocation now lives in one
heap-owned Domain alongside its retained device reference. The
reference is acquired only after successful kernel MSI allocation;
a validation failure releases that exact allocation. The armed
owner still cannot release until the matching GroupDrained proof.
Its hybrid_vectors() borrows all 32 actual tuples in descriptor-index
order; direct IPQ5332 has no MSI descriptors. Successful allocation
logs exact boot, descriptor index, Linux IRQ, doorbell address and
MSI data, once per tuple. This does not assign a reserved vector
or equate any of these distinct identifiers. No recovery notification
or HTT UMAC mailbox is activated by this change.

Combined #354 63e8063e with the recovered #355 composition. The single
observer-export conflict retained all actual exports. 153 focused
host tests passed (CE owner, firmware boot, platform group,
QMI diagnostic, TQM prefetch, UMAC recovery, WLFW); strict Clippy
passed. Three additional platform IRQ tests passed (156 total).
The initial MSI retention layout introduced 3008/2064-byte HIF
interrupts/prepare frames. Moving reporting outside arm and boxing
the complete domain together corrected both. Final worker source
fcd94c2f33cb8525d4fe52c640b9a691b5a69203, combined source
860e1ad85a95a6ca543230d2b3a5d859e222c4dc. Full target composite
linked with the composition-check entry; strict stack gate:
2935 measured frames, max 2048 B. HIF interrupts 1504 B,
HIF prepare 2048 B, hybrid allocation 1568 B, reporting 208 B.
All 328 other undefined symbols resolve against original
Module.symvers; __this_module awaits the actual module entry.
No legacy wireless or wide arithmetic imports. Object SHA256:
module.o fda8096e4f5699178e10559ca4a714e60bda350a3abdd8403575f16e507413ee
composite d1d194a8632f1a00c24e78ee5dbe627f3c21ccf785c98e7a19d2650e4c5b43ee.

Evidence in worker build: production-alias-final.log,
coldboot-alias-final.log, combined-host-tests.log,
combined-host-clippy.log, platform-irq-tests.log,
combined-msi-final-arm64.log, combined-msi-final-stack.log,
combined-msi-final-undefined.txt, combined-msi-final-unresolved.txt,
combined-msi-final-aliases.txt, combined-msi-final-object.sha256.
#354 notification routing and independent aggregate/fabric exclusion
remain physical gates; no production .ko, physical bind, or
retirement authority was claimed. No hardware leased and the
active #404 coldboot image remains at its existing source pin.

## 2026-12-10 — independent recovery IRQ candidates

Exact binary FDT inspection of the archived stock live DTB
SHA256 718e7c8be4c392c6b76aec5ef423191fa3bf1997a10f6ea0437a5d5f071ee2b7
identifies the active IPQ5332 /soc/wifi@c0000000 and QCN6432
/soc/wifi4@f00000 nodes. Each declares a unique umac_reset direct
GIC interrupt, respectively SPI419 and SPI410, edge rising.
The QCN6432 line is separate from its MSI parent. Disabled nodes
are excluded from the inspection. The exact retained native 5G and
6G DTBs (SHA256 ea9466820067177c2442e4924874b25996a8fa490705e5abfad26214fc526c32
and 8c61958ee56c064deec60f377bcf29d44818befa5d24cc92a82ac6afbc36226c)
retain IPQ SPI419 as umac-reset but omit the QCN line. #272 owns
the future DTS correction; the active #404 source pin is untouched.

Archived Wave7 qca_ol.ko SHA256
4e2f8a9cdd6732a01528083a1db7956be555764706551be9c8d5dd78ba00298a:
hif_get_umac_reset_irq b73bc resolves umac_reset through
pfrm_get_irq 1130e0; hif_register_umac_reset_handler b7584
registers the supplied IRQ and original tasklet; IRQ handler b741c
tests a predicate before scheduling it. These establish the named
route exists, not that it is selected on QCN6432. Archived
ipq_cnss2.ko SHA256
7b2cdb41c87ef05183c0d37a48c9ce69be17a748ddb0d7cc53ba7e4cc7c1a2c8:
cnss_ahb_get_user_msi_assignment 1486c obtains the per-user base
vector and descriptor base data separately, and cnss_get_msi_config
15dc4 selects by target ID and instance. Native code must not
substitute a Linux IRQ, SPI, descriptor index or GIC message for
another. The retained target GICv2m frame starts at SPI640.

Comparative X7 wifi_3_0.ko SHA256
a702bb20a0c3f1343bd8a30c4fa219a81fda8adc1579ba445e8e03c712fde69f:
dp_umac_reset_interrupt_attach b9644 requests the DP MSI
assignment and falls back to the named HIF IRQ only on failure.
On success it selects context modulo count plus base vector and
resolves the Linux IRQ. dp_soc_umac_reset_init b97f0 aligns the
12-byte mailbox to eight bytes, sets magic and registers the IRQ
before setup. b99fc..b9a40 sends literal 0x1c3 (451 = IPQ SPI419+32)
on assignment failure, otherwise context modulo count plus base
data. dp_htt_umac_reset_send_setup_cmd 56d50 corroborates the
five-word message encoding. This is cross-device evidence, not the
exact Wave7 firmware route: in particular the QCN-specific <=30
shift-selector limit cannot be applied globally to a direct GIC
hwirq, nor can the comparative mailbox ordering be assumed valid.
#354 has the exact distinction and evidence links.

The native Routing owner now resolves the declared umac-reset
candidate through the exact OF name on either chip, validates it
against all assigned CE/DP lines or all 32 hybrid descriptors
including reserved vectors, and retains it independently. Missing
candidate does not prevent unrelated discovery; malformed declared
IRQ or alias rejects admission. No handler or reset activation is
introduced. Four focused routing tests and strict Clippy pass.
The initial target code took a reference to the full Routing
temporary for logging and inflated direct/hybrid frames to
2336/2976 bytes. Logging now receives only the scalar IRQ candidate.

Evidence: Asus worker build inspect-reset-irq.py,
reset-irq-dtb-evidence.log, oem-reset-irq.txt,
reset-irq-tests.log, reset-irq-clippy.log, reset-irq-arm64.log,
reset-irq-stack.log. Acer /home/jan/analysis/wave7-reset-irq-355-20261210/
x7-reset-irq.txt contains comparative disassembly. Handoff:
#354 issue comments 7591045393 and 7591330753; #272 comment
7591046211. No hardware accessed; #354 physical notification and
independent DMA/fabric exclusion still require proof.

Final corrected source 8c7796d7 linked in the original target ABI.
Stack gate PASS: 2937 measured frames, maximum 2048 B. Direct
928 B, hybrid 1568 B, report_reset 80 B. All 329 other imports
resolve against retained Module.symvers; __this_module awaits the
production entry. Object SHA256 module.o
1952be9dd4ddf019fd7a9dc870fc101e0035e20b01dffa9227ca3ade36903dc0,
composite
143e4cf6136d1bcefe5e29137a152d009fd7079da8cc071c0fb3664162bab466.
Additional evidence reset-irq-arm64-revised.log,
reset-irq-stack-revised.log, reset-irq-undefined.txt,
reset-irq-unresolved.txt, reset-irq-object.sha256.

## 2026-12-10 17:13 CET — dedicated recovery mailbox and IRQ ownership

The exact paired firmware contract is #354 2d38a594, with deployed
root legacy IPC descriptor evidence in 296b6bdf. IPQ SPI419 uses
HTT data 451; QCN SPI410 uses selector 7 and root PCIe W1C
0x18000884:0x100. Service 340 gates the typed 0x21 setup and
0x22 start. Native OF admission checks controller compatibility,
the exact direct GIC SPI cells and rising-edge trigger before
mapping the original named line, independently of CE/DP/MSI.

Scoped commits 78e9c66a and 71352c02 retain the original aligned
12-byte coherent region and actual stable IRQ registration together.
Initialization publishes magic and zero state before setup; reads
use ordered DMA word access and matching double samples, not an
atomic-snapshot claim. Consume compares the exact original observed
initiation; ACK revalidates the live stage and writes ACK then
request-clear with DMA barriers. The NO_AUTOEN IRQ gate permits
exactly one mask per delivery, rejects wrong boot/line, rearms only
after actual source service/clear, and cannot reopen after close.
Hard IRQ wake queues the original pair worker without retaining the
raw IRQ lock. Release requires hard handler join and matching
GroupDrained; abandoned owners mask and retain registration/memory.
The pair process worker must be joined separately by its group
owner. Real source clearing and physical route admission remain
prerequisites of unsafe start/rearm; no activation is introduced.

Typed setup/start use existing HTC CE reserve/map/publication
ownership with correlated published receipts; no generic command
bypass. The concrete composition witnesses instantiate allocation,
registration, mask/close/join, observation, request/ACK, retirement
and both typed HTC paths. This is not yet a runtime binding of
paired host-stage operations. Recovery completion is not a terminal
DMA fence.

The initial kernel build found pin-init sibling field borrows;
9ad4ff5a fixes them and Clippy documentation/const issues.
59e7462f makes the join transition const. Dependency integration
stays on the dedicated integration branch rather than importing
other workers' files into this scoped claim. Exact tested combined
f9a75e39fc42a9a218990f1b153559273e18f6a1: 125 focused tests
(109 CE, 6 platform IRQ, 10 UMAC recovery); strict targeted
Clippy PASS. Original ABI linked ARM64 composition object PASS:
2953 measured functions, max 2048 bytes. Mailbox allocate/arm/
release 96 B each, observe 208 B, ACK 272 B, IRQ handler 48 B,
typed HTC setup 736 B and start 688 B. 330 imports resolve against
original Module.symvers; only generated __this_module unresolved.
module.o SHA256 96edd30e5e0da849713ae4a38ed63819c5b467327bef62c52c21ccc4646dde79;
composite SHA256 563bbb9b2d296259526c29e649de9e9a40fbcc7578f33b86365f93ae32f051df.
Evidence: mailbox-irq-{tests,clippy,arm64,stack,undefined,unresolved}-final
logs/text and mailbox-irq-object-final.sha256 in the worker build log
directory. Handoff #354 comment 7592398476, #355 comment 7592399386.

#263 calibration handoff b709a7b was reviewed with merge-tree:
five conflicts in transport, firmware_boot tests, hif_start, htc,
wlfw. Integrate separately, preserving RF-owned DFS removal,
placing optional CalibrationVersion after LMAC acknowledgment,
retaining original boot snapshots and nonblocking fair startup.
No change to the active #404 source pin; no physical access,
notification activation, independent DMA isolation or production
module load claimed.

### 2026-12-10 — Calibration, reversible scheduling, HIF recovery and source ownership

Exact integrated code a6bb3d11249576746096b8e869c860c57b35de60,
on the dedicated integration branch; scope remains separate.
Archived #263 9c69eb7e merged as a62b750f, resolving five overlaps
with the native startup/HTC/WLFW path. Preserve optional calibration
after LMAC before publication, exact board/caldata transfer receipts,
boot snapshots and deferred HTC event dispatch. Preserve RF-owned DFS.
Seven existing WLFW retirement fixtures were invalid synthetic ELF
boards; combined ff9217b2 uses an actual complete validated binary
board transfer and retains the original retirement assertions.

Scoped 4287d47a adds exclusive OwnedPause and reversible original
datapath IRQ/NAPI pause/join/resume. Preserve original scheduling
tickets and callbacks; terminal close dominates, and abandonment
does not implicitly reopen. Resume requires actual hardware restore
and separately reopened producer admission. This is not a terminal
DMA fence, nor does the scheduling pause join other packet producers.
WLFW's original lane owner is heap allocated (initial 2192-byte
constructor regression); e82edba8 places original HIF Storage on heap
(initial 2064-byte prepare regression).

Scoped 75bbef00 binds the original recovery allocation to HIF:
private registration rollback before activation, armed original mailbox
retained through close/join/drain/release, no reallocation on partial
publication, exact pending HTC frame and reservation retained over ring
backpressure, original CE reclaim and HTC progress wake the paired
process owner. Setup returns Result<Option<Setup>>, start returns
Result<bool>, with exact published receipts; uncertain publication is
terminal and original owners survive fencing. The concrete
composition witnesses instantiate these methods.

Scoped 0d90fd3b validates original Wave7 QCN device slot 1 and
unique disabled Linux PCIe domain-1 DBI root; claims/maps exactly
four bytes at 0x18000884. The source-clear operation reads status,
rejects all-ones, writes only W1C bit 0x100 if asserted, and verifies
that bit cleared before unmasking. IPQ has no PCIe W1C. ef128c6e
makes source clearing part of the gate transition, with permanently
masked close on uncertain clear. Tests exercise failed initial and
pending clears and reject retries. All four retained native 5g/6g
regular/initramfs DTBs have the original slot1 and disabled root
DBI span 0x18000000+0xf1c; they predate the QCN named SPI410
declaration present in updated DTS. Active #404 image/pin unchanged.

Exact combined qualification: 215 focused tests across 12 suites,
strict targeted Clippy PASS. Original ABI linked ARM64 production
composition object PASS: 3031 measured functions (module 1363,
ath12k 894, mac80211 448, cfg80211 253, ieee80211 73), maximum
2032 bytes / 2048 limit. HIF recovery prepare 464 B, setup publish
624 B, start publish 528 B, IRQ rearm 48 B, NAPI resume 992 B.
331 kernel imports resolve against original Module.symvers; only
generated __this_module unresolved. Composite object SHA256
c4c35a338c4218be320f3ab2b0c0eb3eeba74da973b2283ce4a14ddb38718d2a.
Evidence recovery-gate-{tests,clippy,arm64,stack,imports}.log in the
worker build log directory. Handoff #354 comment 7593977809,
#272 comment 7593978485, #263 comment 7593979126. Remaining
paired asynchronous host-stage binding requires #354 bounded
pending observations/publications and actual ring restore permits,
and #243 separate reversible datapath producer admission. No
hardware access, runtime activation, independent terminal isolation,
or production module load claimed.

Independent coldboot qualification of a6bb3d11: isolated actual
wireless_ath12k_coldboot_native.ko Kbuild/link/modpost PASS, 2931
measured frames maximum 2032/2048 bytes. No automatic device alias;
vermagic 6.18.64 SMP mod_unload aarch64; no dependencies.
SHA256 7035a18504586859e5ab00b5dc16216250f540dbaa716634a66f95cdcf73f5e3.
Modpost warns only on the non-allocatable stack-measurement section.
Evidence recovery-coldboot-{stack,modinfo}.log, recovery-coldboot.log,
recovery-coldboot.sha256. This is diagnostic build qualification,
not installation or hardware boot; the active #404 pin is unchanged.
Shared adapter qualification caught stale bounded-wait constructor
signatures (94b3c9ba) and missing explicit mailbox codegen witnesses
(bed5c75f); those changes are confined to the separate probe.

Shared adapter final ARM64 Kbuild PASS: 1801 functions, maximum
2016/2048 bytes, exact code 7d67a36e. Object SHA256 b52b618b8e807563f3506d1995079ce5dca4f2fbf9b8eca5bd47f447cae89779.
Evidence recovery-adapter-{check,stack}-witnesses.log; all three
target audits now pass.

### 2026-12-10 — Paired recovery binding and packaged firmware direct request

Recovered expired #355 checkpoint 2536686d and integrated #354
ef832a6b. Corrected REO combined command geometry (b2c6d18d)
and kept old captured failure status separate from corrected
40/104-byte command/status lengths (abb99248).

The scheduler permitted overlapping PairOps claims; 82742181
reconciles #354 48d72a47 with the independent #355 implementation,
retaining intra-operation monotonic nanosecond deadlines,
non-cloneable borrowed host permits with both exact setup identities,
bounded unstable idle sampling and selective resampling. Deadline
starts before the first start publication and next phase before
the first ACK, never after both. Known CE/host backpressure waits
for actual wake sources. Uncertain writes permanently invalidate.
See #354 849b340e for exact deployed firmware static 200 ms threshold
and physical ring restoration requirements.

41d14812/1f5a18d4 instantiate the original paired HIF/UserPd binding:
preflight both private members; retain original setup receipts and
pending command identity; check both live firmware device identities;
serialize via the existing group runtime gate; perform mailbox and
CE operations under both original powered locks. HostStages receives
borrowed permit and actual retained Members outside powered/HIF locks,
must reconcile real packet/idle-link/REO/SRNG owners, and cannot
pretend completion or fence. No physical activation or new worker
installation yet. 474ede23 instantiates the same binding in the
shared adapter codegen check.

154 targeted tests across seven suites (16 UMAC), strict Clippy PASS
on 0510dd47. Final production/adapter code b20032de includes direct
firmware request and the new adapter witnesses; actual original ABI
ARM64 production composite PASS 3061 measured functions,
max 2032/2048 bytes; shared adapter 1847 functions, max 2016/2048.
331 kernel imports resolved, only generated __this_module unresolved.
Production SHA256 5092f30104f0d94c691f3fe263c353ac6d08d3e039c7a6b0e7b3945940e09503.
Adapter SHA256 27a2cb23bcfe1cf9808232da657ade5288f7002c34a7a8c2d44450436d360251.
Evidence final-{production,adapter}*.log, final-objects.sha256,
reconciled-{tests,clippy}.log.

Independent historical coldboot branch
integration/wave7-coldboot-direct-20261210 at a7ec8b6f61dbee0da8c16b689d65226b1e496a07
is based on exact previously booted b422395b. The old immutable
Wave7 per-device loader used firmware_request_nowarn, which lacks
FW_OPT_NOFALLBACK_SYSFS in actual target Linux 6.18.64. Target config
enables CONFIG_FW_LOADER_USER_HELPER_FALLBACK and fallback_table.c
defaults to 60 seconds. Missing optional firmware-2.bin is therefore
a strong explanation for the two observed approximately 61-second
-110 preboot failures. Use request_firmware_direct for the original
packaged per-device objects. ENOENT alone means absence; other
errors and corrupt present files remain fatal. Early acquisition
failure diagnostics added; no change to MT7925 or other owners.
95ec6e23 applies the two-file loader fix to production, retaining
its more complete existing probe_stage logging. Eight historical
firmware-file tests pass. Actual ARM64 DeviceRef Loader request
passes w2=1 to wireless_redox_request_firmware, as shown by relocation
at 0x6a9fc; actual C helper selects direct firmware request.
Physical confirmation still requires a new qualified coldboot image,
not modifying historical FIT. Handoffs #354 7596238795,
#355 7596239555, #272 7596430292, #404 7596431237.

Independent coldboot target a7ec8b6f Kbuild/link/modpost PASS.
2847 measured ARM64 functions (1195 module, 878 ath12k, 448 mac80211,
253 cfg80211, 73 ieee80211), max 2032/2048 bytes. No autoload alias;
vermagic 6.18.64 SMP mod_unload aarch64; no dependencies.
Module SHA256 4be0e4c3efaf074375a0df8d34894e197d30452207d318d8f0fce8dade460a3f.
Only known .stack_sizes modpost warnings. Exact target disassembly
shows the direct flag in the Wave7 DeviceRef implementation, not
just the unrelated global regulatory file request. Evidence
direct-coldboot-{tests,stack,loader-disassembly,modinfo} and SHA.
Final handoffs #272 7596591959, #404 7596592622. Package from exact
source SHA, not temporary qualification .ko; historical FIT unchanged.

### 2026-12-10 20:41 Warsaw — paired retained-ring recovery

Recovered expired #355 claim 600c0efd into 0a4c84a2; active claim
wr-wave7-compose-20261210-1958, scoped checkpoint 4a395cca.
Combined branch integration/wave7-native-20261210, tested
4ef3323ae142eeceda2187af1a238ae9c748c272, retains current main's UL
OFDMA transaction/revision protection and raw-command guard.

63d17d2b adds final reversible-pause drain notification tied to the
original stable admission owner; terminal close dominates. 8ef0813a
binds the shared and local producer gates, prepared TX/TSO leases and
both original NAPI owners. The separate group runtime cursor
(ae387d68) pauses ordinary WLFW publication before recovery starts,
keeps HTC/CE available, and reopens ordinary runtime only after both
firmware final ACKs clear. 6e351062 owns the paired stage sequence and
event/absolute-time wakes. Both pre-reset completions and drained
producers precede ACK, both physical disables precede the common
maximum earliest restore time, and both external completions precede
producer readmission. No ordinary group terminal gate is reopened.

Integrated #354 3229e5f8/d12075b3/fa3447ca for original ring and idle-bank
restore, and b315f57f binds TCL, reinjection, link-return and WBM idle
resources to the original powered HIF owners, mapping and pointer table.
Both packet/link reconciliation completions precede reconstruction.
Merged a41332a8 as 5c037ecf; 4ef3323a binds the original REO command/status
disable and restoration to the same group settle barrier, then exposes
original retained abort receipts and checks full REO reconciliation
before stage ACK. REO namespace resumes only during post-complete.
The external backend must actually implement the destination/packet,
link, peer/key and producer operations, including receipt acknowledgement;
no dummy backend or qualified production activation. A future narrow
receipt-by-receipt interface should make the pair itself own acknowledgement
after the real upper handler succeeds. No physical DMA/fabric fence implied.

Qualification at 6e351062: 192 targeted tests, strict Clippy PASS,
3108 ARM64 stack frames max 2032/2048 bytes. At b315f57f: 3150 frames,
max 2032. At 4ef3323a: 204 tests across ten suites PASS; real original
ABI ARM64 linked composition-check object PASS, 3165 measured frames
(1488 module,903 ath12k,448 mac80211,253 cfg80211,73 ieee80211),
max 2032/2048. SHA256
7839a9a9e8fe4b0a582d3124a9562938771eafbe3ed422847fa1f4fb38d111bd.
332/333 imports resolve; only generated __this_module unresolved.
Strict Clippy on the merged REO code reports missing const, doc paragraph
and large Err from drain_quiesced; active #354 owner notified
(comment 7598190072), not suppressed or modified concurrently.
Evidence host-sequence-*, source-ring-*, reo-integrated-* logs in
build/wr-wave7-compose-20261210-1845. Related #354 handoffs
7597745412,7597796390,7597889719,7598117551. No physical lease.
#272 separate corrected coldboot build uses f3b470d063 (a7ec8b6f plus
9ea47de654); policy and APK checks pass, kernel rebuild underway;
no new admitted FIT yet and historical pin remains unchanged.

### 2026-12-10 21:41 Warsaw — retained UMAC recovery composition

Combined branch integration/wave7-native-20261210.
40beffb8 merges #354's 71459ea5 exact REO/BA/key abort handling and
fixes earlier strict lint failures. The pair now acknowledges one exact
borrowed original abort receipt only after the actual upper handler
returns success (bounded 16 receipts per pass). 1ff07780 merges main
1629e4b4, retaining deferred HTC ingress, typed recovery publication,
RF-owner DFS, and exact original boot-file failure receipts plus SHA256.

09675a05 replaces the kernel-only sequencing with portable umac_host
Sequence, used by the real HIF HostBackend. Exact serial/member/peer,
deadline before and after each operation, retained successful stages,
event or absolute-time wakes, terminal fault on uncertain operations.
e8ab4c99 merges #354 5849439b; 25e0cd03 binds every original host-managed
UMAC source/destination/REO ring and WBM idle list under the actual powered
HIF mapping and original writeback table. Both detached TX inventories
are delivered outside ring locks, both shared packet/link inventories
reconciled, and both local destinations reconciled before either rebuild.
Exception claims are reclaimed through the actual cross-radio origin bank,
not republished into a stale return ring. No fabricated TX completions.
a0cb7cc8 incorporates the exact #354 reclaimed-link lint correction.

fb0fb2e0 additionally requires both RX repopulation completions after
ring reconstruction, both original REO abort inventories reconciled, then
both original peer/TID restoration completions before POST_RESET_START
ACK. The original software producer gate remains closed. Vendor reference
on Acer: /home/jan/firmware/wave7/research/20261210-dbr-sounding/host-cmn/
dp_main.c:12947-13185; umac-packet-recovery-20261210/dp_be.c:2717-2730,
2776-2802; dp_rx.c:878-950. The stock driver conditionally rebuilds common
RXDMA_BUF under dmac_cmn_src_rxbuf_ring_enabled and republishes in-use
original RX mappings/cookies up to ring capacity, filling at least one
third if necessary. It then restores peer TIDs before ACK. Native LMAC
ownership/cursor reset must be qualified independently; do not assume
reset, double-publish existing cookies, or early-resume the ordinary REO
namespace. Shared packet/EDMA backend handoff #243 comment 7599689950;
exact retained peer/TID recovery-only authority #354 comment 7599689153.
The new stage gates are integrated but these external callbacks still
require concrete original-owner implementations; no production activation
or terminal fabric proof is claimed.

Qualification: 40beffb8 60 focused tests, strict Clippy PASS, 3169 ARM64
frames max 2032. fb0fb2e0 60 targeted tests across seven suites PASS
(including three real Pair/Sequence host barrier tests); actual linked
ARM64 composition object PASS, 3198 frames (1515 module,909 ath12k,
448 mac80211,253 cfg80211,73 ieee80211), max 2032/2048, 333 ordinary
imports resolved, only generated __this_module unresolved. SHA256
d61470af4a245f7ac0bf6d83cc421a4e97c02bc84a51531d48617609d90a7a28.
07e5715e fixes two newly exposed const/unit-pattern lints without
changing the runtime sequence. Logs: build/wr-wave7-compose-20261210-1958
reo-owner-*, all-rings-*, final-*. No physical hardware lease this turn.

### 2026-12-11 recovery on published PPDU/UL-OFDMA owners

Recovered expired 28012db1 and integrated the original CE interrupt
gate and boot-advertisement replay/timeout diagnostic branch 4616bf3b.
Retained the ordered deferred receive owner, published PPDU
subscription state, and independent UL-OFDMA telemetry routing.
Hosted scope: 256 passed in 14 binaries on 535aee1c. Native target
compilation caught four boxed HIF recovery borrow mismatches and the
new discovery event cases; f9509fb8 fixes these in the original paths.
Optional PPDU and rejected UL-OFDMA reports do not establish an owned
runtime occurrence; unexpected correlated UL-OFDMA remains a halt
condition. 333f6006 corrects the strict attribute and convention lints.

The original admitted third coldboot FIT is unchanged. The retained
0713 kernel ABI does not export the loaded-image measurement provider
required by optional PMLO integration; no synthetic provider is added.
Production module registration still requires a genuine #354 backend.
A future separate cold-only powered REO diagnostic must use the exact
joined pair and retained original cursor parked at HaltPoweredDma,
without advancing to StopFirmware or deriving a Quiesced receipt.

Recovered coldboot target links against the retained 0713 kernel
(6.18.64 SMP mod_unload aarch64). The original config, Module.symvers
and libkernel.rmeta digests remain unchanged. All 2998 frames fit
2048 bytes: module 1294 max 2032, ath12k 924 max 1952, mac80211
452 max 1744, cfg80211 257 max 1456, ieee80211 71 max 544.
Module SHA256 0a9637a1a2ffe30e6a455bd55da720f118e5efb7d5836eaa6004c273c8699f89.
This is a separate build, not a new FIT admission or hardware result.

### 2026-12-11 03:12 Warsaw — third trial RX monitor diagnosis

Exact third driver d51cc1e6 and FIT c92e5d8a booted both native
PHYs and all three remoteprocs (root and two UserPDs). One original
DP IRQ on GIC-0 516, device 1 group 8, followed by
Service(Worker {work:RxMonitor,reason:EIO}), Gate(None) and retained
coldboot epoch. The sealed evidence does not distinguish the original
ring, descriptor, status-stream or refill error. Stock restored and
hold released in #404. See #355 comment 7606621063 and #404 comment
7607082080; original diagnostic receipt under coordinator-20261205/
admissions/wave7-coldboot-physical-trial-20261211-0223/start/diagnostic.

Pinned reference: Acer acer-wave7-openwrt-current/dl/backports-7.2.tar.zst
SHA256 6ec76a4cb0988b5382b2fc5053610a56ada90b8ef6a5a4f2807cd433badb9454.
The wifi7 HAL uses monitor destination ring ID 184, source ID 168,
ordinary refill 160, 16-byte monitor descriptors, 18-bit cookies,
and shared RDP/WRP word offsets. The source ring low threshold
is converted from entries to descriptor words in hal.c: setup,
copied by ath12k_hal_srng_get_params, and published by dp_htt.c in
HTT SRNG setup info2. e4b071ef fixes the unscaled Rust field:
512-entry watermarks become 1024 words (ordinary refill) and
2048 words (monitor buffer). Low-memory monitor becomes 128 words.
The verified unit bug is not yet a proven cause of the physical fault.
31ee7537 retains the exact first offending descriptor slot and 16 bytes,
typed ring/consumer/descriptor/adapter error, and original epoch and
progress context. Invalid descriptors leave their owner and slot
unconsumed. No fault is suppressed and no DMA fence is fabricated.
e0231f1e additionally verifies exactly-once retirement of every
original test owner, without weakening the lint gate.
The reference enables optional monitor status at MAC start rather
than discovery; do not mask the observed fault by skipping service.

184 focused tests pass on e4b071ef. Native retained-ABI module links;
3009 measured stack frames max 2032 bytes. Module SHA256
8537501e69c3555a3ac0d9e21a347d2e5bb8eaa75d56fcf8e796b0a7b8fcd5c6.
All original ABI hashes unchanged. Previous 43f18413 full strict
workspace gate passed (689 source files); new monitor test lint was
corrected with e0231f1e. Reconciled published SMPS and spatial reuse
main 52d2ebab as 08747362, retaining both original validation owners
and codegen probes; focused recheck underway.

Proposed fourth diagnostic source 8078400f is exact d51cc1e6 plus
only two monitor-related commits, six files, no unrelated integration.
Exact-source 157 focused tests pass. 83f2c8c9 is test-only follow-up;
no change to its native source. Branch integration/wave7-monitor-fault-20261211
is separate from original third FIT. No hardware action authorized.
Handoff #272 comment 7607196595, #404 comment 7607196080.

Independent vendor corroboration: Acer
firmware/wave7/research/20261210-dbr-sounding/host-cmn/hal_srng.c
1964-1965 and 2201; dp_htt.c 1018-1031.
SHA256 hal_srng.c e7faaf5618b819db37b1b5bec6bef086bc77439cffd541013defaba74de4b2db,
dp_htt.c 5631e0d89eed70a08f5b873398407cf5a6740391d38d315bf300c73d172c1ace.
Both multiply source low threshold by entry size and send that count.
Vendor HAL LMAC enum IDs are host table slots (conditional features
change their numbering), not HTT ring IDs: dp_htt.c 858-871,
930-963, 977-994 explicitly translates type/route and sends the
original pointer DMA addresses. Do not copy different vendor enum
numbers into the upstream-derived host-owned pointer table.

Exact d51cc1e6 + 31ee7537/e4b071ef (8078400f) linked ARM64 module:
SHA256 c7f679f274053e2868deda48e1d33234056a424cf827e258bfe51317eb5342cd,
2868 measured frames (1215 module,879 ath12k,448 mac80211,
253 cfg80211,73 ieee80211), max 2032 bytes. ABI hashes unchanged.
157 focused tests passed. Exact branch test-only follow-ups
83f2c8c9 and be555037 improve fence retirement assertions and tie
invariant slot storage to original page lifetime. No native source
change. Packaging handoff #272 comment 7607376795; private
ARM64 build outputs removed after receipt. The package owner
must pin one exact source and independently qualify its artifact.

Final combined #355 monitor/SMPS/spatial-reuse validation: 5e236971
(merged e9e7309f), 170 focused tests passed (135 CE, 9 HTT,
7 monitor, 7 SMPS, 12 spatial reuse). Full strict workspace
fmt/Clippy/source policy passed, including 690 Rust files, all targets
and all features. TWT/radar publication validation order preserved in
57cd89a4; f1a6f458 isolates a wire assertion without changing native code.
Fourth A/B source remains 8078400f; branch head 49b9323e adds only test
and lint-fixture changes. Historical exact branch is not a full strict
publication pass. Await the independently admitted #272/#404 image.

Separate post-baseline powered REO diagnostic is checkpointed at
integration/wave7-powered-diagnostic-20261211, 95a646f1 (native da6dd31a).
See its docs/qualification/wave7-dma-fence.md for exact immutable image
marker, one-shot admission, tests and retained ABI receipt. This is not
part of the fourth monitor trial. Its successful target link and stack
receipt do not authorize retirement or establish terminal fabric isolation.

Published peer-priority and TX-monitor reconciliation: 9f7b7d6c preserves
ordered deferred HTC delivery, 576c413a retains both typed HTT command
owners and their codegen probes; 55db21de explicitly rejects association-
bound peer reports in the discovery-only frontend rather than inventing
an association. 180 focused tests pass and full strict workspace gate
passed before the final native-only exhaustive-match correction.
The corrected coldboot module actually linked against the newly verified
normal production kernel ABI, with original ABI receipt unchanged:
SHA256 cb96732dd432a9fe7642c057f3c8e1eecea2c41e115acb5a9879af180b018852.
3043 measured stack frames (1315 module,948 ath12k,452 mac80211,
257 cfg80211,71 ieee80211), max 2032 bytes; none exceeds 2048.
This normal-kernel build is compile-only, not a physical admission.
The fourth isolated monitor diagnostic remains independently pinned.

## Native monitor parser physical result and current-main integration (2026-12-11)

The retained fourth diagnostic, using RAM-uploaded source e36b0750,
successfully registered both native PHYs and three remote processors.
Terminal PPDU markers have no body: decode tag 293 before body-length
validation, and distinguish the MRV length field from its flag bits.
This fixes the observed RX monitor failure without suppressing a fault.
On boot 9d6abf84-9d58-4b1c-8e5e-1348ebd0036e at uptime 296.36s,
monitor IRQ109 had reached 64883 and IRQ74 342. No recurrence was observed.
This is discovery, not AP operation or a DMA-retirement qualification.
Original staged FIT retained; do not restore stock between attempts.

Reconciliation b770c4e7 incorporates the full prior native composition,
original ordered HTC delivery, clock/broadcast handling, RF admission,
and link-removal fences. 252 focused regression tests passed (8 binaries).
Actual ARM64 native module links against the verified normal production
kernel ABI: SHA256 6c749ab8f96731fea03e2d1b214dfe588114f38f718c169965dd1ee8eb4953fe.
3304 measured frames, maximum 2032 bytes (1415 module, 1100 ath12k,
461 mac80211, 257 cfg80211, 71 ieee80211). ABI receipt unchanged.
The current production composition requires dma_map_page_no_bounce;
the older staged diagnostic kernel does not export it. Do not substitute
an unqualified DMA API. The linked module is compile-only and not a
candidate for upload to the older diagnostic kernel.
Strict workspace revalidation interrupted by managed cache deployment:
client rejects /dev/null as a non-regular configuration file. No cache
bypass or new server. Earlier focused test pass remains valid.

AP integration is separately preserved at
integration/wave7-ap-frontend-20261211, e5f55034. It joins queued #356
control owners to the reconciled native source, preserves TWT peer
drainage and original ownership transitions, and resolves a key epoch
validation conflict through a shared check used by TX and drained-peer
admission. It does not yet attach those owners to an AP frontend.
Native AP probe revalidation and hosted tests remain outstanding.
Production teardown requires the actual #354 isolation backend.

Follow-up: exact AP integration e5f55034 ARM64 adapter and native
wireless_ath12k probe compile successfully against the production kernel.
3805 measured frames, maximum 1984 bytes (adapter 1874, ath12k 1136,
cfg80211 260, ieee80211 73, mac80211 462). Original stale selection
regression remains in runtime.rs; hosted execution awaits managed cache
repair. No physical AP admission. AP worktree removed after push.
