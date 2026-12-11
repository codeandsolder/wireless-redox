# Dynamic link removal: native integration checkpoint (#237)

## Software ownership contract (2026-12-10)

Base: 45e2c335765e4a2bf1843f1d85651c11d22c5eea. The wire evidence in
237-ath12k-implementation.md remains applicable. This checkpoint supersedes
its borrowed-route query ownership description.

Keep one QuerySlot per original radio's serialized WMI response ingress
lifetime, not per VIF or association. The slot owns a bounded snapshot of
the original VIF and IEEE link incarnations, indexed by IEEE link number.
The common original MLD is retained in the ticket. Identical VIF routes
cannot alias two IEEE links; identical numeric VDEV IDs on different
firmware/radio identities are independent. Inventory scratch storage may
be reused while the operation is pending.

* begin: encode the command and reserve the exact original ticket.
* validate_publication: revalidate the live query binding while holding
  the owner serialization across CE publication and phase commitment.
* published: commit actual CE publication under that serialization before
  allowing response consumption. A prepared command cannot consume a
  report. The host serial is not echoed by firmware.
* cancel_unpublished: only with proof that no command was exposed.
* complete: exact published ingress identity and echoed VDEV/MLD, even
  for a firmware error report. Keep the route draining after completion.
* abandon: timeout or ambiguous publication, retaining the original
  route until drained.
* ingress_fenced: release only the matching draining ticket after real
  response-route quiescence. It does not perform that quiescence.

The Completed observation borrows the retained snapshot; its lifetime
prevents mutable reuse of the slot while interpreting original reports.
Neither missing/inactive report entries nor zero TBTT counts prove link
absence, peer retirement or DMA cessation.

## Integration and qualification requirements

The production transport/CE owner must carry the ticket from reservation
through actual descriptor publication and serialized response processing.
An asynchronous WMI event needs its original boot/radio/VIF resolution,
not a new lookup solely by numeric VDEV. Management RX removal metadata
must be decoded from the validated original WMI payload before losing the
enclosing TLV extent; the MPDU by itself does not contain this metadata.
Resolve hardware link IDs independently of IEEE link IDs.

No dedicated removal/query service bit was identified in the retained
QSDK wmi_services.h. Generic MLO, TID-to-link mapping, per-link statistics
and MLO TSF-sync bits are not proof that this feature works. Preserve
the production role admission gate until positive physical evidence.

The shared reconfiguration authority remains responsible for complete
announcements, deadlines, migration and TTLM consistency. A single
firmware notice is not an authoritative announcement snapshot. Coordinate
clock calibration with #224 and peer migration/ownership with #217.
Physical fence and actual hardware-absence receipts remain independent.

Native Wave7 baseline #311 is a publication prerequisite. Do not claim
physical acceptance from codecs, stock evidence or hosted tests.
Remaining physical acceptance: real supported MLO role, cross-radio
original identity, command/report and management countdown capture,
QTimer/TSF reference calibration, migration/TTLM interaction, delayed
and duplicate ingress, verified resource retirement.

## Validation

Eleven focused behavioral tests passed on Asus using pinned nightly and
managed sccache, offline/locked. New coverage includes inventory scratch
reuse, distinct-radio numeric VDEV reuse, stale reservation and fence
tickets, prepublication response rejection, proven cancellation and
ambiguous publication. No hardware leased or modified.

Retained QSDK evidence is under
/home/jan/build/wireless-redox/quality/qualification-20261205-genl/dynamic-link-20261207
and the service declarations under the sibling twt-abi-339 directory.

## Committed-owner integration (2026-12-10)

Supersedes the earlier raw-binding admission interface. The query inventory
now consists of borrowed AssociationLink proofs joining the shared authority,
the exact retained peer-registry link and station, and the committed VDEV
snapshot. The VDEV lifecycle retains the local MLD address from CREATE and
the actual BSSID from UP. Live admission requires the shared live state,
completed peer association, committed UP and the role-appropriate BSSID;
retained non-live owners remain useful for observing original responses.
AP removal encoding requires a live AP owner.

The slot retains the exact original peer/station generations and hardware
link identity in addition to the VIF and IEEE link incarnation. Duplicate
IEEE link IDs or duplicate boot-local VDEV IDs are rejected; equal numeric
VDEVs on distinct physical boots are independent. Publication revalidates
the entire original route cohort (order independent), not only the target.
Completion and observations reject replacement peer owners even when their
numeric VDEV and shared link identity have been reused. Caller must hold
owner/transport serialization across validation, CE publication and commit.
No RF admission or producer fence is inferred from this proof.

Validation on Asus: 29 hosted tests passed (7 dynamic-link wire, 5 owner
integration, 11 peer registry, 6 VDEV lifecycle); strict Clippy for all four
test targets passed using the managed compiler cache. Integration tests
drive actual create/map/association/UP, cancellation, deletion/retirement
and recreation, rather than inventing live bindings. Native hardware
acceptance remains gated by #311.

Publication refinement: replace separate validation and fallible published
calls with an exclusive Publication witness. It holds the slot phase and
original owner borrows, commits infallibly after successful descriptor
staging and before the CE doorbell, and leaves the reservation unchanged
if staging fails and the witness is dropped. Keep original owner and ingress
serialization across the doorbell. The 29 behavioral tests and strict
Clippy passed again after this change.

ARM64 Kbuild at d5cebe74 compiled both the ath12k and adapter-check objects
against the prepared 6.18.64 kernel. The dynamic-link functions measured
at most 432 bytes. The aggregate 2048-byte check reported three existing
UL OFDMA frames (2272/3152/2112 bytes, independent repair #405) and the
existing RX admission frame (2208 bytes); this is not a full stack-gate
pass or physical acceptance. The production integration must use the
coordinator-qualified baseline including those repairs.

## Superseded original countdown ingress experiment (2026-12-10)

The association-based countdown interpretation below was superseded by AP-local
probe-request evidence and ownership in the current integration section. It is
retained only as the history of the identity-routing experiment.

Unsolicited countdown and management metadata now require an opaque
IngressLink captured by the original committed association owner, plus
the actual source firmware boot and a freshly resolved retained owner.
The witness includes the original station and peer generations, VDEV,
IEEE link incarnation and independent hardware link ID. Equal wire VDEVs
on different boots cannot alias, nor can a replacement peer with the same
VDEV, MAC and shared link ID consume queued metadata. A retiring original
owner can still consume observations until it is actually retired.
Zero countdown and duplicate/absent metadata do not authorize retirement.
The full announcement, qualified clock and independent fence/absence
receipts remain the responsibility of the shared authority.

31 focused tests passed on Asus (7 wire, 7 integration, 11 peer registry,
6 VDEV); new integration tests drive real peer retirement and replacement,
two boots sharing a numeric VDEV, and zero-countdown retirement controls.
Pinned nightly, offline/locked, managed sccache. No physical acceptance.

## Complete management event retention (2026-12-10)

The validated management receive owner now retains the entire WMI payload
extent alongside the exact unpadded MPDU. The HTC ingress event carries
both extents into the returned CPU owner. This preserves nested link-removal
TLVs after frame padding without mixing the PHY frame with WMI metadata
or the HTC trailer. The eventual management consumer must parse the
ancillary metadata using the original boot and the correct retained owner.
The AP-local meaning of this metadata was subsequently established below.

The management ingress regression passed using a 99-byte MPDU, one byte
of padding and the nested countdown TLV. The complete 31-test owner/wire
suite passed again. Strict Clippy passed for ce_owner, dynamic_link,
dynamic_link_integration, peer and vdev, followed by another successful
targeted management test after extracting its event conversion.

ARM64 Kbuild at 15fc6a33 compiled the ath12k and adapter-check objects
against the prepared 6.18.64 kernel and actual OpenWrt ARM64 toolchain,
with compiler-emitted stack sizes and managed sccache. The 24 matching
dynamic-link, HTC ingress and WMI management functions had a maximum
frame of 464 bytes. The aggregate gate failed at the three preexisting
UL OFDMA frames (2272/3152/2112 bytes, #405); the checker exits on the
first failing object, so this is not a full stack-gate pass.

## Query response origin (2026-12-10)

QuerySlot::complete now explicitly requires the source Radio obtained
from the actual serialized WMI ingress, independently of the resolved
query target. Reject another physical device, another PDEV of the same
boot, or an earlier boot generation even if the response and target
otherwise match. Rejected observations leave the published query
outstanding. The dedicated behavioral regression rejects all three
foreign origins, then accepts the matching original response and drains
the original ticket. All eight integration tests and strict Clippy pass.
The preceding target stack measurement applies to 15fc6a33.

### 2026-12-10: Native HTC/CE query integration

The query slot is preallocated in the original HTC transport and bound at
WMI READY. RouteInput resolves the original shared link, peer generation and
VDEV snapshot. The existing peer and ingress locks serialize preparation,
revalidation, CE publication, and report ingress; no second transport lock
or independent CE publication path is introduced. Query reservations carry
the slot serial and are committed before the actual descriptor doorbell.
Cancellation and credit exhaustion roll back the original reservation.
The generic raw command and direct published paths cannot bypass ownership.

A report is parsed and stamped on the original ready endpoint before
deferred dispatch; only the retained report belonging to the stamp can
be completed. A stamped report wins over the timeout path. Duplicate,
foreign and stale receipts cannot consume subsequent queries. Report
consumption does not itself permit reuse: the original response route
must independently be fenced. The adapter exposes prepare, publish,
complete, timeout-if-pending and abandon through the existing controller.
AP removal remains blocked from generic WMI submission pending typed
AP removal admission and actual qualified firmware timing. Production
MAC wiring and physical response-route fencing remain integration work.

Validation on Asus, 2026-12-10: 35 distinct focused behavioral tests passed
(7 wire, 9 integration, 11 peer, 6 VDEV, 2 real CE ownership tests).
Strict Clippy passed across five test targets. Actual prepared ARM64 kernel
6.18.64 compiled wireless_ath12k.o and ath12k_adapter_check.o with explicit
controller codegen probes and stack-size emission. 35 affected driver
functions max 880 B; 11 affected adapter functions max 1056 B, both below
2048 B. Aggregate stack gate failed only on known UL OFDMA frames
(Request::prepare 2272 B, Transaction::arm 3152 B, reserve 2112 B), tracked
by #405. No physical RF or firmware availability claim.


## Current AP-local removal and probe metadata contract (2026-12-10)

The earlier association-based countdown API was incorrect for local AP
removal. The WMI command targets the local AP VDEV/beacon producer, not a
particular associated client. Independent AP links may have independent
published commands even when no stations are associated.

Evidence: QSDK commit 30f8398fa2da1decd57e12f771010c5a215ecab2,
qca/src/qca-wifi/cmn_dev/target_if/mlo_mgr/src/target_if_mlo_mgr.c,
blob b69245a44dc7c1cc272ab40fa8ef60fdfd286492, lines 215-250.
The comment at 229-234 explicitly limits management RX link-removal TLVs
to probe requests before countdown completion. The extractor is
wmi_unified_11be_tlv.c:1397-1440; it distinguishes hardware link ID,
VDEV ID and remaining TBTTs. The retained target_if file has SHA-256
333869b64e84769431dcc0b4f64881c8182fb502b5eadff58a75d85a7e8fc211.
The WMI header documents hardware-link IDs as unique across SoCs, from
the QMI handshake (wmi_unified.h:7843,8156). The standalone event handler
extracts the fixed VDEV and TBTT timing fields at target_if:94-145.
The evidence does not establish physical support, time conversion, or
the producer fence.

ApRemovalRoute joins the committed shared MLD AP inventory link,
interface activation, native AP link and firmware beacon incarnation
with the actual UP VDEV snapshot and local addresses. Preparation
reserves transport credits and one removal ticket per local VDEV.
Publication revalidates the original owner through the existing
peer/ingress/CE lock order. Generic WMI cannot publish a link command,
and cancellation/failed descriptor staging preserves correct ownership.
The published command blocks AP restart/beacon reprogramming until
retirement. A terminal countdown is only an observation. Deletion alone
cannot free the VDEV: an explicit matching removal ingress fence, after
terminal deletion and independent actual producer quiescence, is required.
The unsafe kernel fence acknowledgment does not itself perform that fence.

For valid clean probe requests, the original serialized WMI RX path
retains qualified local AP counts with a compact publication epoch and
VDEV mask. Consumption checks the exact retained ticket and its actual
publication epoch; a prepared or later published ticket cannot consume
an earlier event, even after numeric VDEV reuse. Zero remains a valid
count; duplicate matching records are rejected independently of MPDU
delivery. Foreign hardware-link records remain available in the original
validated WMI payload but cannot alias a local VDEV. Cross-radio routing
must join the original group AP ownership at ingress; it is not qualified
by this local transport implementation. Station-side removal remains
the shared authenticated announcement/clock/retirement authority,
independent of these AP-local probe-response fields.

No native MLO AP frontend admission, live RF feature support, countdown
clock calibration, cross-radio probe routing or physical ingress fence
is claimed. Coordinate the real group/frontend wiring with #355 and
physical bring-up #311. The current legacy data-VDEV frontend explicitly
does not admit an MLD link. Preserve that feature gate until qualified.

ARM64 Kbuild for e81e33a3 source succeeded (Linux 6.18.64, prepared
OpenWrt ARM64 toolchain, managed sccache). Compiler-emitted stack sizes:

* 36 matching driver functions, maximum 880 B.
* 15 matching adapter functions, maximum 1056 B.
* Driver aggregate: 798 functions, maximum 1952 B, PASS at 2048 B.
* Adapter aggregate: 1188 functions, maximum 2208 B; FAIL at 2048 B
  on rx_skb::admit_packets (2208 B) and hif_start::Owner::prepare (2064 B).
  The former was previously observed; the latter was not measured in
  the prior query checkpoint's aggregate run (which stopped on #405).
  Do not attribute the HIF frame to this change without a baseline
  measurement. The owning #355 integration worker needs this result.

The new AP/management path and query-specific frames pass; the full
adapter stack gate does not. No physical RF device was leased.

### Final hosted regression (2026-12-10)

At the exact ARM64-tested source checkpoint, the managed pinned-nightly hosted regression passed all 123 tests: ce_owner 108, dynamic_link 7, dynamic_link_integration 8. The final strict Clippy invocation timed out after 900 seconds in managed-cache compilation, without a new diagnostic; the earlier lint fixes remain applied. No compiler cache bypass was used. Both isolated build directories have been removed.

Main subsequently advanced to 1629e4b45ca2f06c40b48a85aad6a062e3a37054. A dry-run merge identified a shared htc_ingress.rs conflict between the calibration event integration and the management extent/conversion helpers. Preserve this validated source checkpoint and reconcile the shared ingress implementation before the next validation cycle.

## Group-wide probe observations (2026-12-10)

Checkpoint e64854f8 extends the original physical peer-group lock with a
single publication clock and acknowledged hardware-link origins.
Each local transport owns its own published removal ticket and epoch;
there is no duplicated group-wide per-VDEV state. Actual CE commit
advances the group clock before releasing the group lock. Clean probe
metadata is stamped on ingress under that same lock, preserving the
original WMI payload extent. Each target radio resolves its own ticket,
hardware-link ID and VDEV against the captured epoch, not against the
receiver's VDEV namespace. A prepared command cannot consume a probe
that predates its doorbell. The original source and target boot identities
must match the group; duplicate qualified records are rejected. The clock
and origin registrations are replaced only for the successor fenced boot
inventory. The kernel acknowledgment of removal ingress quiescence now
requires a fence covering all group radio producers and readers.

The two-radio CE regression uses actual initialized transports with
different hardware-link IDs (1 and 5), distinct boot identities and the
same numeric VDEV ID. Both directions resolve the intended counts; late
publication, duplicate records and foreign groups cannot consume the
original probe observation. All five AP ownership tests passed.

ARM64 Kbuild of e64854f8 succeeded (actual prepared 6.18.64 kernel,
managed sccache, explicit adapter probes). Driver affected 44 functions,
maximum 880 B; adapter affected 25 functions, maximum 1056 B. Aggregate
driver: 815 functions, max 1952 B, PASS. Aggregate adapter: 1235
functions, max 2208 B, FAIL on the same RX admit_packets (2208 B) and
HIF Owner::prepare (2064 B) frames previously handed to #355.
Native MLD frontend and physical fence qualification are still required.
The 5d299445 follow-up factors management RX conversion without changing
ownership semantics.

## Countdown sample provenance: four firmware images

Read-only review of the archived Acer LLVM disassembly and descriptor
metadata in /home/jan/firmware/wave7/research/20261202-full-firmware-ghidra/metadata.
All four event constructors copy the 16-bit state countdown at offset
0x20, and call separate timer and TSF accessors, in that order. The
subsequent guarded countdown decrement in the same routine occurs
after event construction. On transition to zero the code clears active
bit 0x12, sets pending bit 0xd and performs a separate state update.
This is software state, not evidence of physical DMA or reader drainage.

| Image | Constructor start | Timer call target | TSF call target | Guarded decrement |
|---|---|---|---|---|
| Stock PD1 | b02bc984 | b031e528 | b00f4c80 | b02bca60 |
| Stock PD2 | d02dfd18 | d03440f8 | d0113c64 | d02dfdf4 |
| WBE1.4 PD1 | b02d1e2c | b0331ee4 | b00f6890 | b02d1f0c |
| WBE1.4 PD2 | d02f3098 | d0356ff4 | d0113e8c | d02f3178 |

PD2 stock descriptor d05df010 and WBE1.4 descriptor d05f3510 identify
wlan_beacon_tx_offload_wmi.c and "DYN_LINK_REM : wmi event : tbtt_count = %d".
Stock PD2 d03440f8..d034412c samples Hexagon c31:30 then calls the
indirect timer service (selector 3/1), returning zero if unavailable.
WBE1.4 PD2 d0356ff4..d0357048 instead computes a scaled value from
c31:30 using a cached multiplier and a 31-bit shift. The initialization
d0356f5c selects numerator 500000 * 2^32 for mode 1 (500 * 2^32 for
the other mode); d0368d60..d0368db0 is unsigned long division by the
service-supplied value. This is consistent with microsecond conversion
if that value is a frequency in Hz, but the runtime service rate and
domain are not established. Do not treat the reported field as raw
hardware ticks or presume exact time units across firmware builds.
The TSF accessor uses the VDEV context and branches according to its
state. Separate reads are not an atomic clock-pair latch. The TBTT count
is copied before the later guarded decrement; exact relationship to
on-air beacon completion and cross-domain conversion still requires
live calibration. Preserve both raw fields and the existing conservative
producer fence; do not infer a deadline or free VDEV from count zero.

Stock PD1 b031e528..b031e55c implements the same indirect conversion
as stock PD2. WBE1.4 PD1 b0331ee4..b0331f38 uses the same fixed-point
conversion as WBE1.4 PD2, with multiplier initialization b0331e4c and
raw c31:30 accessor b0342674. The conditional microsecond interpretation
therefore applies to both WBE1.4 PDs, not an assumed raw-tick ABI.

### Main reconciliation and integrated regression

The 5d299445 checkpoint passed all 124 hosted tests and strict Clippy.
Main 34abd95e (native TWT, spatial reuse and migration work) was merged
at 4addae00, preserving independent raw-command exclusion and both
typed CE ownership paths. Link commands remain individually published.
Common radio/VDEV test fixtures now support both the original transport
injection and explicit secondary-radio boot/hardware-link selection.
All 147 combined hosted tests passed (121 CE owner, 7 dynamic-link
wire, 8 dynamic-link integration, 11 TWT dialog).
ARM64 Kbuild at 4addae00 compiled both objects; affected driver 45
functions max 880 B, affected adapter 26 functions max 1056 B.
Aggregate driver 845 functions max 1952 B PASS. Aggregate adapter
1263 functions max 2208 B FAIL on the same RX admit_packets (2208 B)
and HIF Owner::prepare (2064 B). The 2ad43f21 follow-up extracts the
TWT extent conversion from ingress dispatch to address the integrated
function-length lint without changing the observation or ownership.

Strict Clippy passed for all four combined test targets at 2ad43f21.
Managed sccache was used throughout; isolated worker build directories
were removed after validation.

## Archive reconciliation and original query retirement (2026-12-11)

Recovered 20154851 on main ba42384f at 4624fcdd. The recovered
implementation seals the original validated WMI event and CPU packet in
a single Delivery owner; consumers borrow the exact management payload.
Probe response construction collects all candidate removal timers under
one group lock and applies complete coverage atomically, including words
split across outer MLE fragments and nested profile fragments. Missing
or invalid observations cannot be substituted with initial counts.

The native controller now exposes an explicit query ingress-fence
acknowledgment, matching the original transport's draining state.
Timeout, abandonment, and fence acknowledgment acquire the same
group-before-ingress serialization as query publication/completion.
The unsafe acknowledgment requires an independently established
firmware response-producer fence and drained deferred readers. No DMA
completion, report receipt, or timeout provides that proof by itself.
The CE regression checks rejection before report receipt, before
consumption, and for a stale ticket after a subsequent reservation.
The new probe failure diagnostic witness retains both typed causes.

Managed pinned nightly: 167 hosted regressions (126 CE owner, 7 wire,
8 dynamic-link integration, 11 TWT, 8 shared reconfiguration, 7 probe
response) passed at the recovered source; strict shared focused policy
and Clippy passed after the fixture clone correction. Additional targeted
query-fence regression and ARM64 adapter recheck are separate gates.
No native MLD frontend or RF feature admission is inferred. The real
firmware producer fence, independent clock correlation and physical
acceptance remain #417 after #311. The breaking Delivery callback
contract was handed to the #355 owner.

### Pending serial-publication overlap (not accepted changes)

Dry-run merge on current ba42384f: #233/job 242 and #251/job 240
are clean. Earlier queue 239 (#252 UL OFDMA) overlaps the typed
ingress/transport/controller and CE fixture; queue 241 (#259) overlaps
ingress; queue 243 (#256) overlaps transport and kernel probe; queue 244
(#224 clock telemetry) overlaps ingress/transport/CE fixture/probe;
queue 245 (#242 WSI) overlaps transport/CE fixture/production module/probe.
Do not merge unaccepted candidates into this issue's publication scope.
Once earlier jobs actually land, preserve each admitted event and
poll-pipe disposition, the original timestamp provenance, and the
sealed Delivery owner. In particular, #252's UL OFDMA correlation
belongs inside the existing group/transport borrow, after
packet.dispatch using T::as_ref and Event::from_inbound(event, group),
before constructing Received and moving the original CPU owner. Keep its
FnOnce clock callback and independent typed rejection handling. Update
all direct ingress callers with the group and clock arguments rather than
reintroducing separate event/packet callbacks. #224 offset/snapshot and
#259 PPDU events must retain their original poll-pipe routing. Recheck
the integrated fixtures rather than assuming a textually clean merge
establishes behavioral compatibility.

Final native ARM64 Kbuild driver and adapter-check object compilation
passed (managed OpenWrt GCC/Rust wrapper, 6.18.64). Stack report:
453 shared frames max 1744 B (probe::apply 1712), 923 ath12k frames max
1952 B (58 affected, max 768), 1305 adapter frames max 2064 B (16
affected, max 1520). Sole frame over 2048 B is HIF Owner::prepare,
whose source is unchanged by #237. Handoff to existing #355/#226
owners: split the original startup State construction so preparation
remains below the limit for the combined concrete module. Aggregate
stack gate is not passed. The added targeted CE fence regression passed
with all three early/stale receipt assertions.

## 2026-12-11 serial recovery and ordering evidence

Recovered rejected job 246 (conflicts with the integrated UL-OFDMA and
PMLO changes), rather than bypassing serial publication. At 67d329e0 the
original sealed Delivery, group observation and transport ingress are
combined with UL-OFDMA correlation inside the same peer/transport borrow.
Calibration fixtures retain their group owner, and probe RX does not
sample the unrelated UL clock. After #259 landed, 7b7f7b22 retained its
PPDU raw/HTC payload extents, typed event and poll disposition in that
same ingress owner. 220 integrated hosted tests passed (135 CE owner,
4 calibration, 7 dynamic link, 8 dynamic-link integration, 6 PMLO,
13 PPDU wire, 11 PPDU integration, 11 TWT, 10 UL-OFDMA, 8 shared link
reconfiguration and 7 probe rewrite). Strict Clippy passed for all nine
ath12k test targets. Managed ARM64 Kbuild compiled both objects. Driver:
966 frames, max 1952 B, 66 affected max 768 B. Adapter: 1324 frames,
22 affected max 1520 B. Aggregate remains 2064 B in the unchanged
HIF Owner::prepare; this is the existing #355/#226 handoff.

### #417 query response-route fence candidate

The reproducible four-image evidence on Acer is in
/home/jan/firmware/wave7/research/20261211-link-query-ordering-417
(inspect_ordering.py, evidence.txt, SHA256SUMS). All instruction checks
are against the actual image bytes and pinned whole-image SHA-256.

Both query 0x48008 and echo 0x1d001 register mode-one handlers. Their
0x48006 and 0x1d001 replies enter the same event sender and default
endpoint (+0xcc in WMI state), not the exceptions routed to +0x1ec.
All four images register deferred message 0x3a to that same lower
sender. The upper sender uses a direct path in context zero and
a hook/deferred path in nonzero context. The stock context diagnostic
returns; do not infer a fatal assertion or a fixed context across
successive receive batches from that call. The HIF priority hook in
all four images classifies both event IDs as zero: neither takes its
classified congestion-drop branch. Earlier hooks and pending-event
disposition still need qualification.

Mode-nine HIF initialization binds the actual table's +0x1c slot to
the synchronous CE send/retry routine. Both events use this same
route if the firmware has selected mode nine and the same pipe.
Producer entries are 16 bytes, published by advancing the source
index and ringing the terminal descriptor doorbell. The stock PD2
deferred message path reserves a queue entry under a lock, stores the
message/payload, advances the producer index, and its consumer reads
the indexed oldest entry and advances the consumer. This does not
exclude overtaking across distinct queue/context paths.

Host side: both Controller::prepare_echo and prepare_link_query derive
their TX pipe from the original ready plan endpoint; Transport rejects
incorrect RX pipes and stamps both events in the original serialized
ingress owner. The CE Rx owner consumes paired destination/status
entries in sequence; service::Core::rx takes the sole rx_done batch
from pipe state, reaps and dispatches in order, and restores the
batch only after all receive handlers have returned. Thus same-pipe
host dispatch cannot overtake across batches even outside the ring
lock. Deferred consumers still need joining; a failed DMA sync or
transport fault is not a successful fence.

Physical acceptance after #311 must identify the loaded image/mode,
observe ordered query/echo publication and the actual firmware task
and response pipe under queue pressure, across receive batches and
both radios, check failed allocation/drop/timeout behavior, and verify
the original ingress and deferred consumers have drained. A matching
echo cookie is not by itself permission to retire the link-response
route, to retire peers or to infer hardware absence or DMA quiescence.
Retain the explicit original-ticket fence and separate AP countdown
producer fence. Do not send experimental commands to an unqualified
radio.

## 2026-12-11 recovery after SMPS and exact publication scope

Serial job 255 failed on the #256 SMPS merge. Recovered via the campaign
as wr-linkrem-recover-20261211-0250 on published main 52d2ebab.
The resolved merge a7061d34 retains both SMPS and link publication
records, exact peer-dependency checks, both prevalidated commits, and
all probe anchors. The shared radio initializer takes boot identity
from its original WMI plan rather than a fixed fixture boot.

186fed36 makes a link publication scope authorize exactly its own
singleton CE reservation; neither order of a mixed batch nor an
unrelated singleton is permitted. Direct generic publication during
the scope and cancellation of the armed reservation are rejected.
SMPS and link scopes cannot nest in either direction. The redundant
has_frames flag is removed: exact armed identity and the existing
commit record provide the singleton invariant. The focused real CE
owner regression passed (link_publication_scope_rejects_unrelated_
singletons_and_armed_retirement); it checks retained reservations and
credits, original-ticket cancellation outside the scope, and eventual
successful original publication. Full integration and exact native
qualification are tracked separately.

### Additional #417 task routing evidence

The four pinned firmware images select mode 9 on the normal boot path
before WLAN/HIF/WMI service startup. Replay of the ordered native QMI
service records assigns CE3 H2T selector 1 and CE2 T2H selector 0 in
all four classifiers. In stock PD2 the selector indexes the 44-byte
task records through d033ec6c. d032db20 loads the task notification
object into pipe +0x34; d032db28 maps the physical pipe and d032db40
stores the notification bit mask at +0x38. The original 12-word
mapping table at d04a33c8 maps CE3 to bit 12 and CE2 to bit 3.
Primary WMI classification uses pipe flags 0x20 H2T / 0x10 T2H;
the task-1 initialization at d0340980 and d0340a68..d0340aa4 selects
the 0x20 flags and registers each event with the callback returned by
HIF table +4. Mode 9 installs d032e9d0 there, which returns d032e89c.
That callback, WMI receive and WMI event sender read the same context
getter d0346298 (TLS object +8), and the applicable callback path
invokes CE service d000ea54. The TLS slot argument provenance and
actual callback path remain open. The earlier three hooks are not
yet proven inert. These stock-PD2 findings are instruction-byte
verified by the existing four-image replay on Acer; they establish
the intended configured task routing, not physical ingress drainage.
The fence contract above remains unchanged.

Final source 186fed36: all 203 selected hosted tests passed (140 CE
owner, 4 calibration, 7 dynamic link, 8 dynamic-link integration,
7 SMPS, 12 spatial reuse, 10 UL-OFDMA, 8 shared link reconfiguration,
7 probe rewrite). The exact ARM64 object replay compiled successfully
and measured 976 driver frames (max 1952 B, 66 affected max 768 B),
1331 adapter frames (22 affected max 1520 B); aggregate failure is
still the separate 2064 B HIF Owner::prepare frame.

All four images now verify the same original 12-word CE notification
map, the per-pipe service flags, mode-9 HIF callback selection, and
common task-context getter at callback, WMI receive and sender.
Stock uses fixed 0x20 for task 1; WBE derives the mask as
(1 << (context + 4)) & -16 (0x10 for task 0, 0x20 for task 1).
The replay therefore covers task registration across all four rather
than extrapolating stock PD2. It still cannot establish the runtime
TLS slot argument and preceding hook disposition. Retain the separate
explicit physical fence requirement.

## 2026-12-11 recovery on published peer priority and shared CE scope

Reclaimed the expired previous worker and recovered 161ee449 from the
shared git object database. Reconciled published main acaa5c87 at
2cd02343, retaining peer-priority and TX-monitor ingress, prevalidated
retirement and probe anchors. Main already contains fe28f4cb's SMPS
fixture allocation fix and c79e49f4's shared retirement prevalidation;
do not reintroduce duplicate validation helpers.

3a8a6332 replaces four independent arm fields with one exclusive
PublicationScope for Link, PeerPriority, Smps and Twt. Its typed
ScopedCommit travels in the original validated CE batch, with the
AP group publication epoch retained at validation rather than
reacquired during commit. The original authority validates before
arming; only its own reservation can be staged, all mixed batches
are rejected, generic retirement is unavailable inside the scope,
and nested scopes cannot arm. Ordinary CE batches and dedicated
UL-OFDMA/management submission paths retain their existing semantics.
Failed CE staging retains the command, credits and original upper
authority. 0d4cd0aa borrows the non-copy validated commit record from
the consumed batch, rather than copying the authorization proof.

235 hosted checks passed on exact source 0d4cd0aa (150 CE owner);
strict Clippy with -D warnings passed on the same 13 targets. The
new TWT regression exercises an actual setup and echo: rejects
unrelated singleton, armed cancellation and both mixed batch orders,
retains credits/packets, then publishes and observes the original
dialog. Existing link, SMPS and peer-priority CE regressions pass.

Native ARM64 driver and adapter-check Kbuild completed on the
unified scope implementation. Driver 988 frames max 1952 B (67
affected max 768 B); adapter 1346 frames (24 affected max 1520 B).
Aggregate 2064 B HIF Owner::prepare remains the separate #355 startup
ownership handoff. This native receipt precedes or overlaps the
mechanical final commit-borrow edit; it is not an exact-source claim
for 0d4cd0aa. Physical qualification still requires #311 and #417.

#### PPE scope reconciliation (2026-12-11)

Job 264 conflicted with the newly landed PPE route transport (#243, 448acd80).
Recovery commit 7133fbf0 integrates PPE route publication into the same exclusive
`PublicationScope` and `ScopedCommit`, preserving the original route projection,
authority checks, direct cancellation and staged CE commit. There is no separate
PPE arming field. The expanded hosted run passed 280 tests across 15 targets,
including 156 CE owner tests, and strict Clippy passed on the same revision.
The additional main change d74494d8 is a CI workflow pin only.

For #417, the original-byte-verified replay on Acer confirms all four firmware
images allocate the global TLS key during boot and install the matching thread
record into that key at task entry. The context wrapper tail jump and key load
are one Hexagon packet (parse bits 1,1,3). Lookup uses the UGP+0x44 pointer table
and UGP+0x48 bound, then reads object+8. This establishes TLS argument provenance,
not physical ingress quiescence. Evidence is recorded in #417 comment 7608380321.

#### Clock telemetry and broadcast TTLM reconciliation (2026-12-11)

Job 266 conflicted with published clock telemetry #224 (006fc00c).
Recovery 7caacaf9 retains both the original group-probe WMI payload
extent and typed clock snapshot/offset delivery. The original boot and
hardware-link fixture now admits the advertised clock snapshot service
without implicitly enabling any optional firmware service. 387 hosted
tests across 22 targets passed.

c0535469 separates negotiated HTT dispatch and peer receipt conversion
and splits HIF startup preparation from pinned owner allocation. Exact
ARM64 qualification measured HIF prepare 544 B and from_prepared
1808 B, replacing the 2064 B aggregate frame. Both driver (1952 B) and
adapter-check (2000 B) passed the 2048 B budget. Hosted and strict
Clippy passed on that source.

The subsequently published broadcast TTLM #232 (10cd0fc9) is merged
at d6965f81, preserving its dedicated CE authorization and cancellation,
all scoped command validation, both production modules and the exact
multi-radio initialization fixture. 432 hosted checks across 25 targets
passed. ARM64 driver and adapter-check maxima were 1856 B and 2000 B.
e49e9645 factors scan and key receipt conversion after the additional
broadcast report increased ingress dispatch beyond the strict lint limit.

The #417 byte-verified replay additionally confirms four ordered
event-hook slots at +0x670/+0x67c/+0x688/+0x694 on the original WMI
object, null-slot skipping and early termination on 0x18/0x1c.
Startup installs the fourth classifier and requests a 0x7cc-byte
WMI allocation with flags 3; the allocation zero-fill branch and
original root pointer store are verified. Earlier hooks are not proven
permanently null. The evidence therefore supports conditional common
sender ordering, not a physical ingress fence. See #417 comment
7608805305 and checksummed Acer replay.

Final exact-source e49e9645: 432/432 hosted tests, 25 targets,
strict Clippy with -D warnings passed; native ARM64 1053 driver
frames maximum 1856 B and 1488 adapter frames maximum 2000 B.
Both objects satisfy the unmodified 2048 B limit.
