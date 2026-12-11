# #226 native SAWF class and relative latency publication

## Current implementation boundary

The boot-qualified service-class table in `sawf::class_owner` owns the
128 stock class indices and exact original shared-contract consumers.
Equivalent wire settings share a global class; a conflicting configuration
cannot overwrite a retained consumer. Class disable is eligible only after
the last consumer's actual queue and latency obligations have retired.
The upper integration must supply that terminal dependency evidence.

The typed transport path reserves a class ticket and HTC credits together,
retains the original mapped packet on descriptor/ring failure, and retires
the exact pair on mapping failure or cancellation. The class table commits
only through CE publication; class submission alone is not firmware
acceptance, queue mapping or measured service.

The relative peer-latency table retains the original shared policy
operation (including attempt), association route/revision, original
firmware contribution and exact publication ticket. The existing peer
registry owns a TID dependency bit for each contribution: reassociation,
station/link deletion and primary migration cannot destroy that association
while the contribution remains. A definitely unpublished add releases the
dependency; a cancelled subtraction preserves it. A submitted relative
change cannot be replayed. Independent positive effect evidence, not the
CE doorbell, credit return or TX DMA completion, establishes an installed
contribution. Subtraction projects the exact retained actual contribution
even when the upper aggregate contract is accepted differently or remains
uncertain. Ambiguous effect retains the obligation through the original
producer fence. Upper policy acceptance is distinct from this evidence.
The native adapter retains mapped and failed-retirement owners and uses
the existing group/ingress/CE lock order. No polling worker.

## Default queue ownership and TX

The boot-scoped `sawf::queue_owner` table retains the original class
consumer, peer association and entire eight-TID default map. An explicit
image-qualified ordered-report profile is required because the firmware
report has a peer selector but no request identifier. Baseline discovery,
map/unmap, and post-mutation full-map verification are separate HTC/CE
publications; ingress stamps are compared to the actual query doorbell.
Reports received before the query, incomplete reports, and conflicting
maps cannot establish ownership. Class-local mutation qualification
permits independent classes on a peer; otherwise the owner retains one
class. The class dependency prevents disable until the last relevant
queue consumer retires. The peer registry prevents association changes,
migration and deletion while the mapping obligation remains.

Native default-queue packet preparation selects the original accepted
shared policy ticket and observed TID. The packet uses the normal VDEV
metadata and exact TID, not a dynamic MSDUQ override. At actual TCL
publication the same group/transport locks validate the live route,
shared acceptance and map observation; only the real packet accounting
callback commits a non-clonable service receipt. The upper packet owner
retains that receipt alongside its existing packet identity through
terminal WBM/fenced retirement. One original TSO aggregate yields one
receipt, not one per segment. Removal waits for the relevant retained
packet receipts, while a failed publication leaves the counter unchanged.
This is a native adapter boundary for the upper owner, not a second
packet registry.

Stock 067 host evidence, `wifi_3_0.ko` ARM .text:
- `dp_sawf_def_queues_map_req` 0x92034 sends the mapping request and
  0x92054 tail-calls the report request with mask 0xff. Unmap sends at
  0x92174 and requests the report at 0x9218c.
- The report handler at 0x971b0 uses the peer selector at 0x971c4;
  record handling at 0x97398 uses the TID low byte and zero-based
  class next byte (converted to one-based host class). No request ID.
- `dp_sawf_queue_id_get` 0x91c2c reads the low six mark bits when the
  top byte equals 0xaa; 63 is invalid. `dp_sawf_tcl_cmd` 0x91c64
  encodes the class metadata as 0x1002 | (zero_based_class << 3).
  `dp_sawf_config_be` 0xcd994..0xcda18 selects TID from low three
  queue bits. For queue >7 it additionally invokes the class metadata
  function, enables flow override (classification bit 1), places queue
  bits 4..5 in classification bits 2..3 and queue bit 3 in bit 8.
  Default queues <=7 retain normal metadata. These dynamic overrides
  cannot be enabled from the default map report or unlabelled 0x2e
  dynamic notification alone.

Dynamic host allocation evidence (same stock object): `dp_sawf_get_msduq`
0x9198c..0x91bc4 indexes 16-byte entries in the peer SAWF context.
Each entry uses byte +3 as occupancy and word +12 as class identity.
The search checks two banks of eight entries, with the second bank at
index +8. New allocation sets occupancy and class at 0x91a08/0x91a14
or 0x91b38/0x91b44; the returned selector packs (peer_id << 6) |
(slot + 16), with 0xffff on failure. The alternate search beginning
at 0x91aa4 calls `wlan_service_id_tid` and starts from that TID.
`dp_sawf_peer_flow_count` 0x92cb8..0x92d08 scans 16 entries by class
and updates the leading byte as a flow count. The class association is
host-owned; the unlabelled firmware mapping notification cannot establish
it by itself. Final allocation/release policy, overflow and terminal
drain semantics must be joined to the original native packet owner
rather than copying the stock unchecked counters.

## Dynamic queue ownership and TX

The original peer registry retains compact physical queue geometry from
the typed 0x2e event. Geometry is accepted during the mapped phase before
association or class allocation; a contradictory report quarantines that
slot for the association lifetime. No notification supplies a class.
The immutable transport profile requires explicitly qualified report
ordering, layout, terminal reuse semantics and on-air TID routing.

Both directions of the geometry map are stable: a host selector must
not change geometry, and a physical (queue type, remapped TID) must not
alias multiple host selectors. Stock `dp_htt_sawf_msduq_map`
0x97fb0..0x97fd4 writes the reverse host selector at peer context
+0x100 + 2 * mapped_tid + (queue_type - 2); 0x97fd8..0x97ff8
updates the forward slot fields. A contradiction quarantines both
physical geometries implicated by a remap, or the shared geometry
implicated by an alias. Later reports cannot revive quarantined
geometry through a different host selector. The original slot and
packet receipts remain retained through terminal retirement/fence.
The wire layout selector is the SoC halfword +0x45c4 at
`dp_htt_sawf_get_host_queue` 0x969d0..0x969e4: value 0 uses the
group field; value 1 uses the banked fields. Its service-ready
provenance and loaded image qualification remain independent.

The boot-scoped dynamic owner selects only observed eligible slots in
16..31, prefers the original host TID, retains the exact class consumer
and peer revision, and allocates non-repeating tickets. It cannot
select TX until shared admission accepts the original contract.
The native TX bank encodes the observed host selector and original
class using the stock TCL metadata and flow bits; ordinary TX is
unchanged. Both ordinary skb and TSO preparation retain that selection,
revalidate at publication, and account exactly one original packet
receipt. Removing a contract blocks further publication; slot release
requires all original receipts to retire and unchanged geometry.
Uncertain geometry retains the dependency until the physical fence.
Default and dynamic owners have separate peer dependency bits and cannot
reuse the same class consumer concurrently.

The current native adapter entry points require explicit image/boot
qualification, supplied by the actual upper owner. They are compile-probe
entry points; they are not yet enabled by the production group frontend.

## Recovered EXT2 table geometry

Stock 067 `wifi_3_0.ko` ARM WMI TLV attribute selector at .text
0x13d4 reads the event table at .data +0x38. Event 0x4022 entry
at .data +0x88 has 18 TLV positions. Position 0 is tag 820, size 80
including header. Position 8 (parsed pointer/count offsets +0x60/+0x64)
is ARRAY_STRUCT tag 18 with eight-byte elements (descriptor 0x7fc08012).
The stock extractor 0x15530 verifies the low byte of each element's
second word is its index and returns the next byte as qtype. Other
eight-byte arrays occur in the same event, so shape alone is not enough.
The nested tag is now recovered independently in the original stock 067
PD1 builder at 0xb02ea174..0xb02ea1e0 and PD2 at
0xd030d50c..0xd030d578: outer header 0x00120040, eight eight-byte
records with header 0x03fa0004. The builder reads the qtype word from
the runtime table at context+0x39c plus (index+1)*4 and retains the
original upper halfword. The pinned QSDK13 fw-api tree
d6cea55b254ce1d500d7c44b569825b5af2ec6fe confirms tag 1018 and
EXT2 positional field eight. All selected instruction bytes were checked
against the original hashed firmware blobs. Reproduction and hashes:
Acer /home/jan/firmware/wave7/research/20261211-sawf-ext2.

The reference service IDs are 311 (SAWF_LEVEL0, class create/disable)
and 407 (later MSDUQ_RECFG request/indication, not legacy 0x2e).
The two recovered initializer OR operands for service word 288..319
combine to 0xb0043228 on both stock PDs, not setting service 311.
That does not establish absence at runtime; preexisting/conditional
bits and the actual live SERVICE_AVAILABLE remain authoritative.
Neither static layout nor service advertisement proves enablement.

The checked borrowed QueueTypes decoder validates the typed dense
index sequence and exact record size, retains the reserved bytes,
and locates the table only in the independently qualified stock EXT2
position. Missing/empty tables supply no affirmative evidence. The
decoder does not authorize dynamic TX, infer QueueLayout, or set
WMI INIT resource flags. Native startup retention of the boot-bound
capability and live feature qualification remain frontend work.

## Remaining integration

- Establish image-qualified service-ready capability/queue-layout and
  actual terminal WMI latency-effect evidence; do not infer acceptance
  from generic acknowledgements.
- Qualify the actual service-ready dynamic queue layout, on-air TID
  routing, stable geometry and terminal reuse/drain semantics before
  enabling the implemented dynamic TX path.
- Verify exactly-once complete report ordering and class-local mutation
  for the loaded image. Confirm actual terminal firmware queue drain
  semantics, including ordinary traffic affected by peer-wide maps; host
  WBM receipt retirement alone is not proof of all firmware queue effects.
- Join class and latency retirement with that queue owner and actual
  shared admission/upper production frontend; physically qualify on
  cooperative competing flows (actual goodput, p99 latency and drops).

## Validation scope

Queue ownership checkpoint 93e42555: 120 CE and 11 SAWF tests passed;
actual ARM64 objects passed the 2048-byte stack gate (adapter 1368
functions, max 2032 B; ath12k 846 functions, max 1952 B). The later
default-TX checkpoint 31f72398 adds active-policy, stale-observation and
in-flight retirement assertions; exact-tree validation is separate. Reconciled UL OFDMA main fae7df39
without removing either dedicated publication path at fb4d4c57. The first
TX test compile exposed a missing Debug implementation on the guard;
fixed in 06d1dbf6. Combined hosted/lint job job_f198eb4ea9cc is the
post-merge validation; the native job started before the merge and
cannot be treated as exact post-merge evidence.

Post-merge default TX validation: 137 hosted tests passed. The dynamic
implementation checkpoint 192bb269 compiled and linked on AArch64;
the first stack audit found one 2096-byte default-queue initialization
frame. The focused dynamic test exposed insufficient fixture HTC credits;
the independent conflict-quarantine test passed. Subsequent commits
compact assignment tickets, provision realistic fixture credits, test
a remapped host selector and separate initial peer record construction
from existing-peer mutation. Hosted tests passed 139/139 at f83ae940.
AArch64 dynamic objects passed 2300-frame audit (2032/1952 B).
PMLO main ab80e4f8 reconciled at 16f17b8d, preserving both modules;
actual AArch64 composite passed 2313-frame audit with the same maxima.
Four oversized integration tests were divided into lifecycle phases;
the initial reconciled hosted build exposed a CE slice type mismatch.
Corrected it and implemented bidirectional physical queue uniqueness
at 57aec2bb, including alias and irrecoverable remap regressions.
Alias-aware hosted validation passed 145/145 (128 CE, 11 SAWF,
6 PMLO) with strict Clippy (job_2f2703bc5b8e). Native alias-aware
qualification passed 2313 functions (2032/1952 B).
Reconciled PPDU publication at e7a2ce05 with both typed SAWF
ingress paths retained. Actual combined AArch64 link and stack
gate passed 2329 functions (1431 adapter, 898 core; maxima
2032/1952 B) in job_085e6ed2fc71. The serial campaign validates
the final merged candidate and runs focused CE, SAWF and
telemetry regressions; physical profile and frontend limitations
above remain explicit.

Hosted tests use real peer and shared policy authorities, negotiated
transport, CE descriptor publication and injected write failure. No live
radio change or automatic feature enablement in this implementation
checkpoint. Physical qualification remains an explicit separate gate.

## Reconciliation after SMPS and spatial reuse

Source fc2c9f5e (documentation-only follow-up 197520ac) resolves the
job 256 conflicts while retaining both original typed scope owners.
Exact scoped publication validation rejects mixed CE batches in both
orders and direct retirement while a conflicting scope is armed.
The common retirement and dependency refactoring is shared with #238.
All-target all-feature strict Clippy for ath12k/mac80211 and 193 focused
regressions passed (134 CE, 6 PMLO integration, 13 PPDU, 11 PPDU
integration, 13 SAWF, 7 SMPS, 9 service-policy).
The native Linux 6.18.64 ARM64 probe passed all 3100 stack frames
(1438 adapter, 909 ath12k, 452 mac80211, 232 cfg80211, 69 ieee80211),
maximum 2032 bytes of the 2048-byte limit. The validated source contains
the exact EXT2 queue-type decoder; no live radio admission is claimed.

## Common exclusive publication authority

Recovered failed serial job 262 and reconciled published peer priority,
TX monitor and PPE route (main 448acd80). One typed ScopedPublication
replaces independently armed SAWF, TWT, SMPS, peer-priority and PPE route
flags. A CE batch under a borrowed authority must contain exactly the
original typed reservation. Nested authority invocation, unrelated
direct retirement, and mixed batches cannot change credits, commit
another owner or fabricate a successful publication. Only the original
descriptor commit marks the scope committed. The enclosing authority
then consumes its own receipt. PPE retains its original peer, port,
VDEV, enable/disable and producer validations. Ordered ingress and
separate typed SAWF queue/dynamic observations remain intact.

The new peer-priority/SAWF regression exercises real prepared owners in
both nesting directions: neither nested closure runs; original credits
and shared owners remain unchanged, and both original reservations can
then be cancelled. Combined PPE reconciliation 3e13de21 passed 238
focused tests, including 150 CE tests, SAWF, TWT, SMPS, peer priority,
peer observation, TX monitor and PPE control/route tests. Earlier
pre-PPE reconciliation passed the full strict workspace gate and actual
ARM64 probe (3128 frames, max2032 B). Final combined strict and target
checks are required before publication. No physical feature admission.

Final combined PPE ARM64 probe: actual compilation passed; 3261 measured
frames (1571 adapter, 937 ath12k, 452 mac80211, 232 cfg80211, 69 ieee80211),
maximum 2032 bytes. No oversize frame. Current main merges without conflicts.

## 2026-12-11 — reconciliation with published TTLM, timing and dynamic link

Job 268 conflicted with published #224 (006fc00c), #232 (10cd0fc9)
and #237 (dd37da0c), all preserved by merge 585f6be4. One typed
armed/committed publication scope covers the original PPE, peer
priority, SMPS, TWT, SAWF and dynamic-link owners. Link authority
retains its command, VDEV revision and group epoch in that same
scope, and actual CE commit consumes it exactly once; there is no
parallel publication gate. The original group-probe ingress stamp,
broadcast TTLM owner, timing and PPDU notifications survive.
SAWF HTT queue/dynamic reports apply credits once and retain the
original typed observation; generic retirement cannot consume either
SAWF or broadcast TTLM authority.

Actual Linux 6.18.64 AArch64 adapter probe at 585f6be4 passed 3448
stack frames (1613 adapter, 1073 ath12k, 461 mac80211, 232 cfg80211,
69 ieee80211), max 2000/2048 bytes. c2f179d0 adds a reasoned
line-count expectation to the single exhaustive typed ingress
conversion, preserving code generation and exhaustive coverage.
Strict all-target/all-feature Clippy including attribute-policy
flags and 333 focused combined regressions passed. 4c18659d adds
a behavioral cross-feature regression: original valid link query
and SAWF class authority independently reserve, reject nested
publication in both directions without invoking the nested callback
or changing credits, then cancel their own original reservations.
That test passed separately (334 total distinct tests). Physical
capability, runtime queue layout and final firmware admission
remain independent of these software receipts.

## 2026-12-11 — WSI topology scope reconciliation

Jobs 272 and 273 failed before wireless compilation because the
deployed sccache runtime passed a nonregular /dev/null config.
The managed runtime repair is now deployed. The exact WSI candidate
78229173 was resubmitted unchanged as job 274. The exact prior SAWF
candidate 390dcc68 was recovered and reconciled with WSI at 44ad681a.

The original WSI topology ticket joins the same typed armed/committed
scope used for the other six command families. WSI no longer requires
a separate published boolean or a competing authority; the original
snapshot authorization remains borrowed until its exact CE receipt.
Both owner-specific cancellation paths retain the original reservation
and credit accounting. The native adapter retains both identities.

Strict all-target/all-feature Clippy and 359 combined focused
regressions passed. Actual ARM64 probe at 44ad681a passed all 3480
frames (1636 adapter, 1082 ath12k, 461 mac80211, 232 cfg80211,
69 ieee80211), max 2000/2048 bytes. Additional regression c4071aa5
creates independently valid WSI and SAWF reservations and verifies
mutual exclusion in both nested publication directions; neither
nested callback runs, the original credits and owner state are
unchanged, both exact cancellations succeed. This test and its strict
targeted lint passed (360 distinct tests). Physical qualification
remains independent. Do not publish the combined candidate until WSI's
own original validation transaction has succeeded.
