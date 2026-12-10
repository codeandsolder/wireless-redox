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

## Original countdown ingress (2026-12-10)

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
ancillary metadata using the original boot and retained association owner.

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
