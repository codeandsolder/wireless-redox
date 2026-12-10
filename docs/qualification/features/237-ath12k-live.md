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

ARM64 follow-up at f52ad10e: ath12k object rebuilt successfully, 765 measured
functions; dynamic-link maximum 464 bytes (publication preflight).
The same three unrelated UL OFDMA violations remain on this baseline.
