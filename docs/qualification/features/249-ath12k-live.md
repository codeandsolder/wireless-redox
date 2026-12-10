# Dynamic MU-EDCA — native AP integration

The static ABI and shared authority are qualified in
[249-ath12k-implementation.md](249-ath12k-implementation.md) (#335).
The parent implementation adds original radio ingress and an AP transaction
adapter, without introducing a second firmware or beacon controller.

## Integration contract

A source is constructed from the acknowledged RadioReady and original WMI
endpoint. Capture consumes the original CPU packet extent and ingress stamp.
It assigns one serial to a PDEV event and freezes each eligible AP VDEV's
identity and confirmed generation under original AP serialization. Non-WMI,
foreign boot/PDEV/endpoint, retired or malformed events cannot publish.
Starting, stopping, busy and non-AP VDEVs are not eligible. The producer
must be joined and fenced before reusing a link incarnation: the firmware
event does not carry an incarnation or generation.

The native Link binds the existing inventory registration, physical VDEV
and AP lifecycle owner. The existing Device-mode MU authority stages a
changed proposal against the exact confirmed MU table. An immutable private
copy of the original template replaces just the one validated HE MU-EDCA IE
in either side of the TIM split, preserving all other bytes. The AP owner
reserves the original template update ticket. Allocation or unpublished
reservation failure rejects the proposal; no-op feedback consumes its
serial without a beacon update. At publication, revalidate the exact joined
ticket and generation. Finish must be joined to the original retired AP
ticket and actual physical application. The retained beacon must agree
with the claimed result; inconsistent results invalidate confirmation.
Submission or ordinary unsequenced beacon status is not proof of application.

## Verification and remaining integration

Four additional hosted tests cover receipt-time cohort fanout, source
provenance and retirement, pending/late proposal exclusion, precise private
IE replacement, and invalid/duplicate/stale template rejection. The first
focused run passed all 12 driver and 11 shared tests. Strict Clippy exposed
three test-style issues, corrected in the subsequent checkpoint. The
first ARM64 adapter build exposed overlapping immutable and mutable borrows
at template staging; the private copy and AP update have been separated.

The codegen probe instantiates the native adapter. This is not a live
physical Member dispatch registration. The remaining composition must
join #355/#356's original AP and WMI lifetimes, qualify firmware-exclusive
controller enablement and provide real physical-application/visibility
evidence. Do not mark the feature operational based on the probe.
Physical acceptance is separately tracked by #424.

## 2026-12-10 final independent target validation

Final hosted rerun passed all 23 tests and focused strict Clippy. Actual
OpenWrt ARM64 kernel adapter codegen passed. The first aggregate stack
audit exposed the pre-existing RX admission 2208-byte frame; brought
forward the already-qualified exact bounded split from queued #356
(1e1122dee2c5ea8130500473d956ccae3a68c72a, cherry-pick 1ac19063).
The final full adapter stack audit passed: 2781 measured frames
(1240 adapter, 800 ath12k, 447 mac80211, 225 cfg80211, 69 ieee80211),
maximum 2032/2048 bytes. Largest new MU-EDCA adapter frame 1680 bytes.
This is the independent software adapter, not live physical acceptance.
