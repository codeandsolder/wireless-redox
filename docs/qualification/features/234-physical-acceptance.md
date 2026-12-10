# Wave7 calibration telemetry physical acceptance (#412)

## Independent native read-only echo

The #234 implementation provides the decoded calibration report and original
HTT transaction owner. The separate diagnostic composition
`integration/wave7-calcache-native-20261210` at e54a6a06 combines that owner
with measured firmware delivery, exact MDT/payload selection and original
ordered CE/HTC receive. It is not the corrected #404 baseline and must not
replace that historical artifact. Actual target linking requires the
measured-loader kernel export from OpenWrt provider 699d2796 and the explicit
coldboot-only calibration qualification flag. A subsequent composition must
requalify the source if its production code changes.

Use the existing #404 supervised cold boot procedure, sealed FIT/root and
kernel/module notes, exclusive Wave7 lease and persistent recovery hold.
There is no new hardware path in the calibration evidence verifier. Preserve
all original receipts (stock, unexposed, supervised one-shot start, running
observation, same-boot read-only diagnose). Do not clear the original hold
on success or failure of calibration replay; use #404's independently
qualified cold restoration procedure. If the read-only capture precedes
completion of the three-second exchange, obtain another read-only diagnose
receipt in the same original boot under the existing lease. Never repeat the
module insertion to obtain a different report.

After the capture, use the exact clean diagnostic source checkout whose
commit is recorded by the admitted artifact. Use the existing managed pinned
nightly setup:

```sh
scripts/physical-wireless/wave7-calibration-echo.sh \
  PINS STOCK UNEXPOSED START RUNNING DIAGNOSE REPLAY_SOURCE NEW_RECEIPT
```

The offline verifier delegates the entire archived boot receipt chain to
`wave7-cold-boot.sh measurement-chain`, including artifact and loaded
module-note admission, exact seals and receipt links, stock identity,
persistent recovery hold, historical lease scope, supervised start order,
and boot-bound pre-start, post-start and diagnostic IRQ snapshot markers.
The feature-specific verifier checks the original full-kernel-log delimiters
and ignores text from other diagnostic sections (including a copied
modprobe log).
It then replays the original `WR_CAL1` records with the Rust example from the
exact diagnostic source commit, using Cargo's locked dependency set and the
managed pinned nightly. Preserve the source revision, FIT/kernel/module
hashes, original receipt hashes, raw kernel log, replay output, sealed status and result
code in the new evidence receipt. A failure is an incomplete result.
This verifier can operate offline after the hardware lease expires; the
original receipts are the evidence that the measurements were made under
lease. A checksum is an integrity record, not a proof of physical power loss.

A successful `native-read-only-echo-replayed` receipt establishes that both
original physical members produced complete, correlated request-52/tag-193
reports during that exact diagnostic boot. It does not establish a native
RF role, successful channel switch, cache validity, elapsed switch time,
clock accuracy, counter continuity or DMA retirement. The collector records
original TLV bytes, not the complete CE packet/header; firmware response
framing and cookie matching are checked in the native transaction owner.
Hosted synthetic receipts and stock-only captures never satisfy physical
acceptance. The original source includes the self-test
`wave7-calibration-echo-test.sh REPLAY_SOURCE SCRATCH_DIRECTORY`, which uses
the actual Rust replay and original reference-driver TLVs with explicitly
synthetic boot receipts.

## Remaining operational acceptance

After baseline #311 and implementation #234 are published, qualify the
operational driver and retain the same artifact/boot/PHY identities, exact
configuration, original admitted RF control and independently observed
switch outcomes. Preserve cold initial switch, repeated same-configuration
switches and permitted scan-away/return sequences for each physical radio.
Retain each original request/response, raw calibration and retention
observations, temperatures, board/configuration/calibration incarnations
where independently established, timing sources, and the measurement
conditions. Use the comparison API only where the counter incarnation and
clock are established; a missing emitted row may be beyond the eight-row
prefix and is not zero. Invocation counts do not prove completion, the last
word can be an in-progress timer sample, and overlapping calibration
intervals must not be summed into switch duration. Unknown WBE diagnostic
ordinal-to-wire mappings remain unqualified. Neither telemetry nor reuse of
calibration can grant RF or DFS permission. Do not mark the parent checklist
complete until actual native permitted RF switching/cache acceptance and
required recovery have been demonstrated.
