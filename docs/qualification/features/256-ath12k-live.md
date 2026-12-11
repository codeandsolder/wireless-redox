# Wave 7 SMPS native integration (#256)

The independently recovered target schema and firmware evidence are recorded
in [#332](256-ath12k-implementation.md). The host/shared operating-mode
authority is #255; measured-power selection is #352. This implementation
does not enable autonomous chain changes or advertise unqualified support.

## Original publication ownership

- The retired shared authority used for firmware-policy handoff must be
  closed and match the original association, channel and local role.
  The original RF owner remains responsible for complete virtual-channel
  or device-wide exclusive coverage, including sibling residency, TWT,
  DTIM, EML and TDLS. A device-global DTIM selector cannot be authorized
  by a virtual-channel lease.
- Peer MIMO-PS uses the original live peer registry and shared mode
  authority, verifies the link address and current peer lifecycle serial,
  and retains the shared mode selection revision. It never projects
  local STA receive policy as a remote peer's transmit restriction.
- HTC reserves an original, nonreused command ticket. The actual boot's
  service-33 advertisement is checked for firmware STA policy, in
  addition to the previously qualified selector profile. Both forms
  require the original acknowledged Up VDEV, active RF program and
  absence of monitor capture or pending monitor transition. Peer
  preparation and publication both check the actual VDEV role and original
  local address; an equal advisory scheduler selection is insufficient to
  substitute an authority for another role or address.
- Raw WMI sends cannot bypass these controls (0x22001, 0x22002, 0x6004).
  The nominal force-mode command is a target stub; other generic peer
  parameter selectors require their own typed ownership.
- Mapping uses the existing HTC controller and HIF CE owner. Only one
  prepublication SMPS command occupies the transport; the exact shared
  authorization is revalidated under original peer and ingress
  serialization at the CE doorbell. The armed scope admits only its exact
  reservation, rejecting unrelated singletons, mixed batches and direct
  publication. The command slot remains exclusively occupied until the
  scoped callback returns, even if CE commit already consumed the original
  reservation. Failed
  descriptor staging retains the complete reservation and original
  controller, and cancellation returns its HTC credits. A stale
  association, mode revision, VDEV transition or RF gate cannot publish.
- The transport stores the original peer resolution and selection, not
  duplicated encoded bytes or redundant route state. Successful CE
  commit moves the original firmware controller into reconciliation;
  neither CE/DMA completion nor transport credit return demonstrates
  applied chain masks. No new firmware ACK or host-controlled force
  command is fabricated.

## Fixture and target qualification

The hosted CE fixture drives actual firmware discovery, WMI initialization,
HTT/LMAC and regulatory publication, STA/AP VDEV lifecycle (including
required AP beacon), peer map/activation, HTC credit accounting and CE
descriptor ownership. It checks unsupported service on an otherwise live
boot; raw-send and unscoped CE rejection; unrelated singleton, direct
retirement and both mixed batch orders; sleep after preparation;
descriptor failure/retry; successful policy and peer publication;
foreign VDEV role or address despite an equal selection; restaging
after CE commit but before scoped return; changed shared mode after
staging; retirement before publication and preservation of credits. Separate shared/ath12k
tests exercise exact wire vectors, scope ownership and physical
mask/sibling/notification order. No RF side effects are simulated as
successful hardware application.

The native HTC adapter is compiled against the actual ARM64 kernel API.
The compile-only probe retains function pointers to all three native SMPS
entry points so qualification instantiates their actual target code
rather than merely type-checking unused generic methods.

Evidence directory:
`/home/jan/build/wireless-redox/quality/coordinator-20261205/admissions/wave7-smps-20261210-2333`.
The original #332 implementation is already published; #256 integrates
its typed publication boundary. Physical acceptance is #422, which
depends on this implementation and the native Wave 7 baseline #311.

## Qualification receipt

Hosted integration revision `0d0f7b4f708fcb5324bc972f8a83c9bfbd1d4af1` passed 145 tests (118 CE owner, 7 ath12k SMPS, 10 transport, 10 shared SMPS) and strict all-target/all-feature Clippy. Target qualification of the subsequent retained-selection refinement `2dc784ed901e61d92cf4d6279674e72e1f84cf87` passed actual ARM64 Kbuild, with all 27 SMPS-related frames at or below 1040 bytes and the scoped publisher at 800 bytes, reduced from 1936 bytes. The final retained-selection revision also passed all 145 hosted regressions (118 CE owner, 7 ath12k SMPS, 10 transport, 10 shared SMPS). Strict Clippy passed before that refinement; the final serial validation must check the exact integrated tree. Evidence hashes and stack reports are retained in the directory above; private target objects were removed.

The UL OFDMA merge `4f1ab49c` passed 162 hosted regressions, strict
all-target/all-feature Clippy and actual ARM64 codegen. The exact-ticket
refinement `e2d23200` passed the same hosted/lint/target checks, with 55
SMPS-related frames across the shared MAC, ath12k and native adapter
objects; maxima 640, 1040 and 1008 bytes respectively. The publisher
remained 800 bytes. The subsequent original VDEV identity and scoped
retirement refinement `53bac4d7` passed all three focused CE tests and
strict Clippy. Recovered source `395b4b1c` includes the published PMLO
baseline `ab80e4f8` and passed 176 hosted regressions (125 CE owner,
6 PMLO integration, 7 SMPS, 11 transport, 10 UL OFDMA, 10 shared SMPS,
7 shared telemetry). Strict all-target/all-feature Clippy passed on
the same recovered source after retrying a managed-sccache result
publication failure (no lint diagnostics). Actual ARM64 Kbuild passed;
all 2637 emitted frames across shared MAC, ath12k and the native adapter
were at most 2032 bytes. All 55 SMPS-related frames were at most 1040
bytes; the scoped native publisher was 784 bytes. Private target
objects were removed after collecting the stack reports and hashes.
Evidence directory:
`/home/jan/build/wireless-redox/quality/coordinator-20261205/admissions/wave7-smps-merge-20261211-0115`.

## Physical acceptance (not yet performed)

After #311 and an exclusive campaign hardware lease, establish an actual
native associated STA and AP peer on each independently qualified radio.
Capture live service-ready selector evidence, original channel/association
identity, awake/DTIM timing and complete virtual-channel or device-wide
resource ownership. Validate firmware parameter calibration, actual
controller retirement and reconciled physical state before activating
the relevant policy. The nominal force command remains unavailable.
Measure independent awake/sleep chain state, action TX completion and
ordering, sibling service preservation, rate/throughput and latency.
Only independent measured power evidence can justify a power optimization.
Do not treat WMI or CE publication as applied RF state. Preserve the
ordinary static baseline until physical acceptance.
