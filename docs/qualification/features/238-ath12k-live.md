# Peer link priority: live ownership integration

The independently recovered wire contract is in [238-ath12k-implementation.md](238-ath12k-implementation.md).
Command 0x48005 addresses the original firmware link peer, not the logical MLD MAC.
The equal-numbered broadcast TTLM event is separate.

## Software contract

The native controller accepts a mapping-only projection of the original shared
association and TTLM authorities. Service 379
(WMI_SERVICE_MLO_TID_TO_LINK_MAPPING_SUPPORT in the pinned QSDK
wmi_services.h:632) qualifies mapping, not independently the optional tuple
or preferred-link records. Mapping-only writes eight or sixteen TID records,
followed by two empty arrays, and does not request optional control changes.
A static map is not derived from an unresolved negotiation or scheduled map.

The exact remote MLD address must match the original station registry.
Every live link must be present exactly once and join the shared association
link incarnation with the original firmware peer and committed VDEV (local
MLD, local and remote link addresses, BSSID, role, boot, VDEV revision,
acknowledged primary channel and discovered physical hardware-link selector).
The requested direction must match the original local AP/STA role.
All partner radios must be ready, have the boot-local mapping service and a
committed regulatory configuration, and have no incompatible pending
monitor/key work. The group peer lock protects cohort capture, and all
participating radio ingress locks are retained through reservation or CE
publication. The bounded cohort is checked for duplicate boot owners before
acquisition. Nonblocking IRQ-save acquisition unwinds in reverse order on
contention without consuming any existing reservation; partner monitor, country
and timeout mutations cannot interleave with the destination doorbell.

The typed transport owns one pending projection per radio. Mapping and
descriptor preparation do not commit it. Generic WMI submission and generic
publication cannot consume its reservation. The original shared owners and
the entire committed cohort are revalidated at the actual CE doorbell; ring
failure retains the packet and credits, and cancellation returns credits.
The group peer lock is retained through destination CE commit. DMA mapping
is outside that lock. The controller's prepare, reserve, cohort and publish
frames are separated for the kernel's 2048-byte stack limit.

## Shared TX ownership

The original shared scheduler now supports an incarnation- and serial-qualified,
reversible peer-wide pause. It prevents new queue registration, enqueue,
selection, reservation, arming and BA negotiation on every original link.
Existing queued, selected, reserved and published owners retain their identity.
The caller can explicitly drain the stopped FIFOs; the drain predicate checks
actual packet, selection, sequence and BA ownership, including zero-airtime
submissions and pending DELBA. Independent queue stops survive resume.
The station runtime produces a borrowed drain witness only from the original
scheduler, peer, connected MLME and stable key epoch. Its identity includes
the live connection's interface, peer incarnation and both logical MLD
addresses. A retained request in a draining MLME does not qualify.
The typed transport publication requires this witness directly, not just
the native HTC adapter. The caller must retain all original shared owners
through the CE commit. Device/reset and link identities are separately
qualified by the locked driver cohort. This is not a hardware crypto/PN
or RX fence, nor a concrete native AP/MLO frontend.

The armed reservation cannot be cancelled by the publication callback, and
generic retirement cannot publish it. A scoped CE batch contains exactly the
original peer-policy command; unrelated reservations cannot share the commit.

## Firmware observations

Pinned QSDK 30f8398fa2da1decd57e12f771010c5a215ecab2
(`wmi_unified.h`:2598–2625,47553–47560,47910–47940,50152–50160;
`wmi_tlv_defs.h`:1445,1449,7762–7764,7892–7894) defines two separate events:

- 0x4800c, tag 0x4e0, payload 36 B: MLD MAC, five raw priority IDs and
  two five-bit-per-TID packed masks (primary TIDs 0/1/4/6, secondary 3/2/5/7).
  Neither the valid priority count nor the mask-index namespace is inferred.
- 0x4800d, tag 0x4e4, payload 8 B: status then VDEV. Status 0 is switch-TSF
  observation (no TSF field), 1 switch expired, 2 duration expired. Unknown
  status values are retained.

Both events are strictly decoded on the original boot and acknowledged WMI
endpoint, preserve their raw information, and are dispatched as unsequenced
observations. Neither contains a command cookie or peer incarnation; neither
retires a pending command nor proves applied configuration or multicast route.

## Qualification checkpoints

- `7a0a06dd`: 153 focused hosted tests passed; the actual ARM64 Kbuild
  compiled the portable crates and forced native adapter code generation.
- `a732cdcb`: 153 focused tests and ARM64 Kbuild passed after separating
  peer-specific retirement from other transport lanes. The 17 identified
  peer-priority frames were at most 1792 bytes (portable transport) and
  1344 bytes (native adapter), below the 2048-byte per-frame limit.
- `6d4f3d4a` (includes published UL OFDMA baseline `fae7df39`):
  172 hosted regressions passed, including all 130 CE-owner tests,
  12 MU-EDCA tests, 2 observations, 8 mapping tests, 1 mapping integration,
  17 station runtime tests and 2 scheduler pause tests. The new scoped CE
  regression rejects direct retirement and mixed-command publication in
  either order without consuming credits or ringing the doorbell.
  The MU-EDCA AP fixture now represents its complete committed VDEV identity.
  Strict all-target/all-feature Clippy passed for both native MAC and ath12k.
  ARM64 Kbuild passed on the same source revision; all 19 identified
  peer-priority frames remained below the limit, with maxima unchanged
  at 1792 and 1344 bytes respectively.

## Remaining integration and acceptance

The concrete native MLO caller must join the shared TX pause and the real
hardware key/PN, RX and physical producer fences through the operation.
Optional tuple/preference control still
requires command-specific qualification for the original boot, and the
mapping-only path does not establish a prior firmware tuple or multicast
route. Do not infer firmware acknowledgment from CE retirement or the
equal-numbered broadcast TTLM event. Firmware multicast selection is derived
from mapping union and internal state, not an independently programmable field.

Physical routing, ordering and delivery measurements belong to #418.
No live capability advertisement or native hardware execution has been
established by these software checkpoints.

- Recovered serial job 249 at 88cdb92d, merging published PMLO/PPDU.
  All 194 focused hosted regressions passed. Corrected the combined
  inbound dispatcher length by extracting TWT and peer observation
  conversions at f5213041. Strict all-target/all-feature Clippy for
  ath12k/mac80211 and the targeted 134-test rerun passed on f5213041.
  Exact native ARM64 adapter build passed all 2958 measured frames,
  maximum 2032 bytes. Recovered this verified checkpoint onto spatial
  reuse main f83ba26e without conflicts. The campaign validator must
  qualify the latest combined target before publication.

- Job 257 incorporated SMPS main 52d2ebab and failed combined strict
  lint. Recovered, split dependency validation and fallible retirement
  before owner mutation at c79e49f4, and split the SMPS test fixture's
  discovery/runtime phases at fe28f4cb. All-target/all-feature strict
  Clippy passed for ath12k/mac80211; 144 targeted CE, priority and SMPS
  tests passed. Actual ARM64 probe at c79e49f4 passed 2973 frames,
  maximum 2032 bytes; subsequent changes are test-only. Shared gate
  requalifies the latest merged candidate.
