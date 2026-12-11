# Broadcast TID-to-link mapping — native owner qualification

The stock 067 and WBE 1.4 command and event recovery and the initial shared
TTLM projection are recorded in [the implementation evidence](232-ath12k-implementation.md).
This document tracks the additional native transaction-ownership boundary.

## Host ownership

The AP owner needs one persistent slot per original AP incarnation. It is
not valid to borrow the original beacon/request buffer or a temporary
topology enumeration across a firmware send or a timer callback.
The slot retains bounded original VIF/switch-token keys, beacon time, up to
two validated advertisement elements, the authoritative projected snapshot,
and the exact encoded command bytes. It publishes only the exact preview
under its original shared authority revision. The full route clock and link
proof is checked during reservation; callbacks need not reconstruct it.

A successful reservation returns the command length and an opaque ticket
containing the original target, shared revision and non-repeating slot
sequence. The original owner must carry that ticket with the mapped send
token, qualified clock callbacks, and event ingress. Publication, expiry,
switch, abandonment, and fence receipts must identify the active ticket.
An old receipt cannot release or modify a new reservation even if the
numeric VDEV, command bytes and shared revision are identical. A potentially
published but failed operation retains its ticket until the original
transport/event route is actually fenced. Abandonment is not retirement.

## Native integration boundary

The WMI transport admits only the acknowledged MLO AP incarnation on its
original radio and endpoint with valid regulatory state. Every original
route must be armed before reserving credits; the compact nonrepeating
transport token is distinct from the logical TTLM reservation. Generic WMI
send, raw HTC publication and raw cancellation reject broadcast mapping
commands or their reserved tokens. The typed CE mapping constructor receives
the exact immutable command and HTC header before DMA ownership transfers;
it never reads back an already mapped buffer. Mapping and cancellation
failure retain the original credit/mapping owners. The shared advertisement
commits only after the actual source CE doorbell; a failed doorbell or stale
VDEV retains the unpublished send and does not commit the advertisement.

The original transport decodes 0x48005 on the acknowledged WMI service and
stamps the VIF incarnation, acknowledged VDEV TX revision and boot-specific
ordered ingress sequence before deferred dispatch. Per-route observations
consume each stamp at most once. At the actual source CE doorbell the
native controller holds the existing shared peer-group ingress lock,
samples the current original AP identity and ingress floor of each partner
under its individual radio lock, then takes the source transport lock.
Every floor must match the armed route's boot, VDEV revision, hardware
selector, BSSID and MLD. Missing, duplicate, foreign and stale samples
reject publication. This excludes events stamped before the doorbell on
any original route; it cannot establish when firmware generated an event.
The AP frontend must retain the original logical ticket at ingress and
establish physical producer/event-stream attribution; a host sequence is
not a firmware serial.
Zero-TSF expiry needs independently attributed deadline evidence. The reset
retirement API requires the platform device-drain proof to cover every
original participating physical boot, including after abandonment. This is
terminal for the old AP authority, not a logical rollback. Ordinary live
reuse requires an independently established producer/event-stream fence;
WMI echo alone does not establish one.

The native AP adapter borrows the original unpublished replacement
template under its exact AP update ticket, inventory binding, IEEE link,
VDEV and BSSID. Qualification checks the complete original cohort's TTLM
elements, RNR partner membership and advertised disable state, and
consistent partner channels across reporting APs. The resulting borrowed
proof is required both at credit reservation and CE publication and is
bound to the original armed transport stamps, not a cached boolean or a
logical ticket alone. Keep the actual immutable template owners and AP
serialization through the doorbell. The proof is not an over-air beacon
receipt, RF grant, or confirmation of a disabled-link side effect.

The concrete kernel HTC controller now provides arm, prepare/map, publish
and cancel operations, and forwards typed ingress via the service adapter.
The remaining group AP frontend must bind these operations to its active
MLD, exact firmware schema, real timer clocks/tokens, link inventory,
beacon/RNR coherence and TX/BA/RF admission gates. Timer completion is not
immediate-map hardware acknowledgement. Physical acceptance #419 depends
on #232 and #311. The host fixtures exercise real software CE publication
and WMI ingress, not native RF transmission.

## Host validation

Pinned nightly-2026-12-03, managed sccache: all 16 focused broadcast TTLM
behavioral tests and strict Clippy (`-D warnings`) pass. Coverage includes
identical-command slot reuse with stale callbacks, dropped request buffers,
raw ingress on distinct original VIFs sharing a numeric VDEV, explicit
expiry attribution, and rejected changed/truncated mapped payloads.

Native ARM64 qualification: prepared Linux 6.18.64 Kbuild, managed sccache,
`KRUSTFLAGS=-Zemit-stack-sizes`. Original reservation frame measured 2096 B;
separating persistent installation from the preview frame reduced it to 1856 B
(installation 256 B, publication preview 1760 B, advance 1264 B, observe 688 B).
All 786 emitted ath12k object frames are at or below `CONFIG_FRAME_WARN=2048`.
Object SHA-256: `18c676e83c2abc5f9aa8cb1c890edca5a4451376184e0515eae15e98aef73df7`
for source revision `678bf264c79461336d8e5364a19dd2f09cfefd1f`.
This is a compiler-frame check, not a measured runtime call-chain high-water mark.

### Native HTC/CE checkpoint

Source `fbe6edb6`: pinned nightly-2026-12-03, managed sccache, 194/194
hosted regressions passed: 17 broadcast TTLM, 119 CE owner (including
three broadcast integration cases), 27 primary migration, 10 transport,
11 TWT, six VDEV, four WMI echo. Coverage includes prepublication ingress
replay, exact mapped bytes, failed source-ring staging, stale VDEV state,
credit cancellation and reset proof for every original radio.

ARM64 Linux 6.18.64 Kbuild of the same source emitted 833 driver frames
(maximum 1856 B, TTLM reservation), and 1264 adapter frames. Broadcast
adapter arm 96 B, prepare 784 B, publish 592 B, cancel 384 B; driver
publication guard 1776 B, timed advance 1264 B, routed observation 96 B
(inner 688 B), reset retirement 16 B. The only >2048 B adapter frame was
pre-existing RX `admit_packets` at 2208 B, also documented in
[263-ath12k-live.md](263-ath12k-live.md). This is not a full adapter stack
qualification. Object SHA-256s:

- wireless_ath12k.o: `7988733b0130b994434651c161d26bc6666ebc5bb5d6466a838da63adc88e2bd`
- ath12k_adapter_check.o: `e90749e78a44a66ab3cde0580c53e12adc269410921ab8aaf8d9fd562bdee028`

The full AP/MLD frontend and physical acceptance remain separate from this
validated native transport component. Do not enable the feature until the
frontend retains independent RF/admission and event-stream evidence.

Final source `be293bff`: all four focused CE broadcast integration tests
and strict Clippy for the CE owner target passed after fixture-only
refactoring; driver lint fixes retain owners in place without suppression.
The identical-ticket cross-slot test verifies separate transport serials
and ownership retention on wrong-slot mapping/cancellation. Recompiled
actual ARM64 objects retain the same 833/1264 frame counts, TTLM maxima
and sole known RX exception. Final object SHA-256s:

- wireless_ath12k.o: `fda785677f2ba82f9939c09f96b5c47a5183b78571fe21e2eea30b869ee80639`
- ath12k_adapter_check.o: `883005413080ee6da1cb833688a5cde11ed59d6d0921440fe3e0e2e190c7741c`

The independently owned RX bounded-admission split is #356 commit
`1e1122de`; it is not duplicated on this scoped TTLM branch.

### Complete staged-cohort and partner ingress checkpoint

Implementation revision `1552be43b26b1f93d57b71ccfc55459b69b6dcf6`,
fixture revision `8820a2080b5f10029661b66a7fae2d790549910e`: 20 TTLM
tests and 121 unchanged CE-owner tests pass. The distinct-link-incarnation
two-radio CE regression passes after fixture correction. It constructs two
actual software HTC/WMI transports on different physical boot identities
and the same numeric VDEV, validates both staged RNR/TTLM templates,
rejects missing and wrong partner floors before CE publication, retains
the original reserved credits and DMA mapping, and rejects a partner
timer stamped before the source doorbell while accepting a later report.
The three-member cohort test rejects contradictory partner channels.

Exact implementation ARM64 Linux 6.18.64 Kbuild emitted:

| Object | Frames | Maximum bytes |
|---|---:|---:|
| ath12k_adapter_check.o | 1297 | 2032 |
| wireless_ath12k.o | 862 | 1856 |
| wireless_mac80211.o | 449 | 1744 |
| wireless_cfg80211.o | 232 | 1456 |
| wireless_ieee80211.o | 69 | 544 |

All 2909 frames satisfy the 2048-byte compiler frame limit. The earlier
unrelated RX admission exception is resolved on this base.

- wireless_ath12k.o: `84eb564b1f042a1869d533c482562d9f0c5994cf1a22591741b7c37d0ed5d27a`
- ath12k_adapter_check.o: `a317fe3e81978246c9d2272d42ce1b93d0b88cfc252ae502a2158d3db63131f8`

This independently qualified transport/AP evidence boundary is not a
claim of group frontend attachment or physical firmware acceptance.

Final fixture-only refactor `45f25c76` passed strict all-target ath12k
Clippy (including mandatory must-use/allow reasons) and the combined
focused suite: 20/20 broadcast TTLM and 122/122 CE owner tests.
Production ARM64 inputs are unchanged from 1552be43.

### Serial validator merge recovery

Recovered queue 000000247 and reconciled the typed CE submission and
native service paths with manual UL-OFDMA and PMLO changes on main
`ab80e4f8`. Exact source `cce45388` builds against ARM64 Linux 6.18.64
using managed sccache, with all 2960 emitted frames within 2048 B:

| Object | Frames | Maximum bytes |
|---|---:|---:|
| ath12k_adapter_check.o | 1313 | 2032 |
| wireless_ath12k.o | 894 | 1856 |
| wireless_mac80211.o | 452 | 1744 |
| wireless_cfg80211.o | 232 | 1456 |
| wireless_ieee80211.o | 69 | 544 |

The shared typed CE submission frame is 1152 B; TTLM controller
arm/prepare/publish/cancel are 96/784/672/384 B respectively.

- wireless_ath12k.o: `463c3ce7b94bfe768093c3a3fb607294f07024ef608e6ceee8f07ab54c07117d`
- ath12k_adapter_check.o: `9cf5db41d6f5a9cdd1fe6eb24602025f4809fddbb27ed7323182b073d2290fd1`

### 2026-12-11 PPE and peer-priority reconciliation

Recovered archived a974c7e6 on d74494d8. 61bf414b preserves the
original PPE and peer-priority exclusive command guards, SMPS retirement,
TTLM's typed CE reservation, and both sets of native probes. 817afdd9
uses the published common VDEV MLD identity instead of a duplicate field;
only the acknowledged multi-link START state is newly retained. Actual
ARM64 Linux 6.18.64 Kbuild passed: all 3152 compiler frames within 2048 B.

| Object | Frames | Maximum bytes |
|---|---:|---:|
| ath12k_adapter_check.o | 1457 | 2032 |
| wireless_ath12k.o | 942 | 1856 |
| wireless_mac80211.o | 452 | 1744 |
| wireless_cfg80211.o | 232 | 1456 |
| wireless_ieee80211.o | 69 | 544 |

- wireless_ath12k.o: `2bcfcf2d304de38dca5e3ba42a495b2a30b608df467166469b203b927228b9be`
- ath12k_adapter_check.o: `13e456213b4797fb533fbad05bdfa0a6b1f3458f5fa4acd3e25e8f00ea32696b`

Fixture-only ae4aa4fe obtains the original boot from the initialization
plan, also used by the independent SMPS fixture. No RF acceptance claimed.

At ae4aa4fe all 211 focused regressions pass (149 CE, 20 TTLM, eight
peer priority, seven SMPS, 11 transport, ten UL, six VDEV), as does
strict Clippy. After #224 published to main 006fc00c, reconciled
ce7e8425 preserves both independent ingress event paths, shared TWT
drain, original startup boot and all native codegen witnesses. All 243
focused combined tests pass (155 CE, 20 TTLM, 41 clock, ten clock
integration, 11 transport, six VDEV). Actual native Kbuild passed
3195/3195 frames <=2048 B: adapter 1470/max2032, driver 967/max1856,
mac80211 457/max1744, cfg80211 232/max1456, ieee80211 69/max544.

- wireless_ath12k.o: `d3b64e5eb9242fe3e80c77175829655c510d5e99d1d1ac73cf102c91d6e2558a`
- ath12k_adapter_check.o: `9798334a2b90b021dfe92cb330322553400a28fc8847f0f4f3dcec778528f440`

7a084c10 separates peer receipt conversion from ingress dispatch to
resolve the single-line strict lint overage, without changing event
semantics or suppressing lints. Physical producer attribution still
belongs to the separate hardware qualification.
