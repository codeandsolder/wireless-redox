# Native WSI topology load: transport qualification

The topology projection and firmware ABI are documented in
[242-ath12k-implementation.md](242-ath12k-implementation.md).
This stage connects that owner to the native HTC/CE publication transaction.
It does not establish firmware application or enable the feature automatically.

## Publication contract

- The original group topology owner supplies the complete committed revision
  and live association registry; the controller uses the acknowledged radio,
  negotiated WMI endpoint and original boot service 388.
- Preparing a dirty absolute snapshot reserves its WSI ticket and HTC credit
  together; credit rejection rolls back the new ticket.
- Generic raw WMI publication cannot send command 0x4051. The actual CE
  preflight requires the exact still-current owner ticket, and only the CE
  commit advances submitted state. Descriptor failure retains both owners.
- The kernel HTC adapter maps outside ingress locking and holds the original
  topology authorization during publication. Cancellation retires both the
  original WSI and HTC reservations in one transaction, even after revision
  replacement. Generic and foreign-owner cancellation cannot split them.
  Failed mapping with retained ownership returns the original reservation.
- The physical-group adapter owns one WSI authority, qualified member runtimes
  and per-member pending mapped/unmapped operations. It retains the original
  committed input outside the registry lock and revalidates it under that
  lock at the actual CE transaction, including empty snapshots. Every MLD
  with an assigned ID must have a committed primary and appear exactly once.
  Even a noncontributing MLD is represented explicitly.
- The actual upper topology owner must supply participation eligibility and
  serialize all association/link/primary transitions with block/observe/allow.
  Temporary channel residency and TID eligibility are not WSI membership.
  Credit and ring backpressure are exposed to the original event-driven
  frontend. No separate polling worker is introduced.
- Close before producer shutdown, retain mapped/unmapped ownership, and
  retire against the original physical group's DevicesDrained proof.
  No speculative snapshot, inferred capability, or firmware-applied receipt
  is manufactured.

## Validation (2026-12-10)

Intermediate checkpoint 7669e7f926c9a3ac8e9ca0d7b114374fe416f3f6:

- Pinned nightly 2026-12-03, managed sccache: CE owner 115 tests, primary
  migration 27 tests and WSI owner 10 tests passed. Actual migration and
  terminal deletion exercise the existing registry, not synthetic routes.
- Shared RX stack blocker: the original 2208-byte admit_packets frame was
  corrected by separating single-MSDU and aggregate admission. Single-MSDU
  reception stays allocation-free. The intermediate target composite and
  core stack audit passed at 2032/1952 bytes (2048-byte limit), using
  the actual Wave7 OpenWrt Linux 6.18.64 Kbuild and LLVM stack-size metadata.
  This receipt predates the final group extension and revalidation.
- Final revalidation checkpoint fdef9935530e50dacc26791a7983e1592182167c
  additionally checks the full committed projection against the original
  live registry under serialization at CE publication, including changes
  between reservation and doorbell. The new deletion regression exercises
  rejection of the old snapshot without changing submitted state.

Final group-extension native target receipt on fdef9935:

- Actual Wave7 AArch64 composite linked; 1279 adapter frames max 2032 B,
  826 ath12k core frames max 1952 B. All 2105 checked frames <=2048 B.
- Single-MSDU admission 1424 B; aggregate admission 1728 B. New WSI group
  constructor 1632 B, advance 592 B, publish 384 B; HTC WSI prepare 992 B,
  publish 672 B and cancel 128 B. No waived stack gates.
- Compact logs retained in the campaign worker build directory; private
  24 MiB native scratch removed after extracting symbol/frame receipts.

## Remaining integration and physical acceptance

The native group adapter is an explicit integration interface; the actual
production association/MLD frontend must instantiate and drive it using
committed topology, including correct stock participation eligibility.
No production feature exposure or hardware operation has been performed.
Physical acceptance #420 must establish actual qualified eligibility, group
publication and firmware selector behavior after native baseline #311.

## Recovered stock participation predicate (2026-12-10)

The previously unidentified per-link eligibility byte is the primary-UMAC
mark, not a radio-residency flag or bridge flag. Evidence in Acer's
stock rootfs-067 umac.ko (SHA-256
733d48b80b05f28bbedbb0639a8d25b79b682641c7150f0b72ca34d00f09292e):

- At 0x2c0178..0x2c0180 the caller supplies the link record at MLD+8
  plus 24 times its index to mlo_peer_assign_primary_umac. That function
  writes the byte at record+0xb, i.e. MLD slot+0x13, at 0x2c568c,
  0x2c56a8, 0x2c56dc and 0x2c57ac. The already-selected-chip path
  scans other records on the same chip for the primary mark before
  marking the new link. Consequently chip equality alone is not
  the participation predicate.
- wlan_mlo_peer_get_primary_peer_link_id_by_ml_peer (0x2bfc78)
  explicitly requires nonzero slot+0x13 at 0x2bfd64..0x2bfd6c
  before returning that peer's link ID.
- The WSI counting helper at 0x2c32b4..0x2c32bc skips nonzero
  slot+0x13. The upper owner must therefore supply associated,
  eligible non-primary-marked link records, not all associated
  records, and not simply all radios other than the primary chip.
  A secondary link on the primary chip can qualify. A primary-only
  MLD has an empty participating set and contributes no load.

The validated projection deliberately consumes the explicit qualified
bitset, rather than inventing eligibility from the radio inventory.
The production association/MLD callsite must derive it from its actual
committed primary assignment and group eligibility. This evidence
resolves the stock predicate; native frontend activation and actual
firmware behavior remain physical integration work under #420.

## Final hosted qualification

On fdef9935, pinned nightly and managed sccache:
CE owner 117, primary migration 27, WMI echo 4, WSI load 11;
159 tests passed, zero failed. Strict all-target/all-feature ath12k
Clippy passed, including denied warnings, pedantic/nursery,
panic/unwrap/expect, unsafe and reasoned attribute checks.

## 2026-12-11 00:40 Warsaw — serial command recovery

Job 238 compiled and passed the full 1,839-test workspace regression
(230 binaries), including the actual WSI integration case in ce_owner
and all wsi_load tests. Its final focused command named a nonexistent
wsi_load_integration target, so publication failed after successful
regression. Resubmit with wsi_load and ce_owner, retaining the actual
implementation and all ownership checks. Exact original gate log:
833cd504aa1004f17626ef645bd043c2799b2a33.gate.log.

## Serial validator merge recovery (2026-12-11)

Recovered queue 245 and reconciled WSI with manual UL-OFDMA and PMLO
on main ab80e4f8. WSI retains its scoped topology-publication guard,
absolute snapshot commit, paired cancellation and native group owner.
The ordinary, WSI-enabled and manual-UL-enabled fixture paths share
one acknowledged startup sequence without implicitly enabling either
experimental service. At 26a6261d all 161 focused tests pass (123 CE
owner, 11 WSI, 11 transport, 10 UL-OFDMA, six PMLO integration), along
with strict Clippy for WSI, CE and transport. Clean merge-tree against
main 72580a53. Future TTLM publication may require another reconciliation
of the overlapping transport/probe and fixture changes; do not merge an
unvalidated candidate merely to avoid that conflict.

Native ARM64 Linux 6.18.64 Kbuild at 26a6261d succeeded using managed
sccache; all 2955 compiler frames satisfy the 2048-byte limit.

| Object | Frames | Maximum bytes |
|---|---:|---:|
| ath12k_adapter_check.o | 1325 | 2032 |
| wireless_ath12k.o | 877 | 1952 |
| wireless_mac80211.o | 452 | 1744 |
| wireless_cfg80211.o | 232 | 1456 |
| wireless_ieee80211.o | 69 | 544 |

- wireless_ath12k.o: `e0f588020f90021ce09218e716c0366cfd74d7656a38f0d5c29163cacafede1c`
- ath12k_adapter_check.o: `cae0c4fae33c6dc6ba8bb60041bbb31687ea85f4f45321277be192578a6ffaa0`

## SMPS/PPDU reconciliation

Recovered queue 254 against main 52d2ebab. Merge 5b288542 preserves the
original WSI publication, paired cancellation and SMPS policy/peer
publication controls, with both sets of native codegen witnesses.
Actual ARM64 Linux 6.18.64 Kbuild passed using managed sccache:

| Object | Frames | Maximum bytes |
|---|---:|---:|
| ath12k_adapter_check.o | 1336 | 2032 |
| wireless_ath12k.o | 897 | 1952 |
| wireless_mac80211.o | 452 | 1744 |
| wireless_cfg80211.o | 232 | 1456 |
| wireless_ieee80211.o | 69 | 544 |

All 2986 frames satisfy the 2048-byte ceiling.

- wireless_ath12k.o: `82c4634260e2cb16be7d6a5e5245599491e4ad7f19278ea8a26842cb90bea11b`
- ath12k_adapter_check.o: `7e82c655020f45fd4997ac34c85a5a51484c0ba477e3dd5ae237dfb2fb1223d6`

## Recovery and eligibility correction (2026-12-11)

Recovered f3a8e510 and retained the shared direct-retirement validation
introduced by peer-priority publication. The WSI command scope excludes
every unrelated CE reservation, including an echo, until the original
scope consumes its publication receipt. The same common guard rejects
direct cancellation/publication while a WSI scope is active. Failed
staging or a rejected mixed batch leaves the original WSI and unrelated
packet/credit owners intact. The original echo can publish normally
after WSI scope exit. Reconciliation with published PPE at bb480d9f
uses the shared exclusive command predicate and CE validator, rather
than an independent direct-retirement path.

The stock primary-mark evidence above now constrains the implementation
itself: the committed primary link cannot occur in the eligible bitset.
A primary-only MLD contributes zero; a qualifying same-chip secondary
contributes one egress but no transit load. The bitset represents all
16 valid registry hardware-link IDs, not an eight-bit subset. The
regression uses actual associated link identities 8 and 15 and covers
same-chip and cross-chip projection, rejection of primary participation,
atomic preservation of the prior snapshot, and revised masks after
committed primary migration.

Exact code revision bb480d9f81eba8f3b6263aafbd7493011053a159:
207 hosted regressions (145 CE owner, 8 peer priority, 35 PPE, 7 SMPS,
12 WSI), strict Clippy for the library and focused test targets. Actual
ARM64 Linux 6.18.64 Kbuild and stack metadata, managed sccache:

| Object | Frames | Maximum bytes |
|---|---:|---:|
| ath12k_adapter_check.o | 1470 | 2032 |
| wireless_ath12k.o | 926 | 1952 |
| wireless_cfg80211.o | 232 | 1456 |
| wireless_mac80211.o | 452 | 1744 |
| wireless_ieee80211.o | 69 | 544 |

All 3149 frames satisfy the 2048-byte ceiling. Exact code revision,
object digests, build logs and stack reports retained in coordinator
admissions/wsi-final-20261211-0358. This does not advertise WSI
capability or establish physical firmware application.

Serial job 267 encountered the concurrently published clock-telemetry
implementation (main 006fc00c). Recovery 8947cb06 preserves both
ClockSnapshot and WsiLoad cancellation authority, MLO-offset receive
dispatch, and the clock-reference compile probes. Combined hosted
regressions: 223 passing (151 CE, 10 clock integration, 8 priority, 35
PPE, 7 SMPS, 12 WSI), with strict Clippy for the library and CE, WSI,
and clock-integration targets. The earlier exact ARM64 stack receipt
above remains scoped to its recorded revision; the serial gate checks
the new combined revision.

### Unified publication-scope reconciliation (2026-12-11)

Recovered serial job 270 against main dd37da0c (broadcast TTLM and
link removal published). At 15ed034c WSI joins the common
`PublicationScope`/`ScopedCommit` owner rather than maintaining a second
exclusive command guard. Only the exact checked WSI ticket can publish;
CE commit records the receipt and the scope remains held until the
original topology owner consumes it. Failed staging retains both
reservations; unrelated publication and direct retirement remain blocked.
Both original typed cancellation paths and all native witnesses survive.

231 focused tests pass: 170 CE, 20 broadcast TTLM, 10 clock integration,
8 dynamic link integration, 11 transport and 12 WSI. Strict focused
Clippy passes. Actual ARM64 Linux 6.18.64 Kbuild passed using managed
sccache; all 3335 stack frames satisfy the 2048-byte ceiling:

| Object | Frames | Maximum bytes |
|---|---:|---:|
| ath12k_adapter_check.o | 1511 | 2000 |
| wireless_ath12k.o | 1062 | 1856 |
| wireless_mac80211.o | 461 | 1744 |
| wireless_cfg80211.o | 232 | 1456 |
| wireless_ieee80211.o | 69 | 544 |

- wireless_ath12k.o: `dd7684036d4e28121d4e92fd6492d0f929a3c39009d7518afae1cd33111eedc3`
- ath12k_adapter_check.o: `772e7a1341009f6bf0b4eb82b3ac02f7867fc790db6f4a5ecea339af85ab4470`
