# MT7925 TWT production integration (#342)

This checkpoint implements the command-session integration of the
software agreement owner from #340. Actual native association, RF
transmission and service-window qualification remain gated by #312.
No TWT capability is advertised and no autonomous RF path is enabled.

## Original MCU owner

The existing serialized session sends the prepared 36-byte agreement
record using unified command 0x14, with the unified-result event and
returned command ID matched by the original transport. The actual
physical doorbell executes under the existing station operation
serialization and rechecks the exact shared TWT action, peer activation,
parent activation and acknowledged BSS revision. RX does not require the
station operation lock; the registry lock is released before waiting.

A matching ACK is returned as an Acknowledged receipt, not Applied.
The same shared authority is marked uncertain for every possibly
published outcome, including a nonzero status, timeout and successful ACK.
The ticket remains retained until independent definitive installation or
cleanup evidence, preventing duplicate submission and premature slot
reuse. A definite prepublication failure leaves the action available for
retry by its original owner. No peer-wide teardown or reset is implied
by the table-entry delete result.

The MAC-info query (0x1a) is bound to the exact active station interface,
its activation and acknowledged BSS revision. The hardware-BSSID is
derived from the exact acknowledged BASIC selector using the same encoder mapping, not independently supplied or
inferred from a recycled WCID. Physical query routing still requires
qualification. The query requires a matching event ID,
sequence, device epoch and hardware-BSSID selector, and checks the radio
selector when explicitly configured. The concrete Port adapter checks
identity at entry, doorbell and response. The full raw 64-bit counter
does not by itself establish a shared clock incarnation, valid service
window or actual RF wake.

## Tests

Managed nightly-2026-12-03 test `-p wireless-mt7925 --test twt_dialog`:
17 passed. The new fixtures execute the original SessionTransport and
DmaLink with independent MCU response bytes and a simulated ring backend:
stale epoch, wrong event/sequence, unsolicited event, wrong hardware
selector or radio, extended own-MAC mapping, closed interface, foreign
session, guarded rejection, matching ACK, duplicate submission, nonzero
status, and timeout.
They check the actual published command bytes and preserved agreement
ownership. No physical firmware response is inferred from these fixtures.

## Concrete kernel code generation

On checkpoint 0768bd1c, both adapter methods were instantiated using
compile-only function references to the original Physical<Wyse> Port
and 16-slot authority. Exact native 6.18.64 Wyse Kbuild/modpost passed;
all ABI hashes remained unchanged. The actual emitted submit/read_tsf
frames measured 1640/648 bytes; overall module maximum 1848 bytes
(1031 frames), MT7925 888 and mac80211 1688 bytes. The compile-only
references were removed, without enabling or invoking either operation.
The existing nonallocatable .stack_sizes warning remains. Codegen
artifact SHA256 2f679999d07e049230c6615e8aaf8c22afa662998662c7b9e2fea75e812be2c5.
Evidence logs: qualification-20261205-genl/twt-342-20261210.
Subsequent selector refinement e89c05c0 uses the existing acknowledged
BASIC mapping and eliminates the independent selector parameter. The
concrete code-generation check repeated on that exact source also
passed: the same 1031/320/447 frame counts and stack maxima, and
1640/648-byte submit/read_tsf frames. Kernel ABI unchanged.
Final compile-only module SHA256:
c4cb403a0a193e9c1051dec56ef2ea2aacfb1023c6324d6a9d263e49198208aa.
No compile-only references or generated binaries retained.

## Remaining physical gates

Qualify actual MAC-info query response and hardware-BSSID mapping on
the target firmware; correlate raw TSF with the exact clock incarnation.
Connect original TWT action TX/RX and peer/PMF validation to the shared
authority. The #360 management ingress Routed::into_admitted retains the
original frame and replay proof for action consumers; do not reconstruct
PMF admission or bypass the original management TX owner. Prove actual
agreement installation, service-window timing and wake behavior,
pause/resume, teardown scope, and old-event drainage.
The positive transmit/association and data prerequisites #360/#361/#312
must remain intact. Do not mark the task published on the strength of
the software checkpoint or a raw TSF response alone.

## Associated TSF sampling and correlation

The native TSF query now captures actual host monotonic nanoseconds
immediately before the guarded publication callback and after the
matching firmware response. Both timestamps and the full raw report
retain the original BSS revision; wrong host clock classes and ambiguous
brackets cannot produce an observation. No timestamp is fabricated at
the midpoint.

Associated joins the original management RX source, native registry and
shared connected MLME link. A qualified clock pair additionally requires
the same physical radio/link incarnation and exact reported radio
selector. Once independent physical evidence establishes that this
firmware samples the associated TSF inside the command bracket, the
adapter supplies interval-valued observations to the existing shared
clock estimator. One TSF tick on each side and independently qualified
measurement uncertainty are retained. The projection preserves full
bounds and the estimator's validity horizon. A changed link admission,
BSS revision or clock incarnation rejects previous mappings. This is
schedule prediction only; no wake or RF authorization follows.

19 focused tests pass, including actual session/DMA fixtures for
query sampling order, reversed host interval, estimator coverage,
different host/radio identity and replaced association admission.
The actual firmware sampling contract remains physically unqualified.

## Disconnected-BSS diagnostic, 2026-12-10

Source `c81f2871` plus `scripts/physical-wireless/wyse-twt-tsf-probe.patch`
(SHA256 `66ebc3f0f827df9f30c7ca582cc5316831acd671f50a85a3431aceb499373e38`)
was built against the exact qualified Wyse ABI using the managed compiler.
Kbuild/modpost passed; maximum frames 1848/888/1688 bytes (1033/324/447
functions), and the instantiated diagnostic frame was 1000 bytes.
Module SHA256 `451eeb31904173b6a24935301bd67c0dafa7e996f31954b30ce1234b0d603696`.
ABI manifests before and after were identical.

The first leased run stopped because the newer baseline harness expected
an installation subcommand absent from this older worktree. Stock and
firmware verification passed after restoration. The retry used the
matching smoke harness in isolated scratch with one disconnected managed
interface add/delete inserted (no link-up, scan, or association).
The module bound PCI, booted real MT7925 firmware and acknowledged its
receive-only regulatory transaction, but this base publishes only
GET_WIPHY and GET_INTERFACE. NEW_INTERFACE returned EOPNOTSUPP before
BSS creation, so the TSF probe never ran. Native retirement reported
faulted false; stock restoration and firmware verification passed again.
The lease was released; generated module/build scratch removed. Exact
logs and harness copies remain in
`qualification-20261205-genl/twt-342-20261210/physical-tsf` on Asus.
Do not treat this as firmware rejection of MAC-info or TSF qualification.
Repeat on the integrated #360 native client interface baseline when
available. No TWT service windows or associated clock contract proved.

## Physical MAC-info TSF receipt, 2026-12-10 14:16 Warsaw

A disposable clean merge of TWT checkpoint `b349df0c3c06ce7f764b08b789af96e9f5449b75`
and previously physically qualified #360 interface source
`4c48b24163f71eb09b0d155294baccb7fd066bb6` yielded tree
`e39ab14f3f2be8e87c91cc718ce8ba4fb7938e71`. The same diagnostic patch
was applied without conflict. Exact kernel ABI unchanged; Kbuild/modpost
passed; 1382/386/450 frames, maxima 2024/1064/1688 bytes (2048 limit).
Module SHA256 `43de145f3c49c11fd74d027dd6ae7996c30e2425700eaad8f0e957fb583bc16b`.
Under a separate exclusive Wyse lease, the matching harness created a
managed interface without bringing it up, scanning or associating. The
actual firmware answered all four native guarded MAC-info queries.
WCID 19, generation 1, hardware BSSID 0, radio 0, reserved bytes [3,224]
were unchanged across the four responses. Do not assign semantics to
those reserved bytes.

| TSF us | Before host ns | After host ns | RTT ns |
| ---: | ---: | ---: | ---: |
| 1103752 | 26405267981 | 26407532640 | 2264659 |
| 1126627 | 26428101044 | 26430381032 | 2279988 |
| 1149876 | 26451321302 | 26453565842 | 2244540 |
| 1172847 | 26474301804 | 26476501957 | 2200153 |

Counter delta 69095 us, host midpoint delta 69001570 ns. At nominal
1 MHz, the intersection of host-minus-TSF brackets is
[25301515981, 25303654957] ns (width 2138976 ns, before quantization).
This supports a monotonic 1 MHz disconnected counter consistent with
sampling within the command bracket; it does not prove sample timing,
frequency accuracy or clock semantics for an associated AP. No RF or
TWT update issued. `DEL_INTERFACE` is not exposed by this older #360
snapshot, so the overall harness exited nonzero after successful query.
Normal unbind/reset retired the native device with faulted false, stock
boot/firmware and wired route verified, lease released. This is a
positive MCU query receipt, not a full lifecycle smoke pass.
Exact evidence and harness copies are retained at
`qualification-20261205-genl/twt-342-20261210/combined-tsf`; generated
combined source and module were deleted. No #360 worktree changes.

## Associated setup dialogue and shared acceptance ownership

The public raw setup-to-firmware preparation path is removed. The actual
pending shared setup now reserves one host dialogue token inside its
original authority slot. Tokens are nonzero and distinct from retained
dialogues in the same association scope even across wrap; the token
alone is not a host lifetime identifier. No second agreement, token
counter, management packet slot, or firmware allocator was introduced.

The native dialog derives the exact individual implicit request from
the shared proposal, with exact representable mantissa/exponent and
256-us installation duration geometry. It preserves all negotiated
service flags and marks unqualified TWT Information operations disabled.
S1G is a non-robust action under the existing PMF policy; the service
period protection bit does not encrypt the management frame. The
original native management owner supplies the same TX slot, DMA/PID
ownership and actual publication/definite rollback gate. The dialogue
verifies the exact staged frame and current associated link/BSS and
pending ticket at arm. No response can join a private or rolled-back
request. The existing admitted management ingress supplies the original
frame and proof; wrong token/source/receiver, duplicate TWT IE,
malformed or duplicate responses cannot prepare firmware installation.

Explicit nonacceptance completes only the original setup with no
installation. Actual acceptance is recorded before validating its
parameters. The shared authority retains the observed peer-assigned
flow even if unrepresentable or conflicting, suppresses conflicting
service predictions and prevents reuse until qualified reconciliation.
Valid acceptance atomically moves the original reserved key to the
accepted flow while retaining Negotiating state and the original proposal
in its action. The subsequent firmware installation must match that exact
accepted result. Late acceptance retains its flow and uncertainty
without authorizing an expired installation. The existing MCU exchange
still marks possibly published results unknown, even when ACKed.

Code checkpoints c1a62075 (dialog), b6d7ea7b (shared authority),
89983bb7 (expanded admitted-response coverage). 11 shared, 27 MT7925
and 7 ath12k focused regressions exercise original PMF admission, exact
request geometry, rollback, nonacceptance, late acceptance, token wrap,
observed-flow conflicts, actual reservation and MCU outcomes.

The current #360 associated action transport validates BA bodies only
and chooses pairwise protection for negotiated PMF. Handoff on #360
requests category-aware use of that same physical slot for non-robust
clear S1G, not a second management transport. #341 was informed of
the general observed/accepted flow reservation contract. Actual
associated AP negotiation, firmware agreement installation, service
windows, wake/teardown, reset and #312 baseline remain physical gates.

## Concrete dialogue code generation, 2026-12-10 15:21 Warsaw

Request mode leaves the target wake time unset (zero); Suggest and Demand
retain the proposed TSF. The mode distinction is verified by independently
decoding the emitted request. See the IEEE 802.11 TWT element editor sample,
table 9-297 and target wake time field paragraph:
https://www.ieee802.org/11/email/stds-802-11-editors/pdfWfrAqBDNQm.pdf.

Exact disposable merge of `c540b0b46de05904ae10d406d50aff4a98f505ef`
and qualified #360 `f9e8cee5ba815d916d007eb32ab98c1935d4da17`:
tree `d3be0382523c758e280f8b406a0f4c40b6413d84`. Compile-only
function references instantiate the dialogue against the native
heap-backed `Authority<Arena<Slot>>`; no code is invoked or installed.
Kbuild/modpost passed, ABI manifest unchanged, 2048-byte stack gate
passed. New/arm/cancel/receive frames: 616/472/248/1352 bytes;
receive closures 904/8 bytes. Module/MT7925/MAC80211 maxima
2040/1064/1688 bytes (1429/402/455 functions).
Module SHA256:
`e459a51f08a2c2625b67f693b697e51541322a4ba980609f3c08274672824e79`.
The original compile receipt extraction failed only because Rust's
demangled spelling included angle brackets; corrected extraction and
the final independent rebuild both passed. Patch, ABI checks, stack
and build logs: `qualification-20261205-genl/twt-342-20261210/dialog-codegen`.
Disposable source and generated objects removed.

All 46 focused hosted tests pass (28 MT7925, 11 shared, 7 ath12k).
No live association, agreement installation or service-window evidence
is claimed from this compile-only checkpoint. #360 action transport
is still BA-specific; the handoff requests category-aware S1G
dispatch using its original management TX/RX owner. The #312 gate
is still blocked on #360 and #361.

## Shared packet retirement and guarded diagnostic probe, 2026-12-10 17:00 Warsaw

The recovered #342 checkpoint dba559cf868ecfccf82d6b64959b1df7e375ed51
unifies setup and teardown packet state in the original shared authority.
An admitted early rejection retains its flow/token until the original
management packet retires. Early acceptance reserves the peer-selected
flow but cannot install before packet retirement. Definite rollback,
late response, unknown completion and duplicate retirement retain their
original identity semantics. 55 focused tests passed (13 shared, 35
MT7925, 7 ath12k), with strict all-target/all-feature Clippy for all three.
Native compile-only merge with #360 454e137d8e9319079c49a6df112996bced578bd8
(tree fb5484c8a10eafd2654d6f8cf8441aa9d14ee642) passed Kbuild, modpost,
ABI checks and all stack gates. Setup receive 1256 B; module maximum
2040 B. Evidence: qualification-20261205-genl/twt-342-20261210/packet-join-codegen.
The recovered #360 transport now supports category-aware associated
actions and original RX origin receipts; its new receive API still
requires the corresponding hosted exchange fixture migration on merge.

The guarded diagnostic reader (e52afdd01c61f88e90722077b891423d40bf2ad3)
qualifies the exact firmware image hashes and boot epoch, verifies both
live command and diagnostic dispatch entries around two raw BSS-row
reads, and retains the original TSF BSS binding. BSS index is not the
hardware BSSID selector. Raw flag/flow/count equality is not an atomic
firmware snapshot, an installation receipt or a producer fence.
Four additional diagnostic regressions and strict MT7925 Clippy passed.
The reproducible disconnected native probe patch is 319409469d5ee1d53b01d75a90713bf8e178f75d.
Combined tree 42592a71c7d4a214dcd31eeda197966e4e9facb1 passed exact
Wyse ABI/Kbuild/modpost and stack checks (2040/1256/1688/1416/520 B);
probe/reader 1064/1000 B. Module SHA256
120ce5be9016213e7a11b446ce8703c0f8a3e1a960a780474a829eefc811a9d2.
Evidence and smoke harness: qualification-20261205-genl/twt-342-20261210/native-diagnostic.
Wyse was leased by #378 when the build finished; no hardware action
was taken. The probe must be rebuilt from the exact recorded tree and
patch for the next exclusive lease. #312 remains the association gate.

## Physical guarded BSS observation and exact native packet receipt — 2026-12-10 19:38 Warsaw

The original read-only disconnected-BSS probe has now executed on
physical Wyse, under exclusive lease DmrwFEDI. Exact source was the
merged tree ff9511fe2b88062bb67559ae5da51329c0c1414a, TWT d54799ce
and #360 5249af05, with the original diagnostic probe patch and
compile-only serial-aware codegen references. Native Kbuild/modpost
and exact ABI manifest passed; all 2709 measured frames below 2048 B
(maximum 2040 B). Module SHA256
57080366c204a606f19154dab4bd7b54cf2daf9cde69a7e2f57c51c3b81e6059.
The actual native device boot acknowledged the receive-only regulatory
transaction. The guarded image hashes and both live firmware dispatch
checks passed on each sample. Original interface WCID 19, BSS 0,
device generation 1; both paired samples match. Four raw 40-byte rows
were byte-identical:
0000000000000000000000000000000067452301000000000000ef000810230226be09e0ffff00ff
(row SHA256 da38c757812938a1a1b8fb3d6fa804a227e4e6e4784c2a00e75b0350930fd239).
Agreement flag 0, flow selectors ff/ff, count 0; this is a disconnected
idle observation, not an installed agreement or atomic firmware snapshot.

The general interface smoke reached FIRST_BIND_PASS but later returned
EOPNOTSUPP on the old association frontend's interface operation.
Native unbind/reset completed with MCU 1, other RX 0, rejected 0,
terminal 0, faulted false. Both preflight and final stock/firmware
verification passed, restored 7.4.0-rc1-2-cachyos-rc, wired route
10.1.0.128 from 10.1.0.221 via eno1, original firmware SHA256
8eb46014d2a6b4124472eee7476d995008a6f40b1daffef87eb42f30d98699e1
(patch) and
23ff53b4bb639b30481e2e06bb1688569ad1ba971b897936db539882abfbd120
(RAM). No persistent installation record was created. Lease released
after exact stock verification. Physical log SHA256
0a86625b24a2ea60f204af62440b7b2fe1e6c0472af9bc036be3bf2b93893b15.
Receipts: qualification-20261205-genl/twt-342-20261210/packet-serial-20261210-1911/
(source.txt, force-twt-codegen.patch, module.sha256, stack.log,
abi-before.log, abi-after.log, physical.log, physical/).

Shared packet lifecycle now distinguishes logical Reserved,
Private(serial), Visible(serial), and Retired(serial). Binding and
private discard require the original native slot; rollback alone
does not release that slot. Wrong receipts cannot release another
packet or authorize a later agreement installation. The pure
MT7925 HostPacket bridge matches the actual management_tx::Receipt's
original link, action class, clear-key policy and exact frame body;
the native owner still owns the DMA/PID terminal join. It borrows
the original setup or teardown, not a second protocol state.
The actual production station reservation, publication and terminal
callback integration and admitted S1G ingress remain #360/#312
gated; handoff #360 comment 7596568358. The bridge and original
MCU receive-origin fixture require the #360 associated-action
and ingress APIs; validate against the exact combined tree.

Final combined runtime c51b732c07feb09fede921b7773cd640d6063267,
test-only split 99b4993b489e3404f96a79686710aef547d3383e, #360
5249af059abf0ead5ee9d8ac02749b3759798f75; merge tree
f48b3fb7727ea6586ce8e42ca93ea7cd2cae4c69. Native compile-only
HostPacket closure instantiation against the qualified Wyse ABI
passed Kbuild/modpost; all ABI digests unchanged. Stack maxima
2040/1256/1688/1416/520 bytes, across 2685 measured functions
(module/MT7925/mac80211/cfg80211/ieee80211). Final compile-only
module SHA256 8ee432dea9c6f77949dee811891db105c08c079d1e7f518f022c338df25569fa.
Existing nonallocatable stack metadata warning only. Strict focused
two-crate Clippy passed with no lint exceptions. The new tests exercise
foreign native action receipts and real slot rollback, terminal discard,
replacement and original-serial retirement. The unified MCU exchange
fixtures now preserve the actual #360 receive namespace and sequencer;
legacy responses cannot satisfy unified transactions. Exact source,
patch, ABI, stack, module digest and hosted logs retained in the
receipt directory above. This compile-only bridge qualification does
not substitute for actual station callback and associated RF testing.

Final combined hosted regression: 13 shared + 41 MT7925 = 54 passed.

## 2026-12-10 — reconciliation and device receipt ownership

843c1269 closes two premature release paths: NoEffect cannot free a
peer-observed flow or possibly delivered host setup; fencing cannot
discard a private/visible original native packet before its terminal
join. Explicit peer/firmware reconciliation remains necessary.
a2aa0bbc adds an armed MCU command lifecycle to the same authority.
The guarded producer checks the exact pending action, deadline and
ownership, then arms and commits at the doorbell. The separate terminal
join records either definite prepublication rollback or potentially
visible uncertain outcome. No authority borrow spans the sleepable
response wait. Unsolicited RX may close a flow while the command is in
flight. Neither fencing nor completion discards an armed waiter.
An ACK is still not installation evidence.

44f8a1ee adds the bounded device-wide Owner with one auxiliary receipt
slot per original shared authority slot; no independent agreement
table, token allocator, native packet slot or serial allocator.
Setup/teardown TX receipts route by original association, class, key
policy, body and packet serial, including terminal events after close.
Admitted setup RX routes by original association and live token;
early acceptance retains the candidate until terminal TX join.
Peer teardown closes the exact flow. Pause/resume retains the original
setup encoding, and local termination requires its actual management
packet before firmware deletion. Receipt reaping follows shared
authority retirement rather than numerical slot reuse.

67ba3c63 makes the original association an explicit producer
qualification. A live setup/resume/pause requires current association
evidence; closing termination accepts only the cleanup route and
revalidates the retained native registry binding. Kernel submit enters
station-operation -> association producer -> Core -> native registry,
with no association/Core lock held across the MCU wait. The frontend
must construct the current Associated under these existing owners;
the compile-only instantiation is not a new production mutex or proof.

Combined runtime 67ba3c63 + #360 2abcb684, merge tree
881c306c8005e9e26d97c9d70d37bcc1c06b0cc8. All 74 focused hosted
regressions passed (17 shared, 50 MT7925, 7 ath12k); test-only
3d59943d passes strict focused three-crate Clippy and the changed
association producer-gate regression again. Native command split
and initial concrete device-owner instantiation both passed the
exact Wyse Kbuild/modpost and ABI hashes; maxima
2040/1256/1688/1416/520 bytes. The final gate instantiation is a
separate build. Receipts:
qualification-20261205-genl/twt-342-20261210/reconcile-20261210-2001/.
Existing physical BSS observation remains valid for the previous
disconnected diagnostic; no new RF or physical TWT test this turn.
Actual station/Core reservation/arm/finish and admitted S1G RX
dispatch require #360; associated physical #312 requires #360/#361.

Final producer-gated owner native codegen passed exact Wyse
Kbuild/modpost, with unchanged ABI receipt before and after the
build. All 2712 measured functions passed 2048 B stack cap;
maxima 2040/1256/1688/1416/520 B. Module SHA256
7c58ef5ec01643e93aac7ea12a64eb56417287011d050ebd13e9aec34bc82ea8.
Compile-only patch force-final-owner-codegen.patch and final-native-*
receipts preserved in the same qualification directory. Removed
all disposable source and module output directories. #360 handoff:
https://github.com/codeandsolder/wireless-redox/issues/360#issuecomment-7598255710.

## Exact asynchronous publication and eight-entry firmware scheduler — 2026-12-10 21:30 Warsaw

301be3f2 retains the exact application across the original guarded
MCU publication and joined waiter. An unissued or definitely
unpublished command cannot complete setup/pause/resume/delete;
a different resume target cannot substitute for the original
confirmed schedule. Paused termination without a new table delete
requires confirmed absence and the original peer-close/packet
retirement evidence. Combined #360 984d5c2a, tree
58a35937e7e79f2679d5c757f42e58594d28fcad: 75 hosted regressions,
strict three-crate focused Clippy, exact Wyse Kbuild/modpost/ABI and
all stack frames under 2048 B (maxima 2040/1256/1688/1416/520 B).
Module SHA256 da510956d711340c229e95eeb1ed0f82f79e4bd921524a3af2aecbe2f7ef0a5f.

Recovered the original August 2026 decrypted CRAM/DLM/patch
using the existing PP16 Ghidra project and exact startup dictionary.
The prior unconfigured Ghidra failure is superseded by successful
read-only instruction exports. Source CRAM SHA256
57ededf01a7695f8dd43184387b46e63b98b8026760c65ded267a51769543c03,
DLM SHA256 83879f4f7ecc02ba1ffe3747f64126a56b51acfa9c3af25d966208db485d85b5.
Asus analysis evidence:
analysis/mt7925-twt-342-20261210/firmware-publication-20261210-2050/
(command-and-state-decoded.txt, command-dispatch-decoded.txt,
interval-shift-decoded.txt, input.sha256, evidence.sha256).
The original read-only project is in analysis/mt7925-ftm-20261207.

- Unified command 0x14 dispatch at 0x0221bfc4/0x0221bfc8 leads
  to 0xe002e834. Tag-zero handler 0xe002e822 calls
  0xe0099ee4 -> 0xe009abc2 then returns zero unconditionally
  at 0xe002e82a. 0xe009abc4 loads TLV+4 (table index) and
  0xe009abc8..abca rejects values greater than 7 before allocation.
  0xe009abe2..ac38 allocates 0x30 bytes, sets internal message kind
  0x16 at +8, copies 0x20-byte TLV to +0xc, stores original
  origin byte at +0x2c, and passes to queue thunk 0xe009be56.
  A result ACK is not evidence that the worker installed the
  agreement; even the out-of-range ingress path returns zero.
- Asynchronous message consumer 0xe009b878 handles kind 0x16
  at 0xe009b972, loads global base 0x02264300 and calls
  0xe009ae56. Initialization at 0xe009a1e4..a282 clears
  8*0x50 bytes and seeds the row identities +0x2b = 0..7.
  Subsequent scheduler arrays at +0x280/+0x320 are distinct.
  Actual add at 0xe009af40..af5e rejects index >7 and uses
  stride 0x50; 0xe009afb6 copies configuration, and
  0xe009b068 writes valid=1 at +0x20 before the subsequent
  scheduling calls. Actual delete code 2 at 0xe009af08..b2da
  checks the same row and clears valid at 0xe009b280; stale
  copied bytes may remain. The Windows host planner's 16
  entries are not the firmware scheduler's eight-row capacity.
- Copy helper 0xe009ade8..ae54: row +0x10/+0x14 original 64-bit
  TSF, +0x18/+0x1c interval, +0x20 valid, +0x21 own-MAC,
  +0x22 peer/group u16, +0x24 duration us u32, +0x28 flow,
  +0x29 allocated scheduler-context selector, +0x2a BSS,
  +0x2b table identity, +0x2c role, +0x2d parameter bitmap.
  Duration is TLV+0xa shifted by 8 normally, by 10 when
  bitmap bit 7 is set (not emitted by the supported native
  individual codec). 0xe009ae3e calls patch helper 0x0090d2d8,
  confirmed 64-bit left shift of mantissa by exponent; ingress
  validation 0xe009a108 checks shift width and reversibility.
  Dynamic next-window fields at row +0..15 are initialized
  by 0xe009a6aa and advanced by 0xe009a75e. Do not equate
  them with the original negotiated TSF or observed RF wake.
- Archived idle DLM 0x02264300..0x02264580 contains exactly
  640 bytes, all zero except the seeded eight row identities.
  SHA256 02f5ca3eb88f7138ba4475769f277109c5d8cb95525821bcecd219a0462e68e3.
  The independent 4*40-byte BSS summary is not the scheduler
  agreement table and cannot prove an installed configuration.

2e1b6a05 corrects the native device-wide capacity to eight, adds
the paired guarded read of an original global row via the Port,
retains the exact published Record and BSS incarnation and joins
observations only against that publication. Raw copied fields are
compared independently of moving next-window timestamps. Invalid
index, mismatched digest/dispatch, wrong row identity, unavailable
read, foreign BSS/slot, changed valid/configuration and unknown
record encoding cannot produce a positive match. Two identical
reads are not an atomic snapshot or an ABA/producer fence.
Vacancy is not peer teardown; matching configuration is not RF
service. Caller still establishes ordered evidence and physical
completion. 6a50e227: all 54 MT7925 TWT hosted tests passed,
including independent wide interval vector and eight-slot bounds.
2d8fcd25 adds a reproducible disconnected native probe patch,
reading all eight rows without issuing an agreement command.
Exact native build and final lint qualification tracked in
qualification-20261205-genl/twt-342-20261210/publication-20261210-2050.

Final scheduler fixtures 60618686: 54/54 tests and strict focused
Clippy passed on the new main plus #360 984d5c2a; const-only
decoder adjustment and fixture lint corrections have no runtime
semantic difference. Native probe built from 2d8fcd25 combined
with 984d5c2a using the exact probe and compile-only references:
module SHA256 06d3a5c3c914f8e6f6fbf24507a1646bf8b7845ac65252bb345f97a80300be63,
ABI before/after identical, all 2756 measured frames within 2048 B
(maxima 2040/1256/1688/1416/520). Retain source/patch digests
and Kbuild/stack/ABI/test receipts in the publication-20261210-2050
directory.

Additional independent queue proof: thunk 0xe009be56 loads the
captured indirect function pointer at 0x00829bb4 (0x008491ce),
moves the message pointer to a1, sets queue selector a0=0 and
sets a2 based on the original origin byte. ROM at 0x00849230
branches by a2; 0x00849256..9270 appends a message to the
12-byte queue record (head/tail/count), while 0x00849274 invokes
0x00849058 for the alternate delivery path. This corroborates
that the unified command is not synchronous scheduler completion.
No software poll of a copied row or mere queue count qualifies
as an actual completion/fence. The ROM and thunk exports and
script are included in the analysis evidence digest.

## Physical scheduler table observation — 2026-12-10 21:40 Warsaw

Native read-only probe on Wyse under exclusive lease q4kCmkQG,
source 2d8fcd25 combined with #360 984d5c2a, tree
c5f81dac720877c947f3dfe1bd8f354221727e4e, module SHA256
06d3a5c3c914f8e6f6fbf24507a1646bf8b7845ac65252bb345f97a80300be63.
Actual native receive-only firmware/regulatory boot passed.
Both live image/dispatch guards and original BSS binding passed
for every one of eight rows. WCID 19, BSS 0, boot generation 1.
Sixteen 80-byte reads: each pair byte-identical, valid zero,
row identities 0..7 at +0x2b; complete first/second 640-byte
table exactly equals the archived decrypted DLM capture,
SHA256 02f5ca3eb88f7138ba4475769f277109c5d8cb95525821bcecd219a0462e68e3.
This physically confirms the disconnected scheduler table geometry
and read mechanism, not active-row semantics or on-air negotiation.
The harness reached FIRST_BIND_PASS; its later generic interface
operation remains EOPNOTSUPP on this baseline. Native retirement
MCU 1, other RX/rejected/terminal 0, faulted false. Both stock and
firmware verification passes recorded, original stock kernel
7.4.0-rc1-2-cachyos-rc restored, wired route through eno1, lease
released, no installation record or agreement command issued.
First harness invocation was denied because the saved script is not
executable; corrected by explicit bash, no device action on that
first attempt. Full physical log SHA256
e404cd62e7e191e60b3447a3f85390cd7326ba213ffae3fe30edce602cf5f91d.
Receipts table-physical.log, table-physical/live-scheduler-table.bin,
row-validation.txt, native/hosted build receipts in
qualification-20261205-genl/twt-342-20261210/publication-20261210-2050.
Removed disposable source/module trees (~106 MiB) and copied Ghidra
project; retained exact raw and disassembly evidence.

## Exact operation, scheduler timer ownership and boot retirement — 2026-12-10 22:24 Warsaw

b893365e/a9667d5a issue a private-construction Publication from the
exact joined command and bind the actual guarded read to it. An
observation from a retired pause cannot satisfy a later byte-identical
delete on the same row, BSS and association. Current main 4c911e43,
combined #360 8af02052 tree 63071286085ef2040d66d9fdaf3810ec7a187cfa.
83 hosted TWT regressions (11 ath12k, 17 shared, 55 MT7925), final
strict Clippy and exact Wyse native Kbuild/modpost/ABI passed.
All 2738 frames <=2048 B, maxima 2040/1256/1688/1416/520.
Module SHA256 ddaa5e0ecf6511518217aa35aecc2ccbf53c0a9ba722186fc9b5a52732ea3da1.
Reproducible source, compile-only patches, stack/ABI/hosted logs:
qualification-20261205-genl/twt-342-20261210/operation-proof-20261210-2145/.

Further decoded firmware scheduler state (same original August
CRAM/DLM/PP16 exports in firmware-publication-20261210-2050):
- 0xe009a50c..a552 allocates one of eight contexts (global base
  +0x320, stride 0x80, allocation byte +0x10). 0xe009afee..b01a
  stores original own MAC +0x15, peer +0x74, BSS +0x17, role
  +0x14, flow +0x7c; 0xe009b05e stores row pointer +0x68.
  0xe009a59a..a628 updates reference count +0x16; context ID
  +0x7b seeded at initialization. Pointer is firmware address,
  not a host identity; lookup 0xe009a3c0 by peer+flow can share
  a context. A matching allocated context is distinct from a
  copied valid row and from a queued timer.
- 0xe009a960..a9de and 0xe009a9e0..aa56 use two per-radio heaps
  at global base +0x720, stride 0x208; 0xe0099ee8..a104 uses
  at most 32 entries of 16 bytes, count at +0x200. Copied timer
  deadline at entry +0/+4 and pointer at +8. Insert/remove
  compare full 64-bit deadlines and exact event pointers.
  Embedded row timer at +0x38 has deadline +0/+4, kind +8,
  row pointer +0xc; 0xe009aa58..abac initializes these and
  calls heap insertion. Initial window calculation at
  0xe009a6aa..a75c includes a 0x13ff-us proximity threshold;
  avoid assuming the next window is the original target.
- Timer callback 0xe009a7da..a95e enqueues internal message
  kinds 0x18/0x19/0x17 for embedded kinds 0/1/6 and only
  subsequently pops the heap (0xe009a8b8). The queued message
  holds the embedded timer pointer; worker 0xe009b8da..b970
  and 0xe009ba3a..baea follows its row pointer, reads current
  context and can advance/reinsert it. No host incarnation in
  that pointer. Correct prior queue-path description:
  0xe009ac2c sets a1=1 before calling 0xe009be56, as does the
  timer callback; both reach the deferred append path a2=0
  of ROM 0x008491ce. Origin byte at message+0x2c is separate.
  A delete can race with a queued timer; an empty heap or
  valid=0 does not prove producer retirement.
- Control 3 at 0xe009b684..b794 checks that no valid row
  matches peer/BSS via 0xe009a322, then changes peer/BSS and
  global scheduling flags. Control 4 at 0xe009b796..b874
  clears the entire 0xb38-byte scheduler from 0x02264300,
  then calls 0xe009a204 to initialize it. It is not a
  per-BSS cleanup and is not qualified to drain already
  queued pointer callbacks. Do not issue it for one flow or
  use an ACK as a fence.

bfd1dafa adds diagnostic/scheduler.rs: paired exact row/context
and both bounded radio heap reads. Check original index/identity,
context allocation/reference count/own MAC/peer/BSS/flow and
back-pointer, retain timer deadline, position, duplicate references,
changed counts/pointers, unavailable or unsupported reads.
No device-provided pointer is dereferenced. Distinguish exact
linked timer from merely observed membership; no absence-based
completion/fence. Kernel guarded access holds the IRQ/remap lock
one register read at a time under original live Port/station owner.
56 hosted MT7925 TWT tests passed; 01d182a9 fixes const-only lint
and binds Owner to exact native Epoch as well as shared unique
authority epoch. Foreign device/reset registry cannot enter the
device owner even if the provided association is valid elsewhere.
940b6cbb adds retirement under original DeviceRetirement token
after enclosing frontend peer/interface/status joins, closing
admission and retaining any unjoined original native management
or MCU waiter. Partial eligible retirement is permitted on an
otherwise failed final join; no new work admitted. Probe patch
3088a568 reads all eight disconnected rows plus selected context
and both heaps; final native and hosted qualification tracked in
the same receipt directory. #360 claims the overlapping Device
and station callback files; integration handoff:
https://github.com/codeandsolder/wireless-redox/issues/360#issuecomment-7600653950.

### Scheduler receipt storage and final native gate (2026-12-10 22:41 CET)

The initial live scheduler probe exceeded the native stack gate:
observe_scheduler 2680 B, probe 2088 B. The correction at 91517d67
makes the row/heap capture caller-owned Scratch; samples borrow
that storage, and the kernel allocates it once on the heap.
No stack limit relaxation or loss of observation fields. Exact
published scheduler observation carries original operation receipt;
role, active row and index must match before linking a context.
48c87a3e adds role and stale-operation regressions, 84792f36
checks the original active row and exercises the linked-timer path
in the real probe; e3b25356 splits the independent fixture tests.
Final 59 MT7925 TWT dialog tests and strict targeted Clippy across
MT7925, mac80211 and ath12k pass. Shared/ath12k 17/11 tests were
unchanged since the preceding combined run.
Native qualification tree 630ff6bdf595e633f2a087292c260b5bd2b602eb
(84792f36 + #360 8af02052 plus scheduler probe and retained
compile-only references); module SHA256
1d504fc6de5093634a2e8bc518e208f2a82f08cf3da5abea6ede12d7f2f29904.
All 2785 measured frames <=2048 B, maxima 2040/1256/1688/1416/520.
Scratch-path preceding measured frames were 696 B for observe_scheduler,
1016 B for probe, 680 B for read_published_scheduler. Before/after native
ABI hash lists identical. Receipts under operation-proof-20261210-2145,
final-native-* and final-split-*.
Integration handoff updated:
https://github.com/codeandsolder/wireless-redox/issues/360#issuecomment-7601462609.

### Physical scheduler diagnostic (2026-12-10 22:43 CET)

On actual Wyse, module 1d504fc6de5093634a2e8bc518e208f2a82f08cf3da5abea6ede12d7f2f29904
booted the native firmware, acknowledged receive-only regulatory setup,
and passed first bind. Two passes for each of the eight original
80-byte slots (16 observations) match byte-for-byte; concatenated
640 bytes equal the archived August DLM
02f5ca3eb88f7138ba4475769f277109c5d8cb95525821bcecd219a0462e68e3.
Every observation: WCID 19, generation 1, BSS 0, correct row index,
valid=0, context 0 unallocated/refcount 0, null back-pointer,
both paired radio heap counts zero, TimerPresence::Absent, no linked
timer. Raw rows and assertions in scheduler-physical/scheduler-rows.bin
and row-validation.txt, full physical-bind.log and scheduler-physical.log.
Native retirement faulted=false; stock kernel/firmware verification
passed before and after the probe. Generic smoke harness exit 161:
the interface operation remains EOPNOTSUPP (-95) on the #360 baseline;
the scheduler read-only test itself passed. No RF association or active
timer/negotiation or same-boot producer fence claimed. Hardware restored
and lease released; associated test still depends on #360/#312.

## Radio scope, closing publication and retirement — 2026-12-10 23:15 Warsaw

The actual scheduler ingress at 0xe009ae8c..ae9e rejects own-MAC
selectors above 31; this is narrower than the generic BASIC BSS
selector. The TWT target now rejects 32..63 before sending a setup
action. The decoder names controls 4/5/6 GlobalReset/RadioSuspend/
RadioResume and no longer supplies a misleading per-peer reset
encoder. Control 4 clears the entire scheduler. Control 5 at
0xe009b2e4..b494 changes the context state and drains the selected
radio's whole timer heap (0xe009b45e..b464). Control 6 at
0xe009b496..b682 has both a state-4 retarget path and a whole-radio
heap drain path. Neither is a general individual pause/resume
operation. Control 3 also changes global power flags. Retain the
original independent add/delete protocol and do not emit these
destructive controls as a shortcut.

The original context/timer association is now checked against
the acknowledged BSS radio, including rejection of an unresolved
radio as a positive linked timer observation. Raw timer membership
remains available as diagnostics for either physical heap. A
joined publication can be reconciled against the exact retained
Closing BSS incarnation (including an add racing peer teardown);
standalone TSF/diagnostic access and new operations still require
active admission. The kernel checks the exact publication before
and after the read under the original station operation gate.
After physical device retirement, one retained packet/MCU owner
no longer blocks joining unrelated higher-index agreements:
retire each independently and return the first failure if any.

Additional firmware execution ordering, from the exact archived
ROM and PP16-decoded patch, not a physical active-flow result:

- Queue 0 is the circular list at GP-0x1114 = 0x022116ec,
  next/prev/count at +0/+4/+8. The archived idle list is
  self/self/0. Both agreement command and timer pointer messages
  append via 0xe009be56 -> 0x008491ce. ROM slot 0x00829bb8
  resolves to 0x0084927c.
- 0x0084927c..92c6 unlinks and decrements the queue count before
  calling 0x00849058 -> 0x008ffe08 -> 0x0090208e. That dispatcher
  selects a callback via the internal message kind at +8 and
  calls it at 0x009020d2. Thus an empty queue can coexist with
  an executing callback; neither queue count nor timer heap
  absence is a completion receipt.
- For recognized unified commands, 0xe002ef64..f0a0 dispatches
  the handler at 0xe002f076. On the normal zero-return branch,
  when ACK flags request it, 0xe002f040 calls 0xe002ef1c,
  which builds the result and submits it via 0xe00850e6 at
  0xe002ef56. The dispatcher then releases the incoming command
  and calls the deferred queue drain through 0x00829bb8 at
  0xe002f094..f09c. Result submission precedes this drain.
  A subsequent command on the same serialized firmware worker
  is a candidate for ordering the prior drain, not yet a
  qualified same-boot producer fence: establish actual handler
  serialization, timer cancellation versus ISR enqueue, and
  whether a stale callback can reinsert the old timer.
- Timer callback 0xe009a7da takes the interrupt exclusion
  primitive via 0x008299dc; it enqueues the timer pointer before
  removing the heap root and releases exclusion via 0x008299e0.
  Context release 0xe009a554 clears allocation/state but leaves
  stale copied selectors/back-pointer; requiring a null pointer
  after every delete would incorrectly reject legitimate release.

Read-only analysis evidence on Asus:
analysis/mt7925-twt-342-20261210/queue-fence-20261210-2300/
(queue-fence-decoded.txt, barrier-decoded.txt,
queue-dispatch-decoded.txt, scripts and evidence.sha256).

Integrated hosted regressions at 68047526 + #360 63f9b5f1:
61 MT7925 TWT dialog, 17 shared TWT and 11 ath12k TWT tests
passed; final retirement/closing-publication refinement reran
all 61 MT7925 cases; strict three-crate focused Clippy passed.
The original standalone main combination still lacks #360's
management interfaces; use the combined tree. Exact final
hosted source tree aae8fcb80ad6d756b651a4ec617ecb425d5def0a.
Receipts: qualification-20261205-genl/twt-342-20261210/
radio-scope-20261210-2254/. No new physical active-flow result.

Final native qualification of the same runtime tree aae8fcb80ad6:
exact Wyse Kbuild and modpost passed; before/after kernel ABI
manifests identical; 2800 measured stack frames at or below 2048 B,
maxima 2040/1304/1688/1416/520 B. Module SHA256
4e8adda441f634084455fa541700c88f7d54040b27b1e8e32c78a76069ca4461.
Only expected non-allocatable .stack_sizes modpost warnings.
The final-native-* receipts retain the build evidence. Disposable
combined source and module output trees removed after verification.

## 2026-12-11 — reconciled source and real publication dependency

Recovered archived a44b523d cleanly on published main fae7df3946780d7b
at 41c0ed5f. Added 41 explicit ownership/observation must-use reasons
at f40a34e2. Standalone hosted compilation on that baseline reproduces
missing management_tx::{ActionClass,Purpose}; the native producer also
requires #360's original Association::with_producer/Producer API.
A real publication-only #342 -> #360 prerequisite was installed in
the coordinator publication-gates registry; the resulting graph has
no cycles. No dependency on associated RF acceptance #312 was added
to software publication. #432 retains physical acceptance. Do not copy
an unaccepted #360 branch into #342 or invent a second producer owner.

Combined committed #360 dad6bd90a9b3f2aec2d3edb3aaa5b2afa658a08f
and #342 41c0ed5f, tree 77c60fa4971af1047cd1892a5966a675afb7131b:
89/89 hosted TWT tests (61 MT7925, 17 shared, 11 ath12k) passed.
Exact prepared Wyse kernel Kbuild, including the archived compile-only
force-codegen.patch in a disposable tree, full native module link and
modpost passed; before/after ABI manifests identical. 2864 stack frames:
ieee80211 73 max 520 B, mac80211 459 max 1688 B, cfg80211 263 max 1416 B,
mt7925 501 max 1304 B, module 1568 max 2008 B. Largest TWT-specific
frame 1992 B (original Agreements::start). Module SHA-256
03c0f0ec481c8c15ea61cc0e0353e41c1ff9b3e39bc027999118ccd5407ad261.
No physical operation. Disposable codegen patch reversed and native
tree and output removed after recording receipts.

Final combined lint tree 2110a3878e8b5dbca75c4a3cce4cdca916a322f5
uses f40a34e2 + dad6bd90. Full source policy identified #360-only
handwritten allow attributes in cfg80211/tests/network_evidence.rs:2
and mt7925/tests/support/mcu_rx.rs:24; handed to the #360 owner.
Standalone #342 preflight passed all 666 Rust files and dependency
checks, with no new lint suppression. All final publication checks
must run on the actual accepted #360 baseline, not this disposable
combined tree. Receipts under issue-campaign-20261205/worker-build/
wr-twt-mt-reconcile-20261211-0114 on Asus.

### Reconciled strict lint receipt

Exact scoped strict Clippy (all configured warning, correctness, pedantic,
nursery, panic, safety, and must-use lints) passed on the disposable
combined tree fb23f6481f5c1da890d92a47ac5c149f047c3958, joining this
issue's ca53c1f3 with #360's reconciled 2d4e30da. The earlier stale CNM and
HMINFO lint failures are absent in that reconciliation. Standalone
shared source preflight also passed. The combined full source-policy
check still requires #360's owner to resolve its inherited handwritten
allow attribute; this is covered by the explicit #360 publication
prerequisite, not a local policy exception.
