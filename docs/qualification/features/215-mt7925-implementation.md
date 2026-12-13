# MT7925 CNM observation implementation (#215)

The native cnm_residency module decodes unified unsolicited event 0x29
with four-byte BSS prefix and inclusive tag-zero length 8. It preserves
the original flag, quota and opaque bytes; unknown TLVs remain available
in the borrowed event. Wrong lengths, duplicate known tags and malformed
suffixes reject the complete event before attribution.

## Evidence and ownership

August firmware constructor e0029628 writes the BSS at buffer+0x2c,
tag 0 at +0x30, length 8 at +0x32, absence flag at +0x34, quota at +0x35
and sends EID 0x29 with the existing unified event transport. The observed
flag/quota pairs are (1,2) and (0,0). Neither quota units nor actual RF
residency or packet delivery are established by those bytes.

The owner binds an active Registry interface incarnation, its activation
revision, and the separately supplied negotiated link lifetime. The
receive owner must capture before deferral and fence firmware and queued
RX before reuse/rebinding. The receipt carries the original host Stamp,
unique ingress serial, binding and raw known fields. The wire sequence
is not a unique identifier. Old epochs, replaced BSS slots, old activation
revisions, conflicting duplicates and backward observations cannot replace
the latest qualified record. Identical flag values in different receipts
are distinct observations. The shared telemetry adapter emits Residency
state 0 for absent and 1 for present, with raw quota as detail; unknown
flags are not mapped. Actual scope and recorder ownership remain with the
driver. No transmit permission, firmware write or adaptive policy is created.

## Native trace replay

Six archived trials on Acer:
`/home/jan/firmware/wave7/trials/20261120-secondary-ap-guard8/client-validation/0498-20261122-{094140,100700,104300,105930,111110,113200}/client-kernel-trace.txt`.

Replay the complete original capture files; do not filter trace rows
or create a synthetic receive ring. On Asus, using the existing Acer SSH
alias and the managed Rust compiler wrapper:

```sh
sccache-runtime --host-toolchain --leased-intermediates -- \
  cargo build --locked -p wireless-mt7925 --example cnm_residency_replay
set -o pipefail
ssh acer 'set -e; root=/home/jan/firmware/wave7/trials/20261120-secondary-ap-guard8/client-validation
for tag in 094140 100700 104300 105930 111110 113200; do
  printf "TRIAL %s\n" "$tag"
  cat "$root/0498-20261122-$tag/client-kernel-trace.txt"
done' | target/debug/examples/cnm_residency_replay
```

The parser checks each original boot/clock envelope, optional candidate
module provenance and matching verification boot, all CPU entry and
loss/read counters, total and per-CPU row counts, monotonic per-CPU
timestamps, and successful trace cleanup. CNM raw header/handler pairs
must retain the original task and CPU. Successful scan correlations
require the original EID14 header, basic TLV, completion callback and
both trailing TLVs in the original worker context, accounting for the
full logged receive extent. A subsequent scan can start before the
preceding completion's suffix is delivered. Conflicting duplicate fields
are rejected. An unfinished request is not counted as a completed scan.

The scoped replay also accepts concurrent original CNM headers on
independent task/CPU contexts, rejects ambiguous same-context overlap,
and preserves every raw BSS/flag/quota combination. Unknown flags do
not become present or absent. The historical four-event motif is ordered
and measured by original raw receive timestamps, not callback order;
tied timestamps cannot establish a motif. Scan correlation uses only a
fully matched callback strictly preceding the first raw CNM receipt.
An unmatched motif is counted without fabricating a scan association.

Original file digests and qualification logs are retained on Asus under
`/home/jan/build/wireless-redox/quality/cnm-resume-20261211-0415` (current
scoped main-only replay) and the earlier
`/home/jan/build/wireless-redox/quality/qualification-20261205-genl/mt7925-cnm-replay-215-20261211`.

This is a reconstruction of logged fields, not a byte-complete packet
capture. Reserved bytes, source/destination selector, and actual link
incarnations were not logged; placeholders are used only for offline
payload decoding through the same TLV decoder as live ingress. No event,
ring, epoch, station or link authority is synthesized. All 2,738 EID41 raw headers pair with decoded trace
records (maximum 34 us), from 1,119,141 original trace rows; 1,309
absent, 1,429 present, no unknown flags. 169 successful scan completions
pair uniquely to EID14 (maximum basic TLV-to-callback 27 us); three
aborted completions excluded, one unfinished request.

| Raw BSS | Flag | Quota | Count |
|---|---:|---:|---:|
| 0 | 0 | 0 | 1342 |
| 0 | 1 | 2 | 1240 |
| 1 | 0 | 0 | 87 |
| 1 | 1 | 2 | 69 |

| Motif | Count |
|---|---:|
| 600–620 ms | 55 |
| >1200 ms | 6 |
| Other | 2 |

Narrow motif onset min/median/max in microseconds:
MCU EID14 to raw CNM receipt 1037260/1039720/1044923;
MCU EID14 to CNM handler 1037262/1039722/1044924;
API completion to CNM handler 931460/936761/944429.
The raw receipt anchor does not identify the internal scheduler trigger.
Five CNM decoder/owner regressions and twelve complete-trace replay
regressions passed on the scoped main-based checkpoint, including
independent receive contexts, same-context ambiguity, unknown raw
values, original receipt ordering, and later-scan exclusion. Strict
focused all-feature Clippy passed. All historical motif counts and
delay statistics were reproduced; zero narrow motifs lack an earlier
scan callback. These are temporal correlations, not a proved trigger. The integrated
receive-origin and associated-link qualification remain separate.

### Original trace origin

The independent replay-origin recovery at `3541ff18` corroborates
driver/callback PHY with the original threaded NAPI actor label (NAPI
ID, not ring or queue ID). A sleepable driver scan entry is paired with
the subsequent laboratory request in the same original task, allowing
CPU migration but not equal-time cross-CPU ambiguity. The six complete
original captures contain 173 original requests, including eight CPU
migrations (maximum entry/request delay 12832 us), five phy0 trials and
one phy1 trial. All earlier raw CNM counts, scan correlations and motif
timings reproduce. A mixed trace PHY or unpaired request is rejected;
this is trace provenance, not physical producer or device identity.

Evidence: Asus `/home/jan/build/wireless-redox/quality/cnm-origin-20261213-7fe4`
(SHA256SUMS digest e728d4159ca44c5d0618cb2747e625f4d3c31c87b49da8429f1016f37dd51be1). Original replay source, per-trial
independent analysis, and complete replay output retained there.

## Diagnostic wire and text qualification

The fixed read-only diagnostic request encoder and original response
decoder are recovered from `integration/mt7925-ser-cnm-20261211` at
72a6af5cf1fc206456c584bbcd611fcf8ab81054, without importing unpublished
mailbox or station lifetime code. Stock idle, stock associated, native
idle and native BSS-retirement responses are preserved with their
original request sequence and raw RX extent. `Probe::decode_response`
validates the externally supplied request sequence, exact RX envelope
and complete selector-specific text format (or exact control reply).
It cannot authenticate the producer from the wire sequence. Station
responses have no echoed selector index; the exact e0040dcc mapping
qualifies nonempty responses against the requested selector. Empty
station replies remain valid. This is format qualification, not proof
of peer identity or live metric ownership.

The recovered read-only firmware contract is independently reproduced with:

```sh
scripts/reference/mt7925-hminfo-contract.sh /home/jan/analysis/mt7925-ftm-20261207
```

This verifies all three original capture hashes, the 80-entry dispatch table
and five hminfo selectors, and recovers the HMLO state/event tables and
both radio object pointers. The firmware handler is e0040e02.
The fixed chip-config transport is established on the original stock
and disconnected native lifecycle; a publisher is deliberately not
introduced by this tranche. Port the original checked native exchange
from the integration branch onto #360's shared mailbox and producer
boundary, reusing `Probe::decode_response` instead of duplicating its
qualification. Associated native exchange and original BSS/link producer
retirement are acceptance gates. No snapshot shape, timer flag, idle
result or raw quota establishes physical exclusion or RF residency.

## HMLO activation gate

Original RAM and patch hashes are checked by the contract script.
Read-only Ghidra export with the existing PP16 instruction dictionary:
Asus `/home/jan/analysis/mt7925-ftm-20261207/cnm-followup/hmlo-eligibility-20261213-c8e2`,
`eligibility-decoded.txt` SHA256
81520d5ea47acc477933338a59d4e3ba60e0c7d288f82d89858a87c079685429.
`command.txt` records the exact export command and capture-specific configuration.

State 2 event 2 (e0044fa6) and state 2 entry (e0045042,
conditional path e0045096..e00450b0) can transition to state 4 only
when e00442dc returns zero. State 4 entry e00442b8 resets byte +0x30
of 0x02249d14 and schedules the timer for 1000 raw ticks; state 4 event
6 (e0044e32) rechecks e00442dc, returning to state 2 on failure.
On success it sets bit 1 of +0x2c, transitions to state 3, then calls
e0040958(1,e004420c).

For a tracked MLD selector other than 0xffff, e00442dc checks:

- e00440c2 resolves the first qualifying WCID/BSS among three MLD
  halfwords +0x10/+0x12/+0x14 (BSS pointer nonnull, BSS+4 word zero,
  BSS+0x106 group not 0xff). It counts active BSS entries (byte +0x18
  equals 1) with a different group, using the four entries at
  GP+0x104. A nonzero count blocks the transition. A missing qualifying
  group returns zero; this does not establish a valid MLD.
- At e004430e..e0044318, bit 4 of +0x2c is cleared; bits 2 or 3 block.
- e00698cc resolves radio objects via GP+0x1d904 (0x02230104).
  e004431a..e0044348 tests each present object's **offset-zero**
  forward pointer against the object itself. A non-self pointer blocks.
  This is distinct from the radio +0x2ac and other scheduler lists
  sampled in earlier physical CNM work. The original archived roots
  0x0225e060 and 0x0225e338 have self-linked offset-zero heads, but
  that idle archive cannot establish the state during association.
- Selector 0xffff short-circuits the predicate to zero; state-machine
  entry and station identity must be qualified separately.

The positive writer e0040958 stores the requested timer-enable byte
at GP+0x1d705 before checking GP+0x1b674 (e004098e vs e00409a2).
The latter can take the early return without scheduling. Scheduling
the 500-raw-tick metric timer additionally requires GP+0x1b673
(e00409ee..e0040a06). Thus even HmTimerEn=1 is insufficient evidence
of an active metrics producer. The selector-zero formatter reads GP+0x1d705 at e0040e7c and
calls e0028d26 on 0x02249cf8 at e0040f24 for the reported timer
status. This is the metric timer object, distinct from the state-4
delay object at 0x02249d14. Its callback e00425e8 returns immediately
when GP+0x1d705 is zero (e0042600), otherwise computes metrics through
e0041fe6. Rearm at e00426ea..e0042706 requires GP+0x1b673 and uses
500 raw ticks on the same object. Existing stock/native captures have
HmTimerEn=0 despite reporting timer status 1; that status alone is not
evidence of active metric production. The additional read-only export
`timer-decoded.txt` in the same directory has SHA256
02724a5d72a8e6048013484dca7edc1e0b0a49c61e0068e7f3c3acc63b1cc551. The next physical qualification should correlate original
MLD/BSS identity, the state/event, +0x2c bits, offset-zero list heads,
GP+0x1b674/+0x1b673 and successive metric samples under known traffic,
rather than force-enable configuration or infer activation from ACK.

## Physical radio-request ownership

On 13 December 2026 three passive scans on the stock Wyse firmware
`____000000-20260813113118` populated the radio-root offset-zero request
list, while all previously observed +0x2ac membership and global request
lists were empty. Of 129 paired observations, 125 were equal (maximum
bracket 2.232 ms), yielding 133 views. In 20 views, including 16 equal
pairs, root0 has one kind-3 request at 0x02230a8c or 0x02230aec. Its BSS
selector at +0xc remains 0; +0xd changes through request tokens 11..16.
The root0+0x2bc timer callback e0066148 has live linked shape in the
same 20 views. All six lists are empty at settled/down.

The exact global-list export resolves the BSS identity in all four
heap-backed lists (both radio roots, 0x0225e020, 0x0225e054). e0068a3a
inserts a 0x38-byte request into 0x0225e020; e0068944/e0068130 copy
the same request layout to radio roots. e00669ae/e0066a1a..e0066a3e
aggregate nodes with a shared +0xd token and +0x18 subtype, writing each
+0xc to the fixed BSS vector. e0096710/e00967aa resolve actual BSS
objects using +0xc. e009701c's matching +0xd deletes grouped requests,
not all requests belonging to a selected BSS. The offset-zero list is
not the +0x2ac membership list; the latter still uses the vector at
+0xc and count at +0x10. Integration d24c27db extends the existing
observer rather than adding a second owner. The prior fixture lacks
offset-zero heads and cannot establish clean retirement.

The HMLO metric timer e00425e8 has linked shape in 21 views, with the
enable byte zero and global/per-band generations and source fields zero
throughout. This physically corroborates the timer flag versus metric
freshness distinction. Timer shape and clean reference snapshots do
not establish callback execution or old-producer exclusion. No native
association, MLO traffic or AP modification occurred.

Asus evidence directories (under
`/home/jan/analysis/mt7925-ftm-20261207/cnm-followup`):

- `radio-request-owner-20261213-c8e2` — exact PP16 exports and findings;
  manifest SHA256
  8999eae42f66e764bce5a2deffb6c7885a8c0b34928a5c31fc9ec593beaf6874.
- `radio-request-stock-20261213-c8e2` — original logs, read-only
  sampler, exact stock kernel build receipts, restoration, and analyzer;
  manifest SHA256
  5b29ab894526ef043f69c4fdb94f5465227b2473a6bf322c0b9603f11388d32f.

The analyzer projects the original equal phases into
`cnm-request-wyse.txt`, using guard values established by pre/post
checks. All other words are original observations. The stock
boot/driver/firmware, managed disconnected status, admin UP and wired
route/carrier were restored; the Wyse lease was released.

## Metric freshness and source attribution

e0028d26 returns 1 for timer-list membership, not for callback execution.
The original RAM archive contains one linked timer at 0x02236be8,
with neither the metric timer (0x02249cf8) nor state-delay timer
(0x02249d14) linked. Its enable byte is zero despite both scheduling
gates being one; this archive is separate from the stock/native
diagnostic captures. The contract script checks the archived intrusive
list and prints raw gate and generation values without treating them
as live evidence.

e0041fe6 increments the 32-bit collection generation 0x02249cdc
(e0041ff4/e0042008), scans 20 original station entries, and stores the
new generation at 0x02249b28 + 4 * raw band for the group/policy-qualified
path (e0042078..e0042088). Its per-band store at 0x02249af8 contains
candidate and WLAN indices (+0x22/+0x28, halfword stride) and raw RF
value (+0x9c, word stride). e0040dcc maps exact raw frequency values
to selectors 0..2; unknown maps to 3 and is skipped. The archive has
zero collection and per-band generations. e0042400 is another caller:
e0042458 sets GP+0x1b673 and e004245c calls collection with a3=1 before
checking enable. A single generation change is not proof of periodic
callback execution.

Selector 1 independently finds the first eligible station for the raw
band (e0040f3c..e0041026) and then formats shared per-band metrics.
The producer scan can overwrite the band slot with a later candidate.
Therefore its printed WLAN label alone cannot bind these shared metrics
to that station. Require repeated correlated observations of generation,
per-band source, original association, and measured traffic before
using them as station telemetry or adapting policy.

Exact read-only exports and commands are in the same Asus evidence
directory; `metric-producer-decoded.txt` SHA256
504a326b24e0c1fe5a7b6964f290c83be5bea1022a97dd55922929e1053552ac;
`metric-binding-decoded.txt` SHA256
aff52b4ceae20f9f05c5a7c551812288084770f99bc737214dc64d903b8068af.
The evidence manifest digest is
219106834859711f826a488bc23c89898b274a8801a41b1b6ae8cf63f8fb3263.

## Station selector and metric provenance

The exact ROM-backed PP16 decode of e0040dcc admits RF values 2407000
(selector 0), 5000000 and 5002500 (1), 5950000 (2); other values map to
3. These are firmware discriminants, not channel frequencies.
Nonempty fixed-probe station responses must match the requested selector;
empty responses remain valid. Original associated captures cover 0/2;
both 5 GHz values are exercised through explicit synthetic substitutions.

The station table is 20 records at 0x02233e98 + 0x100*index (e0029af4).
The formatter chooses the first eligible station. Crucially, collection
writes candidate/WLAN/raw RF and band config before its policy/group
gate (e0042052..207c); it writes the generation stamp before invoking
metric helpers (e0042088). A later unqualified candidate can overwrite
metadata while the previous candidate's stamp and values remain.
Even equal generation and matching last-candidate metadata therefore
cannot prove attribution. The archive has zero eligible candidates.
Single collection modes 0..2 select their band, dual modes 6/7/8 select
1+2/0+1/0+2. The group gate excludes BSS+0x106 == ff.

LongRangePhyRate is computed at formatting time by e0079598 from PHY
rate tables, the band configuration and capped NSS, not a measured
counter. The repeated 344 is not evidence of delivery. RSSI helpers
can return -127 for invalid/unavailable observations and derive
other-band values from offsets. Counter collection e00412e4 uses six
BSS-indexed selectors and previous samples; a first sample with zero
baseline need not yield meaningful deltas. Preserve raw metrics;
require complete candidate inventory, association lifetime, actual
acquisition and repeated traffic before qualifying measurement ownership.

Detailed field provenance, exact export commands, decoded instructions
and archive verification: Asus
`/home/jan/analysis/mt7925-ftm-20261207/cnm-followup/hmlo-source-qualification-20261213-9a31`.
SHA256SUMS digest `ea2833e7f41446be9c0184a475f1f29f8f4f8d6b36966f49c788218292f02fd0` (15 files).

## Deferred firmware request boundary

The exact ROM queue paths reveal another ownership boundary. Timer callback
e0066148 can allocate a 0x14-byte record from a kind-0 request, retaining
BSS and token before ROM enqueue; the captured passive scans had kind-3
requests and do not establish this callback branch executed. Host ingress,
cancel and completion paths also enqueue separate records; one frees the
original node before enqueue. ROM 008491ce enqueues at GP-0x1114 + 12*queue
and 0084927c removes each node before dispatch. Queue 0 at 0x022116ec is
empty in archived RAM, not a live scan observation. The 34-entry dispatch
table at 0x0222c5e4 contains mixed kinds; a blanket request-layout decoder
would be incorrect. The queue drain is called by normal WM/command paths,
but neither empty lists nor an empty queue prove a dequeued producer
cannot still emit. Keep the existing host event owner; require typed
queue and execution-context qualification before claiming a complete fence.
See `radio-request-owner-20261213-c8e2/deferred-findings.md` and separate
`DEFERRED-SHA256SUMS` digest
2f2dd1d679b3a7f419011072790d59a927fcc5dffd3d75c8b0334fb67b0ef07e.

Sources: [CNM event dispatch](https://app.notion.com/p/42af74be902081de8f71c5b07a70e414),
[MCU timing correction](https://app.notion.com/p/42af74be9020815daaa7d94c453ab117),
[diagnostic recovery](https://app.notion.com/p/42af74be902081748c50d8fba83a9896).

## Airtime and derived throughput provenance

Selector 2 prints raw TX/RX words shifted right ten; the InMs label is not independently calibrated. Selector 4 is an arithmetic estimate: unsigned ratio byte times raw RX PHY rate word, RV32 low 32 bits, unsigned divide by 100. Its signed-decimal output is not delivered goodput. The qualified fixed probe checks the relation while raw snapshot parsing preserves anomalies. The archive has all ratios 100, zero rate and airtime words. Evidence: `/home/jan/analysis/mt7925-ftm-20261207/cnm-followup/hmlo-airtime-provenance-20261213-9a31`, SHA256SUMS b374c99cd968d857a2bce04a1e1fe512d6e2f2f186b8b1fd0d76d2cf57c397e2 (6 files). No new physical measurement.

## Independent post-collection rate scan

The rate scan e0041db4 is called at e00420d2 after e0041fe6's non-baseline-only collection path. It independently checks state+5 (0x02249cd1), iterates active stations and writes rates without repeating the earlier mode/group gate. It saves prior RX/TX words at store+0x60/+0x48, computes RX through e0041d0c (zero retains prior rate), and computes TX through e0079598 from station+0x98/9b/9c/9e/9f. It does not update the per-band generation stamp. A shared-WLAN lookup at store+0x28 is not the current station's WLAN receipt. Counter delta/baseline banks are store+0xa8/+0x138 with stride 0x30 (six 64-bit values per band). Archive values are zero for the rate gate, both banks, and previous rates.

The reproducible stock reference observer and paired analyzer at `scripts/reference/mt7925-hmlo-observer/` retain all 20 station records, five fixed BSS records, original raw rate inputs and complete counter banks, including independent post-collection rate gate. One shared metric-word manifest drives both observer and analyzer. It distinguishes raw observations from conditional first/last-candidate predictions, and refuses ownership inference. The archive projection and hypothetical behavioral tests do not establish positive acquisition.

## Stock physical candidate provenance

2026-12-13, Wyse stock 7.4.0-rc1-2-cachyos-rc, WM 20260813113118, exact shared-manifest observer module SHA256 b444ba97057e86b7162be8319ee94d14ae1f26df7643458c7fcddbeb9b6bc69f. Isolated Asus 2437 MHz 20 MHz WPA2 AP under the joint lease. All 65 forward/reverse pairs agree across identity, rate inputs and metric words; 5 idle, 10 associated, 35 traffic, 10 settled, 5 disconnected. Maximum bracket 3755.187 us (not an atomic firmware snapshot). 500/500 large pings, 0% loss, RX delta 722473 bytes / 533 packets; TX delta 721042 bytes / 501 packets. The actual peer is station slot 1, WLAN 1, BSS 0, RF discriminator 2407000, group gate ff: visible to the formatter, excluded from collection. No unresolved active BSS pointers. All global and per-band generations, metadata, current and prior rate words, and both counter banks remain zero; ratio bytes 100; timer-enable and post-collection rate-scan gate zero, schedule/precondition gates one. The candidate disappears at disconnect. This establishes that ordinary associated traffic alone is not sufficient for HMLO metric acquisition on the tested stock single-link lifecycle. It does not imply the same for an admitted MLO association.

Original logs and reproducible analysis on Asus: `/home/jan/analysis/mt7925-ftm-20261207/cnm-followup/hmlo-associated-20261213-9a31/physical-20261213-1020`. Run SHA256 354a459df8ac7928be3c7f12ae487c51c0b8509ff352af13413ac1952261c1b9; manifest SHA256 15d0fd15dc4e99b8b0a57c49d9f5e7cde5b8fbd58c8d268123138d6d627537e2. Both radios restored, exact stock boot ID/driver/wired route and original management state independently verified, lease released. Initial harness preflight failed on missing jq before Wyse load, corrected with original awk checks. No speculative firmware writes.

Second trial using the unchanged existing Wave7 lab AP, acknowledged MLO at 2412/5975 MHz. 65 pairs (64 completely equal; one changed rate-input pair, identity and metrics equal in all 65); max bracket 3907.511 us. 500/500 large pings, RX delta 723340 bytes / 539 packets, TX delta 721042 bytes / 501 packets. Both stations have group gate 0: slot/WLAN 1 BSS0 RF5950000 and slot/WLAN 2 BSS1 RF2407000. Collection generation was zero through the sampled traffic window, with enable toggling and schedule gate changing, then advanced to 11..14 in settled samples; rate-scan gate 1. Band0 stamp remained 7, band2 stamps advanced 11..14. Both bands had nonzero counter delta and baseline banks, ratios 100, raw RX/TX rate words 2868/2868 and 28824/24020 respectively. These are diagnostic rate estimates, not measured goodput. After disconnect, all active candidates vanish but generation 14, rate gate 1, band stamps 7/14, nonzero rate words and both counter banks persist in all five pairs despite timer enable 0. This positively establishes acquisition and stale diagnostic state across association loss, not an atomic sample or calibrated attribution.

Raw MLO receipt `/home/jan/analysis/mt7925-ftm-20261207/cnm-followup/hmlo-associated-20261213-9a31/physical-mlo-20261213-1025`; run SHA256 84864344ecc5b10e49b8471c17ad5a60c35dee7de465a1250665e146a78684a6; evidence manifest SHA256 593bd9364c82963d6a3660de6f63e926aa250e70da8efa84ce34ceaa76567e9c. Existing Wave7 configuration unchanged; stock Wyse restored and lease released. Four unmodified representative pairs from these original runs are in the observer fixtures; three new behavioral tests cover single-link exclusion, changing rate inputs and stale active-MLO metrics after disconnect. Native associated exchange and physical producer exclusion remain separate.


## Reassociation provenance and associated diagnostic context

Third stock trial (same boot, after intervening HIF testing): isolated Asus 2437 MHz, 500/500 large pings, 80/80 internally equal pairs (5 idle, 10 associated, 50 traffic, 10 settled, 5 disconnected), traffic bracket span 10.610469 s, maximum individual bracket 3882.058 us. Prior MLO generation 14 and band stamps 7/0/14 persisted throughout, with unchanged nonzero counter banks and rate words. New single-link candidate slot/WLAN 1 BSS0 RF2407000 group ff is not the retained band0 metadata slot/WLAN 2; no qualifying metric owner follows from the visible candidate, successful delivery, or matching generation. Rate gate 1, timer 0, mode 2 throughout. Disconnect removes the candidate without clearing those fields. Both radios restored, original management path independently verified, lease released. Evidence `/home/jan/analysis/mt7925-ftm-20261207/cnm-followup/hmlo-associated-20261213-9a31/physical-reassoc-20261213-1050`, original run SHA256 1413e56be61b92c34eb1583cafc84003fa4508345df14e00c83ce9688b3e47cb; manifest b60daf12f981e12c56883c8b82553869c8bb4a1ba4cd6d21fd93f1c01f5aee55. New original fixture and 10 passing analyzer tests at ad68518f. Chronological replay of original trials (manifest 59a064b4f8adc35d50c995871233ef81c90e4ea845ca939e0a2cf3899f7fc737) shows first observed MLO timer enable at traffic sample 35 and generation 11 at settled sample 1. The unsampled intervening interval includes the traffic tail; this does not establish that acquisition started after traffic.

Portable station-label parsing is distinct from measurement qualification (fbc8d888). Combined implementation 57c07789 on #360 checkpoint 6d47a654 selects the fixed station query from an acknowledged BSS operating channel and requires the original active CNM binding before and after the checked exchange. A one-shot request consumes the original session transport and retains its origin, preflight boundary and binding. Empty, matching and other station labels are valid diagnostic outcomes; none confers metric ownership. Kernel setup uses the existing firmware/preflight and mailbox checks; station operation serialization is retained across the exchange without holding the registry lock. The nonexecuting native diagnostic module instantiates the associated wrapper. 94 selected Rust tests pass at 57c07789; first strict lint found documentation formatting and unused shared fixture imports, addressed separately while exact native build is pinned. Native associated physical execution still needs the actual producer fence and upper binding call, not a substitute transport or speculative firmware control.

### Band preference comparison and association retirement — 13 December

The archived firmware comparison at `e0040afc..e0040ba6` applies the same three per-band ratio bytes used by selector 4 to rate estimates, with an additional 80/100 scaling on the second candidate except the 5→6 GHz comparison when store+0x70 equals store+0x74. It returns unsigned scaled-first <= scaled-second. This is a weighting/comparison path, not a delivered-throughput measurement. Three 52-byte named configuration descriptors at 0x0222b264/298/2cc point directly to ratio bytes 0x02221c57/58/59, type 2, width 1, declared bounds 0..255 and archived value 100. Thus the weights are configuration-backed; actual generic writer execution and any other runtime writer remain unobserved. Candidate immediates in the separate 0x0224c220 counter table do not establish config writes. Offline evidence: `/home/jan/analysis/mt7925-ftm-20261207/cnm-followup/hmlo-ratio-provenance-20261213-9a31` (SHA256SUMS: `1078baaede010db870122a4d1d43e0b0168831cb4fe63291ecd8f7a3649ec7ec`).

Integration preview `1a285c07` incorporates #360 HIF receipt changes through `21cfe47d`. Permanent association removal now closes CNM attribution for each exact original peer after identity validation and before retirement-inventory allocation or fallible firmware teardown, while retaining raw observations and protecting unrelated peer incarnations. Transient station reconfiguration is deliberately not treated as permanent association retirement. The previous association-bound query passes strict all-feature Clippy at `1c478fc5`; 56 focused CNM/HIF/transport tests and strict affected all-feature Clippy passed at `e04c6e62`. This is host-side lifecycle retirement, not a physical producer exclusion receipt.

## Original stock query/metric bracketing after reassociation — 13 December

Fourth stock trial, same Wyse boot 76efc272-bee4-427a-9393-50960210d49c, isolated Asus 2437 MHz, 500/500 large pings over 10.500 s. Twenty original fixed replies with independent expected sequence and 380-byte RX envelope; ninety paired observations. All 20 query responses match the selected formatter fields in each of four surrounding views. Generation stays 14, stamps 7/0/14. Idle/disconnected station-0 and station-2 empty. Associated/settled station-0 names current WLAN 1, raw RF 2407000, group ff, but old band0 metadata names WLAN 2; RxPhyRate and TxPhyRate both 2868. Station-2 remains empty throughout while 6 GHz Tput=28824, and 2 GHz Tput=2868 throughout. Airtime labels band0 9/16, others zero. All three weights 100. This is direct wire evidence of current labels coupled to retained, unqualified metrics, not goodput. Captures/independent sequence files and regression at 3a62c55d. Combined preview fc6ef365 includes original observer and all 20 new fixtures.

Asus evidence `/home/jan/analysis/mt7925-ftm-20261207/cnm-followup/hmlo-associated-20261213-9a31/physical-hminfo-reassoc-20261213-1123`, SHA256SUMS digest `d38d7dd2e7e33d0a1fe74fce3e167b1339c83d0e6a7a662650cdaeda41e413e9` (99 files). Automatic relay cleanup failed because its per-phase directories were root-owned. Verified all 40 original raw/log files against Wyse by SHA256, removed the exact temporary tree using authorized sudo, independently verified both radio profiles, wired management routes and module unload, released both leases. No firmware configuration writes.

## Association diagnostic authority and embedded timers — 13 December

The solicited diagnostic now uses original live RX association admission and the acknowledged peer, BSS and channel context, without requiring an unsolicited CNM binding. The session exchange preserves ingress and independently revalidates the admission revision, addresses and registry context before returning a label/result. This supersedes the earlier requirement to obtain the CNM event producer fence before any station query; physical solicited-response producer exclusion remains mandatory. Original stale wire regression with independent sequence passed among 102 tests at `9595d470`.

Six fixed scheduler-member nodes also contain embedded WM timers (node+0x2c), callback e0067cc4, argument node. Their callback walks its own BSS vector and count without first establishing list membership. `6d07556b` shares the BSS/member timer reader, checks cancelled and armed shapes, exact callback/argument and retained selector vector, and rejects torn or unknown state. An unrelated armed timer with a well-formed vector need not block the target BSS. This is observation of known local producers, not a full producer fence. All 86 focused tests and strict affected all-feature Clippy passed at `6d07556b`. The detached armed case is modeled using the independently captured cancelled timer objects, not a live capture of that state. Static evidence `/home/jan/analysis/mt7925-ftm-20261207/cnm-followup/cnm-callback-inventory-20261213-9a31`, 18 files, manifest SHA256 `422c16e9e8853af87fb60b6eed302717cc96a0dba4ebb60a525dbdceb11f0df1`.

A live read-only sampler for the six fixed nodes built with exact stock headers and managed sccache, modpost and BTF. The root-side campaign wrapper rejected the user-owned worktree before AP setup; no RF or firmware changes occurred. Verified original Asus profile, Wyse disconnected/wired route and sampler absence; released lease because higher-priority #219 was waiting. Source, build receipt, failure and restoration evidence `/home/jan/analysis/mt7925-ftm-20261207/cnm-followup/cnm-member-timers-stock-20261213-9a31`, manifest SHA256 `b9841c92f7dd193d51fd061afcfd081d3090924a909a2099f064e457b8e32f22`. Build scratch removed.

Earlier exact diagnostic Kbuild/modpost at `fc6ef365` completed with 2,859 measured stack functions, max 2,008 B; all 22 prepared ABI manifest entries unchanged. Missing stack metadata on cfg80211/ieee80211 prevented full object coverage. Explicit all-object stack metadata retry at `9595d470` uses `KRUSTFLAGS=-Zemit-stack-sizes`; current build pinned to that revision. Final exact production qualification of the timer delta and physical native association/producer retirement remain required.

Explicit stack metadata retry at `9595d470` completed: exact diagnostic module Kbuild/modpost, 3204 linked measured functions, max 2008 B / 2048 B; individual maxima adapter 2008, mt7925 1304, mac80211 1688, cfg80211 1416, ieee80211 520, probe main 88 B. All 22 ABI entries unchanged. Module SHA256 `94f0ccdb9f69a02e44a027fda9cff79ef8506ee694fda7d4ae4256e2322985c8`. Modpost emitted nonfatal non-allocatable .stack_sizes warnings. Native receipt integration-v4/native-diagnostic.log, scratch removed. This is diagnostic qualification of the admission split, not final production qualification of the later member-timer delta.


## Indexed scheduling ownership and positive stock timer capture — 13 December

The independent 30-slot queues at 0x0225e720/0x0225e9b0 retain direct member pointers in event kinds 10–12. The 30-byte permutation at +0x1e8 selects live slots (count +0x208); the queue timer +0x210 dispatches e006c86c through the original 15-entry table at 0x02227494. Unused slot contents and scalar arguments are not member ownership. The dispatcher removes the active index before calling the handler, so snapshot cleanliness is not a permanent event fence. The combined preview `c976a038fab35b58ea57dae3fd4ea8f954e3b5dc` checks both initialized/uninitialized queue shapes, exact callback/owner and dispatcher identity, permutation, live member vectors and repeat reads, sharing the existing timer/vector reader. Includes #360 through b5acaa99; the preceding merge at 3dc6630f passed 108 hosted tests. Strict Clippy on that earlier merge reported a #360 task range-check lint; the newer combined preview requires its own qualification. The new group observer is only in the integration preview, not published as independent production proof.

Read-only stock Wyse/isolated Asus 2437 MHz experiment succeeded: 128 matching pairs, 11 armed observations of member 0x0225e0cc (attached, one BSS0 selector, marker 0x89abcdef, self argument and callback e0067cc4), 757 cancelled member-timer observations, 3/3 scans and 6/6 test packets. Both group count/index/timer observations zero in all 256 group snapshots. Group active byte and dispatch words are from the independent archive. No live detached armed or initialized group queue observed. The new fixture projects the exact live timer/vector words; detached ownership and initialized group cases are modeled. Both stock radio states restored and leases released; process-local Git trust resolved previous root-wrapper rejection without global change; sampler and temporary scratch removed.

Static evidence on Asus `/home/jan/analysis/mt7925-ftm-20261207/cnm-followup/cnm-group-owners-20261213-9a31`, 32 verified files, manifest SHA256 `1f5693a3b8361a6954f92a94751217f8ecbde6fbb89e358216dd9f2896ea0275`. Physical evidence `/home/jan/analysis/mt7925-ftm-20261207/cnm-followup/cnm-group-timers-stock-20261213-9a31`, 18 verified files, manifest SHA256 `e0de54c16858e40fe64c6603fec4af17f82fea54f09dd5e3d0ef145e5242eae3`, original run.log SHA256 `8905eb74b7c81604d142dad84971e588a7c685305f56160f5552cc82ec8a6bdb`. Qualification jobs: previous exact production `job_15b17e0bca57` at 3dc6630f, latest hosted tests/Clippy `job_1d7b34c719e5` at c976a038. Receipts under `cnm-selector-20261213-9a31/integration-v5` and `integration-v6` respectively. Physical native producer exclusion still required.

## Two-link stock MLO and recovered integration — 13 December 13:36 Warsaw

Scoped claim recovered from 8db8cb40 onto fresh worker wr-cnm-20261213-77049f2b, base df75e867. The previous 3dc6630f exact production module passed Kbuild/modpost, 2852 linked functions, max 2040/2048 bytes (adapter 2040, mt7925 1304, mac80211 1688, cfg80211 1416, ieee80211 520), all 20 ABI manifest entries before and after unchanged. Module SHA256 a5bee67986dab628fe6d870c996a8154d24981b11e75c2fb721f7cd6f7f72ec6. At c976a038, all 113 focused hosted tests passed; strict lint identified three task field names and one const accessor. Combined 0293cf5d corrects those without changing behavior; all 113 hosted tests and strict affected Clippy passed. Exact native production qualification at 0293cf5d is job_6dadc2f6006b, log integration-v7/production.log. Previous v4 worktree removed after verifying remote ancestry. No open PRs at check.

Read-only stock MLO trial on Wyse with existing Wave7 lab (2412/5975 MHz), no AP configuration change. Six successful pings, three requested scans, 152 paired captures (147 equal, five changed, 157 printed views), maximum bracket 4.101183 ms. One changed view internally inconsistent at membership words, excluded from stable replay. Group active words, separate timing record pointers, count, eight index and seven timer words zero throughout both groups; all 15 live dispatch addresses matched. 21 armed member observations at 0225e0cc, BSS0, marker 89abcdef, self argument, e0067cc4 callback. Associated fixed selectors retain both BSSes, and a disconnected sample still retains BSS0 active row and root0 request after membership removal. No live initialized indexed queue or detached armed timer. First trial encountered existing NetworkManager scan; all eight restoration checks passed, then corrected ownership and separate trial/cleanup status, retry without aborting an unowned scan. Successful second trial and restoration RC 0, stock state independently verified, both leases released, stock module and relay scratch removed.

Evidence `/home/jan/analysis/mt7925-ftm-20261207/cnm-followup/cnm-group-mlo-stock-20261213-77049f2b`, 21 verified files, manifest SHA256 `73ab5863078a55537e6ba1d1bb579b512c1f2fa5799dc7792b3425d543787ad6`, successful run.log SHA256 `0937b867bce588628b7255dcf70938a5c2a07eb2edc1dc1b540ab4b41d44df54`. Reproducible analyzer projects five internally consistent matching snapshots. Integration replay d1f9329b071ad008c1f8831e8978209092a05909, same production code as 0293cf5d; focused replay qualification job_1e4508e3462b, logs mlo-replay/tests.log and clippy.log. Deferred/recovery state and other firmware guards remain independently qualified model inputs, not an atomic capture. Native associated hminfo has no production caller, and the native physical harness currently qualifies receive-only operation; positive board-power installation record and independent producer exclusion remain acceptance prerequisites. Do not invent a transmit permit or close #215.

## Recovered qualification, optional telemetry hook and reply producer — 13 December 14:08 Warsaw

Exact 0293cf5d production qualification completed: 2864 linked functions, max 2040/2048 bytes, all 20 prepared kernel ABI inputs unchanged; module SHA256 5da4b39f87881aada607149392864495c7c87f5df56957a56f7e47fde167f084. The d1f9329b live MLO replay passed 12 tests and strict Clippy. Receipt directories integration-v7 (manifest 8d068ae0ca010b1ad279b4e0970262d67ec529e6716da89d272d13e61ead5a78) and mlo-replay (manifest 7e06c1b5065d4e0d737a09d53f0248221051bad73054d85222936ea13f34aee6) under the existing cnm-selector-20261213-9a31 quality directory. Removed superseded clean v5 worktree after ancestry verification.

Combined preview merged current #360 84300cf3 at a4de4aec, resolved sole task-field naming conflict with exact current #360 source. New 9c07d4d3 (pushed integration/cnm-qualified-360-20261213-9a31-v3) delivers only newly admitted CNM receipts via optional default-noop Observer::cnm_observation on existing serialized MCU dispatch after releasing registry/CNM locks. Original raw event still forwarded. Receipt::telemetry verifies the original device identity as well as link, interface presence and non-peer scope, uses original receipt time and raw quota, excludes unknown flags; actual shared recorder/radio/interface owner remains responsible for scope resolution and collection. All 91 focused tests pass (19 CNM, 12 scheduler, 4 HIF, 16 hminfo, 40 transport); strict lint and native build jobs 40398cad98b7 / 402842959394 use pinned 9c07d4d3, logs under telemetry-hook. Hook is not an installed recorder.

Reply-producer audit of 63 candidate calls to the shared event constructor resolved exactly three literal EID7 sites: chip-config extent 0x15c; alternate extents 0x128 and 0x1c. Type-zero chip config skips response, nonzero completion allocates/copies/publishes once on class 6, with original sequence. No retry in that wrapper. Captured class 6 path is already documented; the local PSE operation is not host visibility or a duplicate-exclusion proof. Two ambiguous sites resolved as EID 0x1c/0x13. Full envelope and producer exclusion remain necessary; future acceptance must observe all raw EID7 RX arrivals, not just stock parser calls filtered by active request. Exact read-only evidence: /home/jan/analysis/mt7925-ftm-20261207/cnm-followup/hminfo-reply-producer-20261213-77049f2b, manifest SHA256 6b9f18ade48802b7df17620d5c14ec69369970a9324b712282a8cb898558273d (15 files).

Coordinator separated physical acceptance #429 from implementation #215, so native RF acceptance no longer blocks implementation publication. Shared original native ingress/transport/lifecycle changes remain unmerged in #360; coordinate combined source landing rather than publishing incomplete standalone codec as completed #215.

## 13 December 14:29 Warsaw — current shared HIF integration

The 9c07d4d3 hosted run passed all 91 targeted tests; strict Clippy identified three mechanical issues in the new telemetry projection (documentation backticks and lossless integer conversions), corrected by d3e9cc08. Merge of #360 084853c8 (HIF-held event retirement versus ordinary publication) was conflict-free at 205ef355; hosted compile found missing Link import in newly added HIF retirement tests, corrected at 690d5916 and handed back to the shared owner (#360 comment 7673151620). Current combined branch integration/cnm-qualified-360-20261213-9a31-v3 exact head 690d591617f6a252ec31f53ae28bcab396ee1a04, focused hosted/lint job 06b63f96be0d, previous exact native 9c07d4d3 build still running. Separate old worktree retained until the original managed build exits.

New stock reply-stream harness under /home/jan/analysis/mt7925-ftm-20261207/cnm-followup/hminfo-reply-stream-20261213-77049f2b independently records TX fill return (original encoded frame and wait sequence), EID7 ingress before parser filtering, and original parser packet with expected sequence. Capture accounting rejects loss, extra records, reordered or mismatched identities; offline analyzer 6/6 synthetic behavioral tests pass. Proposed trial is 48 fixed previously qualified queries on exact stock idle Wyse, plus pre/post quiet windows, no AP changes or association. Not a physical producer fence or native acceptance. Final stock module/observer/collector qualification and actual run evidence pending.

### Independent physical response stream result — 14:35 Warsaw

Stock Wyse capture successful: 48 fixed probes, 144 original records, 58,944 bytes, all 15 sequence values (2..15,1 through three wraps, ending at 4), 48 exact full TX / EID7 ingress / parser triples. All 48 ingress and parser packets byte-identical; no extra EID7 arrivals during 3 s pre / 6 s post windows; zero invalid/read/output errors. TX descriptor construction to ingress min/median/max 4.005789/7.5789085/9.586488 ms; ingress to parser 46.344/169.931/255.883 us. All original TX headers identical except sequence. Idle disconnected station selectors return empty; retained rate fields still nonzero from prior MLO. No claim of DMA doorbell time, fresh metrics, or universal physical producer retirement. Original boot, stock driver, NM admin/managed/disconnected and wired route restored; eight independent checks, lease released. Initial canonical-path rejection before device contact, then BPF verifier variable-size copy rejection before queries; corrected explicit bound confirmed in BPF instruction dump. Both original failed and successful receipts retained.

Original stream SHA256 599d1c922a284e23e706d15e0c0b6600f0eaeaeb93ea2cf6a1eea38752181697, 29-file evidence manifest cf24e592ae4ce0b37bca0e885f3a1033faca0369cf1abf5a7cd24ad6d12b6e60. Unmodified fixture and Rust full-stream replay scoped 83c40131, combined 5dab97b8. Replay compares all original TX bytes to actual production header/payload encoding and validates every actual reply against the independently captured request sequence, not RX echo. Analyzer six behavioral tests passed. Stock probe/observer/collector build products and remote scratch removed.

Recovered exact 9c07d4d3 native Kbuild/modpost PASS, 2864 linked stack records max 2040/2048, 20 kernel ABI inputs unchanged, module SHA256 4489bf604fe9f1c0aca053be751ef2ab03a7a2f57fc3193b9004afb1261bafde, receipt manifest 990f62c8f4dd8d3c7930e690e5477d021fad6dcb74a0a92da6750259a7b2e624. Superseded clean old worktree removed after remote ancestry verification. New 690d5916 hosted tests 117/117 and strict affected Clippy PASS, receipt 7b42d5f54163f3a68b6a0acff3855ca73850b751bdf07dd7b747e2d700386b4c. Combined 5dab97b8 (same production source as 690d5916) exact native job 6ad2c12a127a and new hminfo replay/lint job f950c752b5e1 running. Receipts under telemetry-hook, telemetry-hook-v3 and stock-reply-replay. Keep implementation #215 distinct from physical acceptance #429; shared #360 publication remains needed.

### Empty station selector identity — 14:49 Warsaw

All 36 original empty station replies (10/12/14 by selector, including 18 independently TX-correlated records in the complete ingress stream) preserve the fixed request tokens in the unused data buffer, even though declared length is zero. ROM tokenizer 00848f0e calls 00848de0 on the original buffer; ASCII space at 00848e74 advances input and reaches the NUL store at 00848e62. Exhausted station candidate loop e0041026..1034 writes zero length and type 3 without overwriting the data; wrapper copies the full configuration. Exact export, reproducible original-byte verifier, six-file evidence manifest 734f46db4c9031d0031fc48c94856ce5c773c32faf0bf84f38c6e65d033b0d8a under /home/jan/analysis/mt7925-ftm-20261207/cnm-followup/hminfo-empty-selector-20261213-77049f2b.

Checked probe decoding now validates tokenized fixed selector prefix on empty replies (scoped d35ceafb, test correction 05eea335), preserving raw decoding and unrelated padding. Nonempty reply validation remains unchanged. Full physical stream test checks all 48 original accepted replies and rejects each of the seven other probes (336 wrong-selector cases). This is selector qualification, not proof that a same-selector delayed reply cannot alias a wrapped sequence. Original combined 5dab97b8 full physical replay 17/17 passed; strict lint identified one assertion-style issue, corrected in new combined 5510c8fd8987a4b568f6837e5b71dd061564dd4b. Scoped focused job 14b8dabd31c3; integrated hminfo/CNM/transport focused test/lint job 304e7cbc6c6f. Old exact native job still active on the earlier worktree. No claim of passing the updated build before completion.

### Transport regression and reproducible stock tool — 15:04 Warsaw

The tightened selector check passed 17 hminfo and 19 residency tests at 5510c8fd, but the older transport positive test used a fabricated zero-filled empty reply; it failed with Rejected(Band), as required by the recovered contract. Combined 5f55c64d replaces it with exact captured empty and associated station packets, substituting only the synthetic session's sequence, tests all five original packets against all three selectors, and checks malformed absent-token response failure, original retained bytes, and recovery-required transport. All 77 focused tests passed. New decoder's match produced two mechanical Clippy errors; corrected with map_or_else in scoped abf200be and combined b9bb7a851f28f2db9147ec1f40212c4c629336c0, plus scoped capture-extent assertion. #360 e0facb69 is merged in the combined preview (documentation-only over already integrated 084853c8); shared owner qualified that code separately and was informed of existing root SSH access for next physical trial. Final seven-suite tests/lint job 7fb4dcf67f6f and exact native job d73b1aa7898d running on b9bb7a85. Earlier exact 5dab97b8 production Kbuild/modpost completed PASS: 2868 linked functions, max 2040/2048 bytes, 20 kernel ABI inputs unchanged pre/post, module SHA256 bc1e5473a43d095123e05283c8d1bb0fcce1c8fa8f71edfb6fdf7616c2bc8cc5, native manifest fe2a7d56fbaebb035be6735879ad5c308105033bd47f6b5ba73f4c5d93e90a10 (telemetry-hook-v3/NATIVE-SHA256SUMS). Superseded integration worktree removed after exact clean and remote ancestry verification. Compact receipts under empty-selector-scoped, empty-selector-integrated, empty-selector-final, empty-selector-final-v2. Earlier failing results retained as evidence, not represented as final qualification.

Scoped 14bfaeaa5ca75fa7cc3c380215a980b79754d84a adds the reproducible reference-only fixed stock probe, independent BPF capture, collector, trial script, exact BTF manifest and analyzer under scripts/reference/mt7925-hminfo-stream. Preserves prior verified behavior, normalizes header include to the qualified reference symlink. Bash syntax and six analyzer behavioral tests pass; original raw trial reproduces summary byte-for-byte. Stock source rebuild through managed compiler job bfa2ef7c8f08; temporary artifacts removed by job cleanup. No new physical trial or speculative authority. The implementation and physical acceptance remain separate; request coordinator consider splitting the independently landable codec/replay/evidence tranche to allow serial publication before shared #360 lands, without prematurely closing #215.
