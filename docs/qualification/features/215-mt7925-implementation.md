# MT7925 CNM observation implementation (#315)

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

The combined owner validates active associated client interface and peer
incarnations, activation revisions, acknowledged profile/membership
revisions, and the original negotiated link lifetime including MLD
primary ownership when applicable. The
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

The fixed read-only diagnostic encoder and decoder recover the original
implementation from `integration/mt7925-ser-cnm-20261211` at
72a6af5cf1fc206456c584bbcd611fcf8ab81054. The combined preview retains
#360's original checked transport and station lifetime owner rather than
replacing them with the portable-only recovery. Stock idle, stock associated, native
idle and native BSS-retirement responses are preserved with their
original request sequence and raw RX extent. `Probe::decode_response`
validates the externally supplied request sequence, exact RX envelope
and complete selector-specific text format (or exact control reply).
It cannot authenticate the producer from the wire sequence. Station
responses have no echoed selector index; format alone cannot distinguish
which raw station selector generated them.

The recovered read-only firmware contract is independently reproduced with:

```sh
scripts/reference/mt7925-hminfo-contract.sh /home/jan/analysis/mt7925-ftm-20261207
```

This verifies both original capture hashes, the 80-entry dispatch table
and five hminfo selectors, and recovers the HMLO state/event tables and
both radio object pointers. The firmware handler is e0040e02.
The fixed chip-config transport is established on the original stock
and disconnected native lifecycle. The original `Probe::exchange` uses
the existing `SessionTransport::transact_checked` to retain the host
ticket and physical ingress origin before selector validation;
`Capture::qualified` and offline inspection use the same
`Probe::decode_response`. Rejected matching replies retain evidence and
invalidate the session; no parallel MCU publisher is added. Associated
native exchange and original BSS/link producer retirement remain
acceptance gates; the production interface does not enable these probes. No snapshot shape, timer flag, idle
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

Sources: [CNM event dispatch](https://app.notion.com/p/42af74be902081de8f71c5b07a70e414),
[MCU timing correction](https://app.notion.com/p/42af74be9020815daaa7d94c453ab117),
[diagnostic recovery](https://app.notion.com/p/42af74be902081748c50d8fba83a9896).
