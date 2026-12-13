# MT7925 portable CNM and hybrid-MLO diagnostics (#456)

Recovered from the #215 checkpoint 236a073b4d21dde5dda6e17205ee17b8b364341b
on current main df75e867. The portable split includes the existing CNM
payload decoder and complete-trace replay, fixed read-only diagnostic
request/response codec, original firmware fixtures, and reference-only
stock capture/analysis tools. No native session, transport, association,
RF policy or adapter publication changes are included. CNM decode
requires unified unsolicited option bits; original raw observations and
unknown fields remain distinct from physical residence.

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
regressions passed on the previous scoped main-based checkpoint, including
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
sccache-runtime --host-toolchain --leased-intermediates -- \
  cargo run --locked -p wireless-fw-diagnostics -- hmlo contract /home/jan/analysis/mt7925-ftm-20261207
```

This verifies all three original capture hashes, the 80-entry dispatch table
and five hminfo selectors, and recovers the HMLO state/event tables and
both radio object pointers. The firmware handler is e0040e02.
The fixed chip-config transport is established on the original stock
and disconnected native lifecycle; a publisher is deliberately not
introduced by this tranche. The native exchange remains owned by #215/#360; physical acceptance
is #429. The portable split #456 neither creates an owner nor closes
those issues. No snapshot shape, timer flag, idle
result or raw quota establishes physical exclusion or RF residency.

## Original response stream and measurement provenance

The exact stock reference captured 48 fixed queries, 144 original records
(58,944 bytes), 15 sequence values across three wraps. Independent TX-fill,
EID7 ingress and parser sites supply the original command and expected
sequence. Every ingress/parser packet matched byte-for-byte; no extra EID7
arrived in the pre/post windows, with zero reported capture losses. TX fill
return is not a DMA doorbell or firmware timestamp. The original fixture
SHA256 is 599d1c922a284e23e706d15e0c0b6600f0eaeaeb93ea2cf6a1eea38752181697.
All 48 accepted replies reject each of the seven other probes (336 negative
selector cases). Empty station replies have a declared zero length but retain
the tokenized original selector in fixed capacity storage; no station is
inferred from that tail. Same-selector delayed replies remain a separate
physical producer/lifetime question.

The HMLO reference observer preserves raw paired reads, generation stamps,
conditional metadata/collection/rate candidate predictions and actual
formatter outputs independently. The 2026-12-13 original stock reassociation
fixtures show that retained band measurements do not identify the new
station; a disconnected band can retain its prior estimate. Neither the
raw label nor an equal forward/reverse observation proves fresh metric
ownership. See the fixture READMEs and scripts/reference/mt7925-hmlo-observer/README.md.

The reference analyzers are Rust commands using the same production codec
and original capture inventory. Their evidence output is versioned TSV.
All six fixture SHA256SUMS inventories were independently verified.
The Rust extraction passed 42 focused MT7925 tests (5 CNM decoder/owner,
14 complete-trace replay, 18 hminfo codec and 5 original stream correlation)
and 16 firmware diagnostic tests (10 HMLO, 6 existing). Strict all-target,
all-feature Clippy passed for both crates. The original three-region
firmware contract reproduced all expected tables and list observations.
The Rust HMLO trial analyzer reproduced every phase count, bracket statistic,
generation set and state transition from the archived analyzer across
300 pairs in four original stock trials. The stock capture modules are reference-only
and their previous original physical results are not a new hardware trial.
The original #215 implementation branch remains preserved for reconciliation.
