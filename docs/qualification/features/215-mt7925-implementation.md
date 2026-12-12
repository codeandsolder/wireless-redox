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

## Diagnostic boundary

The research identifies hminfo firmware handler e0040e02 and five cases;
the pause diagnostic prints threshold 250 and timer interval 500 without
qualified units. Internal timer callback e00425e8 and captured timer
objects support offline analysis, not a confirmed read-only host
command ABI. No host command or RAM/config write is implemented by this
tranche. Actual hminfo invocation transport and read-only case validation,
airtime/OBSS/coexistence attribution, active hardware evidence, and
policy enablement remain with parent #215. Avoid mapping BSS indices
directly to IEEE link IDs or interpreting raw quota as duration.

Sources: [CNM event dispatch](https://app.notion.com/p/42af74be902081de8f71c5b07a70e414),
[MCU timing correction](https://app.notion.com/p/42af74be9020815daaa7d94c453ab117),
[diagnostic recovery](https://app.notion.com/p/42af74be902081748c50d8fba83a9896).

## Standalone hminfo wire and text qualification

The original hminfo codec and actual captures are recovered from
`integration/mt7925-ser-cnm-20261211` at 72a6af5cf1fc206456c584bbcd611fcf8ab81054.
The offline decoder and fixed request encoder compile against published
main without importing the unpublished mailbox or station lifetime.
`Probe::decode_response` joins the externally supplied request sequence,
exact captured RX envelope, and complete selector-specific text format;
a matching envelope alone cannot qualify unrelated diagnostic text.
No diagnostic publisher is introduced. The eventual native exchange must
use the shared checked transport and original ingress boundary from #360,
not reconstruct authority from a wire sequence or this offline decoder.
Original stock idle, stock associated, native idle and native BSS-retirement
responses remain in the corresponding captured fixture directories.
Neither snapshot shape nor an idle result establishes physical exclusion,
actual RF residency, or active hybrid-MLO policy.
