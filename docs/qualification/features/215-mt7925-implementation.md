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

Replay the complete original capture envelopes. Do not filter the
trace before validation. The executable verifies the mono clock, every
CPU's entry and zero loss/read counters, total and per-CPU observed row
counts, complete capture/cleanup markers, and original task/CPU joins.

```sh
# Compile through the campaign's pinned managed toolchain.
cargo build --locked -p wireless-mt7925 --example cnm_residency_replay
for tag in 094140 100700 104300 105930 111110 113200; do
  printf 'TRIAL %s\n' "$tag"
  cat "$ROOT/0498-20261122-$tag/client-kernel-trace.txt"
done | "$WORKER_BUILD/debug/examples/cnm_residency_replay"
```

Record the SHA-256 of each original file separately. The previously
filtered derivative SHA-256 was
`1eca4dfa22ed4cbfb0ab7bab15c649b9ea9ab4b35bf0aa2c08bb49788873a5a8`;
it is historical evidence, not an accepted full-envelope input.
This is a reconstruction of logged fields, not a byte-complete packet
capture. Reserved bytes, source/destination selector, and actual link
incarnations were not logged; placeholders are used only for offline
decoder exercise. All 2,738 EID41 raw headers pair with decoded trace
records within 1 ms; 1,309 absent, 1,429 present. 169 successful scan
completions pair uniquely to EID14; three aborted completions excluded.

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
Five focused tests passed, including all 256 flag values, TLV truncation
and duplicate detection, raw byte preservation, BSS reuse/reopen/reset,
clock wrap, ordering and optional flight-recorder mapping.
Strict affected Clippy passed.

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
