# Qualcomm PMLO/ESP observations and preferred-link counters

Software implementation for #338; predictive validation is owned by #233.

## Exact diagnostic catalogs

The target sources are the four independently hashed firmware images
recognized by `ath12k::diagnostic_catalog::Profile`. This common catalog
is also used by calibration telemetry, replacing its private duplicate
image/namespace definition. Stock IDs are dictionary validated;
WBE 1.4 identifiers are embedded descriptor ordinals, not an asserted
live log-ID mapping.

Acer evidence directory:
`/home/jan/firmware/wave7/research/20261202-full-firmware-ghidra/metadata/`.
The original source filenames, descriptor argument counts and format strings
are retained in these files (SHA-256):

| Descriptor export | SHA-256 |
| --- | --- |
| pd1-descriptors.tsv | d7bf8c74ef47d11fa4585293d3da171965ccc55437d21f89eaa28ea0069557ca |
| pd2-descriptors.tsv | 18929187713df0c823813d00046f9af54aea1f3b845a7bd3312f40a3d40e944f |
| wbe14-pd1-embedded.tsv | 5ef83c7d1a66b47344dc2d4ce8dcef3dec7a04535949398bf191e62e241c8e02 |
| wbe14-pd2-embedded.tsv | fe24c19f7456eecf3fd6882191b2ed93768f1f8988cb80646addbfdd8d33750d |

| Record family | Stock PD1 | Stock PD2 | WBE PD1 | WBE PD2 |
| --- | --- | --- | --- | --- |
| esp_calculation.c | 6723–6742 | 6972–6991 | 6144–6183 | 6386–6425 |
| sched_algo.c latency window | 6396 | 6637 | 5804 | 6038 |
| sched_algo.c latency sample | 6453 | 6695 | 5861 | 6096 |
| sched_algo_dbg.c preferred-link counts | 6655 | 6898 | 6069 | 6305 |

All 132 image-qualified records are decoded with exact lengths. ESP
covers all descriptors in the ranges, including WBE-only OBSS history,
moving averages, peer duration, explicit AC imbalance and split
latency calculation. Branch labels ST/LT/HT/MT_1/MT_2 are retained
without guessing their expansions. The stock imbalance and individual
estimate records omit AC; a collector may independently establish it,
but the decoder does not infer it from adjacent diagnostic ordering.

## Units, lifetime and instruction evidence

The following instruction addresses are in the stock PD2 and WBE PD2
LLVM disassemblies and independently indexed `.xrefs.tsv` exports.

- Stock PD2 d023968c logs five low words of internal 64-bit counters;
  d023979c follows 100-scaled fraction arithmetic (multiply by 100,
  unsigned division, subtract from 100). WBE d0241524–d024161c
  corroborates the scale. TX/pre-RX/own-RX fields are explicitly labeled
  microseconds; cycle and CCA fields are not assumed to be time. Do
  not divide truncated low words into a purported full hardware fraction.
- ESP computes channel fractions and adjusts the DL-airtime model,
  including effective station load and smoothing. Stock d023a068–d023a09c
  clamps a branch to 100 and packs per-AC values. Stock d023a644–d023a674
  and WBE d0242cb0–d0242ce4 log PDEV, packed value and four byte extracts.
  BE is the low byte, then BK, VI, VO. These are not Linux queue indices.
  The decoder checks all four redundant bytes and the original PDEV.
  Integer percentages convert to permille only in 0..=100. An invalid
  original word is preserved, not silently clamped or converted to zero.
- Stock d023a5ec–d023a5fc clamps the estimated-airtime model's final
  byte to 100; d023a6bc–d023a6e8 extracts its BE/BK/VI/VO bytes.
  WBE d0242d8c–d0242da8 has the corresponding estimate. Distinct record
  types retain these estimates, channel fractions, raw counters and
  payload/overhead inputs. None is independently qualified measured
  packet goodput, p99 latency or a guaranteed service rate.
- Stock d023a680–d023a698 reads average latency words per AC. WBE
  d0242cf0–d0242d08 is equivalent. The WBE separate calculation
  d0242b1c–d0242b30 explicitly labels its first latency input in
  microseconds. The raw scheduler latency counter/timebase and
  all model durations not labeled in microseconds/milliseconds are
  retained without inventing a conversion.
- Stock d021c8f4–d021c998 indexes an AC-specific 0x120-byte region;
  d021c944–d021c958 accumulates a sample and conditionally increments
  the count. The diagnostic prints sample, sum, count and average.
  Stock d021d058–d021d100 visits all four ACs, checks a threshold and
  clears total/count at the calculation boundary, whether the report
  is suppressed or emitted. The sample and window reports can
  overlap. No lifetime subtraction or summation of them is permitted.
- Stock d0234e04–d0234e30 loads the four preferred-link counters from
  the same PDEV-owned object (offsets 0x6dc, 0x6e0, 0x6e4, 0x6e8);
  d02373a4–d02373a8 logs and returns without clearing them.
  Increment-by-one sites for each field: d020ee44, d021cae8, d017846c,
  d021cbf4. They count events, including the IPC fields, not time.
  The statistics clear path d0165dbc–d0165dd0 clears 0x6dc bytes
  of that object, excluding these four words. This is not a proof
  that other paths cannot reset the counters. Comparison requires
  a collector-established counter incarnation excluding any reset,
  ambiguous wrap or capture loss, exact boot/PDEV/image and clock,
  and strictly forward time. No decrease is guessed to be wrap.
- Stock timer update d023a964–d023a9a4 stores the timer value,
  skips a zero value, otherwise multiplies it by 1000 before the
  timer call. The reported timer interval is milliseconds, not a
  measured duration. Capture timestamp remains in its original clock.

## Scope and consumers

No unqualified HTT statistics ID, WMI request or live debug control
is added. The interface accepts normalized words from an independently
qualified passive diagnostic collector. Context retains boot/PDEV,
chip, timestamp and optional externally resolved window incarnation.
Records that embed a PDEV must agree with that context. Raw peer IDs
remain firmware indices. Window reports and estimates cannot be
converted into shared policy measurement metrics without independent
time, traffic and identity qualification. The existing shared flight
recorder and link policy can consume qualified evidence through their
original owners; no duplicate measurement owner or second scheduler
is introduced.

Tests cover every descriptor length (including truncation and extension),
namespace, chip and PDEV binding, AC ordering, packed-field consistency,
raw exceptional values, distinct measured/model types, zero-sample
latency, and cumulative counter epoch/clock/reset behavior. Live
correlation, valid denominators, actual predictive value and command
transport capability remain the parent qualification work.
