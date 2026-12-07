# Qualcomm HTT clock telemetry — software qualification

Issue #318 implements the independent decoder and qualified conversion layer
for parent #224. The live firmware integration, counter calibration and
hardware clock/PHC qualification belong to the parent.

## Wire evidence

Pinned backports-7.2 archive SHA-256:
6ec76a4cb0988b5382b2fc5053610a56ada90b8ef6a5a4f2807cd433badb9454.
Source: drivers/net/wireless/ath/ath12k/dp_htt.h, MLO offset indication
definition and packed ath12k_htt_mlo_offset_msg; dp_htt.c, timestamp offset
handler and HTT event dispatch.

The report consists of exactly 32 bytes, eight LE32 words:

| Offset | Meaning |
| --- | --- |
| 0 | ID 0x28 (bits 7:0), pdev (9:8), chip (12:10), MAC frequency MHz (28:13), reserved (31:29) |
| 4 | Global synchronization timestamp low word, documented microseconds |
| 8 | Global synchronization timestamp high word |
| 12 | MLO offset **high** word |
| 16 | MLO offset **low** word |
| 20 | Raw offset clocks |
| 24 | Compensation us (15:0), compensation clocks (25:16), reserved (31:26) |
| 28 | Compensation timer (21:0), reserved (31:22) |

The prose diagram reverses offset-high/low relative to the packed struct;
the struct and actual C field accesses take precedence. The host handler
stores the words in the pdev state. It does not establish a signedness,
offset direction, subclock conversion or compensation policy. Raw reserved
bits and all compensation fields are retained by the decoder. The unit
labels in the header do not establish measured counter accuracy.

## Integration contract

MloOffset::parse validates the exact complete HTT payload. The current
HTT dispatch owner (platform composition) retains 0x28 as an unknown
event; the parent must dispatch that complete borrowed payload to this
decoder. No new firmware traffic, global mutable state or duplicate clock
estimator is introduced here.

Binding associates the actual ingress boot, pdev, chip and MAC frequency
with explicit shared clock domains. The global and local clocks must be
qualified 1 MHz counters with separate incarnation IDs; reported MAC
frequency is not the tick frequency of the microsecond counters. The
caller must allocate fresh shared clock identities on reset, and must
provide the actual transport ingress identity, never one reconstructed from
the wire.

Interpretation requires explicit encoding (unsigned or two's complement),
offset direction, report-specific nanosecond adjustment and uncertainty.
The adjustment must account for the original clock-offset and compensation
fields, including whether hardware has already applied them. No default
interpretation exists. Half-period offsets are rejected. The result retains
the original report, boot, domain pair and shared estimator sample, with
modular wrap and outward-rounded uncertainty. PacketBinding similarly
associates the actual radio and qualified packet hardware clock with the
existing shared timestamp model. It rejects host clocks, stale ingress
and foreign domains. Unknown packet boundaries remain unknown. A truncated
counter must be extended by a qualified counter owner before admission.

## Outstanding target qualification

Capture 0x28 reports on each firmware/radio combination; compare to
simultaneously observed TSF/global references across sign, wrap and offset
changes. Confirm whether clock offset is fractional or separate, its
signedness, the meaning and cadence of the compensation fields, the timer
unit, and whether compensation is already reflected in each report. Measure
cross-clock uncertainty, drift, reset behavior and packet reference points.

WMI 0x5012/0x5005 timing query/report recovery in #224 is separate evidence
for cross-checking clock domains. Its explicit/auto report modes differ
and low-word-only reports must not be interpreted as full timestamps.
This phase does not infer a full WMI clock relation from those static
firmware findings, expose a PHC, or claim a calibrated hardware timestamp.

The independent test vectors are synthetic from the packed declarations,
not captures. They check exact word order and masks, length and message
type, selector/frequency/boot checks, signedness and direction choices,
wraparound, ambiguous offsets, uncertainty bounds, clock identity/rate,
and raw packet timestamp provenance.
