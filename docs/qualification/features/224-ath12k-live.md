# Qualcomm timing ingress and physical qualification (#224)

## Current software checkpoint

Campaign main 7460beb70d92f41d66d0cf1b2eaf9a70001a2556; tested
candidate 3510e97e1322541e6603c65a086969b33733e41e. This integrates the
independent #318 decoder and shared clock conversion without introducing
a second transport or estimator.

* Both raw CE5 HTT and negotiated HTC HTT classify 0x28 in the original
  Transport receive owner. HTC credits and the negotiated TX polling pipe
  remain independent of successful timing payload decoding. The adapter
  dispatches an owned MloOffset event; malformed optional telemetry is
  informational, not a firmware recovery trigger.
* ReceivedOffset carries the actual boot and, after acknowledgement, its
  physical radio. Unacknowledged observations remain boot-only diagnostics.
  Radio identity survives unrelated outstanding commands. Binding rejects
  boot-only, stale, foreign or mismatched radio/chip/frequency evidence.
* PacketEvidence retains the exact originating descriptor format and raw
  timestamp: monitor start/TSFT (64 bits), TQM completion (19 bits), and TQM
  rate TSF (32 bits). Qualification requires valid original fields,
  matching counter bits, boot/radio/domain and explicit reference point.
  Truncated counters need an independently qualified extension. No host
  clock substitution or invented packet boundary.

Pinned nightly through managed sccache: 119 tests passed (1 library, 104
CE owner, 7 clock telemetry, 7 HTT); strict focused Clippy passed. These
are synthetic behavioral checks, not physical producer qualification.

## Exact deployed stock consumer

Read-only observations on Wave7, 2026-12-10, kernel 6.18.64, boot
b916552d-0815-4b7b-b39b-0a49020f2117. The existing MLO AP had 2412 and
5975 MHz links. Wireless configuration SHA-256
063f67239835cc23eec6dac8202138c6f3ff53488e939b0a9c9805d6b2635671.
Both read-only leases were released. No usable /sys/class/ptp or dynamic
kprobe event interface was present. The original HTT handler was
ftrace-filterable.

The independently captured deployed stock ath12k.ko from #259, SHA-256
0305f554c045bdb7df6caf0fd8e978744bc719617d4966b7caeb6c0bf9313d30,
is retained at Asus:
/home/jan/build/wireless-redox/quality/physical-qualification-20261206/wave7-ppdu-259-20261210/stock-ath12k.ko

Reproduce: llvm-objdump -dr --start-address=0x3c940 --stop-address=0x3c9f8
on that ELF. The 0x28 comparison is at 0x3c954; pdev extraction
(bits 8:9) at 0x3c95c; relocation to ath12k_mac_get_ar_by_pdev_id
at 0x3c960. Lookup is within the original base owner. Payload words
at offsets 0,4,8,16,12,20,24,28 are stored into pdev offsets
0x408..0x424 in order. Thus the wire high word precedes the low word,
as in the packed declaration in the pinned backports-7.2 source.
The stock consumer does not establish producer clock units,
signedness, direction, compensation or precision.

## Physical acceptance remains gated

Reuse #259's original HTT observer instead of another ftrace module.
Handoff: https://github.com/codeandsolder/wireless-redox/issues/259#issuecomment-7585654682 .
#259 physically qualified 334 PPDU reports from both radios, not 0x28
timing reports. Requested generalized filter and preservation of original
boot/chip/arrival boottime, subject to hardware lease and baseline priority.

Production composition handoff:
https://github.com/codeandsolder/wireless-redox/issues/355#issuecomment-7585470039 .
The protocol consumer must handle MloOffset as optional informational
telemetry and retain original evidence in its own existing owner, including
the merge with the independently developed PPDU event. Do not recover
firmware merely because timing telemetry is absent or malformed.

After #311: capture actual 0x28 on both native radios; compare simultaneous
global/TSF references, measure sign, offset direction, frequency, wrap,
subclock offset, compensation cadence/application, uncertainty, and reset
incarnations. Qualify packet reference points and counter extension against
the same physical clock owner. The independent WMI 0x5012/0x5005 evidence
is useful for cross-checking, but auto low-word-only reports are not
full timestamps. No calibrated mapping, native physical acceptance or PHC
is asserted until these observations pass. Publication remains behind
the coordinator's #311 gate.
