# Host-directed UL OFDMA: implementation evidence (#336, parent #252)

## Qualified software interface

Manual UL trigger service 368, HE service 98, an actual AP VDEV and explicit experimental admission are required. The adapter is disabled by default. Existing RF/channel, association, chain, PHY geometry, TWT, service and queue/BA owners retain authority; the original ingress owner serializes the command and fences its producer before reuse. No ordinary scheduling policy is replaced.

- SU command 0x4d001: fixed TLV 0x48c, payload 36 bytes, complete command 44 bytes. Payload words are VDEV, two MAC words (high word zero-padded), preferred AC in firmware BE/BK/VI/VO order, count, 12-bit length, MCS code, NSS code and signed target RSSI. The count is bounded to the stock byte-sized host parameter; length is not interpreted as microseconds, and NSS code is not equated to an observed stream count. Rate code masks are supplied by the existing qualified rate owner.
- MU command 0x4d002: fixed TLV 0x48d, payload 8 bytes, VDEV and AC, then tag 0x13 containing eight bytes per MAC. There is **no** RU, MCS, NSS, duration or repeat field. Firmware allocates the actual resources. Candidate footprints are independently checked for valid shared channel geometry, puncturing and overlap. They are not programmed or observed RUs. Complete RX observation is restricted to four peers because the producer narrows 24 + 48*n to eight bits before allocating its event.
- Feedback event 0x4d001: tag 0x48e payload 24, VDEV, SU/MU selector, SU current/remaining, MU remaining and original status, then fixed MAC array tag 0x13. Up to eight MACs can be decoded, independently of command admission. Status zero is only the trigger TX error indication. Counts are bounded by the submitted work and monotonic; terminal feedback does not retire ownership or establish received data.
- RX event 0x4d002: tag 0x496 payload 16, VDEV, signed combined RSSI, response type, bandwidth. Nested array tag 0x12, tag 0x495 payload 44 per peer: MAC, raw QoS-data/MCS/NSS/GI-LTF word and eight signed chain RSSI words. Preserve unknown flag bits. Reported data indicates QoS data rather than QoS null; it does not prove authenticated packet delivery or BA completion. Neither event has a transaction or PPDU serial. Late RX can follow terminal feedback; identical RX records are not necessarily duplicates. Latency is elapsed time from actual publication to original ingress observation, not air timing.

## Independent evidence

Stock 067 ARM host wifi_3_0.ko:
- trigger_ulofdma_su_cmd_tlv 0x2b5c4–0x2b6d8; trigger_ulofdma_mu_cmd_tlv 0x2b45c–0x2b5bc.
- qca_ol.ko manual-trigger init 0x7fa80–0x7fb44 checks PDEV config and translated host service index 0x115; do not use that host index as the WMI wire bit.
- Pinned QSDK 30f8398fa2da1decd57e12f771010c5a215ecab2, wmi_unified.h 49084–49161 and 49420–49494, wmi_services.h service 368 and HE 98; wmi_tlv_defs.h fixed and array tags.
- Stock feedback decoder 0x2a258 checks array count <=8; RX decoder 0x2a63c checks VDEV <=29 and count 1..8. Firmware's narrower producer allocation is the limiting bound.

Command registration (raw b02 offsets and handler addresses):

| Image | SU / MU registration | Handler |
|---|---|---|
| stock PD1 | 0x463108 / 0x463114 | b02a0fd0 |
| stock PD2 | 0x4cbad0 / 0x4cbadc | d02c4310 |
| WBE 1.4 PD1 | 0x47a800 / 0x47a80c | b02b52c0 |
| WBE 1.4 PD2 | 0x4e21f8 / 0x4e2204 | d02d47f0 |

Stock PD2 group dispatch d02c4424–d02c4440; SU d02c3d24, MU d02c3eec. SU checks VDEV, peer, HE and TID allocation and writes packed fields at d02c3e38–d02c3ea0. MU populates bounded firmware peer slots and can fail during the loop: validate every peer before publication. AC table d04c2d88. SU counters update at d0219b74 and d0219ba4. Feedback emitter d021d10c–d021d204; RX emitter d021d228–d021d37c. At d021d244–d021d254 the RX size 24 + 48*n is narrowed with AND 0xff; five peers require 264 bytes and wrap to eight. RX stats packing d021d30c–d021d350 adds one to internal NSS before encoding; command code mapping is not inferred from that.

Firmware b02 SHA256s (same independently inspected images as #332):
- stock PD1 b8e70d08d134f678c4047706eb3471534f099b2911241adcf33efb68771df8e2
- stock PD2 fd962cd077de828d79fe841c1b3e2a72b8d8dadddcf44773fbb0915c19d47cf4
- WBE PD1 e6393d201ab084f11bb891efe558e6431d50bdc259b9e8c1b22e54323c0f1f3c
- WBE PD2 5048f644f4c8a7aae0ff24ab362ceb86ede2cd9fd12a813cb6ebbbb4540d0fd1

## Remaining physical qualification

Parent #252 retains actual RF authorization, firmware allocator constraints, end-to-end SU code/length calibration and timing, source-qualified ingress association/fence, full data-path integration and physical measurements. The wire ABI cannot express arbitrary host-selected RU layouts, and a valid geometric candidate cannot establish actual firmware allocation or power compliance. No feature is automatically enabled.

## Transaction lifecycle qualification

The producer owner can expire silent work using the original publication
clock. The deadline is inclusive; a later ingress event or explicit
deadline observation transitions the command to drain, not retirement.
The producer remains owned until its real fence. Cancellation before
arming needs no hardware fence; after command bytes are exposed it does.
A definite not-sent transport result retires immediately. MU feedback and
late RX remain distinct, including repeated identical RX records that
lack a firmware PPDU identity.
