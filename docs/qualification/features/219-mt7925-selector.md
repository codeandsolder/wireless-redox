# MT7925 physical RX/timing selector correlation (issue #371)

## Scope and conclusion

Stock MT7925 firmware on Wyse, AX200 responder on Asus, isolated lab link.
Five scheduler-leased exchanges succeeded on 2026-12-08, taking the responder
success counter from six to eleven without failures. The tests used the atomic
Wyse+Asus lease. Normal interfaces and wired management were preserved.
The original firmware's normal RX pending-selector producer reads descriptor
byte 5, not the RX-vector sequence at byte 12. All 26 monitored response frames
in this session had byte 5 zero and WLAN index one. Seven candidate hardware
reports correlate with RX-vector sequence minus one (modulo 256). This is
strong correlation evidence on this firmware, not a universal selector rule.
Monitor mode changes routing: normal frames reach the host instead of the
firmware FTM state machine. A normal-mode control yielded no host FTM RX frame
and no valid committed local pair. The monitor runs likewise did not commit
a pair. No production ranging capability is enabled by this work.

## Captures and candidate association

The host RX capture uses a monotonic timestamp, ordinary Connac3 RX descriptor,
group-2 TSF and original 802.11 action frame. Match the first frame's nonzero
dialog token with the later frame's follow-up token, not with the later
frame's own dialog. The Intel responder encodes elapsed time with zero TOD.
Local workspace values are retained in original order; their interval is
(first-second)*250 ps. The following differences are peer elapsed minus local
interval, **not calibrated distances**.

| Capture | Channel | Dialog | RXV | Location | TSF (us) | Local interval (ps) | Peer interval (ps) | Residual (ps) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| HWwFGb | 6 | 11 | 170 | 169 | 1554093 | 138046000 | 139799922 | 1753922 |
| HWwFGb | 6 | 16 | 189 | 188 | 1608816 | 114054000 | 115808624 | 1754624 |
| 3TJIIS | 6 | 11 | 211 | 210 | 1664621 | 138067500 | 139823646 | 1756146 |
| 3TJIIS | 6 | 16 | 228 | 227 | 1718047 | 113634250 | 115811760 | 2177510 |
| n1xbwj | 11 | 11 | 9 | 8 | 1599956 | 138041000 | 139802319 | 1761319 |
| n1xbwj | 11 | 17 | 40 | 39 | 1668273 | 114044250 | 115808770 | 1764520 |
| lKQ4c8 | 6 | 11 | 168 | 167 | 1630524 | 137622000 | 139809462 | 2187462 |

The first run's TSF difference is 54723 us; the first workspace counter
difference is 218891725 ticks, or 54722931250 ps. Difference: 68.75 ns.
Corresponding residuals in the next two runs are 1112.5 ns and 512.5 ns.
Five interval residuals cluster within 10.598 ns, two are approximately
2.18 us. The second channel-11 report has status 0x10. The residuals include
uncharacterized hardware/firmware corrections. Do not treat them as physical
propagation time, clock synchronization, or proof of T2/T3 order.

Control 1PGifw: normal association, zero matching host FTM frames and no
committed local pair; 640 snapshots. Four monitor runs supplied 26 timed
frames and seven candidate local pairs; each run sampled 640 snapshots.
The sparse lKQ4c8 exchange negotiated two frames at 25.256 ms spacing.
Location selector appeared at 9.881 ms, workspace ready at 58.862 ms;
the host received the first frame at 8.774 ms. A reduced burst did not
eliminate the ~50 ms processing latency. The earlier unleased-before-scheduler
monitor capture kX9F0l had eight frames, selectors 92/116 and corresponding
RXV 93/117, supporting the same relationship.

## Firmware evidence

Exact August firmware disassembly, with compressed PP16 instructions decoded:

* e0086286..e008628e copies original RX descriptor pointer from wrapper+0xc
  to +0x2c. e00862f6..e008630a extracts WLAN index from DW1[11:0].
  e00816c2..e00816c6 extracts channel from DW3[15:8].
* e00a9df6..e00a9dfe loads descriptor DW1, shifts right eight and writes
  peer+0xa8. This selects byte 5, including WLAN-index high bits. Connac3
  RXD3[7:0] is the actual RX-vector sequence. The byte-5 interpretation is
  therefore incompatible with the observed normal RX descriptors.
* e0060d36/e0060d3c reads raw location-report byte 4 and stores workspace
  +0x126. e00aa17a..e00aa182 compares that with peer+0xa8; the ready gate
  is workspace+0x14a. e00a8710 performs the opposite-arrival-order comparison.
  Zero is also used in pending bookkeeping, so merely changing the field
  and subtracting one is insufficient to establish wrap-safe matching.
* e008666c pulls from hardware RX queue, e0085f56 obtains a descriptor,
  e0098ac4 parses it. e008187e extracts packet type from DW0[31:27].
  At e0098c66 type 4 dispatches to e0086156, which calls e0061392 then
  e00aa070 for the location-report callback. e0098c8e releases the original.
  This agrees with upstream mt76 PKT_TYPE_RX_TMR = 4. Stock MT7925 host
  RX switch does not consume type 4; direct host routing remains unqualified.

## Timestamp correction

For the observed format != 1 and disabled calibration-table path, firmware
e006093a..e0060a70 computes the coarse stored timestamp modulo 48 bits:

    coarse48 * 25 - 38400 +/- fraction * (200 >> width_shift) +/- fine

The 25 multiplier converts the coarse 6.25 ns unit to the 250 ps workspace
unit. The -38400 term is -9.6 us. Fraction (signed 11-bit originally)
and fine (signed 14-bit originally, scaled by 50/64) can be overwritten
by their magnitudes. Retained values alone cannot recover the original signs.
RISC-V register shift count is masked to five bits. Do not use this expression
for format 1 or table enabled. e0060874..e00608de uses tables at
0x222e0ac, 0x222e0b4 and 0x22272b8 when 0x22300a1 == 1, plus workspace
+0x14c; all observed table-enable values were zero.

| Coarse | Fraction | Fine | Stored second | Status |
| --- | --- | --- | --- | --- |
| 1394682 | 68 | 710 | 34842960 | 0 |
| 9946528 | 74 | 643 | 248640243 | 0 |
| 1052146 | 49 | 808 | 26275858 | 0 |
| 11986360 | 82 | 795 | 299637795 | 0x10 |

All four reproduce the stored integer exactly with both signs positive.
These are real correction inputs, not invented ground truth. Status != 0
does not qualify a clean diagnostic result.

## Native implementation

Metadata::rx_vector_sequence() exposes the ordinary RX sequence.
TimingInput retains the raw timing-report selector; Snapshot exposes correction
inputs including alternate-format and calibration-table state. The diagnostic
coarse reconstruction returns every possible sign combination, not a fabricated
calibrated timestamp. Tests use actual four raw Connac3 frames (two dialog /
follow-up pairs from HWwFGb) and captured correction values; separate
synthetic tests cover sign alternatives, modulo wrapping and unsupported paths.
The FTM and MAC focused suites passed 21 tests.

## Reproduction and follow-up

Evidence root on Asus: /home/jan/analysis/mt7925-ftm-20261207.
Capture subdirectories hostapd-preparation/ap-test-{1PGifw,HWwFGb,3TJIIS,n1xbwj,lKQ4c8}.
Sources: timing-handoff/host-rxd/timed-rxd.bpf.c,
timing-handoff/calibration-module/ftm_active_fast.c,
hostapd-preparation/test-leased-{rxd,calibration}.sh.
Disassembly: timing-handoff/{selector,normal-rxd,location-route,location-dispatch,
calibration-followup}-decoded.txt, location-routing-calls.txt.
The leased harness requires root to operate the stock AP; the root invocation
used a per-process exact-worktree Git safe.directory entry rather than globally
changing Git configuration. No 5 GHz AP test because the actual radio marked
the candidate channel no-IR. No firmware patch or guessed register write.

Next: prove a direct host RX_TMR route with raw report delivery and complete
per-packet identity, characterize timing correction on known path lengths,
and establish loss/wrap/reset/abort behavior. Native deployment remains
coordinated by #312; production FTM qualification remains #219.
