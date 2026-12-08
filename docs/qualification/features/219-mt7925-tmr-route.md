# MT7925 RX_TMR host routing (#373)

## Qualified result

On Wyse MT7925, WM 20260813113118, with Asus AX200 as the responder
(2437 MHz, eight-frame ASAP FTM burst), the host receives a raw hardware
type-4 timing record when band-0 WF_DMA+0x1c is changed from 0xd803
to 0xd001 (mask 0x3802, value 0x1000). No firmware code modification.
The first two host-only captures each produced one timing record.
Acknowledging the RMAC latch after reading its PHY registers subsequently
produced 77 records for 77 received frames across five monitored bursts.
All modified route bits were restored and read back. One longer burst
terminated early; no responder failure counter increment was observed.
This does not qualify a complete ranging session or calibrated timestamps.

## Register provenance

ROM field lookup 0x8322ce, table 0x84d5e8: group 5, band-0 base
0x820e7000 (band 1 0x820f7000). Entry is pointer, u16 offset, u8 count,
u8 reserved; low field index selects a pair of LSB/MSB bytes.
IDs 0x0500e0..e3 resolve to offset 0x1c bits 15:14, 13:11, 1, 0.
ROM 0x84583e writes e3/e2/e1/e0 from a0/a1/a2/a3.
Firmware e0060d60 configures (1,1,3,3,band) through 0x8294c8.
ROM 0x82a73c table 0x84b434 group 0x13 maps to WF_RMAC
0x820e5000 (band 1 0x820f5000); IDs 0x1302c0..cb map offset 0x60,
bits 31..24 and fields 23:18,17:12,11:6,5:0. Active RMAC is
0xe0d34d34/0xf0d34d34; idle 0x40d34d34. Host BAR offsets
DMA0 0x21e1c, RMAC0 0x21460, DMA1 0xa1e1c, RMAC1 0xa1460.

Firmware e002827c..8296 and e002836a..837c acknowledge PSE interrupt
bit 3 at 0x820c8030, call e008666c(3), then e007cff8(1,1,3,0,0).
e0085f56 dequeues CPU port 1, queue 3. e0098ac4 dispatches type 4
at e0098c6c -> e0086156 -> e0061392; release e0098c8e.
The MT7925 vendor PSE header independently identifies bit 3 as CPU_Q3_NE.
Stock PCI driver allocates host RX rings 0 (MCU events) and 2 (data),
not 1 or 3. The two upper bits are consistent with CPU queue selection;
the lower three with host queue selection. Bit 1 is necessary for the
observed MCU path, bit 0 is not. Do not extrapolate undocumented field
values to other chips or firmware.

## Capture matrix

Evidence under Asus /home/jan/analysis/mt7925-ftm-20261207,
hostapd-preparation/ap-test-<id>. Each experiment uses a 640-record
snapshot and a host RX probe, exact matched FTM response frames,
and an exclusive scheduler lease for both devices.

| ID | DMA value | New MCU report | Host type 4 |
|---|---|---|---|
| bhw9o4 | d803 | yes | 0 |
| OVD4dM | 5803 | no | 0 |
| zrC9J4 | 1003 | no | 0 |
| 14ULhX | 0003 | no | 0 |
| cWU8YT | 9803 | no | 0 |
| 8qrBGp | c003 | yes | 0 |
| UT8fcl | 1803 | no | 0 |
| tfIAjg | c803 | yes | 0 |
| TNOMiL | d003 | yes | 0 |
| 5cRTDu | d802 | yes | 0 |
| nMPTEm | d801 | no | 0 |
| KAUqFk | d001 | no | 1 |
| I5jTjs | d803 | yes | 0 |
| Oej6mz | d001 | no fresh first report after route change | 1 |

The first nine rows use mt7925_queue_rx_skb; remaining rows use
mt7925_rx_check. The last two additionally read PHY registers.
KAUqFk has 8 normal frames and one 48-byte timing record, no probe
errors/drops. Raw type 4 packet:
```
30000027f505400302011004085bc006d6352e2e2e400e0100001a10010613417b96ffffd0d900000000c00c00000000
```
DW0 0x27000030, length 48, selector 245, peer 08:5b:d6:35:2e:2e.
First normal frame (dialog 11, RXV 246) received at 9.863 ms relative
to the snapshot start; timing record at 9.877 ms. Dialog 12 carries
followup 11. Subsequent RXV sequences wrap from 255 to 4. This directly
validates the predecessor relationship for that pair. The longer captures
below correct the initial modulo-256 hypothesis at wrap.
Second raw record, Oej6mz:
```
30000027d605400302016406085b3006d6352e2ec26a0e0100001a10010613418597ffffd4de00000000100e00000000
```
Both retain the same 48-byte extent and original opaque tail.

## Host PHY access

e0060ac8 calls e00ac9a0 to read seven consecutive words at 0x83080cb0
(band 0) or 0x83090cb0 (band 1). Additional source reads:
0x83081000, 0x8308125c, 0x83080d10 and 0x830a4818.
Via PCI L2 remap these are readable on the host. I5jTjs stock capture
has changing registers, with PHY word 4 equal to the MCU coarse value
0x176bde and 0xb28ddc on its two captured measurements.
Oej6mz host-only capture retains a frozen set of seven words around
its timing packet:
```
000006c7 00240003 4d803708 58037400 000a7ef2 08030000 20020c00
```
Width/status input 0x83081000 = 0x80000000.
These are independently captured hardware values, not substituted
firmware workspace contents. Fine correction acquisition remains to be established. No claim of distance accuracy.

Supporting traces: timing-handoff/{ftm-fieldmap-lookup,ftm-enable-rom-decoded,
location-registers-decoded,pse-rx-queues-decoded,location-dispatch-decoded,
selector-decoded,calibration-followup-decoded}.txt.
Vendor evidence: timing-handoff/vendor-tmr, Motorola source revision
6d1f7b3ca7a6c42141af60c6ce573eac73c45e84, MT7925 PSE header and PCI maps.
The physical harness source and exact capture module hashes are retained
in timing-handoff and each capture directory.

## Host latch acknowledgement and continuous capture

ROM pointer 0x8293b8 resolves to 0x82b4cc. Its band argument selects
field 0x1302c3 + (band << 16), i.e. WF_RMAC+0x60 bit 28.
Argument 1 zero polls the field for 1, bounded to 101 iterations;
nonzero writes 1 to acknowledge it. Firmware e0060a72 calls this
after PHY capture cleanup. On the host-only route the write-one
acknowledgement alone releases the captured PHY latch. Observed
RMAC transition: f0d34d34 -> e0d34d34. No additional PHY writes were
needed in these experiments.

The diagnostic module reads the seven PHY words, width/status and
coarse repeat, then acknowledges the latch under stop_machine only
with the experimental route active and firmware state 6. It guards
against duplicate coarse values and bounds acknowledgement count.
This is a measurement harness, not a production interrupt handler.

| Capture | MHz | Requested | Spacing | Normal RX | TMR | Ack | AX200 success delta |
|---|---:|---:|---:|---:|---:|---:|---:|
| h0aoGA | 2437 | 8 | 10 ms | 8 | 8 | 8 | 1 |
| 4oGtkz | 2462 | 16 | 10 ms | 13 | 13 | 13 | 0 |
| RO7lvd | 2462 | 8 | 10 ms | 8 | 8 | 8 | 1 |
| 4OmdT8 | 2437 | 16 | 5 ms | 17 | 17 | 16 | 1 |
| uwvCvO | 2437 | 31 | 2 ms | 31 | 31 | 31 | 1 |

All five monitored bursts have zero probe errors/drops. The 16-frame
10 ms burst terminated at dialog zero/follow-up 22; a duration limit
is plausible but not proven. The 17-frame capture includes a retry
of dialog 20: RXV 240 and 241, selectors 239 and 240, with retry flag
on the latter. The last latch remained readable after the original
16-ack diagnostic cap; later harness caps include extra attempts.
Do not collapse attempts by dialog token or assign ambiguous remote
feedback to a chosen retry. The minimum observed frame spacing in
uwvCvO was 2034.259 us; first-burst sample/ack work took approximately
490-615 us. Normal RX and TMR delivery can arrive in either order.

The actual RXV counter skips zero: uwvCvO dialog 23, RXV 1,
selector 255, following RXV 253/selector 252. Candidate association
uses a nonzero 1..255 cycle, not modulo 256. Selector zero is not a
qualified association. All 31 records in this capture associate with
the observed predecessor rule; session and epoch must still constrain
matching. Wrap report:
```
30000027ff0540030201f708085b8006d6352e2e3ea0770900001a10010613418095ffffd3dd00000000900b00000000
```

The normal-mode control vxqPS9 (no monitor interface) produced two
host type-4 reports, no ordinary host FTM response frames, and one
host acknowledgement. Firmware consumed ordinary frames and changed
state 6 -> 8 -> 9 -> 1, which stopped the diagnostic acknowledgement
guard. AX200 success incremented. Raw TMR routing therefore works
without monitor mode, but ordinary management-frame ownership is
a separate requirement. Do not present monitor mode as production
ranging.

## Native partial timestamp arithmetic

The native decoder validates complete raw RX_TMR packets without
flattening fragmented spans and retains the original packet tail.
PacketKind recognizes hardware type 4. TimingInput exposes the
nonzero RXV candidate and first timestamp before calibration-table
correction. PhyTimingInput captures the original seven hardware
words and width register, and decodes the non-alternate coarse
second timestamp before fine/table correction. The alternate-format
path is not silently treated as the coarse path.

ROM 0x845620 identifies alternate format (PHY word 3 bit 22).
0x845652 reads the coarse 43-bit value (word 4 plus low 11 bits
of word 5); 0x84564c reads fraction word 2 bits 22:8, signed
through bit 10 when set. Width config bits 27:24 select fractional
scaling. The nominal coarse unit is 6.25 ns; workspace unit 250 ps.
The common coarse expression is coarse*25 - 38400 +
fraction*(200 >> width_shift), modulo 48 bits, before fine correction.
First timestamp correction follows the unsigned midpoint of the
two six-bit fields, wrapping 32-bit multiplication by 33 after
subtracting 3, logical shift by 2, and the metadata low-bit term.

Captured h0aoGA first two PHY records:
```
00000591 00240003 4c803608 1f037800 000b62da 02040000 20020c00
00000570 001c0002 52805808 3c837800 00295a8a 02040000 20020c00
```
Width 80000000. First/second pre-correction pairs in nominal ticks:
19180430/18627450, 68190030/67733050. Local intervals 138245000 ps
and 114245000 ps, remote intervals 139778992 ps and 115845107 ps.
Residuals 1533992 ps and 1600107 ps respectively. Other sampled
residuals are of similar magnitude (up to approximately 2 us).
These are **not distances**. Fine correction and calibration-table
semantics, host-owned management initiation and per-attempt feedback
ownership remain open; no production PMSR capability is exposed.

Evidence: timing-handoff/phy-rearm-rom.txt,
timing-handoff/rearm-module/ftm_active_fast.c,
hostapd-preparation/test-leased-rearm.sh and
timing-handoff/host-rxd/tmr-check.bpf.c. The new capture records
are 288 bytes (two u64 monotonic bounds, 68 u32 words); words
48/49 contain DMA/RMAC before, 53 DMA after route write,
54..60 PHY, 61 width, 62..65 additional sources, 66 acknowledgement
count, 67 RMAC after acknowledgement. Exact hashes are retained
in timing-handoff/rearm-evidence.sha256.
