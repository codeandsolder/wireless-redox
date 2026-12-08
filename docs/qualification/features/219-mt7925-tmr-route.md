# MT7925 RX_TMR host routing (#373)

## Qualified result

On Wyse MT7925, WM 20260813113118, with Asus AX200 as the responder
(2437 MHz, eight-frame ASAP FTM burst), the host receives a raw hardware
type-4 timing record when band-0 WF_DMA+0x1c is changed from 0xd803
to 0xd001 (mask 0x3802, value 0x1000). No firmware code modification.
This has been reproduced twice, with one timing record and eight FTM
response frames in each capture. All experiments succeeded at the responder
and all modified route bits were restored and read back.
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
validates selector = RXV - 1 modulo 256 for the captured pair.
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
firmware workspace contents. Fine correction acquisition and rearm
remain to be established. No claim of distance accuracy.

Supporting traces: timing-handoff/{ftm-fieldmap-lookup,ftm-enable-rom-decoded,
location-registers-decoded,pse-rx-queues-decoded,location-dispatch-decoded,
selector-decoded,calibration-followup-decoded}.txt.
Vendor evidence: timing-handoff/vendor-tmr, Motorola source revision
6d1f7b3ca7a6c42141af60c6ce573eac73c45e84, MT7925 PSE header and PCI maps.
The physical harness source and exact capture module hashes are retained
in timing-handoff and each capture directory.
