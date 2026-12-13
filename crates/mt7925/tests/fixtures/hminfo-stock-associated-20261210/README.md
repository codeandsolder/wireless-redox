Exact stock Wyse associated diagnostic RX packets on 2026-12-10.
The original parser expected sequence (independent of RX wire header)
was recorded by the observer; each directory contains the eight fixed
queries in the same order as hminfo-stock-idle-20261210.

| Phase | Control/global/station-0/1/2/airtime/interference/throughput |
| --- | --- |
| MLO before | 3,4,5,6,7,8,9,10 |
| MLO after | 14,15,1,2,3,4,5,6 |
| Single before | 8,9,10,11,12,13,14,15 |
| Single after | 2,3,4,5,6,7,8,9 |

MLO: associated 2412 and 5975 MHz. Single: 2412 MHz only.
Both passed 15 small and 15 large pings, and returned to the original
disconnected stock state. The retained firmware outputs are raw
diagnostic fields, not calibrated RSSI, rate, airtime or throughput:
all measurements remained unchanged across traffic despite successful
traffic and changed host counters. The station selector output names
WlanIdx=2 and 1 on MLO, respectively, and WlanIdx=1 on single.
RfBand raw values 2407000 and 5950000 are NOT actual channel center
frequencies. See qualification documentation and original receipts.
