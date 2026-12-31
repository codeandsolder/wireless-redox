# Wave7 stock comparison on 2.4 GHz

On 2026-12-31 the Wave7 ran the stock Linux ath12k driver and the
station ran its stock MT7925 driver. Both used channel 1 at 2412 MHz.
This gives a same-hardware comparison for subsequent native cold-boot
trials. It provides no RF calibration or native throughput evidence.

The [measurement harness](../../scripts/physical-wireless/measure.sh)
ran three alternating upload and download pairs per mode, each a
30-second single-stream IPv4 TCP transfer. Upload goes from the station
through the AP to the wired server. Download reverses the stream.
The client and server used the respective bound devices. Both wireless
byte counters advanced on every transfer. Association, authorization,
SAE, pairwise and group CCMP, and management frame protection were
verified before and after each transfer.

| Mode | Direction | Receiver Mbps in run order | Median Mbps | TCP retransmissions, total |
| --- | --- | --- | ---: | ---: |
| HT20 | Upload | 93.22, 94.44, 95.18 | 94.44 | 0 |
| HT20 | Download | 97.17, 94.54, 100.45 | 97.17 | 17 |
| HE20 | Upload | 158.80, 180.85, 142.28 | 158.80 | 0 |
| HE20 | Download | 150.71, 166.76, 141.07 | 150.71 | 17 |

Each transfer was bracketed by ten pings on either side. All 120 per
mode returned. Median and nearest-rank p95 round-trip times were 6.02
and 14.6 ms for HT20, and 5.68 and 21.5 ms for HE20. These are idle
intervals. A latency-under-load comparison needs a concurrent probe.
HE20 showed more variation, so retain individual runs when comparing.

HT20 ran from 12:51:09 to 12:55:23 UTC and HE20 from 12:55:52 to
13:00:07 UTC. The recorded SHA-256 of `measure.sh` for both runs was
`e676b1df38ff86e29548dfca47a9d704036de86bc26956de0520d53a2f2e1a95`.
Raw measurements and host identifiers remain private. Each temporary
single-link trial ended with the original stock boot, configuration,
MLO AP links, wired management and disconnected station restored.
