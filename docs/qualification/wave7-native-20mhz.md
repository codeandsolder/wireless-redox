# Wave 7 native AP traffic on 2.4 GHz

The [signed HE20 build](#signed-he20-image-on-1-january-2027) served
WPA3 traffic with the original board data and stock power settings.
The [last HT20 run](#broadcast-delivery-after-key-rotation-on-1-january-2027)
reached 94.39 Mbps upload and 93.64 Mbps download. The earlier runs
below show what changed during bring-up, including the failed reconnect
and broadcast tests.

The [physical baseline](wave7-baseline-ath12k.md) compares the signed
image with the later queue changes and indexes the cold return receipts.

All tests used a dedicated wired management link and exclusive access
to the router and client. A one-shot boot selected the original stock
image for the next boot before exposing the driver. Each run kept the
original module, devices and DMA resources in place until an observed
full power cut. No run attempted a hot unbind, module unload or warm
restart. These results cover a single AP and one stock station.

## First protected connection on 1 January 2027

The integrated IPQ5332 radio served a stock MT7925 station on PL channel 1
(2412 MHz, HT20). The AP ran the Rust wireless stack on OpenWrt Linux
6.18.64. This cold boot used the diagnostic RAM image and an instrumented
development module with the queue fix from [#531](https://github.com/codeandsolder/wireless-redox/pull/531).
The controller reported a 14 dBm test limit on the original two-chain
board. That is a firmware setting. Radiated power was not measured.

The AP acknowledged pairwise key installation and authorized the client.
All 12 before/after snapshots verified SAE, CCMP for pairwise and group
traffic, required management frame protection and the same association.
The [shared test](../../scripts/physical-wireless/measure.sh) bound the
station socket to Wi-Fi and the server to its dedicated wired interface.
Both wireless byte counters advanced on every transfer.

Three alternating pairs of single-stream IPv4 TCP tests ran from 03:05:12
to 03:09:31 UTC. Each transfer lasted 30 seconds. Upload starts at the
station. The last column gives the [stock HT20 median](wave7-stock-20mhz.md)
on the same equipment with the stock power controller settings.

| Direction | Received Mbps in run order | Median Mbps | TCP retransmissions by run | Stock Mbps |
| --- | --- | ---: | --- | ---: |
| Upload | 23.29, 23.54, 24.56 | 23.54 | 151, 125, 0 | 94.44 |
| Download | 43.27, 42.22, 44.70 | 43.27 | 0, 1129, 0 | 97.17 |

Between transfers, 119 of 120 pings returned. The median round trip was
6.38 ms and the nearest-rank 95th percentile was 679 ms. The longest
delay was 1089 ms. Three bursts of delayed replies dominate the tail.
These idle measurements do not measure latency under load.

The client returned to its original wired management connection with
Wi-Fi idle. A separate reconnect attempt for DHCP then failed during
station authorization. The diagnostic AP disabled itself. The inactive
temporary client profile was removed after verifying its identity.
The full cold return restored the stock selector, original configuration,
radios and wired management. The temporary image remained staged for
the next independently armed boot.

The first run demonstrates sustained traffic under a single association.
It leaves reconnection, normal image startup, other radios, throughput
parity and [warm DMA retirement](wave7-retained-umac.md) unqualified.

### Evidence digests

These SHA-256 digests identify the private test artifacts. Radio
credentials, host identities, raw measurements and images stay local.

| Artifact | SHA-256 |
| --- | --- |
| Development module | `42660c737b1909a41ad6cf69ac915be7658ca2dbf23c7599249582ac28ede860` |
| Shared measurement script | `e676b1df38ff86e29548dfca47a9d704036de86bc26956de0520d53a2f2e1a95` |
| Boot manifest | `29f5c4ab8b774ee0ca753d94c2974d2e97da2f4f705106f30c2cd923f9e0e826` |
| Ephemeral client measurement receipt | `31cbdd0dde9e4d4984008f7eba459b3b9026df9013cb87c74e5096095cfea013` |
| Stock return manifest | `cffda844c191569612f49138a227f286e5c7c370176e2a276b6f6a0f2542c518` |

## Protected management and aggregation on 1 January 2027

A second boot used the same station, RAM image, 14 dBm test profile,
workload and channel. The instrumented driver now checked the integrity
and freshness of firmware-decrypted robust management frames against the
current association. It also kept one-buffer RX ownership inline, carried
qualified RX checksum status through decapsulation and reused the TX
Ethernet header. These changes were tested together.

The driver authenticated three Block Ack action frames from Wyse.
The AP reported an HT RX rate of 144.4 Mbps during the run. Of the first
983,040 received MPDUs, 943,831 carried the same PPDU identifier as the
previous receipt. The counter shows grouping at the receiver. It does
not measure successful application delivery.

All 12 security snapshots agreed on the original SAE, CCMP and PMF
association. The transfers ran from 03:22:18 to 03:26:34 UTC.

| Direction | Received Mbps in run order | Median Mbps | TCP retransmissions by run | Stock Mbps |
| --- | --- | ---: | --- | ---: |
| Upload | 82.82, 84.57, 90.24 | 84.57 | 178, 135, 90 | 94.44 |
| Download | 93.88, 95.03, 92.38 | 93.88 | 5, 7, 5 | 97.17 |

All 120 idle pings returned. The median round trip was 6.66 ms, the
95th percentile 10.2 ms and the maximum 32.2 ms. During upload the
median busy time on CPU 0 was 93.43% across 47 active intervals. Each
other core was under 2%. By the 983,040th receipt, the 64-slot RX
handoff had rejected 25,147 MPDUs because the FIFO was full. No buffer
detach failures had been counted. Linux interface drop counters alone
missed those losses.

Wave accepted the client's protected disconnect and released the peer.
The next association completed its four-way handshake. OpenWrt had
suppressed its DHCP pool after detecting a wired recovery service that
serves only the router. For this isolated RAM boot, the lab enabled the
configured LAN pool and reverted the temporary setting without committing
it. Two further reconnects each produced a matching DHCP lease at the
client and AP. ICMP passed both ways between the station and router and
between the station and wired peer. The station returned to wired-only
management each time. Stock boot, configuration and management were
verified again with the temporary image retained.

These clean disconnects did not exercise a stale authorization flag.
The separate [returning-station fix](https://github.com/codeandsolder/wireless-redox/pull/532)
was absent from this module.

| Artifact | SHA-256 |
| --- | --- |
| Development module | `f973e62dec84fe9cb527a8e54e86d00c34b28dd6220090fa5b4ee25dc68851a5` |
| Boot manifest | `ed4e7011e0c5f00fdf305141e16e3f716f1dfd758daa03c39bfa4842788be061` |
| Ephemeral client measurement receipt | `6255c3e5713d5922aa035e43b454b9d43bf72af618cf1762b5842fe089f344c7` |
| Stock return manifest | `f43dce30beea5a54fe9599ec58e7dd3a41ae72c58a20108a0e80e53ce424b336` |

## Receive bursts and interrupt placement on 1 January 2027

A third cold boot used the same radio and traffic profile, the returning
station fix and the [larger RX queue](https://github.com/codeandsolder/wireless-redox/pull/534).
One ordered worker took up to 64 packets per pass from 256 slots. During
the first 983,040 receipts, 55 MPDUs hit the full queue, down from 25,147
at the same count in the previous boot. The high-water mark was 176
through the three uploads. It reached 256 during the final download.

The first run used the default interrupt masks from 03:41:16 to
03:45:30 UTC. A second association on the same boot used CPU 1 for the
main TX completion interrupt and CPU 2 for RX from 03:47:48 to 03:52:00.
The lab restored both masks and verified each effective destination.

| Placement | Direction | Received Mbps in run order | Median Mbps | TCP retransmissions by run | Median AP CPU busy |
| --- | --- | --- | ---: | --- | ---: |
| Default | Upload | 89.270, 90.017, 96.185 | 90.02 | 0, 0, 0 | 25.39% |
| Default | Download | 94.439, 92.412, 94.998 | 94.44 | 5, 6, 7 | 24.34% |
| Split | Upload | 97.212, 86.492, 96.739 | 96.74 | 0, 0, 0 | 46.63% |
| Split | Download | 95.000, 95.419, 94.755 | 95.00 | 12, 7, 5 | 30.58% |

CPU figures cover all four cores during active intervals. With default
placement CPU 0 alone was 99.25% busy during uploads. The split used
considerably more total CPU, and the upload ranges overlap. The driver
keeps the default placement. All 24 security snapshots matched their
respective associations. Both runs returned all 120 idle pings. The
95th percentiles were 11.8 and 11.5 ms in test order.

Two further DHCP reconnects and all four ICMP directions passed with
the temporary lab pool. The wired peer then sent three broadcast ARP
requests for the confirmed client address on each association. None
of the six elicited a reply. This exposed a gap in the unicast checks.
Wyse returned to wired management and the recorded stock boot
environment and configuration matched, with the temporary image retained.

| Artifact | SHA-256 |
| --- | --- |
| Development module | `003c38025f5b8f4ad32517f8615e04fd10029ecf429f63a667d4f9bc441bb144` |
| Boot manifest | `c0fbafe33f4cb4fc62e47b39f7b7d8b39218b68bf2657c91843bd180da46daa9` |
| Default client measurement receipt | `c1536e3748065c3871ef9b8a4e555e8e3ff51eba4803f9caa38304a657ef9d6c` |
| Split client measurement receipt | `497d8abd2bde1633dbd6dfe57f37e2d7835036e47ccbcbf08a28bb8ebdbea918` |
| Interrupt comparison manifest | `d7903902d00ecbc29aff1717a597e7f912bbf515fbf868678c67fae25ae3453f` |
| Stock return manifest | `946e53c6b72003a224f02dfd131f9e3607a6a3f3a51cfc1d218ac7a4ec4d33d2` |

## Broadcast delivery after key rotation on 1 January 2027

When the first station joined, hostapd installed a new group temporal
key (GTK) and retained the previous one. The earlier driver rejected
broadcast traffic whenever two GTKs were present. This boot included
the [rotation fix](https://github.com/codeandsolder/wireless-redox/pull/535).
It checks the configured default against the exact key that firmware
accepted. The same 14 dBm test profile, stock client and default
interrupt placement remained in use.

All 12 security snapshots agreed on the original protected association.
The transfers ran from 04:11:32 to 04:15:43 UTC.

| Direction | Received Mbps in run order | Median Mbps | TCP retransmissions by run | Stock Mbps |
| --- | --- | ---: | --- | ---: |
| Upload | 88.69, 94.39, 94.58 | 94.39 | 0, 0, 0 | 94.44 |
| Download | 93.22, 93.67, 93.64 | 93.64 | 4, 5, 12 | 97.17 |

All 120 idle pings returned with a 6.30 ms median, 9.97 ms 95th
percentile and 28.1 ms maximum. The first 1,032,192 RX receipts
showed no full queue or buffer detach failure. The interface TX
drop count remained at four throughout the transfers. The early
rejections were 60-byte group ARP packets during setup. With the
station connected, the firmware accepted group transmissions.

Each DHCP reconnect produced matching client and router leases and
passed ICMP both ways to the router and wired host. The wired peer
forced three broadcast ARP requests per association, even with warm
neighbor caches. Wyse answered all six with the expected address and
station MAC. The driver accepted all three protected disconnects,
and each peer deletion completed. This exercised the initial GTK
rotation. It leaves periodic rekey under load untested.

| Artifact | SHA-256 |
| --- | --- |
| Development module | `54c57cfa2b749bbc03deaa2a0f8ce7578a1868606ce1aaf7d35fdeaaa22f7e3a` |
| Boot manifest | `1a7d791cb5358701856bd96823f069bddc8c726f6013cc1649245add6f573916` |
| Ephemeral client measurement receipt | `33153a8e789655d0e104b0f80cf1dd2613795db7cd2cc84c2ed8132c6ddcc2fc` |
| DHCP and broadcast baseline manifest | `6b71b66f5109f9e24d93be40603a5ce379144a4488ff1864073d04d298ad0771` |
| DHCP and broadcast repeat manifest | `baff2d87952ba03ca97a8d72552a861cf31cabbc459ae77a87989eb28cdb04cb` |
| Verified stock return | `46a55189d1fdac92c61a974b1c7165a67090055ec5a77b73d5e24fefa0647ea1` |
| Final stock verification and release | `2d0422522b440bfd7cc083c89549c5c65ea4d4dbd9fff204066a954fda106f79` |

After the last HT20 run the original boot environment matched byte
for byte. A full read of the inactive partition confirmed its original
erased contents. The stock AP and its radio profile matched the baseline,
the client was idle and both reservations were released.

## Signed HE20 image on 1 January 2027

This cold boot used the packaged driver from
[wireless-redox #537](https://github.com/codeandsolder/wireless-redox/pull/537)
at `a4df53bf6387553e5f9b2576b3e474c128debf12`. The OpenWrt source tree
was `d2d41920f34b2d838fbd23c51c5562f6e96ce7eb`, identical to the merged
tree of [OpenWrt #87](https://github.com/codeandsolder/openwrt-acer-wave-7/pull/87).
The Linux 6.18.64 RAM image used the original board calibration and the
[stock controller profile](wave7-rf-profile.md) for PL channel 1.
The loaded module note matched the signed package. There was no
development module replacement.

The running observation recorded both wiphys and a disabled Linux
reboot path. The Q6 root and both user protection domains reported
`running`. The diagnostic capture included the original driver
bindings and interrupt counters. Only the integrated radio hosted
the AP. These observations establish no warm DMA retirement guarantee.

The AP reported HE20 at 2412 MHz. Firmware reported two chains, a
limit of 80 quarter-dBm units (20 dBm), and 481 rate entries. The
first CCK row was 80 and 68, matching the stock reference. These
are controller values. This test did not measure radiated power.
Station reports showed HE MCS 8 and 9 with the 0.8 µs guard interval.
The descriptor did not provide enough information to report a
complete HE PHY bit rate.

From 04:46:12 to 04:50:27 UTC the same stock Wyse client completed
three alternating 30-second transfers in each direction. All 12
security snapshots confirmed one SAE association with pairwise and
group CCMP and required management frame protection.

| Direction | Received Mbps in run order | Median Mbps | TCP retransmissions by run | [Stock HE20 Mbps](wave7-stock-20mhz.md) |
| --- | --- | ---: | --- | ---: |
| Upload | 102.62, 101.45, 91.67 | 101.45 | 28, 513, 235 | 158.80 |
| Download | 117.72, 114.78, 117.05 | 117.05 | 14, 14, 16 | 150.71 |

All 120 idle pings returned. The median was 6.455 ms, the 95th
percentile 11.6 ms and the maximum 32.4 ms. Median CPU 0 utilization
was 100% on upload and 96.48% on download. The corresponding values
across the four CPUs were 26.10% and 26.83%.

On the same boot, the TX completion interrupt moved to CPU 1
and the RX destination interrupt to CPU 2. A second association
ran the same test from 04:51:16 to 04:55:32 UTC. The other
interrupts retained their configured affinity masks.

| Direction | Received Mbps in run order | Median Mbps | TCP retransmissions by run |
| --- | --- | ---: | --- |
| Upload | 106.21, 109.20, 115.79 | 109.20 | 103, 51, 39 |
| Download | 128.34, 119.08, 129.08 | 128.34 | 9, 8, 17 |

All 12 security snapshots and 120 pings passed again. The median
latency was 6.335 ms, the 95th percentile 9.95 ms and the maximum
30.4 ms. Median CPU utilization across the four cores rose to
53.14% on upload and 38.96% on download. CPU 2 reached a median
99% on upload and CPU 1 reached 89.03% on download. The AP interface
had one TX drop before the first test. Neither test added a drop
or an error. This single comparison in a fixed order is insufficient
to recommend a default affinity change. The two configured masks
read back as CPUs 0–3 after the test.

Two further SAE associations obtained matching DHCP leases on
both ends. Each passed bidirectional ICMP with the router and
the wired peer and answered all three forced broadcast ARP
requests. The lab's wired recovery DHCP service answers only
the router. The temporary LAN pool override on the RAM image was
reverted. Wyse returned to its original wired and wireless state.

| Artifact | SHA-256 |
| --- | --- |
| Verified package manifest | `c684c1c720c0c6df0e40403f9a20d4046f0c770590eda341cfb9d7e7f568857f` |
| RAM image | `253f44dc0b9c775176fa513e89ee1d972eb9c69612251a2122a315b73072a62a` |
| Packaged module | `e94f0a2553a55251d36a429c1ffb5cbbde9c4c01a0b53c99d34ee80d82087a28` |
| Boot manifest | `91d413e563f1298a7e83ba525883518a4232b5d3cefa17d6582133e76867a2ab` |
| Running observation | `36e7418a63e16f47aac5397d1ea91a00f0cf5eb1cdc6f3ed26b01fef921a3380` |
| Diagnostic manifest | `574c224754b9f1b425f769501bb61de97cfe19d5c0bf4817b21a58885fc3e9ae` |
| Configured AP observations | `ea8dd4b4c753a260e8c64be4e45b750d1a3a63e64b9ead3f9fb9267236f73475` |
| Default measurement receipt | `5615a09e873da03f23fca7d9d9a5e3e633a8f4a391839e476898e6deac28ab43` |
| Split interrupt comparison | `856c412afe99033c5dec8b2fdf7276bc12e43f51fd1548bebaa8ec595a57d29f` |
| DHCP and broadcast tests | `2185ca9edf777d6e4f71adf6738dd91dd651664ac31069bcbe9d74cf413fdd39` |
| Verified stock return | `e2b158142f448b811baeb50a2f4e34cf4231fc7560fa36700320a620fbb3679b` |

On cold return the stock boot environment, configuration, radio
settings and wired management link matched their original state.
The temporary image remained on the inactive partition for a
separately armed trial. The private evidence includes credentials
and device identifiers. Only the digests are published here.

## Periodic group rekey on 1 January 2027

This trial used the signed packaged module from
[wireless-redox #538](https://github.com/codeandsolder/wireless-redox/pull/538)
and the source tree merged from
[OpenWrt #88](https://github.com/codeandsolder/openwrt-acer-wave-7/pull/88).
The wireless-redox revision was `208bb0e4b4042c4b577e6089fe68ef4dd4f8c1f4`.
The OpenWrt source tree was `30b3f695ec267ab525337b4192863df7024b92dd`,
merged as `44c98c8a3aafa7f64acf89171cdb106dc864741f`.
The module SHA-256 was
`6f3861a12be104ff273d6678af3e4aa18fd6a03c540ec0b419c627e1ed5166ed`.
The AP used HE20 on channel 1 at 2412 MHz with WPA3-SAE, CCMP and
required management frame protection. The hostapd group rekey interval
was 30 seconds. Firmware reported a 20 dBm limit and two chains. These
are controller values, not radiated power measurements.

The default run from 05:58:45 to 06:03:23 UTC and split run from
06:08:38 to 06:13:15 each used one association and three alternating
30-second transfers in each direction. The default medians were
99.241 Mbps upload and 110.866 Mbps download, with 1,351 and 25 TCP
retransmissions respectively. Under temporary TX CPU 1 and RX CPU 2
interrupt placement, medians were 112.226 Mbps upload and 121.632 Mbps
download, with 369 and 32 retransmissions. Each measurement added one
AP TX drop. The default run's increment was around association.
All 12 protected station snapshots matched in each measurement.

For default placement, median CPU 0 utilization was 99.01% on upload
and 92.7% on download. Across all CPUs the medians were 26.21% and
24.24%. With the split, all-CPU medians were 48.81% and 36.31%.
All 120 idle pings returned in both runs. Median round-trip times were
6.17 and 6.36 ms, 95th percentiles were 11.7 and 13.5 ms, and maxima
were 28.6 and 25.3 ms. This is a fixed-order comparison, not evidence
for changing the default interrupt placement.

Across four associations, the single connection in each traffic
measurement recorded 10 completed group key handshakes, with 26
completed handshakes total and exactly four observed connects and
disconnects. Two further fresh DHCP sessions each obtained a valid
lease and passed all four ICMP directions. The peer identity and PMF
matched before and after each 35-second delay. Broadcast ARP received
three replies at each of three stages in both sessions, for 18 of 18
replies. This was not a soak or crash test.

The temporary interrupt masks were restored to configured CPUs 0–3
with effective destination CPU 0. The client was idle and the stock
cold return was verified. The temporary image remained staged for
later trials. No final erase was claimed.
