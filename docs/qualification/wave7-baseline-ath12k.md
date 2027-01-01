# Wave 7 physical AP baseline

The integrated IPQ5332 ran a WPA3-Personal AP with the Rust driver and
a stock MT7925 station. The signed OpenWrt package completed the run on
1 January 2027, including a return to the original installation by a
full power cycle. A second boot tested the receive and transmit queue
changes in [#543](https://github.com/codeandsolder/wireless-redox/pull/543).

These results cover the [retained cold-boot AP](wave7-native-cold-boot.md).
The driver and DMA allocations stayed resident until power was removed.
The [production acceptance test](wave7-native-proof.md) for
[#311](https://github.com/codeandsolder/wireless-redox/issues/311)
still needs production packaging, the DMA shutdown backend and the
ordinary bind and recovery check in #362. No hot unbind, module unload,
warm restart or crash was attempted here.

## Equipment and procedure

1. Reserve Wave 7 and Wyse together and keep both management links wired.
   Use the original board data, stock antennas and PL profile. Select
   channel 1 at 2412 MHz, HE20 and a single BSS. Leave the second radio
   idle. The firmware reported a limit of 80 quarter-dBm units and two
   active transmit chains. These are control settings. No radiated power
   was measured.
2. Verify the signed package, kernel, device tree, installed root and
   retained provider configuration. Use the private one-shot RAM boot.
   Before starting the driver, verify the boot identity and the automatic
   selection of the original installation for the next boot. Require both
   platform bindings and the Q6 root and user domains running.
3. Start the AP with SAE, pairwise and group CCMP, required PMF and a
   30-second group key interval. Use the
   [native ownership checks](../../scripts/physical-wireless/wave7-native-proof.sh)
   with the cold-boot receipts. Run
   [the traffic measurement](../../scripts/physical-wireless/measure.sh)
   on a bound wired server and the stock station. Require matching
   security and wireless counters before and after each transfer.
4. Repeat with only the transmit completion and receive destination
   interrupts on CPUs 1 and 2. Restore both masks and verify the effective
   target is CPU 0. Start two fresh DHCP sessions. In each, verify the
   lease, station identity and PMF, all four ICMP directions, and three
   sets of three broadcast ARP replies separated by 35-second waits.
5. Restore the station to idle. Confirm a loss of power and wired carrier,
   then verify the original installation, boot environment and configuration
   after the cold return. Both boots reused one verified temporary image.
   The return receipts below cover the retained image between trials.

## What changed

The table gives receiver medians for three alternating pairs of 30-second
single-stream IPv4 TCP tests. Upload goes from Wyse through the AP to the
wired server. The last two columns describe 120 idle pings per run.
See the [stock comparison](wave7-stock-20mhz.md) for the C driver setup
and [native trials](wave7-native-20mhz.md#periodic-group-rekey-on-1-january-2027)
for the signed package, earlier HT20 results and startup history.

| HE20 build | IRQ placement | Up Mbps | Down Mbps | TCP retries up / down | Median ms | p95 ms |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Stock Linux ath12k | Default | 158.80 | 150.71 | 0 / 17 | 5.68 | 21.5 |
| Signed #538 | Default | 99.24 | 110.87 | 1,351 / 25 | 6.17 | 11.7 |
| Signed #538 | Split | 112.23 | 121.63 | 369 / 32 | 6.36 | 13.5 |
| #543 development module | Default | 109.82 | 123.49 | 861 / 39 | 6.28 | 10.8 |
| #543 development module | Split | 114.79 | 128.83 | 509 / 30 | 6.23 | 10.5 |

The #543 run used the same kernel and root. Only the module was replaced
in RAM before the driver started. Its driver sources match
`621113d2f5f3f811a8253893b1f91863eefd4dce`. The only checkout difference
was the CI workflow. Default placement ran from 06:53:31 to 06:57:53 UTC
and split placement from 07:04:29 to 07:08:46 UTC.

Three earlier placement attempts stopped before connecting the client.
The BusyBox writer returned failure even though the kernel had applied
the mask. Each attempt rolled back. The measured comparison used a
single write per mask and verified both configured and effective CPUs.

| #543 run | Receiver Mbps in order | TCP retransmissions in order | CPU 0 busy | All CPUs busy |
| --- | --- | --- | ---: | ---: |
| Default upload | 109.82, 99.56, 110.18 | 272, 167, 422 | 99.50% | 27.69% |
| Default download | 123.49, 122.54, 124.11 | 15, 9, 15 | 96.53% | 26.59% |
| Split upload | 114.79, 117.12, 112.47 | 171, 146, 192 | 88.86% | 51.19% |
| Split download | 128.83, 130.65, 122.82 | 13, 9, 8 | 7.88% | 36.49% |

All pings returned. The maximum #543 round trips were 27.1 ms and
58.4 ms respectively. Neither #543 measurement added AP errors or
drops. The split cost more total CPU time in both directions. The
short runs used fixed order, so the results do not isolate radio
conditions or justify changing the default interrupt placement.

On #543, all 24 station snapshots confirmed the requested protection.
The two traffic runs completed 10 and 9 group key handshakes respectively
without a reconnect. Both additional DHCP sessions obtained a lease
and completed three group key handshakes apiece. All eight ICMP checks
and all 18 ARP replies succeeded. The AP log recorded exactly four
connections, four disconnects and 25 completed group key handshakes.

## Receipt index

Both boots used Linux 6.18.64, OpenWrt tree
`30b3f695ec267ab525337b4192863df7024b92dd` from
[OpenWrt #88](https://github.com/codeandsolder/openwrt-acer-wave-7/pull/88),
and the original firmware and calibration. The packaged driver revision
was `208bb0e4b4042c4b577e6089fe68ef4dd4f8c1f4`. The group interval and
active configuration checks came from
[the #541 harness](https://github.com/codeandsolder/wireless-redox/pull/541).
Hashes identify local evidence without publishing device identities,
credentials, firmware, private images or raw station logs.

| Common input | SHA-256 |
| --- | --- |
| Verified RAM FIT before private host identity | `5a9afc39b5bc3eae08ee34e4827f8767f0dc9acef56c646edec98687a32ac841` |
| Signed cold-boot AP APK | `e6447a48245970b90355ce568a7227350a92639ce6201172eb3735f75bd3a011` |
| Package verification manifest | `33c707d554f24baa80f05ea8901c9f6b460945c378ca846e89079b038ed2382e` |
| Firmware controller profile | `b4c261742c4d42baa58d3ac18afdfe317e6b0cb6f89f2d76f7c64fad96c42c2b` |
| Measurement script | `e676b1df38ff86e29548dfca47a9d704036de86bc26956de0520d53a2f2e1a95` |

| Boot | Artifact or manifest | SHA-256 |
| --- | --- | --- |
| Signed | Module | `6f3861a12be104ff273d6678af3e4aa18fd6a03c540ec0b419c627e1ed5166ed` |
| Signed | Private boot | `7bdb989007139b274c70431fea6e27e96dbefb0970fd8ad63a64ad1cf0f08d10` |
| Signed | Observed AP | `6f0c5a11642082133a690b0109fb2da2ad6be7283cfd384fc47d1737719220d7` |
| Signed | Traffic receipt | `233446ef41af4ba8d5ba9e8c551d67d87317a384014448bc38bb699032d5e7cc` |
| Signed | IRQ comparison | `881169dbd9a337b3177d12cec07e3f3ce647e5208a1395eab9311a3382ed1f70` |
| Signed | DHCP and rekey | `3cac11fa207e5878ad1b7923bd765fd1669b997483c4218bd0eac354ec602d93` |
| Signed | Cold stock return | `ae113ccc590f3adad3db45ece762c6c63fe8e782937b07df6a84a5368393ff7a` |
| #543 | Development module | `e0af3037a56181b21e7474494fc3b4f6164196f6fe37e19fb4889d58a90856b4` |
| #543 | Private boot | `c23a7e9a92cb73859d981f40ba285798dbd0171a7f5c5bbe946592f435af791a` |
| #543 | Observed AP | `47f61e6578c4f663ffbd14c04ec2c1b13f2225a5047b6042c4195fc6cf5c3291` |
| #543 | Traffic receipt | `1db9140d531656380f46941a1d989b9097f0168d9044c0a7a629bd32cc06853a` |
| #543 | IRQ comparison | `63c3e5d361d265c23bf93536769c41ba766d38652fdc4ad0786af269d9ae4fbe` |
| #543 | DHCP and rekey | `18a105c124c07045ee5b7f5041c42eb0bb7a3e9f7f8a3fc52d05fc63625ae4c3` |
| #543 | Cold stock return | `92a8c8296553f23d7f7047832dfba1ef7f57f926fd0961aea3260e63a00b2b8a` |
