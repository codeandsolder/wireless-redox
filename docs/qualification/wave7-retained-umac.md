# Wave7 retained UMAC recovery on 13 and 23 December 2026

This is a physical evidence record for #354, not a production source
qualification. A single off-air, same-boot paired UMAC reset passed on
23 December with both original DMA owners retained. Terminal DMA release,
active datapath recovery, RF and AP traffic remain unqualified.

## Earlier terminal-path observations

- The initial 13 December serial WLAN OFF attempt lost the survivor's PMAC
  hold. Firmware-local counters later identified a competing periodic PHY
  reset recipe: its final counter advanced from 0xa to 0x12 across the first
  OFF and continued at roughly 31 Hz. WSI ISR, partner recovery and UMAC
  setup/dispatch counters did not advance. This identifies a competing writer
  family, not the initiating trigger or causation by OFF itself.
- On the later cold diagnostic (source `93749814`), both original WLAN OFF
  commands were published 74 µs apart; both acknowledgements arrived within
  16 ms. Original post-OFF admission and all local CE, source/destination
  SRNG, parser, WBM and REO stop stages passed. Aggregate idle remained
  `NotIndicated` after 1,027 paired polls. Both request bits were restored;
  no DMA allocations were released.
  [Physical receipt](https://github.com/codeandsolder/wireless-redox/issues/354#issuecomment-7678413446).
- A separate retained-PAS cold diagnostic (source `396819de`) repeated
  paired OFF and local stops, then stopped both UserPDs and the root.
  Root references went 2 → 1 → 0, crash counters stayed zero and the
  module and DMA epoch remained retained. Only seven Q6 clock fields changed
  after root stop; the sampled WCSS/CE/PCIe clock/reset/bridge fields did not.
  [Physical receipt](https://github.com/codeandsolder/wireless-redox/issues/354#issuecomment-7679379566).

These experiments resolved the earlier serial-OFF failure in that tested
profile and qualified retained firmware-execution retirement. They did not
establish independently held fabric exclusion or outstanding-write drainage.
The [secure fabric contract](wave7-fabric-contract.md) remains in force.

## Exact 23 December trial

The admitted OpenWrt RAM image source was
`f22f089fd90b10f5769d927b330dfbfa474d3da5`, including the retained EDMA
provider patch from `68031883622e7bd67a389b5281a7f0618cfe4d20`. Its base
wireless source was
[`ab560a4a`](https://github.com/codeandsolder/wireless-redox/commit/ab560a4ad22a787859d5a20b88e2b6a94f588f98).
The actual development module source was
`093bdd36f4c8612d3860d1174d78796f8048c754`; the Linux 6.18.64
cold-boot target loaded `wireless_ath12k_coldboot_native` using SHA256
`9a0a162f235985fdafb95b444476e184c9315fad1aa8f8bdc3660b0e06b72f40`.
The linked and packaged AArch64 frame inventories matched (4,263 entries,
maximum 2,032 bytes, limit 2,048); 34 focused hosted tests passed. These
are qualification results for the diagnostic, not main or production.

Two initial cold trials are important negative controls:

1. The original module failed during boot on RX monitor TLV end offset 95
   and tag 293, before any UMAC reset. A trial-scoped inclusive-end
   interpretation in `0bb9fb47` allowed the next boot to reach PairReady.
   The 96-byte regression input is synthetic; broader hardware coverage
   of this interpretation is still required.
2. The second trial reached PairReady, but published no reset request:
   the discovery frontend advertised zero AP roles. Both reset IRQ counts
   stayed zero. It was not a reset failure or success.

The third trial used the original owned VDEV CREATE only, without channel
start, UP, beacon or RF enable. One WAL request was published on the
original QCN6432 transport. The receipt binds the exact boot
`766de6dc-2cbe-4df0-aac7-fff2b0e8ecf3` and two distinct original
generation-1 member mailboxes.

| Kernel seconds | Observed event |
| --- | --- |
| 48.243285 | PairReady |
| 48.265032 | Off-air CREATE published |
| 48.272299 | Reset request published |
| 48.281855 | Paired recovery started |
| 48.300927 | PreReset acknowledged |
| 48.394323 | PostResetStart acknowledged |
| 48.403688 | PostResetComplete acknowledged |
| 48.413337 | Both original generation-1 members recovered, serial 1 |

The elapsed 141.038 ms is one kernel-log timestamp difference from request
publication to completion, not a latency distribution. IRQ 78 fired three
times and IRQ 111 four times. At uptime 160.84 s the root and both UserPDs
were running, and CE IRQ counts advanced by 681 on the integrated side
and 785 on the companion side since the post-start snapshot. Interrupts
do not establish packet delivery.

The final independent cold return to the original normal OpenWrt boot
verified the stock identity and bootfail=0. The diagnostic FIT remained
inactive in its staging partition; this is not an assertion that the
staging partition was erased. The #354 physical hold was cleared.

## Evidence integrity and publication boundary

The original sealed receipts are retained on the qualification host, not
bundled into this repository. The December 28 read-only review verified
all files in the loaded-module, unexposed-boot, development-start,
running, diagnostic and stock-restoration manifests and read the kernel
event sequence. No additional hardware run was performed.

| Receipt manifest or output | SHA256 |
| --- | --- |
| 13 Dec paired OFF start manifest | `279d5735cb5c8aa3946ec8de8af948de25847a4d02641c3b249e3988643eccc8` |
| 13 Dec retained PAS start manifest | `a4419eada3ff236d9a11efd86fa035a775f8860923a428431392531dd33b4fab` |
| 23 Dec `diag3/diagnostic.sha256` | `83213a6713b585bd42ab96a7699e8cc23299c1b2086e3ebe2527d16a93cbe6ae` |
| 23 Dec `result3` | `c360c907d3e4eaa20fb07f9a24102436b5a6a624cae2c0db79eab9fc7ef99306` |
| 23 Dec `restored3b/restoration.sha256` | `ccf79e2ece48e94414fc8bfa2a98239d2d58a9e8ea5a18022d3892655d9fd177` |

The exact retained offline replay (harness source
`6b8804f1c5df798f4d446020cbb96ed2b253c39f`) had passed the sealed
receipt chain and rejected altered copies with a missing acknowledgement,
wrong serial, inactive reset IRQ, stalled integrated CE counters or an
offline firmware processor. The report source is
`c96b9990d92bb2b7266f963e830a14afbee69cd1`. The development module,
report and replay commits above, and OpenWrt f22f089f, were local-only
checkpoints as of the December 28 review; the exact public commit lookup
did not resolve those tips. The older remote diagnostic checkpoint
ab560a4a is not the final physically tested source.

Main as of that review did not contain #476 (CE/SRNG stop and paired
UMAC sequencing, source 79062206), #477 (frontend, retained DMA consumer
and package convergence, source ff746291), or the later physical
diagnostic commits. Use scoped reconciliation and existing serial
publication, not a bulk merge of historical diagnostic branches.

## Remaining safety boundary

- #354 remains open. Terminal `ColdBoot::fence_group`, drain and release
  are unsupported in the tested diagnostic. Independent proof that both
  initiators are held isolated and previous transactions (including PCIe
  posted writes) have drained is still required for release.
- The paired firmware requests in the retained reset are transient; after
  final acknowledgements the devices resume. A successful retained reset
  cannot establish a terminal `Quiesced` token. Active PPE direct
  switching, TX-monitor reconstruction and active/repeated recovery need
  their own exact owner and traffic qualification.
- #404 closed for harness publication; [#470](https://github.com/codeandsolder/wireless-redox/issues/470)
  remains open for cold-only native AP and stock-peer traffic under the
  [original diagnostic contract](wave7-native-cold-boot.md).
  The off-air reset does not count as AP or encrypted traffic acceptance.
