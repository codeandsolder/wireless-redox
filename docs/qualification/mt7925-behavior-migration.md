# MT7925 independent behavior gate (#286)

All thirteen legacy shell/C comparison pairs were removed by #347
(commit debcd64df786134369bc7efcba83c5033348077e). The remaining eleven
Rust comparison examples and the two ignored transcript generators
are removed here, after the three independently specified behavioral
tranches #301, #302 and #303 reached main.

The following inventory maps the original
scripts/mt7925-<domain>-parity.sh and
scripts/reference/mt7925_<domain>_oracle.c to native tests under
crates/mt7925/tests. Where examples existed their names were
<domain>_reference.rs. CQM and offchannel instead emitted transcripts
through ignored tests. Source descriptions and firmware ABI provenance
remain in docs/mt7925.md and the native modules.

| Domain | Native replacement and observable behavior |
|---|---|
| mcu | behavior_mcu_boot, mcu, session, tlv, transport: independent length/command fixtures, matching receipt/event, bounded timeout, sequence/epoch and reset |
| firmware | behavior_mcu_boot, firmware, boot, dma_link: patch/RAM layout and download policy, metadata separation, actual original owner transfer, failure fences |
| profile | behavior_mcu_boot, profile, host_regulatory: channel raster, rate units, width/stream/coding, qualified role and country/power admission |
| wfdma | wfdma, dma, ring, dma_link: wire pointers, extent, drop classification, real ring ownership, wrap, rollback and ambiguous publication |
| mac | behavior_datapath, mac, status: independent TXD fields and format, RX flags/rates, original owner TX completion and status |
| rx-normalize | rx_normalize, behavior_datapath, rx_admission: exact restored header/IV/payload, scatter partitions, VLAN/padding, admission and original fragment ownership |
| txfree | txfree, behavior_datapath, status: full ID/version/count, malformed geometry, status and original token/owner release |
| interface | behavior_station_rf, interface, station, control: BSS/OMAC/link fields, grouped BMC, lifecycle and stale deferred request rejection |
| key | key, rx_admission: exact cipher and independent key lengths, install/remove, group scope, TKIP ordering, replay and partial failure |
| power | behavior_station_rf, power, device_config, host_regulatory: independent 449-slot SKU fixture, exact command extent/final marker, signed rate and PSD limits, ceiling monotonicity/idempotence/commutativity |
| pm | transport, control, boot, dma: explicit HIF/deep sleep, per-BSS power/ARP, EDCA and RX filter fields, timing evidence, failures and retained suspend/resume |
| cqm | cqm: exhaustive signed threshold domain, exact command bytes, malformed observations, owner/fence/error lifecycle |
| offchannel | boot (support/regulatory and support/offchannel): exact immediate/scheduled scan and ROC wire fields, full inventory, RF permits, association identity, completion/cancellation/fences |

The native checks are not a promise of hardware operation. Real vendor
firmware input, independently verified ABI fields and actual peer/hardware
interoperability remain valid tests; legacy generated outputs, reference
downloads/builds for comparison and executable parity are not gates.
Physical association, key exchange, traffic, RF permission, power and
reset qualification remain in the corresponding device integration issues,
not in the mechanical deletion of a legacy harness.

No new dependency or reference build is needed for these tests.

## Validation receipt, 2026-12-07

Managed sccache, pinned nightly strict all-target/all-feature Clippy and
format check pass. Entire wireless-mt7925 test suite: 251 passed,
three external-input tests ignored by default. All three separately
passed with the installed Asus vendor firmware, decompressed from
/lib/firmware/mediatek/mt7925 into temporary test fixture paths and
removed afterwards:

- WIFI_RAM_CODE_MT7925_1_1.bin:
  23ff53b4bb639b30481e2e06bb1688569ad1ba971b897936db539882abfbd120
- WIFI_MT7925_PATCH_MCU_1_1_hdr.bin:
  8eb46014d2a6b4124472eee7476d995008a6f40b1daffef87eb42f30d98699e1

Board 0/1 CLC power table rule counts 1217/1236; both 250 signed
regulatory records. The other tests exercised the vendor image download
and signed country transaction through simulated transport, not RF
hardware. No vendor firmware binaries are committed.
