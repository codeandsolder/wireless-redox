# Physical Wave7 native AP owner proof (#402)

This is the identity envelope for the independent native Wave7 physical
traffic acceptance (#311) and combined native-to-native acceptance
(#246). The [retained AP baseline](wave7-baseline-ath12k.md) records
the cold-boot traffic tests, including their recovery limits. This
identity check alone does not qualify boot or RF operation.

## Use

Prepare the actual published NAND/RAM image pins and complete
`wave7-smoke.sh verify-native` (or its subsequent `cycle`) under the
#362 physical boot qualification. Retain the complete artifact and
native receipts as documented in [wave7-smoke-harness.md](wave7-smoke-harness.md).

Configure the actual single-link AP and associated Wyse station with
the expected security and independent IPv4 traffic path as documented
in [physical-wireless.md](physical-wireless.md). Acquire Wave7 and
Wyse atomically. Invoke the entire measurement within one scheduler
operation, not separate leases for individual observations:

```sh
"$campaign" hardware-run "$worker" "$lease" \
    scripts/physical-wireless/wave7-native-proof.sh check "$evidence_root" "$lease" \
    "$pins_receipt" "$native_receipt" none \
    "$ap_if" "$sta_if" "$bssid" 5975 160 SAE CCMP CCMP yes

"$campaign" hardware-run "$worker" "$lease" \
    scripts/physical-wireless/wave7-native-proof.sh run "$evidence_root" "$lease" \
    "$pins_receipt" "$native_receipt" "$wyse_production_ko" \
    "$ap_if" "$sta_if" "$bssid" 5975 160 SAE CCMP CCMP yes \
    "$sta_ipv4" enp4s0f4u2u4 192.168.76.2 30 1 3 55275
```

The example frequency and width are parameters, not RF authorization.
Use the actual legally configured, qualified channel. The peer argument
`none` makes no assertion about the station driver (appropriate for
#311 with a stock peer). A real uncompressed MT7925 production module
instead invokes the existing [Wyse proof](wyse-native-proof.md) within
the same measurement, never a second traffic run. #246 requires both
native proofs.

The caller owns configuration, lease renewal, and restoration; the
wrapper does not modify module binding, radio configuration, boot
selection, or firmware. Release the hardware lease after testing.

## Identity and acceptance contract

- Validate the original #400 sealed artifact evidence and completed
  native boot receipt, including the exact kernel and loaded-module
  GNU note digests and immutable payload. A cycle receipt additionally
  needs both original and rebind module observations and all paired
  retirement markers.
- Before and after the shared measurement, re-attest the exact verified
  boot, actual kernel notes and immutable/live image payload. Reuse
  #400's image-specific native policy, paired platform/firmware guard,
  loaded module build-ID and actual physical bridge-FDB management check.
- Resolve both original IPQ5332 and QCN6432 platform owners from DT.
  The actual AP netdev and the unique wiphy identified by iw must
  resolve to the **same** one of those devices. Match ifindex and MAC
  between iw and sysfs, and retain WDEV, wiphy index/name, interface
  role and physical parent. Reobserve within each identity snapshot.
- Require the complete canonical before/after identity to be equal.
  Match the measured AP's WDEV, ifindex, wiphy index and MAC against
  that identity for the check receipt, or every direction/repetition's
  actual before/after iw sample. Use the same portable identity parser,
  physical-parent checks and measurement-join logic for Wave7 and Wyse.
  No legacy phy80211 symlink is assumed.
- Require one completed shared measurement receipt, and when native
  Wyse is requested, one completed native peer envelope. A successful
  inner throughput/security test alone is not sufficient. Record the
  inner receipt's exact relative path, copied pins/boot evidence,
  harness revision and file hashes, before/after observations and
  physical lease identity. The outer receipt remains incomplete on
  any failed check.

The full image attestation checks immutable deployed bytes, whereas
the loaded-module note is a runtime discriminator, not a bytewise
hash of relocated module memory. The observations are discrete, not
continuous. Positive physical acceptance still requires actual #311
or #246 traffic, recovery and restoration evidence.

## Qualification

```sh
scripts/physical-wireless/wave7-native-proof.sh self-test
scripts/physical-wireless/wyse-native-proof.sh self-test
scripts/physical-wireless/wave7-smoke.sh self-test
shellcheck -x -P SCRIPTDIR scripts/physical-wireless/native-proof-common.sh \
    scripts/physical-wireless/wave7-native-proof.sh \
    scripts/physical-wireless/wyse-native-proof.sh \
    scripts/physical-wireless/wave7-smoke.sh \
    scripts/physical-wireless/wave7-smoke-remote.sh
```

The fixtures cover original hybrid/integrated AP parents, mismatched
radio parents, foreign physical device, wrong interface role,
ambiguous identity, replaced WDEV, changed final-transfer wiphy,
missing sample, incomplete native peer proof, partial and expired
lease; and incomplete, ambiguous or mismatched native artifact/boot
receipts, changed note file, incomplete cycle and wrong loaded module.
The existing Wyse and Wave7 boot behavior suites still pass. The
portable interface snapshot also passed with BusyBox ash 1.36.1.

Actual read-only Wave7 stock negative control, 2026-12-10 12:22–12:24
Warsaw, exclusive lease.CqneCoki:

- Original stock boot b916552d-0815-4b7b-b39b-0a49020f2117,
  6.18.64, wired port lan, both physical devices bound to stock
  ath12k, original two-link ap-mld0 active.
- Exact running kernel notes SHA-256
  4fea5e6a3ec5f5474a26d858bc77b6d7bd3ab864ea02d988683fdc648602b248.
  NAND kernel slot length 4948456 and SHA-256
  59e930b46ec0d0d173c91be1951fe3efc61e6c3a11816556686ad57941920e4e.
  SquashFS bytes 10894696 and SHA-256
  820f95c4597ac4584b2b8c29f9896775183f176c4931f1fdc32ceede2f887db9.
- The actual on-router ash stream rejected a wrong boot ID, then
  rejected the original stock payload even with the actual boot,
  kernel release, kernel notes and NAND identity. No mutation.
  Lease released.

Raw receipts in
`quality/coordinator-20261205/admissions/wave7-native-proof-20261210/`:
stock-negative-baseline/stock.txt, wrong-boot.stderr and
stock-payload.stderr. A real positive native image, group binding and
traffic run are still required; these tests do not claim physical
native AP acceptance.
