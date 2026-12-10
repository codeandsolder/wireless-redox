# Physical Wyse native owner proof (#401)

This is the identity envelope for the independent native MT7925
physical acceptance in #312. It does not configure RF, load a module,
alter routes, change the boot selector, or replace #363's exact kernel,
firmware, deployment and retirement receipts.

## Use

Run from the campaign worktree on Asus under a scheduler operation
holding both Wave7 and Wyse, after the exact qualified kernel and
production module have been installed and bound using their established
lifecycle. Configure the single-link AP and station with the expected
security and, for traffic, the separate explicit IPv4 path as specified
in [physical-wireless.md](physical-wireless.md). The native interface
name need not equal the original stock name.

```sh
scripts/physical-wireless/wyse-native-proof.sh check "$evidence_root" "$lease_receipt" \
    "$production_ko" "$ap_if" "$sta_if" "$bssid" 5975 160 SAE CCMP CCMP yes
scripts/physical-wireless/wyse-native-proof.sh run "$evidence_root" "$lease_receipt" \
    "$production_ko" "$ap_if" "$sta_if" "$bssid" 5975 160 SAE CCMP CCMP yes \
    "$sta_ipv4" enp4s0f4u2u4 192.168.76.2 30 1 3 55275
```

All measurement settings are forwarded to the existing measure.sh.
The wrapper requires the original uncompressed x86-64 Kbuild artifact,
not an installed candidate inferred from a module filename. The
artifact must be named wireless_mt7925_native in module metadata and
contain a unique GNU build ID. Record the SHA-256 of the entire artifact,
ELF header and notes, vermagic kernel release, and raw build-ID note
digest. Compare the latter byte-for-byte (by SHA-256) with the kernel's
live module note, read via the established privileged read path.

Before and after the shared measurement, independently check:

- Running kernel release and boot ID, wired eno1 carrier and SSH route.
- Actual PCI function 0000:02:00.0, device 14c3:7925 and subsystem
  103c:8c38; its driver symlink and that driver's module symlink both
  resolve to the native production owner. No stock MT7925/MT76 or
  legacy wireless family is loaded on this native-only kernel.
- The supplied station netdev's physical device parent, ifindex and MAC
  agree with iw. The unique wiphy identified by iw has the same physical
  PCI parent. Capture WDEV, wiphy index/name, ifindex and MAC. Do not
  require a legacy netdev phy80211 symlink on the native family.

The two canonical identities must be identical. In addition, compare
the WDEV, ifindex, wiphy index and MAC against the actual iw station
observation in the check receipt, or every before/after direction and
repetition in the throughput receipt. Missing, ambiguous or replaced
identities fail; a successful inner measurement alone is not sufficient.
The outer receipt starts as incomplete and is marked checked or measured
only after successful measurement and all identity checks. On an inner
measurement failure, attempt the post-observation and retain incomplete
evidence. The lease holder owns subsequent configuration and recovery.

The build-ID note is a runtime identity discriminator, not a bytewise
hash of relocated module memory or a cryptographic attestation of an
arbitrary modified ELF. Retain the full transferred module SHA-256,
exact kernel ABI and effective firmware hashes, successful bind
receipt, and exclusive operation/recovery evidence from #363/#312.
The snapshots do not assert continuous observation between samples.

## Qualification

```sh
scripts/physical-wireless/wyse-native-proof.sh self-test
# Optional real artifact identity check:
scripts/physical-wireless/wyse-native-proof.sh self-test "$production_ko"
shellcheck -x -P SCRIPTDIR scripts/physical-wireless/wyse-native-proof.sh
```

Behavior fixtures exercise actual filesystem parentage, driver/module
symlinks, live note equality, kernel release, PCI subsystem, stock
coexistence, stale ifindex, wrong MAC, unrelated or ambiguous wiphy,
duplicate iw fields, changed boot identity, missing and incomplete
measurements, changed WDEV and changed final-transfer ifindex. Both
check and repeated bidirectional receipt paths have positive controls.

The retained physically qualified #363 artifact from source 5732fa0
has SHA-256
95318874bfa17944ede7ceca2e88c6f45301fdce1c7874933832d28ef76e0a5a,
GNU build ID 3e73a7737ea7d30616cfbb781fd71c942114d2b6 and raw note
SHA-256
9e41d5c4870155053d200d1251bac8f35cd7772302e794cd446676cc0a52a5eb.
The artifact extraction self-test passed with the real retained
uncompressed production module; no mutation of the artifact.

On 2026-12-10 at 11:37 Warsaw, exclusive Wyse receipt
lease.vmPTL166 verified the actual stock kernel
7.4.0-rc1-2-cachyos-rc, PCI driver mt7925e, wlp2s0 (ifindex 3, wiphy
0, WDEV 0x1), and successful privileged read of the live stock module
build-ID note (SHA-256
ca27df94f12122943499075616d037e7db2268f613d3834afed069e0f3ed5a52).
The native observer rejected the real stock kernel against the native
artifact release, then rejected the real stock driver even when given
the actual running release. The lease was immediately released; no
device configuration changed. Raw evidence in
`quality/coordinator-20261205/admissions/wyse-native-proof-20261210/`
(stock-observed.txt, stock-wrong-kernel.log, stock-wrong-driver.log).
A positive live native-owner/measurement proof requires #360/#361 and
the real physical #312 acceptance. This preparation is not that acceptance.
