# Native and stock physical measurement inventory

The shared throughput harness must not require stock modules on a native-only
kernel. Its inventory step runs before measurement, so a failed legacy
`modinfo mt7925e` would previously abort a valid native run, and the Wave7
module-file scan omitted the production native module.

## Evidence contract

`scripts/physical-wireless/measure.sh` now sends the same POSIX shell inventory
helper to both real targets. It enumerates the relevant actually observed
module names from /proc/modules and /sys/module (including
wireless_ath12k_native and wireless_mt7925_native). Each record distinguishes
a dynamically loaded module from a sysfs-only observation; it records
available runtime attributes and hashes the raw GNU build-ID note when
readable. Missing runtime metadata is explicitly unavailable, not zero or
proof of an absent module.

Installed candidate files under the running kernel's module directory are
separate evidence, including compressed and hyphenated module names, multiple
copies and module-file symlinks. The inventory never follows directory
symlinks into kernel source/build trees. Candidate file SHA-256 and modinfo
(if available) do not assert that a particular copy was inserted. An
out-of-tree/manual insertion can legitimately have no installed copy.

The native bring-up owner must retain the exact inserted image/module SHA-256,
deployment command, firmware/config and hardware lease receipt separately
(#311, #312 and #246); the inventory is not a substitute for that receipt or
proof of RF traffic. The existing per-peer byte, route, association, channel,
firmware and iperf checks remain unchanged. The helper is included in the
harness SHA-256 receipt.

## Qualification

- POSIX syntax, Bash syntax, ShellCheck with source resolution, and the
  expanded physical harness self-test. Real bidirectional loopback traffic
  and all existing input/route/peer-counter checks continue to pass.
- Native-only station and AP module inventories, unloaded stock files,
  multiple native candidates with mixed hyphen/underscore names and
  compression, candidate symlinks, manually inserted native module with no
  installed copy, built-in/sysfs-only metadata, missing metadata and absent
  kernel module directory, and no observed wireless module.
- Real read-only stock inventory on Wave7 and Wyse, atomically leased for five
  minutes, with immediate release at 06:16 Warsaw on 2026-12-10. No driver,
  configuration, RF or management-path changes.
  - Wave7 OpenWrt 6.18.64 ARM64: four loaded relevant modules (ath12k,
    ath12k_wifi7, mac80211, cfg80211); all four installed candidate hashes
    captured. Runtime srcversion/build-ID notes unavailable on this kernel.
  - Wyse 7.4.0-rc1-2-cachyos-rc x86-64: seven loaded relevant modules and
    eight installed candidate hashes, including two distinct mt7925_common
    files under kernel/ and updates/. Runtime srcversion and build-ID note
    hashes captured for all seven.
  - Receipt: Asus
    `/home/jan/build/wireless-redox/quality/coordinator-20261205/admissions/native-measurement-20261210/inventory-20261210T051612Z-mbkl6cXM`;
    lease directory
    `/home/jan/build/wireless-redox/quality/coordinator-20261205/hardware-leases/lease.5jtrQvDU`.
    Status inventory-only, source base fa26e1c5694284dcb64aeeb1b62603b5d89e0bf1;
    actual measured script hashes:
    - measure.sh 182856968910742b6517936b44399a51e22c73c9823baacb3d7abea9e13268be
    - lib.sh 9786273b49a795fae575ce1b3382eda319a6c330412448927eff398abd58959e
    - module-inventory.sh b7a9c74d6072a7363083783c7462da240d7b2dc145f0ffb078818c3178be4eb0

Native-only inventory behavior is fixture-qualified; actual native module
identity and RF operation will be checked by the independent hardware
bring-up owners using this same harness.
