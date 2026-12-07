# Wyse MT7925 physical qualification preflight (#353)

Status: **blocked before module load or boot**, 2026-12-07. Independent
of the MT7925 adapter implementation (#266); physical integration is #312.
No configuration, installed package, module binding or boot entry on Wyse
was changed.

## Running stock ABI

- Kernel: 7.4.0-rc1-2-cachyos-rc, x86-64, Rust enabled, CFG80211 and
  MAC80211 modules active. Stock nl80211 owns its family.
- Exact compiler: Arch Rust package 1:1.99.1-1, rustc commit 58cf8f9c3;
  LLVM 23.1.3 within rustc, external Clang/LLD 23.1.4 and bindgen 0.73.2.
  Rust metadata from the running kernel's prepared build directory is
  required, not just a matching upstream Rust version.
- Stock MT7925 PCI 0000:02:00.0 (14c3:7925), mt7925e bound, wlp2s0
  disconnected; wired management eno1 uses r8169 (10ec:8168).
- Stock module signature enforcement disabled, lockdown none, module
  loading enabled. This is observation, not authorization to load.
- Header capture checked both the boot ID and hashes before/after transfer.

| Input | SHA-256 |
| --- | --- |
| Stock .config | 69d4a69a18032b378a4cc137c8e479ecbc7b871a561926295ccfb3e0e5f5cee7 |
| Stock Module.symvers | 715f1b1fbe99dc776dfb4d3316459d7970b1a1f33bdb535554a0ea786723ec4a |
| Stock vmlinux | d301ac20ca9d51e8b46458425f52a660a6bd860ab8241c28f3bd9c7f36ce9469 |
| Stock libkernel.rmeta | d1881bfb373b94c08a53f881e40e2ac01468fdc48a3f5f8a99598a74d2075c3b |
| Stock boot entry | 4b833418926bae7957f256f3530dbafcfbb52af1787a8c7fce18ca2f5a2e2eee |
| Stock bzImage | 10fb1e813b3a3be05510dfd7bd8a8e87aa7f80b747852096d157d1c35fed38f3 |
| Stock initramfs | 2810d27c7e78c49ebc4b97729c7fc476855c58f104922bb2df0db12bb309054c |

Vermagic is the exact stock mt7925e modinfo string, including trailing
space: `7.4.0-rc1-2-cachyos-rc SMP preempt mod_unload `.

## Reproduction on Asus

Use an isolated, existing scratch directory outside the checkout.
The script captures read-only data over Asus -> Acer -> Wyse, and
downloads pinned Arch packages with SHA-256 and signature verification.
It uses only the existing managed compiler for compilation.

```sh
scripts/physical-wireless/wyse-preflight.sh self-test
scripts/physical-wireless/wyse-preflight.sh capture "$scratch"
scripts/physical-wireless/wyse-preflight.sh toolchain "$scratch"
scripts/physical-wireless/wyse-preflight.sh stock-build "$scratch" 8
```

The stock build deliberately uses the complete Kbuild composition, not
a reduced subset or substitute metadata. Static verification checks
ELF64/x86-64 relocatable format, module identity, exact vermagic, absence
of device autoload aliases, GPL license, strong undefined-symbol
resolution against actual Module.symvers, and absence of unsupported
wide arithmetic runtime imports. Build mode rejects specified objtool
diagnostics and uses a fresh module output. Static verification is
not proof that init is nonbinding, or that loading is safe.

Observed on campaign base ad49ece9442f904741828e05d6c7f0380f884db0:
all four protocol objects (ieee80211, mac80211, cfg80211, mt7925)
and mt7925_probe_main.o built successfully using the exact stock
Rust metadata and managed compilers. The complete module failed on
14 Rust API errors and one C API mismatch:

| Kernel interface | Incompatibility |
| --- | --- |
| MMIO | IoRaw unavailable |
| DMA | CoherentAllocation and dma_read!/dma_write! unavailable |
| Time | ClockSource unavailable |
| PCI | three new required Device lifetimes |
| Workqueues | six calls to workqueue::system() unavailable |
| skb | skb_unshare undeclared |

A reduced exploratory composition was also unsuitable: unresolved
wireless_redox_crypto_probe and objtool warnings. It is not a
qualification artifact. The stock adapter mismatches were reported to
#266 and #312. Do not paper over them with a permanent second kernel API.

## Pinned native boot option

Prefer the same native Linux 6.18.64 ABI as the existing target
qualification, with its native netlink dispatch patch. On Asus:

```sh
q=/home/jan/build/wireless-redox/quality/qualification-20261205-genl
scripts/physical-wireless/wyse-preflight.sh native-config "$scratch" "$q/source" "$q/make-x86"
scripts/physical-wireless/wyse-preflight.sh native-build "$scratch" "$q/source" "$q/make-x86" 8
```

Configuration was resolved from the actual stock config and lsmod,
followed by explicit built-in boot/storage, wired management and
crypto prerequisites. CFG80211_HEADERS=y; legacy CFG80211 and MAC80211
disabled; WLAN disabled; Rust enabled. eMMC controller 8086:31cc
requires MMC, MMC_BLOCK, MMC_SDHCI, MMC_SDHCI_PCI and RPMB built in
(RPMB=m otherwise leaves MMC_BLOCK modular). Root is ext4
/dev/mmcblk0p2, PARTUUID 9699f6e1-d808-424b-8cca-64a1e87fc381.
R8169 and REALTEK_PHY are built in to retain the separate wired path.
The configuration also preserves EFI stub, VFAT/NLS, namespaces,
cgroups, firmware loading, and CCM/GCM/CMAC. LTO and BTF are disabled
for the initial shared-kernel qualification configuration.
The resolved release is 6.18.64-wireless-redox-wyse; the observed
configuration has 232 modular options. This is configuration evidence,
not a successfully built or booted kernel.

Native build checks the patched generic-netlink exports and uses a
nonbinding production-test module without legacy wireless imports or
module dependencies. It cannot certify the physical MT7925 driver.

### Boot and rollback gate

Only after a complete managed build, clean static module qualification,
and review of kernel/initramfs contents, arrange the explicit physical
lease and local recovery access. Use a distinct release and distinct
boot files and an additional systemd-boot entry. Preserve the existing
wifi7-lab.conf default, stock image, stock initramfs and modules; compare
their hashes before and after staging. Root partition identity must
be checked on the actual device. Stage matching kernel modules under
the distinct release and generate a matching initramfs; verify
storage/root and wired driver closure. Select the new entry once
using systemd-boot's one-shot facility, only with a recovery path.
Do not replace the default or rely on Wi-Fi for management.

After boot check actual release, root mount, wired route, no legacy
cfg80211/mac80211 and no existing conflicting nl80211 family, then
perform the explicitly leased nonbinding qualification before any
physical-driver work. If the image fails, reboot/select the unchanged
stock default using the recovery path. No automated reboot or remote
installation is in the script.

## Current infrastructure blocker

[sccache-deduplicated #1089](https://github.com/codeandsolder/sccache-deduplicated/issues/1089):
the managed standalone Rust host tool link fails. An initial inherited
make wrapper omitted HOSTRUSTC and was stopped when discovered; the
script now explicitly sets managed HOSTRUSTC. The corrected managed
Kbuild fails linking scripts/generate_rust_target with missing
rustc temporary symbols.o and rcgu.o inputs, including when using the
direct nested linker. A minimal standalone executable with explicit
--emit=dep-info=... and --emit=link=... reproduces exit 254,
"Remote compilation rejected: unsupported --emit". Do not bypass cache.

Local checks: bash -n, shellcheck, symbol closure positive/negative
self-tests; successful read-only capture and independent matching
hashes, exact stock compiler identity, partial stock Kbuild and native
configuration as above. Full native kernel/module build, boot and load
remain outstanding. Keep #353 unpublished until qualification is
complete or the coordinator changes its acceptance criteria.

Detailed local receipts are in the worker's build directory under
issue-campaign-20261205/build/wr-native-20261207-a63e/wyse.
