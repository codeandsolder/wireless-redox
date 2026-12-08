# Wyse MT7925 physical qualification preflight (#353)

Status: **blocked before module load or boot**, 2026-12-08. Independent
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
qualification, with its native netlink dispatch patch. Use a fresh scratch
directory for the native-only capture, or omit capture-native if the full
stock capture already populated the target inputs. Run capture under the
Wyse hardware lease. On Asus:

```sh
q=/home/jan/build/wireless-redox/quality/qualification-20261205-genl
scripts/physical-wireless/wyse-preflight.sh capture-native "$scratch"
scripts/physical-wireless/wyse-preflight.sh native-config "$scratch" "$q/source" "$q/make-x86"
scripts/physical-wireless/wyse-preflight.sh link-check "$scratch" "$q/source" "$q/make-x86"
scripts/physical-wireless/wyse-preflight.sh native-build "$scratch" "$q/source" "$q/make-x86" 8
scripts/physical-wireless/wyse-preflight.sh native-stage "$scratch" "$q/source" "$q/make-x86" 8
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

## 2026-12-08 recovery and exact boot qualification checkpoint

The prior #353 checkpoint 738de928 was recovered on current main.
The native-only input capture is intentionally much smaller than the
stock headers/toolchain capture. It records the actual stock .config,
loaded module inventory, boot ID, mounted root UUID and ESP PARTUUID,
bootctl's selected/default entry and the stock image, initramfs, loader
configuration and entry hashes. It verifies all transferred content
and checks the target before and after the capture. The actual
stock root UUID is e82dd6e5-7450-409a-b861-f6c11149b896 and ESP
PARTUUID 6cb6966f-e502-4c19-9cfc-d1dd0a27c485. The selected stock
entry is wifi7-lab.conf and remains the persistent default.
Wyse's systemd-boot 261.2 supports one-shot selection; UEFI Secure Boot
is currently disabled. The stock initramfs uses mkinitcpio 42.2,
systemd hooks, Intel early microcode and zstd compression. Observed
free space was 459 MiB on the ESP and 7.1 GiB on root.

Two fresh managed configurations from the same captured inputs yielded
identical .config SHA-256:

    9b445bb3330328823ff7c389c4da4a2e2274dd0314207469a4982b6557c731e7

The native configuration has 232 modular options. It explicitly requires
built-in initramfs/zstd, EFI variables, file handles and other essential
systemd interfaces in addition to the eMMC storage, root filesystem and
wired management closure. localmodconfig uses explicit default input
rather than an EOF-dependent interactive prompt. No legacy cfg80211
or mac80211 is enabled.

### Managed host link gate

A minimal executable uses the pinned Kbuild HOSTRUSTC out-dir and split
dep-info/link output paths, GCC-style linker flavor and the existing
managed Clang wrapper. The script requires both a runnable executable
and source-bearing depfile on each of two invocations, after removal of
both outputs between attempts. It is not a cache-hit metric.

On the deployed managed compiler, the exact rule still fails with exit
254, now reporting "missing crate_name". Supplying a crate name and
output directory experimentally still rejects explicit --emit, and the
ordinary emit form rejects crate-type bin. The sccache #1089 / PR #1110
fix remains unpublished at this checkpoint. The full native build must
not start until this gate passes. No compiler workaround was introduced.

### Offline staging and exact pre-reboot verification

The offline native-stage action is gated by a successful complete
kernel/module build and matching input and output manifests. It installs
the actual in-tree modules into a private destination, removes only the
nonportable Kbuild build symlink, adds the statically verified nonbinding
wireless_production_test module, checks depmod symbol closure and indexes,
and records all module payload hashes. The candidate kernel and BLS
entry are separate from the stock system. The candidate entry is not
placed in loader/entries until its initramfs exists.

The generated entry was checked against the actual captured stock root
and options. Unit-level shell tests cover wrong selected entry, multiline
options, modified module payload, and the existing missing/ambiguous
export checks. The action rejects an unbuilt kernel before any install.
The complete offline bundle and live staged verification are gated on
the actual native kernel build; they have not been qualified on a
generated image yet.

After the managed build and native-stage pass, transfer the completed
stage directory to a dedicated scratch directory on Wyse. Verify the
bundle and module payload manifests before changing anything. With the
physical lease, actual local recovery access, and root authorization,
the following commands describe the separate installation boundary;
do not run them before the successful build and artifact review.

    # Run as root on Wyse, with the reviewed absolute stage directory as $stage.
    set -euo pipefail
    release=6.18.64-wireless-redox-wyse
    test "$(uname -r)" = 7.4.0-rc1-2-cachyos-rc
    (cd "$stage"; sha256sum -c bundle.sha256)
    (cd "$stage/lib/modules/$release"; sha256sum -c "$stage/modules.sha256")
    test ! -e "/usr/lib/modules/$release"
    test ! -e "/boot/vmlinuz-$release"
    test ! -e "/boot/initramfs-$release.img"
    test ! -e /boot/loader/entries/wireless-redox-wyse.conf
    install -d "/usr/lib/modules/$release"
    cp -a "$stage/lib/modules/$release/." "/usr/lib/modules/$release/"
    depmod -a "$release"
    install -m 0644 "$stage/boot/vmlinuz-$release" "/boot/vmlinuz-$release"
    mkinitcpio -k "$release" -g "/boot/initramfs-$release.img"
    lsinitcpio -a "/boot/initramfs-$release.img"
    install -m 0644 "$stage/wireless-redox-wyse.conf" /boot/loader/entries/wireless-redox-wyse.conf

From Asus, under the same lease, run
scripts/physical-wireless/wyse-preflight.sh verify-staged "$scratch".
It verifies the unchanged stock boot snapshot before/after, exact kernel
and entry hashes, complete installed module payloads, initramfs release,
and candidate/stock selection state. Only after that verification and
confirmation of the local recovery path, the root operator may select
the candidate using:

    bootctl set-oneshot wireless-redox-wyse.conf

Keep wifi7-lab.conf as the permanent default; do not set-default or
replace the stock image. Confirm the one-shot selection, then reboot
under the physical lease. After the native boot, check uname, actual
root and wired management, absence of legacy wireless modules/family,
then load the nonbinding test module as root and inspect real
initialization/unload evidence. Do not bind MT7925 until its physical
integration gate. No target installation or reboot was performed here.
