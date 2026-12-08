# Wyse MT7925 physical qualification preflight (#353)

Status: **managed native kernel build in progress**, 2026-12-08. Independent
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

The stock kernel is not an appropriate second native-driver ABI. Use
the already-supported patched Linux 6.18.64 source and native generic
netlink dispatch, with a separate target-specific configuration.
The native-only input capture records the actual target configuration,
loaded modules, boot ID, root UUID, ESP PARTUUID, selected/default BLS
entry and hashes of the stock loader config, entry and boot artifacts.
It verifies both transfer integrity and that the boot state did not
change during capture.

Observed Wyse inputs:

- eMMC root: ext4 /dev/mmcblk0p2, PARTUUID
  9699f6e1-d808-424b-8cca-64a1e87fc381, filesystem UUID
  e82dd6e5-7450-409a-b861-f6c11149b896.
- ESP: /dev/mmcblk0p1, PARTUUID
  6cb6966f-e502-4c19-9cfc-d1dd0a27c485.
- Selected and persistent default: wifi7-lab.conf. systemd-boot 261.2
  supports one-shot selection. UEFI Secure Boot disabled.
- Stock mkinitcpio 42.2 uses systemd hooks, Intel early microcode and
  zstd. Observed free space: 459 MiB ESP, 7.1 GiB root.
- Wired management eno1 uses r8169 and remains independent of the
  MT7925 radio. The host has passwordless sudo and wdat_wdt, but
  an independently operable cold-reset path has not been demonstrated.

Three clean configuration runs from the captured target inputs
produced the same initial SHA-256:

    9b445bb3330328823ff7c389c4da4a2e2274dd0314207469a4982b6557c731e7

The initial full build reached modpost, which rejected two unresolved
references in OpenWrt-patched modular MTD: ROOT_DEV and
register_mtd_blktrans_devs. The stock system loads SPI-NOR/MTD for
platform flash access, not for its eMMC root or wired management.
The dedicated native qualification configuration therefore explicitly
excludes MTD; firmware-flash access remains available under stock.
No export, modpost, or source validation is waived. The config diff
removes only MTD and its dependent options. Revised SHA-256:

    c75e9876a0f34168ec6bfa85097fb6135c96a9ba326d3b05165a71e2cff4f23e

The first clean replay differed at byte 5491, line 220, and stopped
before compilation. A second clean replay retained the full config
and comparison, and matches the revised hash exactly; the initial
transient did not reproduce. The compiler-option probes for Clang
fallthrough support and the intentional INT128 macro conflict each
returned the expected result five consecutive times. The build checks
the audited input manifest again after Kbuild synchronization.

The native release is 6.18.64-wireless-redox-wyse, with 2264 built-in
configuration options and 228 modular options. These counts are Kconfig
options, not counts of kernel objects. The actual eMMC controller
8086:31cc requires MMC, MMC_BLOCK, MMC_SDHCI, MMC_SDHCI_PCI, CQHCI
and RPMB built in (RPMB=m otherwise leaves MMC_BLOCK modular).
The config retains ext4 root, EFI stub/efivarfs, VFAT/NLS, initramfs
and zstd/gzip decoding, systemd prerequisites, R8169/REALTEK_PHY,
namespaces/cgroups, firmware loading, and CCM/GCM/CMAC. Rust and
CFG80211_HEADERS enabled; legacy CFG80211, MAC80211 and WLAN disabled.
LTO and BTF disabled. localmodconfig receives explicit default input
rather than an EOF-dependent interactive prompt.

### Reproduce the exact managed build

Use a fresh scratch directory outside the checkout, or omit
capture-native when the full stock capture already populated target
inputs. Run capture under the Wyse hardware lease. On Asus:

    q=/home/jan/build/wireless-redox/quality/qualification-20261205-genl
    preflight=scripts/physical-wireless/wyse-preflight.sh
    "$preflight" self-test
    "$preflight" capture-native "$scratch"
    "$preflight" native-config "$scratch" "$q/source" "$q/make-x86"
    "$preflight" link-check "$scratch" "$q/source" "$q/make-x86"
    "$preflight" native-build "$scratch" "$q/source" "$q/make-x86" 32
    "$preflight" native-vm "$scratch"
    "$preflight" native-stage "$scratch" "$q/source" "$q/make-x86" 32

For long builds use the authorized long-running host execution
facility, retaining the managed compiler and worker heartbeat. The
first combined capture/config/build command was interrupted by the
ordinary 600-second execution limit during Kbuild setup, not by a
compiler error. The same output directory was resumed.

The host link gate reproduces pinned Kbuild's split dep-info and link
output paths, out-dir, GCC-style linker flavor and existing managed
Clang wrapper. It requires a runnable executable and source-bearing
depfile on each of two invocations after removing both outputs in
between. This is a materialization test, not a measured cache hit.
The former infrastructure blocker
[sccache #1089](https://github.com/codeandsolder/sccache-deduplicated/issues/1089)
was fixed by [PR #1110](https://github.com/codeandsolder/sccache-deduplicated/pull/1110),
merged 2026-12-08 00:42:21 UTC. The actual deployed compiler passes
the gate on Asus. No Kbuild rewrite or local compiler fallback.

Native build checks patched generic-netlink exports, exact kernel
release and module vermagic, ELF architecture, actual export closure,
absence of legacy wireless imports/module dependencies, and objtool
diagnostics. The diagnostic module is a simulated production nl80211
registration, not a physical driver. The existing actual iw KVM
lifecycle harness must pass against the same candidate kernel and
module before staging. The independent eMMC boot check uses QEMU
SDHCI/eMMC with a GPT ESP and ext4 root partition, without initramfs.
Its init verifies the read-only mounted root filesystem type, block
major/minor against mmcblk0p2 and MMC card identity. This exercises the built-in
storage/root path, not physical Intel SDHCI or EFI/systemd-boot.
Its console receipt is bound to the exact candidate image alongside
the iw lifecycle and stack receipts. The relative native-abi.sha256
manifest records the prepared generated config, target JSON, Rust
metadata/proc-macros, modpost/objtool, export table and System.map;
subsequent workers validate it from the exact native-kernel directory
before and after external builds. The staged candidate requires all
these receipts. Retain one prepared kernel basis for #359/#363 before
campaign publication deletes the worker scratch. The stage gate checks the image, module,
source tree, config and VM receipts, installs in-tree modules into
a private destination, removes only the nonportable Kbuild build
symlink, and adds the verified nonbinding production test module.
It records the entire installed module file manifest and exact module
payload hashes. No physical target is modified by these build actions.

### Pinned x86 objtool correction

Apply the committed
`kernel/probe/patches/0003-objtool-rust-noreturn-stack-metadata.patch`
to the prepared Linux 6.18.64 source before the native build (coordinate
with other users of a shared source tree; never edit it during Kbuild).
This host-tool-only correction retains IBT, ORC and all normal objtool
validation. It recognizes the actual diverging Rust core symbols and
exempts only nonallocated LLVM stack-size records from IBT data
relocation checking.

Independent qualification of queued #359 commit
`0eaf19419e7c57d88e576cc60f0e3bdc2742cfca` against the generated Wyse
`.config`, `libkernel.rmeta` and `autoconf.h` produced all Rust/C
objects and the ELF64 x86-64 relocatable composite without changing
those inputs. No forbidden wide arithmetic imports were found.
Measured maximum frames (limit 2048 bytes):

| Object | Functions | Maximum bytes |
| --- | ---: | ---: |
| module.o | 1026 | 1848 |
| wireless_mt7925.o | 303 | 888 |
| wireless_mac80211.o | 447 | 1688 |

The unmodified objtool emitted 687 warnings: 680 IBT relocations from
nonallocated SHF_LINK_ORDER .stack_sizes sections and seven apparent
fall-throughs. Disassembly of each affected function showed calls to
the diverging length-23 div/rem-by-zero panic functions or the renamed
slice copy length-mismatch failure. Pinned Rust 1.99 core source
confirms these are all `-> !`. The panic_const matcher previously
assumed identifier length 24; the patch checks the actual encoded
length and identifier, and recognizes the exact renamed slice and
sort panic functions.

A separate managed build of corrected objtool, using the original
Kbuild check.c flags and unchanged other host objects, validated a
freshly relinked complete production composite with its exact original
Kbuild objtool arguments plus --Werror: zero diagnostics, exit 0.
The new `kernel/probe/check-objtool-rust.sh` exercises real ELF
objects: valid noreturn calls and nonallocated stack records pass;
malformed symbol lengths, returning-function fall-throughs,
allocated .stack_sizes and ordinary .data indirect targets without
ENDBR fail. Actual native Kbuild must use the corrected source and
pass this regression with its own objtool binary. Its source, patch,
binary and regression log are hashed into the qualification receipt;
both the kernel and diagnostic build logs must be free of objtool
diagnostics. This isolated result is not yet final modpost or
physical loading qualification.

The actual shared prepared source was patched only after the previous
failed build had stopped and no active make remained. The resumed managed
Kbuild rebuilt its objtool, passed the ELF behavior regression, and
compiled the same #359 composite with zero diagnostics. The resulting
composite SHA-256 e471562388f49195b8f9d52edfc403527e6d4b2f6e75be884c8d094205aca225
matches the isolated corrected composite exactly; configuration, Rust
metadata, autoconf and actual objtool hashes were unchanged during the
external build. All three stack maxima were reproduced.

The preceding full kernel invocation failed on a separate intermittent
managed Clang host executable issue: Kbuild immediately executing SELinux
genheaders received ETXTBSY. Reported as sccache-deduplicated #1144 with
the exact host-link command and original log. Eight isolated and twelve further concurrent exact
host-link/immediate-execution trials passed and reproduced the same
executable hash; the incremental resumed build generated both SELinux
headers successfully. No sleep, retry or compiler bypass was added to
Kbuild. The full kernel passed object compilation and linked vmlinux.o;
the separate MTD modpost failure described above requires the revised
configuration and a new full image qualification.

The actual patched-Kbuild nonbinding diagnostic composite also passed
with no objtool diagnostics: production_core_test.o 1544 bytes maximum
stack, wireless_mac80211.o 1688 bytes, both below the 2048-byte limit.
This was a relocatable object precheck, not final module modpost.

### Install and verify the distinct candidate

After the managed build, exact-image KVM test and offline stage pass,
acquire the physical Wyse lease. With root privileges available,
invoke the following non-rebooting installation and verification:

    "$preflight" install-staged "$scratch"
    "$preflight" verify-staged "$scratch"

The installation action transfers the reviewed bundle into a unique
temporary directory below /home/jan/build/wireless-redox/wyse-preflight
on Wyse. Before any privileged write it verifies the complete module
file inventory, qualified image/module/revision byte identity, image,
objtool and VM receipts, entry receipts, stock boot identity and stock
artifact hashes. A self-consistent manifest for a different image or an
extra unlisted module is rejected. It refuses to overwrite an existing candidate.
JSON validation stays on Asus; the privileged transaction checks the
digest of the exact observed boot list and compares presence and hashes
of the EFI default, one-shot, selected and failure choice variables.
Wyse needs no additional jq installation.
Under sudo it installs only the distinct release, runs depmod and
checks the payload hashes. It creates a candidate initramfs with
mkinitcpio using the actual target hardware and candidate kernel
image, without global post hooks; checks release, systemd and early
Intel microcode; rejects legacy wireless and diagnostic modules in
early userspace. The new image and initramfs are installed before
the candidate boot entry. Failure before commit removes only the
newly created candidate paths. It never selects or reboots.

The verify-staged action independently checks the unchanged stable stock
identity (including artifact hashes and filesystem identity). A previous
stock reboot is allowed, but a reboot during the verification transaction
is rejected by comparing the full before/after snapshot. The latest
verified stock boot ID is the baseline for the subsequent candidate boot.
It checks exact candidate kernel and entry hashes, full installed
module payload inventory, initramfs release and the actual stock
default/selected and candidate entry states. Neither the stock
kernel, initramfs, module tree nor permanent default is replaced.

### Installed EFI and initramfs qualification

After installation, capture the actual physical boot artifacts under the
Wyse lease, then run the independent VM tests on Asus:

    "$preflight" capture-installed-boot "$scratch"
    "$preflight" installed-vm "$scratch"

The capture hashes the installed initramfs, candidate entry and actual
firmware-loaded EFI binary. It checks the hash of the independently
verified initramfs and the exact staged entry, and confirms the stock
snapshot did not change. The installed-vm action verifies those receipts,
uses fresh OVMF NVRAM and an isolated GPT disk with an ESP and ext4 root
partition carrying the actual root UUID, and adds only serial-console
diagnostics to the copied entry. Neither physical boot state nor the
installed images are modified. Both virtual SATA and virtio modes must
reach the actual systemd initramfs switch-root, mount partition 2 as
ext4, write/fsync/read a file on that root and power down without kernel
or storage failures. The output receipt includes the actual input
artifacts and console logs.

QEMU 11.1.3's emulated eMMC failed on read-write root mounting, both
with EFI/initramfs and directly with the native kernel; the card
reported busy timeouts and ext4 superblock/journal I/O failures. The
same EFI/eMMC test with the unmodified stock 7.4.0-rc1-2-cachyos-rc
kernel and initramfs reproduced the read/write errors and busy-card
failure. PIO also failed with the candidate. This is a shared
emulation-path limitation, not evidence of candidate-specific
regression. The read-only native eMMC test and independent installed
EFI/initramfs read-write tests remain distinct; neither is a claim of
physical eMMC read-write qualification. No production boot options or
driver code were changed to bypass the emulated failure.

### One-shot physical boot and load/unload

Do not select the candidate until an independent recovery path exists.
The distinct one-shot entry preserves the stock root options and adds
`panic=15 oops=panic` so a kernel panic triggers a reboot into stock.
A one-shot selection guarantees that a *subsequent* boot uses stock;
it cannot by itself reset a hung kernel. With the lease and recovery
path in place, run as root on Wyse:

    bootctl set-oneshot wireless-redox-wyse.conf

Confirm the one-shot selection and then reboot. Keep wifi7-lab.conf
as the permanent default; do not set-default. After wired SSH returns,
run under the same lease from Asus:

    "$preflight" verify-running "$scratch"
    "$preflight" probe-running "$scratch"

verify-running checks the actual new boot ID and release, running
/proc/config.gz hash, mounted root/ESP identities, candidate image
and module hashes, wired SSH route and carrier, actual PCI device
unbound, absence of legacy wireless, and unchanged stock boot files.
It confirms the candidate is selected and stock is still the default.

probe-running requires no preexisting nl80211 family, loads only the
exact nonbinding simulated production registration, verifies actual
sysfs and iw inventory/loopback/regulatory queries, unloads, checks
family and class-device removal and unchanged PCI binding/wired
carrier, and requires fresh kernel log registration/drain receipts.
On failure it unloads its own module. Do not bind MT7925 until #363.
If the candidate fails to boot, use the independent recovery path
to reset into the unchanged default; the stock entry remains intact.

### Physical qualification — 2026-12-08

The exact native image passed managed kernel build and module modpost,
configuration replay and embedded-config equality, actual iw KVM
registration/drain/unload, direct read-only eMMC root boot, offline
staging, and the installed EFI/initramfs read-write tests on virtual
SATA and virtio. The physical installation contains 218 module payloads.
The actual queued #359 production module (source
0eaf19419e7c57d88e576cc60f0e3bdc2742cfca) passed static qualification
against this kernel, with maximum stack frames 1848/888/1688 bytes
for the module, MT7925 and mac80211 objects respectively (2048 limit).
Both external modules emit the nonallocated LLVM stack measurement
section warning in modpost; no unresolved imports or objtool warnings.

With the physical recovery path confirmed available, the one-shot
candidate boot was selected at 05:31:37 CET. Wired SSH returned at
05:32:10 CET reporting 6.18.64-wireless-redox-wyse. The physical
verify-running and probe-running actions both passed at 05:32:23.
The actual Intel eMMC root was mounted read-write, the expected ESP
and wired r8169 link were present, the actual MT7925 remained unbound,
and there were no legacy wireless module owners. The real iw wiphy,
loopback interface and regulatory queries succeeded. The nonbinding
module registered/notified, drained and unloaded, removing the
nl80211 family and class device; no panic, oops or storage I/O failure
was found. Systemd was running with zero failed units.

The journal did report a dirty FAT volume warning and a touchpad
capability query failure; the out-of-tree diagnostic tainted the kernel
because it was unsigned. The synthetic radio inventory still has iw
parse diagnostics for its radio attributes. These are retained in the
receipts; no claim of complete real-radio semantics or RF operation is
made by this independent preflight.

A normal reboot without selecting another entry returned to the
unchanged stock kernel at 05:33:21 CET. Independent staged verification
passed again; wifi7-lab.conf remained selected/default, stock hashes
were unchanged, and mt7925e was bound again. No manual reset was
needed. The physical lease was released.

| Qualified artifact | SHA-256 |
| --- | --- |
| bzImage | 13a2e57e3756a21ef184626e9c3a7f38bb13f38aeb9b7b0e9392ecd84be6b4fe |
| Embedded config | c75e9876a0f34168ec6bfa85097fb6135c96a9ba326d3b05165a71e2cff4f23e |
| Module.symvers | a2c35bef37a06552c831e978e2449718c4a601b820a46cd2251a22bb25208393 |
| Nonbinding diagnostic | f0a61b912f3c92b46e1b971417b198b1153668809de1d6f3190826ce524ac8e2 |
| Installed initramfs | 939f95b1ef58662ea98de86eb2e577d75b514bd831a663f6962f248936bfd476 |
| Physical qualification manifest | 96a2e30cfbdc494d43acd9f27a65d6871c399f2b709da31545193318882ebd40 |

The single exact prepared kernel basis and physical evidence have been
moved out of the disposable worker build directory to
/home/jan/build/wireless-redox/quality/qualification-20261205-genl/wyse-native-6.18.64-13a2e57e.
The relative native-abi.sha256 and physical-qualification.sha256
manifests verify after the move. Older absolute-path receipts retain
their original paths as historical evidence. Use the retained
native-kernel directory as O= with the pinned managed make wrapper
and KERNELRELEASE=6.18.64-wireless-redox-wyse; validate the relative
ABI manifest before and after each downstream external-module build.
The moved directory has not yet been used for an additional external
module build. Keep it until #359/#363 qualification is complete.
The physical candidate remains installed but unselected.

This satisfies the independent #353 gate. Physical MT7925 bind,
firmware initialization and RF operation belong to the subsequent
driver qualification (#363), not the nonbinding test.
