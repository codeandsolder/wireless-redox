# Wave7 native package preflight (#313)

## Scope and status

The management-only diagnostic package is qualified against the real
Wave7 ARM64 kernel. It is not the physical ath12k driver, and is not an
image-selection or radio-boot qualification. The latter remains #272 and
depends on the concrete production module (#265).

Use the existing OpenWrt package owner's checkout and generated build
tree; no separate OpenWrt checkout, configuration replacement, live
device operation, or private compiler cache is required.

| Qualification | Result (2026-12-07) |
| --- | --- |
| Native/legacy/conflicting profile resolution | PASS |
| Real diagnostic APK, actual target kernel ABI and loader closure | PASS |
| Resolved AC/AX/BE selectors, nl80211 userspace and QRTR transport | PASS |
| Ordinary managed wpad build, LTO enabled | PASS (-j1; parallel jobserver defect tracked separately) |
| Actual wpad and hostapd-common APK artifact checks | PASS |
| Offline APK dependency closure and ARM64 applet execution | PASS, 18 packages, both applets 2.12 |
| Compiled AC/AX/BE/SAE capability queries | PASS, both applets, 8/8 |

The diagnostic and complete artifact modes have separate success markers.
The latter requires both actual userspace APKs. A successful artifact
check is not evidence that a specific compiler invocation completed; retain
the ordinary build log separately.

## Reproducible inputs and results

On Acer, use the existing checkout
`/home/jan/projects/wave7-native-package-20261206` and build root
`/home/jan/build/wave7/native-package-20261206`. The OpenWrt revision is
`3ab0d21f1369688c2728f5163740535be4250750` (#45 in openwrt-acer-wave-7).
The diagnostic module source pin is `a6df971965e3eafb14bf5844dedac7af622bfcf7`.

| Input | SHA-256 |
| --- | --- |
| Resolved OpenWrt .config | `51077759f7f8e8a73be0a5f58178cf2f8fbcde5aed40e3d0769ce446c2312b34` |
| Exact kernel .config | `e508800c0fd506418659981abd854298d9eb1303e49350adb94d89819644388b` |
| Complete kernel Module.symvers | `0fd886b3de8143c6f792dbf05ad09d09e22e4f47ad4dc29072275043e4bdce37` |
| Diagnostic APK | `b51e50d83ea972499575cc0a289e4464254142e822ee9187e76992a5229c00b8` |
| Packaged wireless_production_test.ko | `7105e1b1dc850eb4a7ab89afc12859ed6f90024eac99c0d7ff0d0fcd8e06f744` |
| wpad-basic-mbedtls APK | `c5fadd5ac88f05b8f9331e52a45b278c88a421b23e12a8fa7091ceef338c4d0d` |
| hostapd-common APK | `7ce8a1b3384d7d78f91964e22244c6a9ae02cbcb7870e3abca163e837cd31af5` |
| Extracted wpad multicall executable | `648fbde34f8fff8fbcccb619bfd09065856c433314ab9537ce815f3b2ea465a2` |

Kernel release `6.18.64`, exact vermagic
`6.18.64 SMP mod_unload aarch64`. The APK's positive dependency is
`kernel=6.18.64~acea0c779303a41aeb9f3d5638d8f074-r1`.
Negative dependencies exclude `kmod-cfg80211` and `kmod-mac80211`
including their ABI-versioned providers. The module has zero module
dependencies, 95 resolved kernel imports (61 GPL-only), no autoload
entries, no production radio policy marker, and no legacy C wireless
symbols. Size: 326,708-byte APK, 748,344-byte module.

The existing OpenWrt verifier is authoritative for extraction,
vermagic comparison against a real in-tree module, symbol/loader policy,
and APK conflict metadata. The scoped wireless-redox harness calls it
with the actual build paths and verifies the resolved managed-cache,
PHY-feature, transport and userspace selections, then checks that
input hashes and source revision remain unchanged.

```sh
tree=/home/jan/projects/wave7-native-package-20261206
build=/home/jan/build/wave7/native-package-20261206
kernel="$build/build_dir/target-aarch64-openwrt-linux-musl_musl/linux-qualcommbe_ipq53xx/linux-6.18.64"
diagnostic="$build/bin/targets/qualcommbe/ipq53xx/packages/kmod-wireless-redox-qualification-6.18.64.20261207~a6df971-r1.apk"
scratch="$build/userspace-qualification/preflight-f19c"
mkdir -p "$scratch"
# From the wireless-redox checkout:
scripts/target-kbuild-qualification.sh wave7-diagnostic-package \
    "$tree" "$kernel" "$diagnostic" "$scratch"
```

Actual receipt:
`$scratch/diagnostic-receipt.log`; the original independent
`$build/userspace-qualification/apk-recheck-313.log` records the same
hashes. The new harness also rejected missing userspace APKs.
The earlier profile test is
`$build/userspace-qualification/profile-final.log`. The existing
APK solver fixtures are in `$build/apk-solver-final.log`.

## Ordinary userspace build and completion

The selected real configuration uses `CONFIG_EXTERNAL_SCCACHE=y` and
`CONFIG_EXTERNAL_SCCACHE_COMMAND="/usr/local/libexec/sccache-client"`.
It selects wpad-basic-mbedtls, iw, wifi-scripts (ucode), wireless-regdb,
hostapd-common, the necessary nl80211/rtnl/ubus ucode modules and native
QRTR/SMD/MHI transports. No legacy C wireless/QMI helper package is selected.
The resolved package inventory gives the full source revision
`2026.08.07~831364bf02710ad09c2f27d3efa92abeeb5634c0-r10`.
The actual APK version is `2026.08.07~831364bf-r10`, using OpenWrt
`version_abbrev` (8 characters for the package, full hash for DUMP).
The actual hostapd Makefile resolves AC, AX, BE and NL80211 flags to
`y`; its ordinary compile uses the selected managed compiler, not a
separate test target.

Use the original build tree and shared lock. After the LTO closure fix
was deployed, the ordinary parallel build reached the target link but hit
a separate caller jobserver defect (see below). The ordinary one-job
build passed with the same managed client, compiler and LTO flags:

```sh
cd "$tree"
flock "$build/userspace-qualification/package-preflight.lock" \
    make -j1 V=s package/network/services/hostapd/compile \
    > "$scratch/ordinary-wpad-build-serial.log" 2>&1
```

The command exited successfully. Actual packages from the current build:

```sh
wpad="$build/bin/packages/aarch64_cortex-a53/base/wpad-basic-mbedtls-2026.08.07~831364bf-r10.apk"
common="$build/bin/packages/aarch64_cortex-a53/base/hostapd-common-2026.08.07~831364bf-r10.apk"
scripts/target-kbuild-qualification.sh wave7-package \
    "$tree" "$kernel" "$diagnostic" "$wpad" "$common" "$scratch"
```

The complete artifact mode additionally checks the package names,
current generated package version, exact versioned common dependency,
libnl-tiny and mbedTLS dependencies, hostapd and wpa-supplicant provides,
absence of positive legacy wireless dependencies, original AArch64
multicall executable and both expected symlinks, ucode support files,
and the matching common init script. It builds an offline index of actual
APKs from the selected output directory, installs the exact two APKs and
all required dependencies into a disposable usermode root without scripts,
and verifies the installed multicall binary. QEMU executes the extracted
musl loader with the installed target library search paths and verifies
the entire resolved dynamic library list. Both applets report v2.12 and
accept `-v11ac`, `-v11ax`, `-v11be` and `-vsae`. The real closure
contains 18 packages (3421 KiB); no host library fallback, network,
privileged install, or physical RF operation. It records input hashes,
all available repository APK hashes and rejects missing inputs. Final
receipt `$scratch/full-package-receipt.log` ends with
`WAVE7 PACKAGE ARTIFACT PREFLIGHT PASS`.

## Resolved managed GCC LTO executable-closure defect

On 2026-12-07 the ordinary build successfully configured Meson with
the actual managed GCC 16.2.1 / ld.bfd 2.47 and progressed through all
69 apk-tools 3.0.5 build steps. The final host LTO link failed:

```text
cc: fatal error: cannot execute 'lto1': posix_spawnp: No such file or directory
lto-wrapper: fatal error: /usr/bin/cc returned 1 exit status
/usr/bin/ld: error: lto-wrapper failed
collect2: error: ld returned 1 exit status
```

Original log:
`$build/userspace-qualification/wpad-retry-313.log`.
Tracked as codeandsolder/sccache-deduplicated#1011; PR #1027 was merged
at 09:50 UTC on 2026-12-07. The deployed Acer client still reported
`0d4b3aacadfa9c2c52568b17c193059222c46fa8` at 10:50 UTC and reproduced
the identical error with a minimal managed GCC object-and-link job.
A merged fix is not a deployed fix.

```sh
mkdir -p "$scratch/lto-recheck"
cd "$scratch/lto-recheck"
printf 'int main(void) { return 0; }\n' > main.c
/usr/local/libexec/sccache-client /usr/bin/cc -O2 -flto -c main.c -o main.o
/usr/local/libexec/sccache-client /usr/bin/cc -flto main.o -o main
./main
```

At 13:38 UTC, deployed Acer client
`c9cbf0023d9a9d78f47c142bd6413b164341b8b1` passed that reproducer.
The real apk-tools host LTO link then passed and installed APK 3.0.5
in the original build. See
[deployment verification](https://github.com/codeandsolder/sccache-deduplicated/issues/1011#issuecomment-7483940562).

## External toolchain metadata and parallel jobserver follow-up

The existing staging toolchain's generated info.mk still had
`GCC_VERSION=unknown` and `LIBC_VERSION=unknown`; libgcc packaging
rejected version `unknown-r5`. The configured external toolchain has
a valid original info.mk (GCC 14.4.0, musl 1.2.6). Regenerate staging
via the actual OpenWrt wrapper target, without rebuilding unrelated
host tools:

```sh
cd "$tree"
flock "$build/userspace-qualification/package-preflight.lock" \
    make -j6 V=s NO_DEPS=1 toolchain/wrapper/compile
```

Actual ipv6/thread toolchain tests passed and the wrapper copied the
original metadata byte-for-byte; the normal target runtime APKs then
built as libgcc1-14.4.0-r5 and libc-1.2.6-r5. No source or .config
changes. See `$scratch/toolchain-wrapper-scoped.log`.

The managed `make -j6` target build then compiled the complete
hostapd/supplicant archives but failed the final `-flto=auto`
multicall link with `lto1: internal compiler error: in get_token,
at opts-common.cc:2164`. GNU Make reported the caller FIFO missing
inside managed execution. This is a separate defect from missing lto1,
tracked as [sccache #1072](https://github.com/codeandsolder/sccache-deduplicated/issues/1072).
The small two-TU LTO archive control did not reproduce the larger
partition-dependent crash. Full parallel failure receipt:
`$scratch/ordinary-wpad-build-retry.log`, lines 5333–5435.
The ordinary `make -j1` retry completed with LTO enabled and the
same managed client; `$scratch/ordinary-wpad-build-serial.log`.
Do not treat this as proof of parallel jobserver support. No LTO
disablement, cache bypass, source edit, or production radio change.

The #313 acceptance scope is satisfied by the actual ordinary managed
build, exact diagnostic ABI and real userspace closure; the physical
production package selection remains separate (#272).
