# Wave7 production package (#272)

## Current contract and state

The production package is `kmod-wireless-redox-ath12k`, from the real
`kernel/production/ath12k/Kbuild` composite `wireless_ath12k_native.ko`.
The physical frontend owns the shared native nl80211 family, both original
OF platform matches (`qcom,ipq5332-wifi` and `qcom,qcn6432-wifi`) and
initially a separate wiphy per physical radio. The explicit boot marker
contains exactly `wireless_ath12k_native separate\n`. The diagnostic
package is not the physical module and must never install this marker.

The external OpenWrt implementation is checkpointed at
[85be2c5a9b27f3b600b9d24724a7dadd2586aa58](https://github.com/codeandsolder/openwrt-acer-wave-7/commit/85be2c5a9b27f3b600b9d24724a7dadd2586aa58)
on `wave7-native-production-20261207-8e61`, based on OpenWrt main
`3ab0d21f1369688c2728f5163740535be4250750`. It adds an opt-in
`acer_wave7_native` image and production-only package, preserves stock
and diagnostic selections, excludes the C stack, and checks assembled
NAND/RAM FIT roots before image generation. Kconfig excludes the
production package from stock and the diagnostic from production.
The boot guard requires exactly one wiphy per original physical chip
in separate mode. The entire native module namespace is exclusive,
including future diagnostics; the image guard checks nested and
compressed competing modules and the package verifier uses that same
guard before its complete ELF module-closure audit.
The native package requires QRTR SMD/MHI and CMAC. The latter is modular
in the real 6.18.64 kernel; dynamic `cmac(aes)` allocation would otherwise
fail despite a successful modpost. CCM/GCM and AES/ARC4 library support
are built in; the recipe and artifact verifier check their prerequisites.

**Publication gate:** the external checkpoint still carries the old
diagnostic source pin (intentionally fails the production Kbuild gate).
Repin only to the actual published #355 composite and archive SHA-256,
including any required #354 kernel DMA fence/remoteproc patch. The
#355 checkpoint graph and helpers compile, but there is no loadable
physical composite at this checkpoint. No production APK, image or
physical boot has been qualified.

## Exact artifact acceptance

Build in a dedicated OpenWrt tree with the real target kernel and managed
`/usr/local/libexec/sccache-client`. Resolve the production config using
the stock base plus the production fragment and external managed cache
config. Run the normal package/kernel and image build, then repeat the
production package build from clean output (retain both managed build
receipts). Do not build an independent compiler cache or bypass it.

Invoke from the wireless-redox worktree:

```sh
scripts/target-kbuild-qualification.sh wave7-production-package \
    "$OPENWRT" "$KERNEL" "$PRODUCTION_APK" "$WPAD_APK" "$COMMON_APK" \
    "$REBUILT_APK" "$IMAGE_ROOT" "$SOURCE_ARCHIVE" "$SOURCE_REV" \
    wireless_ath12k_native separate "$SCRATCH"
```

The acceptance gate uses the actual generated config and package inventory,
kernel Module.symvers and in-tree module vermagic, immutable source commit
and archive hash/content/modes, default apk-tools 3.0.5 DEFLATE header,
actual package metadata, exact kernel ABI, conflicts and transport/crypto
dependencies, two distinct byte-identical APK paths, AArch64 ELF, both
platform aliases, complete extracted root module closure (GPL and
namespace rules), firmware manifest, boot marker and installed boot owner
sources, installed APK versions and exact module bytes. The ordinary
hostapd/supplicant binaries are checked against actual image files,
runtime library closure and compiled VHT/HE/EHT/SAE queries in QEMU.
Independent build receipts are required; byte equality alone does not
prove independent rebuilds.

## Physical stock preflight (2026-12-08)

Two short, exclusive scheduler-managed Wave7 leases were acquired
and released after read-only tests. No driver, firmware, network,
flash or remoteproc state changed. The actual proposed boot helper
ran against the physical board's live sysfs; it correctly selected
the two original OF platform nodes and mapped their real phandles
to the shared root and distinct UserPDs:

| Physical identity | Observed node |
| --- | --- |
| IPQ5332 | /sys/devices/platform/soc@0/c000000.wifi |
| QCN6432 | /sys/devices/platform/soc@0/soc@0:wifi |
| Root remoteproc | d100000.remoteproc, remoteproc0 |
| IPQ5332 UserPD | remoteproc-pd1, remoteproc1 |
| QCN6432 UserPD | remoteproc-pd2, remoteproc2 |

All three remoteprocs were running with the stock q6_fw0/1/2.mdt
images under ath12k/IPQ5332/hw1.0. Both platforms were bound to
ath12k_wifi7_ahb, and stock exposed one grouped wiphy under IPQ5332.
The actual helper chose the immutable NAND /rom marker location
despite multiple root= boot arguments, verified the marker was absent,
and rejected stock autoload and both native readiness states.
The physical stock OpenWrt revision is
r0+39019-fd9d5b09c1-ap-dhcp-guard8, kernel 6.18.64 with APK ABI
2c4167e3a7fc2f21704310674d4bd696; the existing Rust diagnostic
kernel has ABI acea0c779303a41aeb9f3d5638d8f074. Matching release
strings are therefore insufficient for an on-device package test.
Use the exact new native image/kernel; never install a qualification
APK into the stock kernel. Result:
WAVE7_REAL_STOCK_IDENTITY_AND_EXCLUSION_PASS.
This is physical stock identity/exclusion evidence, not native RF
or native startup evidence.
A third short lease for live firmware hash comparison was released
without reading any hashes: the Wave7 management endpoint subsequently
offered only the ssh-rsa host-key algorithm, unlike the earlier OpenWrt
session. Confirm the current boot/management identity with the hardware
owner before another physical operation; no SSH configuration was changed.

## Focused regression receipt

On 2026-12-07/08, the worker used actual OpenWrt Kconfig output and the
existing qualified real diagnostic package and kernel on Acer (read-only).
The OpenWrt branch generated eight Kconfig cases: stock, diagnostic,
production, two legacy/native conflicts, stock with explicit native
package, and production with diagnostic requested as m or y.
All passed. The existing native boot-policy regression plus structural
image-root positive and rejection fixtures passed. Actual #313 diagnostic
APK and wpad/common preflight passed again, including all eight compiled
feature queries. Actual APK installed-version matching was checked using
the real apk-tools 3.0.5 and libc/libgcc1 APKs. The diagnostic source
archive was independently compared to its pinned Git tree and file modes.
The real prepared kernel's CMAC module exports the crypto-cmac alias.

The wireless-side focused gate exercises 78 cases (all passed on
2026-12-08; the eight real Kconfig scenarios passed again):

```sh
shellcheck -x scripts/tests/wave7-production-package.sh \
    scripts/wave7-production-package.sh scripts/target-kbuild-qualification.sh
scripts/tests/wave7-production-package.sh \
    "$DIAGNOSTIC_CONFIG" "$NATIVE_CONFIG" "$BOOT_SCRIPT" \
    "$DIAGNOSTIC_APK_ADBDUMP" "$REAL_KERNEL_CONFIG" "$SCRATCH"
```

Generate both configurations with the real OpenWrt config tool on the
checkpoint branch. The diagnostic APK metadata comes from `apk adbdump`
on the existing qualified diagnostic APK. The reference kernel config is
the actual prepared ARM64 Wave7 kernel. These tests are acceptance
predicate regressions, not a production image result.

After #355 publication, reconcile the external branch with current main,
repin and validate the actual production APK and assembled image, merge
the external protected PR only after its tests, then publish #272 through
the sole campaign validator with the real focused qualification command.
See [#272](https://github.com/codeandsolder/wireless-redox/issues/272),
[#355](https://github.com/codeandsolder/wireless-redox/issues/355) and
[#354](https://github.com/codeandsolder/wireless-redox/issues/354).
