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
[5e99ede94e7a831cbc0a3f865a118f69b2dd8ebc](https://github.com/codeandsolder/openwrt-acer-wave-7/commit/5e99ede94e7a831cbc0a3f865a118f69b2dd8ebc)
on `wave7-native-production-20261207-8e61`, based on OpenWrt main
`cb26f62361622e2d719d6f1c801fcb5398b604ce`. It adds an opt-in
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
The physical package explicitly depends on `kmod-qcom-ppe`, whose actual
modular GPL exports supply the native direct-switch owner. Do not rely on
the Wave7 board default to imply this APK dependency. Both the package
build and independent admission check the five Rust objects and unstripped
linked module against the 2048-byte stack limit.
Independent admission also verifies the actual installed or RAM-staged
stripped module's 2048-byte threshold and complete frame-size inventory
against the original linked ELF. Stripping can remove local symbol names,
but it cannot remove or change frame entries. The retained fourth module
preserves all 2868 entries (maximum 2032 bytes) and exact sorted frame
sizes, including the actual OpenWrt RSTRIP transform and debug-only
strip. A modified ULEB128 frame size with the original build ID, and
missing packaged frame metadata, are both rejected by the real regression.

The external RF path is an explicit 5/6 GHz Kconfig choice.
5 GHz uses board ID 0x53 and GPIO49 high/GPIO50 low; 6 GHz uses
0x91 and the inverse state. Both native DTBs and the firmware source
manifest are selected together. Only the two external board/calibration
pins change. The APK contains both exact complete manifests independent
of band. The preinit startup owner checks the live firmware against
immutable selected pins and rejects higher-priority loader paths before
modprobe. The emitted image gate checks both DTBs and the APK/installed
manifest contents. The initial separate-wiphy driver uses the published offline configuration
converter in OpenWrt scripts/wave7/separate-wiphy-config.md. The stock
MLO-derived role acceptance and persistent overlay need adaptation by
the physical qualification owner.

**Publication gate:** the shared source pin currently identifies the published
DFS persistence core (#376), `78c26792cda21d457e99de43376c86d727066c6f`.
The actual native OpenWrt production kernel now links successfully
with the signed-regdb verifier and exact target Rust metadata.
Combined #355/#356/#357/#361 candidate c51e9121 resolves all 315
kernel imports against the real production Module.symvers, with
only the expected final module-generated __this_module unresolved.
The production module still requires the #354 concrete physical
backend and real module entry. Repin both packages together only to
the published complete driver, raw archive and vendor archive hashes,
including required physical DMA fence/remoteproc patches. No physical
production APK, image or boot has yet been qualified.

## Target userspace runtime closure

The executable loader gate also resolves every installed ucode extension
in the actual target ucode process scope and initializes it using the
real runtime with an image-only `REQUIRE_SEARCH_PATH`. In particular,
`nl80211`, `rtnl`, and `ubus` are required for native wireless userspace.
A standalone ELF load would incorrectly reject extensions whose symbols
are supplied by libucode or its executable. The versioned pppd plugins,
uclient TLS provider and procd service preload are checked in their
real consumer scope using musl list/preload mode without service startup.
The report distinguishes initialized ucode modules from loader-only
checks and explicitly lists shared objects with no exercised consumer.
The required ucode extension names come from the resolved concrete
package selection, not a hardcoded list of installed files. nl80211,
rtnl and ubus must be selected; every selected optional extension must
also be present and initialize. The standalone production userspace
preflight installs the exact versions of iw, wifi-scripts, ucode and
all selected ucode extensions along with wpad/hostapd-common and their
signed dependency closure. It uses the same runtime verifier as the
complete emitted image. The actual 27-APK production userspace solve
passes eight dynamic executables and all seven selected extensions.
The retained fourth image passes all 56 executable and ten extension
checks; only unused `libss.so.2.0` has no exercised consumer. The actual
ARM64 userspace regression rejects missing mandatory and selected optional
extensions, missing plugin entry points and unresolved extension-only
DT_NEEDED while ordinary ucode executable resolution remains valid.
The same admission also compiles the installed wireless ucode graph with
its actual ARM64 compiler and image-only library search paths. Require
the netifd wireless driver, radio discovery, hostapd/supplicant embedded
programs, and wdev/detection entrypoints. Compile each installed wifi
and hostap library in module mode as well. Let the original target
compiler resolve imports normally, without forcing any extension names
to dynlink. Host `strace` is required: inspect resolved file descriptors
after the target compiler opens and realpath/readlink results for native
imports (which the compiler resolves without opening the DSO). Record
actual transitive source and dynamic-module paths per script, with the
separate extension initialization checks above. QEMU prefix fallback
cannot satisfy a missing target source or native import with a host file.
Compiled bytecode is disposable scratch only; no script or radio service
is executed. Both the actual 27-APK standalone solve and the retained
fourth root compile 15 wireless scripts/modules successfully. The new
negative regressions use the real compiler to reject a missing library,
a mismatched named export, a missing native extension, and foreign
absolute source or native-module imports.
The legacy combined qualification-APK preflight uses exactly the same
resolved runtime package solve and signature verification, rather than a
weaker two-APK dependency solve. The independent small package-inventory
regression intentionally omits the AP script providers: the shared
verifier requires script entrypoints when their owning packages are
selected or installed, without requiring an AP stack in an iw-only root.
The original management-only qualification APK is still independently
verified by its original #313 target-kernel verifier. Its earlier build
may lack selected userspace APKs; no substitute artifacts or mixed keys
are admitted.
The independent userland package gate additionally installs the exact
wpad-basic-mbedtls and wifi-scripts versions into separate empty roots,
authenticates their actual selected APK identities, requires the shared
hostap ucode library to be owned by hostapd-common, and runs the same
target executable/extension/script verifier on both roots. This caught
the real prior packaging defect: both hostapd and supplicant startup
programs import common.uc from wifi-scripts even though standalone wpad
did not depend on wifi-scripts. OpenWrt
[PR #82](https://github.com/codeandsolder/openwrt-acer-wave-7/pull/82)
moves the unchanged library to hostapd-common, declares its native
ucode dependencies, and makes wifi-scripts require that common package.
The old r10/r5 APK set is correctly rejected by the new standalone gate;
its previously admitted complete retained diagnostic image is unchanged.
The actual OpenWrt package rules, replayed with the unchanged original
linked wpad and disposable signing key, produced r11/r6 packages.
Independent signed wpad (18 APKs, 3 scripts) and wifi-scripts (24 APKs,
13 scripts) closures pass all loader, extension and script checks;
neither requires the other. The wpad executable remains byte-identical.
No hardware activity is needed for these checks.

## Wireless userspace source provenance and diagnostic AP retention

The signed root and its independent APK replay must also reproduce the
committed Wi-Fi lifecycle scripts. Both production and coldboot
admission extract the actual `wifi-scripts` and `hostapd-common`
recipe directories from the pinned OpenWrt Git revision into private
scratch, run their original Package/install rules with the actual
resolved build configuration (no compiler), and compare the entire
extracted authenticated APK file/dir/link inventory. The package-pack.mk
generated .list must enumerate exactly the recipe's payload files
and links, independent of sort locale. Every installed file/link also
matches the recipe in content, mode, type and link identity. Shared
directories are not treated as exclusively owned by either package.
The report `wireless-script-source.json` records both archive inventory
digests and per-installed-file digests. The committed recipe extraction
does not authorize ignored files from a build checkout.

Actual retained fourth coldboot and normal root.orig package inputs
pass: old wifi-scripts r5 and hostapd-common r10 contain respectively
33 and 5 files/links (including generated lists). A signed earlier r5
APK with the *same* inventory fails against the 9f94355b97 AP retention
source because wireless.uc and wireless-device.uc are stale. A
different inventory also fails. The actual signed package regression
`scripts/tests/wave7-source-inventory.sh --wireless-scripts SOURCE_TREE
BUILD_TREE ROOT REPOSITORY KEYS SCRATCH` rejects changed installed
contents, file mode and substituted symlink using a private root only.
Full original fourth offline image readmission remains
verified-diagnostic-ram.

The next diagnostic userspace branch is
[integration/wave7-coldboot-package-reconciled-20261213-c521](https://github.com/codeandsolder/openwrt-acer-wave-7/tree/integration/wave7-coldboot-package-reconciled-20261213-c521)
at c782e1a6b1c4eb9fbf21dbe8a039f8e676d60f59. It starts with the
exact 9f94355b97 diagnostic retention owner, incorporates merged
OpenWrt #82 shared hostap library ownership, and uses wifi-scripts
r7 (the separate fixes both used r6), hostapd-common/wpad r11.
The original physical retention owner hashes remain identical:
wireless-device.uc 91ca4a05736fa90c3e91edd3d564b8504cb4e46ef8e90f6eae09f1e6b19b523e,
wireless.uc 35340a3d19adc6b21c7231816c51cfea746e4df01460fe423d6373104d024546.
The three real package rules, original unchanged linked wpad, private
scratch and test key produce the corrected standalone 18/24-APK
closures and full 129-APK closure, all 434 concrete edges/69 owners,
15 wireless scripts and 5 embedded VM scopes. Actual recipe source
replay verifies all 32+6 payload files/links. The existing ARM64
coldboot AP retention fixture passes every failure/timeout/restart
scenario, actual private UBus denial and exact no-marker production
trace comparison. These are isolated package and userspace proofs,
not a new emitted FIT or physical AP proof. Existing admitted image
and production pin remain unchanged. #404 and #355 informed.
Evidence: admissions/wave7-coldboot-package-reconcile-20261213-c521/.

## Userspace APK dependency closure

Every new production or diagnostic image now uses one exact-image
userspace gate in `check_image_userspace`. It performs the target
loader/compiler audit, exact-version signed APK dependency solves and
both independent hostap package installations. The standalone
repository contains only authenticated installed archive identities
and the index generated from those archives, not other versions in the
build repository. Every resulting standalone name/version/identity is
compared back to the full image's installed identity set. The outer
production qualification consumes the image admission reports rather
than rerunning these expensive checks against a broader repository.
The historical admission receipts remain immutable; an old diagnostic
root must not be newly admitted if its package graph fails this gate.
The actual mixed-version repository regression contains both the
retained r5/r10 and corrected r7/r11 archives. The corrected 129-APK
root passes all 434 concrete edges, 69 owner solves, and independent
18/24-package closures; the historical root fails the original
wpad-to-wifi-scripts dependency even with the corrected archives
available. Evidence:
admissions/wave7-exact-image-userspace-20261213-c521/.

The userspace gate uses the same exact-version APK dependency
solver as the linked kernel module gate. Each observed userspace loader
scope is resolved to the actual signed APK file owners; direct DT_NEEDED
entries are checked against the target loader's resolution, including
libraries loaded by runtime extensions and symlink targets. Wireless
script dependencies are derived from the actual compiler input paths
and resolved native-module imports, including imports in nested source
modules. The stripped target compiler bytecode also supplies direct
literal global require() calls (ucode bytecode v2/v3). The verifier
walks function and instruction boundaries, including closure captures,
spread arguments, and import operands; it does not search arbitrary
strings for module names. Direct unresolved require references fail
admission. Native providers must exist inside the admitted root. Named
native imports are decoded from DYNLOAD operands and checked against
the actual initialized target module's exported keys; the compiler
alone does not check these. Resolve the real hostapd and wpa_supplicant
executable paths, deduplicate their common wpad ELF, and check its actual
loader scope with every native module used by the embedded scripts.
This is a loader-only probe, not radio service startup. Both imported
paths and resolved symlink targets contribute concrete package ownership
edges, including the executable-to-embedded-script relationship.
Each owner is solved in a new empty APK database against only the exact
authenticated installed APK versions. For userspace, the actual musl
loader's owner (libc) and its dependency closure form the explicit
essential runtime baseline; libgcc is a constituent of that baseline.
No unrelated image package is seeded. The kernel solve has no baseline.

The original 129-package retained set is rejected for the genuine
wpad to wifi-scripts dependency. Replaying the actual OpenWrt package
rules with merged #82, replacing only the three corrected APKs in a
private signed test repository, and installing that exact 129-package
set yields 127 observed owned paths, 434 edges (316 ELF, 42 script,
18 symlink, 52 native ucode imports, 4 runtime require calls, 2 embedded
script relationships) and 69 independent owner solves,
all passing. The real target compiler identifies all 52 native imports
across the 15 wireless scripts/modules. Runtime calls add ubus for
hostapd.uc, wpa_supplicant.uc and wdev.uc, plus nl80211 for wifi-detect.uc.
The named-import inventory contains 43 script/module/export requirements
(12 unique keys across fs and digest); all exist in the actual initialized
extensions. The embedded wpad loader resolves fs, nl80211, rtnl, ubus and
uloop, for both hostapd and supplicant. Negative cases rename the real
fs readfile export without breaking initialization, and substitute the
real BusyBox ELF for wpad without breaking CLI ucode. Both are rejected
by the corresponding new checks. Evidence:
admissions/wave7-ucode-exports-20261213-55152fa1/.
The real metadata regression
`scripts/tests/wave7-production-package.sh --userspace-package-dependencies
APK ROOT REPOSITORY KEYS ARCH SCRATCH` removes the hostapd-common to
ucode-mod-rtnl dependency and, independently, wpad-basic-mbedtls to
ucode-mod-ubus from private indexes, retaining the packages and original
successfully compiled scripts. Both standalone owner solves reject the
missing provider. The actual ARM64 compiler regression verifies escaped
literals, nested calls, unrelated object properties, missing runtime
providers and unresolved computed/aliased require references. Evidence:
admissions/wave7-ucode-runtime-20261213-55152fa1/. The original
65-edge/36-owner kernel regression still passes, including missing
dependency and versioned virtual-provider tests. This is coverage of
the observed loader and compiler scopes, not a proof of arbitrary
runtime dlopen, arbitrary dynamic aliasing, eval, or mutation of the
module search path; nonliteral direct requires are rejected, and libss
remains explicitly unexercised. The
separate standalone hostap package tests continue to exercise actual
target loader and compiler behavior. Historical coldboot image
admission remains unchanged.

The reconciled production integration revision
0f28de79cd1b4bbb7d911fcb17a4db3b1fc44a1e passed a fresh package/target
metadata scan and the existing full Kconfig profile regression with
the retained feed revisions. Unrelated upstream feed recursion
diagnostics (qt5base-gui, fwknopd, squeezelite-custom) did not prevent
the selected Wave7 configurations from resolving. Production metadata
selects corrected hostapd-common r11/wifi-scripts r6, both RF modes,
the native module and PPE, and managed sccache. No firmware image was
built from the still-incomplete driver pin. Evidence:
admissions/wave7-production-profile-20261213-7d21/.

## Linked module and APK dependency closure

An image-wide ELF closure can hide undeclared package dependencies: a
separately selected board package may happen to supply an imported module.
After verifying signed installed APK identities, every `.ko` in the
actual linked closure must have the exact signed payload digest and unique
package owner. For each distinct owning package, the verifier uses the
original apk-tools solver with an empty database, exact installed version
and an index containing only the authenticated image APKs. Check every
linked provider edge for every package selected by that standalone solve,
including transitive package dependencies and versioned virtual providers.
The resulting `module-package-dependencies.json` records actual module
owners, every linked edge and complete concrete versioned solutions.
Both retained diagnostic and production image admission run this gate.
It complements, rather than replaces, explicit dynamic provider
requirements (e.g. QRTR, PPE and the CMAC crypto alias).

The retained fourth image has 61 linked modules in 36 owning APKs and
65 module dependency edges. All independent solves pass. The real
metadata regression `scripts/tests/wave7-production-package.sh
--module-package-dependencies OPENWRT VERIFIED_COLD_BOOT_ADMISSION SCRATCH`
uses an exact previously admitted image; removing the MHI dependency
from a disposable index while leaving the MHI package available fails
the standalone solve check. A valid versioned virtual dependency and
actual transitive nftables dependencies pass. A wrong signed payload
digest fails before solving. No original APK or ELF is modified and no
package is installed into the target image.

## DFS daemon source and packaged executable

Both normal and coldboot admission verify the shared source pin's actual
Cargo vendor archive SHA-256. Compare every original workspace path
against the exact Git archive; only the generator's appended Cargo
configuration and vendor tree may differ. Verify each locked external
crate identity, file inventory and file checksum. The original OpenWrt
Cargo executes `metadata --locked --offline` in the archived workspace,
and every resolved manifest must belong to that workspace or its vendor
tree, never a host registry cache. Compare the entire archived source
and vendor tree to the actual prepared package before and after the
remaining admission checks, excluding only generated build/staging outputs.

Query the original package Makefile for its build directory, Cargo target,
profile and install directory. Verify the actual linked daemon equals its
Cargo install output; reproduce the real OpenWrt `RSTRIP` transformation
and compare byte-for-byte against the authenticated extracted DFS APK.
The report binds vendor archive, source pin, package recipe, actual Cargo
and both executable inputs. The outer production admission rechecks that
manifest after userspace qualification. This attests actual prepared
sources and package output provenance, not an independent clean rebuild.

Regression `scripts/tests/wave7-source-inventory.sh --dfs OPENWRT KERNEL
SCRATCH` passed against both real retained fourth and original normal
builds, including altered workspace/prepared source, vendored file or
lock digest, host-cache Cargo fallback and different executable negatives.
The retained fourth verifies 1166 pinned paths, 452 vendor files and
1852 prepared paths; the original normal verifies 965, 359 and 1508
respectively. Both resolve eight exact workspace/vendor packages and
reproduce the packaged executable without recompiling. Test copies and
restrip output are disposable scratch. The independent clean build
command is `scripts/tests/wave7-source-inventory.sh --dfs-rebuild
OPENWRT KERNEL SCRATCH NEW_RECEIPT JOBS BUDGET_SECONDS`. It authenticates
the existing APK and pinned workspace, extracts the vendor archive into
private scratch with no Cargo outputs, executes the original OpenWrt
Build/Compile recipe with the configured managed sccache, and compares
the resulting actual RSTRIP bytes against the signed APK executable.
The retained fourth build passed a fresh 15m03s Cargo compile: the
unstripped executable SHA-256 is byte-identical
152e3e1c1eea6bac56844366ff6e08605b565aa7300420e9ba35555b45e9b403;
the signed APK executable SHA-256 is
badd6e8436d92b422352f2ccc73a0738c4025f006670c14d069f1c867014e565.
The first 420-second attempt timed out; whole-process-group timeout and
a larger budget resolved the interruption without cache bypass.
This is a clean executable reproduction, not a second full signed APK
or production firmware rebuild. The evidence receipt contains original
input digests, actual compile and strip logs and final executable
digests; scratch is removed.

### Independent vendor archive reproduction

Use `scripts/tests/wave7-source-inventory.sh --dfs-vendor-rebuild
TOOLCHAIN_TREE PIN_TREE DOWNLOADS SCRATCH NEW_RECEIPT` to independently
reproduce the pinned vendor archive before clean executable qualification.
The original OpenWrt generator, pinned source archive and host Cargo/zstd
are used; a different retained toolchain tree is allowed only with an
identical generator. Rebuilt archive bytes must match the pinned original.
The extracted rebuilt workspace is compared against the exact Git tree.
Every retained vendored registry file is independently matched against
its original Cargo.lock-checksummed .crate archive, including file kind
and executable bit. Omitted archive files are reported; the original
Cargo generator replay proves the selected inventory. The original
normal offline package admission does not require the registry cache;
this separate independent reproduction test does.

Both actual archives passed with Cargo 1.99.1: retained 8078400f,
SHA256 59f1d0471674f4c05ee82841a6e90d667bf13d16592302f2f82ac041ff908d0e,
libc 0.2.191 all 452 retained files; normal 78c2679,
SHA256 d9bf994cded6a8eb307c12bfceda5813ac52cef35d38cff4959f4176efea34a9,
libc 0.2.186 all 359 retained files (only .gitignore omitted by vendor).
Both independent negative cases alter a real Rust source file and update
its internal vendor checksum: the self-consistent workspace test still
passes, but the original locked registry archive comparison rejects it.
Evidence: admissions/wave7-dfs-vendor-reproduction-20261213-55152fa1/;
retained-receipt and normal-receipt each have a sealed receipt.sha256.
All temporary archive and extracted trees removed.

## Retained kernel module development

The development build consumes the complete `kernel-payload.expected`
from the same admitted image as its ABI receipt. The shared payload
verifier checks every original path, file type, size and digest, including
`modules.builtin` and `modules.builtin.modinfo`. Run it against the
retained module tree before compilation, the private snapshot before
replacing the driver, and the original tree again before admission.
The full payload receipt is bound into `admission-receipt.sha256`.
ELF dependency closure alone does not establish this property.
The signed-APK inventory regression derives ABI-suffixed names from
resolved package metadata and includes the real ucode runtime closure.

## Exact artifact acceptance

Build in a dedicated OpenWrt tree with the real target kernel and managed
`/usr/local/libexec/sccache-client`. Resolve the production config using
the stock base plus the production fragment and external managed cache
config. Run the normal package/kernel and image build, then repeat the
production package build twice from clean output using the actual
OpenWrt helper. Keep its receipts outside the checkout:

```sh
"$OPENWRT/scripts/wave7/host/rebuild-package.sh" build \
    "$OPENWRT" "$OPENWRT/package/kernel/wireless-redox" \
    "$PRODUCTION_APK" "$REBUILD_RECEIPT" 8
```

Do not build an independent compiler cache or bypass it.

Invoke from the wireless-redox worktree:

```sh
scripts/target-kbuild-qualification.sh wave7-production-package \
    "$OPENWRT" "$KERNEL" "$PRODUCTION_APK" "$WPAD_APK" "$COMMON_APK" \
    "$REBUILD_RECEIPT" "$REGDB_APK" "$DFS_APK" "$NAND_SYSUPGRADE" "$RAM_FIT" "$SOURCE_ARCHIVE" "$SOURCE_REV" \
    wireless_ath12k_native separate "$SCRATCH"
```

Both stock and native image profiles emit the canonical physical-board
archive directory `sysupgrade-acer_wave7` and exactly one supported device
`acer,wave7`. The real router upgrader and vendor OTA packer require
this archive identity. The production gate extracts the emitted NAND
sysupgrade artifact with OpenWrt host tools, checks the exact board metadata,
FIT CRC32/SHA1, decompressed normal-build kernel and DTB, NAND boot
arguments and SquashFS root revision. A staged root cannot substitute for
that image. Both FIT pipelines guard the assembled root. The emitted
RAM FIT must match the independently built kernel binary and RAM DTB,
FIT hashes and exact zero padding. The verifier derives the compressed
initramfs boundaries from the real linked Kbuild ELF, reproduces the
flat binary, then compares the actual newc archive to the attested NAND
root: every regular file, symlink, directory, permission and root owner,
plus exactly the declared RAM init script and device nodes. Retain the
normal and initramfs Kbuild outputs (including vmlinux-initramfs.debug)
through qualification. Physical native NAND and RAM boot remain outstanding.

The acceptance gate uses the actual generated config and package inventory,
kernel Module.symvers and in-tree module vermagic, immutable source commit
and archive hash/content/modes, default apk-tools 3.0.5 DEFLATE header,
actual package metadata, exact kernel ABI, conflicts and transport/crypto
dependencies, three preserved, byte-identical APK files and clean-build receipts, AArch64 ELF, both
platform aliases, complete extracted root module closure (GPL and
namespace rules), firmware manifest, boot marker and installed boot owner
sources, installed APK versions and exact module bytes. The ordinary
hostapd/supplicant binaries are checked against actual image files,
runtime library closure and compiled VHT/HE/EHT/SAE queries in QEMU.
The helper actually executes both clean/compile rounds, requiring clean
to remove the APK each time. The gate checks the retained original,
both rebuilds, revision and source-input digests, distinct regular
files, and the presence of all four command logs. Receipt verification
does not independently authenticate log authorship.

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
At 01:49 Warsaw a fresh exclusive lease confirmed vendor fallback using
the already pinned vendor SSH identity: Acer T7c 19.07-SNAPSHOT
r6-43ef078dc, release 1.01.000067, Linux 5.4.213. The lease was released
without writes; #354 hardware owner notified. On 2026-12-08, #354
restored and persistently approved the exact stock image; a new leased
read-only test on boot a0a58c7e-3367-47f1-b2ce-6817babc4ff1 confirmed
board ID 0x91, 6 GHz channel 5/EHT160, 2.4 GHz channel 1/EHT20.
The apparent default-manifest mismatch was precisely the two expected
6 GHz external board/calibration files. All 46 hashes and file names
match the 6 GHz manifest in both immutable /rom and live /lib roots.
The new firmware guard ran on the physical device with real BusyBox
and sysfs, no custom or higher-priority loader path, result
REAL_WAVE7_FIRMWARE_BOOT_GUARD_PASS. Leases released, no device writes.
No native physical test is claimed.

## Focused regression receipt

On 2026-12-07/08, the worker used actual OpenWrt Kconfig output and the
existing qualified real diagnostic package and kernel on Acer (read-only).
The OpenWrt branch generated eight Kconfig cases: stock, diagnostic,
production, two legacy/native conflicts, stock with explicit native
package, and production with diagnostic requested as m or y.
All passed, plus native 6 GHz selection and rejected stock 6 GHz
request (ten scenarios total). The existing native boot-policy regression plus structural
image-root positive and rejection fixtures passed. Actual #313 diagnostic
APK and wpad/common preflight passed again, including all eight compiled
feature queries. Actual APK installed-version matching was checked using
the real apk-tools 3.0.5 and libc/libgcc1 APKs. The diagnostic source
archive was independently compared to its pinned Git tree and file modes.
The real prepared kernel's CMAC module exports the crypto-cmac alias.
The actual OpenWrt package-metadata and m+ Kconfig merge with the existing
kernel target config retains built-in AEAD/HASH/MANAGER/AES/CTR/CCM/GCM/
GHASH/LIB_AES/LIB_ARC4/LIB_GF128MUL/CRC32 and modular CMAC.
Its predicted input ABI fingerprint is 5fc5d8fb707555df0b924c00e511e011,
not the actual previous diagnostic ABI acea0c779303a41aeb9f3d5638d8f074.
The native configuration omits unrelated optional crypto packages; no
production kernel build or final Kbuild ABI is claimed.

The actual OpenWrt archive recipe and router archive validator passed
for both board profiles using real stock payloads. The NAND extraction
regression repacked the unchanged real stock FIT/SquashFS with canonical
metadata, verified the resulting artifact and native exclusion, and rejected
wrong board, duplicate device metadata, FIT CRC corruption, wrong kernel,
wrong DTB and mismatched root revision. The reference stock FIT is
9258ee2d5c2b9d154552d000fc8deb647bc85a02efc9c1086700736473757be4;
SquashFS is
1140c06e3e7feff6c9970d8961a2155797a6bdca665281d47d78e279c1836360.
This is extraction regression evidence, not a native production image.
See the external `scripts/wave7/host/tests/test-wave7-sysupgrade-extraction.sh`.

Real paired RAM/NAND regression passed using the 2026-11-19
prod-integrated-0fbc2cc77b stock images. Embedded LZMA archive offset
0xeceb64, length 12464784, compressed SHA-256
fab28d8be81f604d51295094ece10ed0fdb36e0642c9dc0dba40387c2dcdde5b.
The kernel's actual size word agreed with the stream boundary. The
historical debug ELF was removed; the regression constructs only a
symbol fixture from the real binary and recorded boundaries.
Separately, a real 6.18.64 diagnostic ARM64 Kbuild ELF and GNU
OpenWrt objcopy flat binary matched LLVM objcopy exactly; the actual
symbol range extracted the kernel's own 512-byte initramfs witness.
Production uses the independently built actual debug ELF, not the
historical test fixture. Real paired images matched 1,046 shared
entries and ten exact RAM-specific entries; thirteen negative RAM
cases and all six previous NAND rejection cases passed. Root
ownership and CPIO parent ordering are checked. See the external
`scripts/wave7/host/tests/test-wave7-ram-fit.sh`.

The original and both native RF NAND/RAM DTB pairs compiled
using the prepared ARM64 CPP and kernel DT compiler; both native pairs
matched the existing exact RF transition inventory. Both resolved
native profiles staged actual pinned vendor/donor firmware, passed the
actual image recipe and rejected cross-band recipe invocation. The
real package install recipe generated both exact complete manifests.
Corrupted and symlinked donors were rejected before changing the valid
staging tree. The 25-transition RF matrix, supervisor contrast and
upgrade identity regressions passed. Physical 6 GHz guard passed as
above. See OpenWrt native-wireless-production.md for exact staging.

The wireless-side focused gate exercises 115 cases (all passed on
2026-12-08; the ten real Kconfig scenarios passed again):

```sh
shellcheck -x scripts/tests/wave7-production-package.sh \
    scripts/wave7-production-package.sh scripts/target-kbuild-qualification.sh
scripts/tests/wave7-production-package.sh \
    "$DIAGNOSTIC_CONFIG" "$NATIVE_CONFIG" "$BOOT_SCRIPT" \
    "$DIAGNOSTIC_APK_ADBDUMP" "$REAL_KERNEL_CONFIG" "$REAL_PROVIDER_IMAGE_ROOT" "$SCRATCH"
```

Generate both configurations with the real OpenWrt config tool on the
checkpoint branch. The diagnostic APK metadata comes from `apk adbdump`
on the existing qualified diagnostic APK. The reference kernel config is
the actual prepared ARM64 Wave7 kernel. Extract lib/modules and both
etc/modules.d and etc/modules-boot.d from the real retained stock
image into REAL_PROVIDER_IMAGE_ROOT. These tests are acceptance
predicate regressions, not a production image result.

After #355 publication, reconcile the external branch with current main,
repin and validate the actual production APK and emitted NAND/RAM images, merge
the external protected PR only after its tests, then publish #272 through
the sole campaign validator with the real focused qualification command.
See [#272](https://github.com/codeandsolder/wireless-redox/issues/272),
[#355](https://github.com/codeandsolder/wireless-redox/issues/355) and
[#354](https://github.com/codeandsolder/wireless-redox/issues/354).

## Signed regulatory data integration (2026-12-08)

The native adapter now requires an authenticated upstream regulatory
database before registering nl80211. OpenWrt previously regenerated the
database and omitted its detached signature. The external package now
ships the original signed upstream release (2026.09.03-r2), with explicit
dependency from the production module. A native-only kernel Kconfig
selector enables the twelve required built-in verification prerequisites
without selecting C cfg80211/mac80211. The compile and production gates
share the kernel config/export verifier; the actual ELF must import
verify_pkcs7_signature.

Both real upstream files exactly match the adapter's release fixture:
database 7e236caecd939c8ec98be4870bf30422f28ffef2565a38aaaa2d9ddabd0c2641;
signature 50332f0db09b8bcc719235ec4985c27377f2cc2f42abb7b5dcf951866c5a888a.
OpenSSL CMS verified against the actual target kernel regulatory anchors,
using only those certificates. The real OpenWrt package recipe produced
and independently rebuilt the signed APK with byte-identical output
using the same isolated build key. Both APK signatures verified. Real
isolated APK installation and five negative cases passed; the tests
reject modified data, missing or symlinked signature, wrong image APK
key, and wrong kernel trust anchor. The twelve required config symbols
resolved in real Linux Kconfig. The earlier merged ABI fingerprint in
this document predates these additional verification providers.

The production profile explicitly enables signed packages, signature
checking and individual APK signatures. The release gate authenticates
all six supplied APKs using the exact OpenWrt build public key installed
in the actual NAND image. The regulatory package is separately compared
against its pinned source archive, installed version and actual image
files, and its original detached signature verified with target kernel
certificates. RAM/NAND identity covers the database and signature.
The production module's compile, complete modpost, and physical
qualification still require the concrete #355/#354 publication.

### External-toolchain correction and physical regulatory preflight

The old isolated kernel build mistakenly invoked the staged SDK's
userspace compiler wrapper. It injects libc/UAPI include directories
ahead of kernel headers even with -nostdinc; a real ARM64 compile of
a Linux offsetof assertion reproduced the error. The same compilation
with the underlying external compiler through the managed client passed.
The actual OpenWrt rules.mk and include/kernel.mk select the real GCC
through TARGET_PATH, not the staged wrapper. Use the actual KERNEL_MAKE
invocation. The corrected isolated target passed devicetable-offsets
and generated the normal ARM64/Rust build inputs.

The downstream unsigned db.txt world-domain patch is removed; the signed
release is authoritative in both image profiles. A fresh clean build
after removing the obsolete patch was byte-identical to the original
signed APK, and the five signed-regdb rejection cases passed again.
World-domain AP operation on channels 36–48 must not depend on the
old patch. The existing lab configuration is already explicit PL.

Read-only Wave7 lease on 2026-12-08 05:34 Warsaw confirmed the restored
stock Linux 6.18.64 r0+39019-fd9d5b09c1-ap-dhcp-guard8, unchanged boot
a0a58c7e-3367-47f1-b2ce-6817babc4ff1. Both configured radios specify PL,
2.4 GHz EHT20 channel 1 and 6 GHz EHT160 channel 5. The live global and
self-managed phy regulatory domains are PL/DFS-ETSI. The immutable and
live regulatory.db both hash to
c682b8e0f2f61385929586409f092638ba84dd795503d220be15b5c3d16dd75d;
the detached signature is absent from both. The firmware custom path
is empty. This confirms the actual deployed image needs the signed
pair update, without any device write or change to the lab country.
Lease released.

The signed APK regression now has ten rejection cases. Two actual
copies of the built APK are re-signed by an independent ephemeral
ECDSA key or stripped of signatures. The foreign key independently
authenticates its derived package; the production gate rejects it,
the unsigned package, and an invalid package followed by a valid one.
It rejects symlinked image trust and firmware parent directories,
even if the redirected bytes match. The real APK uses v3 noarch.
The retained stock SquashFS confirms /etc/apk/keys and /lib/firmware
are real root-owned directories, not symlinks.

The target Kbuild replay must enter the actual Qualcomm target
Makefile, not merely include kernel.mk from a standalone makefile:
the latter lacks the target context and emits an empty KERNELRELEASE.
The actual target resolves LINUX_VERSION=6.18.64, raw compiler path,
staging and Rust linker correctly. Reuse prepared objects only with
matching Kbuild commands; never suppress command-dependency checking.

The production source revision must be reachable from the fetched
wireless-redox origin/main, not merely available locally or published
as a campaign checkpoint. Fetch origin/main before final acceptance.
OpenWrt source must have no tracked modifications or nonignored
untracked files. Normal ignored build outputs and the separately
verified private firmware staging tree remain permitted. Nine real
Git-history/tree-state predicate regressions passed, bringing the
focused acceptance suite to 96 checks.

### Full target kernel and clean rebuild receipt (2026-12-08)

The exact Qualcomm target Makefile completed `Image modules` for the
actual package-metadata-derived native kernel configuration, using the
managed compiler client and existing target toolchain. The full kernel
exports `verify_pkcs7_signature` (GPL), `keyring_alloc`,
`key_create_or_update` and `key_put`. All four are imports of the
actual signed-regdb test composite built from the #355 checkpoint
`4233289823f4366c8ce55e9d867fbe3e60baf955`. Kbuild and modpost pass;
the ELF is AArch64 and its vermagic is
`6.18.64 SMP mod_unload aarch64`.

| Artifact | SHA-256 |
| --- | --- |
| Resolved kernel config | fb1e740057f8b0e2bba66b4f37312c7f387d3866c9c14d67459fae177a57942c |
| Module.symvers | 6909ebab39f1b1164cc11d5678fa1a17640285d237115b1c2d9068e23b2884f5 |
| vmlinux | c7b6dae135f911cd116c408faa9dca309e90193b36bebfa4d8c71ba538b4ebb3 |
| ARM64 Image | e9d78a04c550a9e1d933cb46767d0de3ea264d434807c5548d3a5394f1f32329 |
| wireless_regdb_test.ko | d3f366bf61e47758a30388663f6f54c27c12404ff99f2048b45c78a4ecee11d6 |

The OpenWrt clean/compile helper was exercised on the real signed
wireless-regdb-2026.09.03-r2 APK. Two independent clean rounds each ran
`apk mkpkg` and reproduced the original bytes with the same temporary
key. All three signatures verified. APK SHA-256:
39d2454c5d2665c9d0abd899ff0e579e9bb4e6204a44e1c9052d85b2ca6bbe59.
The receipt verifier rejected missing logs, changed source digests,
hardlinked outputs and changed APK bytes. The release gate now takes
the receipt directory rather than an arbitrary rebuilt APK path.
Temporary builds and keys were cleaned. Actual production composite and
physical native boot still depend on #355 and #354.

## Independent prerequisite publication (2026-12-08)

- OpenWrt [#46](https://github.com/codeandsolder/openwrt-acer-wave-7/pull/46)
  merged as 7582c831f1283d55cfe8cdf4d835e1ada9faf324. The signed regdb,
  native verification selector and reusable package/receipt verification
  are now on main. Actual resolved stock profile still selects the C
  cfg80211/mac80211 stack. Its real signed APK installed successfully,
  authenticated against target certificates, and two independent clean
  builds reproduced the original (SHA-256 c73935b8c8eee0d8890f61b7ba4717326ee5f08aa8b450d25f6f944dfd6944f0
  with the same ephemeral signing key). Ten signature/data and four
  rebuild-receipt rejection cases passed.
- OpenWrt [#47](https://github.com/codeandsolder/openwrt-acer-wave-7/pull/47)
  merged as 0d295c3e94be3a3e65943b62b11bc2c78b3437f5. Common NAND/RAM
  attestation and canonical stock upgrade identity are on main. Actual
  stock archive and paired RAM/NAND regression passed with 1046 matching
  shared entries, ten expected RAM-specific entries, six NAND and thirteen
  RAM rejection cases. The new stock recipe identity regression passed
  the required CI gate.
- The production branch incorporates both merges, retains the native
  identity/RF test extensions (rerun against real stock payloads),
  and tracks the regulatory kernel-preflight helper in PKG_FILE_DEPENDS.
  Common procedures are linked to the published documentation rather
  than duplicated. Both temporary PR worktrees and branches were removed.
  Production package/source pin still awaits #355 and #354.

## Independent separate-wiphy configuration (2026-12-08)

OpenWrt [#48](https://github.com/codeandsolder/openwrt-acer-wave-7/pull/48)
merged at 6d5c19f7836a82e78499b86e4b60df4f287b8503.
The offline host converter uses actual libuci and maps the 2.4 GHz
radio to platform/soc@0/c000000.wifi and the selected external radio to
platform/soc@0/soc@0:wifi. Removes grouped radio indices, splits each
supported two-radio MLO AP into independent APs, expands station/VLAN
interface references, preserves credentials, security and all unrelated
UCI values. Source and router are unchanged. Output is mode 0600,
and is not placed in Git. Mixed or legacy MLO authentication requires
an explicit standalone policy because it can change effective AKMs.
Cross-band conversion and fixed interface identities also require
explicit configuration decisions.

Actual retained 5 GHz and 6 GHz stock images (guard8 20261120 and
band-6g160 20261128) were extracted privately. Genuine AArch64 ucode
2026.10.28~dfc64d41 and libuci 2025.12.02~66127cd7 APKs under QEMU
parsed and committed both configurations. Original source digests and
all unrelated UCI values match; SAE and required PMF preserved.
2.4 GHz EHT20 channel 1, 5 GHz EHT80 channel 36 or 6 GHz EHT160
channel 5, country PL. Extra station/VLAN policy, list-valued options
and quoted credentials passed the actual semantic comparison. Nine
rejection cases passed. Temporary extracted packages/configs removed.
Both PR and required CI gate pass; production branch incorporates main.
The physical stock secondary-AP acceptance scripts still expect
ap-mld0; the native physical qualification owner must use the converted
configuration and appropriate overlay handling rather than repurposing
the old stock role unchanged.

## Live immutable payload identity (2026-12-08)

The production marker selects the module from /rom, but the normal
kmodloader resolves modules and firmware through the live filesystem.
The native one-shot startup worker now checks the entire current-release
module file inventory and contents against /rom before insertion,
including transport/crypto modules and modules.builtin metadata.
Rejects missing, extra, changed or nonregular entries. Both regulatory
files must match /rom exactly; rejects higher-priority raw firmware
lookup overrides. The existing RF manifest guard remains in force;
the driver independently verifies the regulatory signature.
The RAM image has no separate lower root; actual artifact attestation
and local payload shape checks apply. The image assembly guard invokes
the same payload checker before either FIT. No automatic overlay
cleanup or user configuration migration.

Read-only hardware lease on the restored stock Wave7, 08:53 Warsaw:
r0+39019-fd9d5b09c1-ap-dhcp-guard8, boot
a0a58c7e-3367-47f1-b2ce-6817babc4ff1. The actual BusyBox comparison
of /rom and live current-release module trees passed: 78 files,
0.52 seconds. The old stock signed-pair predicate correctly rejected
the missing detached signature. No device writes, lease released.
Expanded boot and image guard fixture regression passes. It rejects
stale native or dependency module bytes, stale builtin metadata,
extra/missing/symlinked module entries, changed database or signature,
all three raw higher-priority lookup directories and unbootable image
payload shapes before any explicit module insertion. ShellCheck ash
and sh pass. OpenWrt production checkpoint
1ebcac06b65d08b4ddf9bfa2a94843396b2a4603.

## Dynamic runtime provider closure (2026-12-08)

The latest #355 adapter graph checkpoint 933c924 uses the kernel
AF_QIPCRTR socket API, direct remoteproc and regmap boundary, and
dynamically allocates cmac(aes). The actual prepared Wave7 kernel
provides REMOTEPROC, QCOM_Q6V5_MPD, QCOM_Q6V5_COMMON, QCOM_SCM,
QCOM_SMEM/SMEM_STATE/SMP2P, REGMAP/REGMAP_MMIO and FW_LOADER built
in. rproc_boot/shutdown/get_by_phandle, SSR notifier registration,
regmap_read/dev_get_regmap, request_firmware and socket API symbols
are present in the real target Module.symvers. No additional C
wireless ABI dependencies found in this checkpoint.

Unlike direct ELF imports, socket and crypto provider availability
requires runtime module selection. The acceptance gate now checks
the actual modular provider files, normalized module identity and
protocol aliases: qrtr (net-pf-42), qrtr-smd (rpmsg:IPCRTR),
qrtr-mhi (mhi:IPCR), mhi, and cmac (crypto-cmac). Modular transport
providers retain normal OpenWrt autoload entries from the selected
packages. A built-in provider needs neither a module file nor an
autoload entry; CMAC can load on demand through its alias. Actual
retained 6 GHz stock image has all five modules and original
autoload entries. Nineteen additional predicates exercised real
module bytes, missing Kconfig selections, missing/nonregular/wrong
modules and missing autoload, plus the built-in transport case.
The full focused suite passed 115 cases and ten real profile cases.
A subsequent actual-ELF check also confirms early provider failure
propagates even when the caller uses a conditional shell invocation.
ShellCheck passes. No new target build or physical radio mutation.

## Native pre-service payload qualification (2026-12-08)

The delayed native insertion was too late to guard normal procd
autoload from stale UBIFS modules. Native selection is now latched
from the original immutable marker before pivot in the 05 watchdog.
The 81 preinit hook runs after complete 80 mount_root/config restore
and before 82 config generation, with a matching initramfs hook
registration. It checks the correct root, complete module closure,
regulatory pair, and no competing autoload. It does not depend on
physical remoteproc registration or firmware readiness at that early
stage. The delayed native worker waits for the volatile receipt,
rechecks the payload and verifies actual physical offline identities
and RF firmware before one-shot insertion. No stock acceptance on
lost lower marker or failed native mount; independent 120-second
hard watchdog remains armed. Root validation and bootfail commit use
the effective last root= argument, consistent with policy selection.

The common OpenWrt native image guard verifies byte identity of
the four boot-owner scripts (helper, 05 watchdog, 81 payload hook,
late failsafe); removed duplicate comparison from the wireless gate,
which invokes this common guard. Actual hook runner order tests and
expanded native boot/image tests pass. Missing, stale or symlinked
boot-owner files rejected. Physical providers can register later;
tests prove early gate passes without remoteproc class, while
insertion gate rejects it. Correct stock path remains unaffected.
The full existing OpenWrt host harness passed on the production branch.

Read-only hardware lease at 09:51 Warsaw, same original stock boot:
effective /dev/ubiblock0_2, /rom SquashFS 254:0, /overlay dedicated
ubi1:openwrt_data UBIFS. Real target BusyBox NAND predicate passed.
No hardware writes; lease released.

Independent OpenWrt [#49](https://github.com/codeandsolder/openwrt-acer-wave-7/pull/49)
merged at c3a979f18ba8d46fe284608ab7eee670110e1630 through the required
Wave 7 gate. Shared native pre-service boot and RF staging tooling is
on main; actual driver package/profile remain on the gated branch.
The split main-based branch staged both real 46-file trees using the
private original vendor tree and actual 6 GHz donor from retained
stock firmware. Eight input/cross-band rejection cases preserved
the valid staging tree. Real stock defconfig retained C ath12k,
cfg80211 and mac80211; actual stock Build/verify-wave7-firmware
recipe passed. Complete host harness passed locally and in CI.
Production branch reconciled with main; upgrade identity with actual
stock payloads and native preinit ordering passed again. Its diff
against main is now only twelve native-specific files. Temporary
PR worktree, branch, staged vendor data and generated files removed.

## DFS package integration (2026-12-08)

The OpenWrt native profile selects `wireless-dfs-store`, sourced from
the same revision as the kernel module via `source.mk`. The daemon uses
OpenWrt's ordinary offline, locked Cargo package build; Rust std is
linked into the executable and target musl remains dynamic. The native
kernel selects file locking. The package owns the executable, procd init
script and misc-device hotplug hook only. The store is installation state;
package installation must not initialize it or delete it on removal.
The service starts on the actual device registration, and #377 owns
the physical authority/daemon attachment and radar lifecycle. The
existing Wave7 same-slot sysupgrade changes UBI0 and preserves
UBI1/openwrt_data, even for `-n`; no stale journal backup is restored.
Destructive overlay erasure requires separate qualified state transfer.

The production gate now accepts `DFS_APK`, verifies its signature with
the other image packages, its source version (without the kernel ABI
prefix), architecture, installed version and exact three image-owned
files, and requires the package dependency and file locking. The
focused contract passed 116 checks and ten real profile cases.
Two standard vendor generator runs at the pre-publication checkpoint
were byte-identical; the published #376 pin was subsequently regenerated.

The initial isolated ARM64 OpenWrt libstd build reached linking but
failed to find target libc. A minimal Rust compilation through the
managed cache reproduced the linker failure; an explicit SDK `-L`
resolved it. The common Rust link flags now carry OpenWrt target
library search paths instead of relying on the linker's ambient
search path. No compiler cache bypass was used.

OpenWrt [#50](https://github.com/codeandsolder/openwrt-acer-wave-7/pull/50)
merged at `1607040ac0f35aaaccf71494dfe6c1497d61ffd2`; all required CI
checks passed. The real OpenWrt ARM64 libstd build completed, and the
published #376 source produced `wireless-dfs-store-20261208~78c2679-r1.apk`
with installed size 54340 bytes, `aarch64_cortex-a53`, runtime dependencies
libc and libgcc1 only. Signature verification and actual isolated APK
installation passed (SHA-256 under the temporary build key:
`656710c1a549f2c246f5c774cecc266f015755c9ffac422412826355ab3aa524`).
The managed Rust link-capture path still loses the exported STAGING_DIR
and default SDK lookup; minimal positive/negative reproducer filed as
[sccache #1195](https://github.com/codeandsolder/sccache-deduplicated/issues/1195).
No cache bypass. The real lifecycle test initially stopped at an ELF
inspection pipe's SIGPIPE; probe output is now captured before matching.

The lifecycle harness also needed the APK usermode option restricted
to installation, not removal. With both harness defects corrected,
the actual managed ARM64 build at OpenWrt
`5fcb3ccbd7187c7d912967708d508828c7127c34` passed
`WAVE7_REAL_DFS_STORE_APK_LIFECYCLE_PASS` on 2026-12-08.
The real musl loader ran the target daemon under QEMU. Two independent
installation journals and the lock had file modes 0600, directory 0700;
both journals survived actual APK removal and reinstall unchanged.
Explicit reset changed only the selected journal. Installation used
`--no-scripts` in the isolated root; physical service registration
and radar qualification remain with #377.

The package rebuild helper performed two actual clean/compile rounds.
All three signed APKs using the same temporary key had SHA-256
`96c72a72a61abbcfe9802cf360d0dbf57ba324e6ed48422289b922fdebec44a1`.
Both clean receipt and rebuild markers passed. The full host harness
also passed after merging #50. The resolved package inventory checks
match driver and daemon source versions while permitting independent
packaging release numbers. Private build trees, receipts, test journals,
and ephemeral signing key were removed.

## Physical installation storage and factory reset (2026-12-09)

The deployed NAND design has 56 logical eraseblocks in the dedicated
UBI1 `openwrt_data` volume. The DFS journal resides at
`/overlay/persistent/wireless-redox-dfs`, outside the configuration
upper/work directories. No repartition or migration is needed; the former
`/etc` path was never deployed. Normal same-slot sysupgrade updates UBI0,
and configuration backups walk `/overlay/upper`, not this reserved state.
The RAM FIT deliberately has no durable journal service. A physical
relocation can reset one installation explicitly with the daemon stopped;
destructive vendor reformat or physical flash replacement still requires
qualified state transfer.

The service validates the effective NAND root, one real writable UBIFS
mount of `ubi1:openwrt_data`, no mounts over the reserved subtree, and
private directory ownership and filesystem identity. The parent is
synced before journal creation. The actual Wave7 read-only stock mount
predicate passed (`a0a58c7e-3367-47f1-b2ce-6817babc4ff1`,
`r0+39019-fd9d5b09c1-ap-dhcp-guard8`). The router lacks stat in stock
BusyBox; native package selection enables STAT and FEATURE_STAT_FORMAT.
The directory/mount host fixture passed, including wrong root, read-only,
wrong-volume, child-mount, unsafe ownership and symlink rejection.
All ten actual profile configuration cases passed; the generated BusyBox
configuration contains both required applets/options.

The common named-overlay correction [#51](https://github.com/codeandsolder/openwrt-acer-wave-7/pull/51)
merged as `14016a1f9f579adccf8d7edc9c67f8e609ac8f62` after required CI.
The actual fstools source at `b5f65a44b78bb0e7af8819d0f1ebacb2137fce3c`
was compiled and linked for ARM64 through managed sccache. The real
factoryreset, mount_root and libfstools.so targets passed all ten reset
and pending/unknown/ready recovery cases using target musl/QEMU and a
private mount namespace, substituting only device/mount boundaries.
Journal and raw-volume sentinel hashes survived every named case;
ordinary and nested same-named configuration was erased, raw mark and
wrong/missing mount refused, default overlay reset unchanged.
No physical factory reset was attempted.

The isolated full package initially lacked the util-linux development
header; real Meson configuration generated it from the pinned source.
APK dependency checking exposed a missing direct libubox declaration;
[#52](https://github.com/codeandsolder/openwrt-acer-wave-7/pull/52) fixes
it and bumps fstools to r3. The actual signed ARM64
`fstools-2026.11.28~b5f65a44-r3.apk` passed signature verification and
all ten runtime cases again after APK extraction with real target
runtime dependencies. Temporary-key SHA-256:
`25b9103adb69a10ade5fd7e4b213c83ad86466a049ca94a8317ca751982dd8ed`.
The production artifact verifier checks the resolved fstools package
version, absence of image-owned installation state and actual target
BusyBox stat format behavior. Package inventory version comparison
normalizes only terminal full Git version hashes to their actual APK
abbreviation. No compiler cache bypass was used.

OpenWrt #52 merged as `00f3f022b594b3ed517be14435cec8034047b1f9`
with all required checks passing. Production branch reconciled to
`1430433b72eda6fc3df885e6653465fc44c22fca`.
The real native-config ARM64 BusyBox build completed with managed
sccache, yielding `busybox-1.38.0-r6.apk`, signature verified,
SHA-256 `2bb7fb6e618d1ce43ce627dcd4493a255b84e5bc69eaf2aa7d82a3e35c97cda1`.
Extracted target BusyBox with actual target libc/libgcc and ran its
stat applet under the target loader/QEMU: `%u:%a` and `%d` exactly
matched the actual fixture values (`REAL_NATIVE_BUSYBOX_STAT_PASS`).
Private Acer build/worktree, temporary signing key, test roots and
Asus scratch draft removed. Both shared OpenWrt PRs merged, temporary
PR worktrees and branches removed, no active hardware leases. No full
native production image or physical radar/reset claim is made.

## Real package build preflight and mount lookup correction (2026-12-09)

The #355 development checkpoint
`3af4b5f5a34b24e7f2995ceab518d0e38fce9ec6` was used only in an
isolated build checkout, not selected as a release source. The actual
codeload archive SHA-256 was
`9763c11805078d9d609344bc14aaa650e10532ca14b12a9e4f6c079a46e277c3`.
OpenWrt Build/Prepare unpacked it and compared the exact native
generic-netlink patch successfully. Native profile selection was
resolved by actual defconfig.

The real Qualcomm target Makefile must be entered with TARGET_BUILD=1,
as the top-level target/linux wrapper does, to execute the actual
Kernel/Configure/Default macro and regenerate .config.target,
.config.override, .config.set and .vermagic. The first private replay
omitted TARGET_BUILD and retained the old diagnostic override; this
was a qualification invocation error, not a production config defect.
With TARGET_BUILD=1 the actual ARM64 6.18.64 Image/modules built and
linked through managed sccache, with the real signed-regdb providers
and CONFIG_FILE_LOCKING=y and without C cfg80211/mac80211.

| Actual build artifact | SHA-256 |
| --- | --- |
| .config | dfc4effa234eb6eb5600c1f410dcee6927bf56449ebb22eb29f01d2cd2e6f133 |
| Module.symvers | dbc4aae8b47f65aa68f6d466216bc7c8f422d14e948f53c17526495ec2e2433e |
| vmlinux | 28cf67f1d8612cc496a9ebe85e34c74bd1fef6e56ceaa39a3eee729473f48cec |
| Image | a26591f57f52fdadb2e5d62c4249974e48fb4803a9f923bd6ff6ee9cfc979a93 |

Actual OpenWrt kernel ABI: `240bf5b76825712c676c89267dc525d3`.
The actual package Build/Compile/Native exposed a double-expanded Make
regex that consumed the trailing dollar and quote. Corrected with
`grep -Exq 'CONFIG_CRYPTO_CMAC=[ym]'` at OpenWrt eaf29654ab.
No substituted module entry or helper source.

The actual package compiled all five Rust objects, all listed C
boundary objects, and linked wireless_ath12k_native.o (SHA-256
`d731de5762338a06646916861c9878038f7ee8b647a7d6bc5c80243372a75fed`).
All 2083 measured functions satisfy the 2048-byte stack threshold:
module 1968, ieee80211 544, mac80211 1744, cfg80211 1456, ath12k 1952.
Modpost correctly rejects the absent concrete module entry/license
and 19 missing production C boundary imports. The exact composite
undefined symbols compared against the actual kernel exports are
wireless_redox_monitor_{dev_hold,dev_put,frag_limit,skb_chain,skb_deliver},
wireless_redox_napi_{complete,schedule},
wireless_redox_rx_{page_alloc,page_put,page_sync,pool_create,pool_destroy,skb_fragment},
wireless_redox_spt_{alloc,free,map,unmap,write}, wireless_redox_tx_unmap.
All are currently defined in kernel/probe/probe_helper.c; #355 owns
their appropriate production split/reuse. __this_module is the expected
generated module object import. Owner notified in
[#355 comment](https://github.com/codeandsolder/wireless-redox/issues/355#issuecomment-7551032973).
No APK emitted, no incomplete module loaded, release pin unchanged.

The actual read-only Wave7 lease confirmed stock boot
a0a58c7e-3367-47f1-b2ce-6817babc4ff1, UBI1 volume name openwrt_data,
character device /dev/ubi1_1 244:2, 7110656 data bytes, and exact
mountinfo source ubi1:openwrt_data. The existing downstream
100-ubi-mount-by-volume-name patch already maps the canonical name.
Replaced mocked volume/mount lookup with actual target library
discovery and parsing over redirected proc/sys fixtures. The original
ten actual cases pass. Reproduced three additional failures:
optional propagation fields rejected a valid mount; a mounted
subtree and hidden stacked mount were accepted. The common whole-line
mountinfo parser handles separator/optional fields and escaped paths.
Destructive reset requires an exact, unique full root and named
selection searches /overlay rather than an unrelated alias.
OpenWrt [#53](https://github.com/codeandsolder/openwrt-acer-wave-7/pull/53)
merged at `fc5a60861aea4fb2e1fd301e1bf4a768a824e0f5` with all required
CI checks. Actual signed `fstools-2026.11.28~b5f65a44-r4.apk`
SHA-256 under temporary key
`906d836084618331a1ac3059de72f1f767755efff820ffda3d0c031ef02cb643`;
signature verified and all 17 expanded runtime cases passed on the
extracted ARM64 binaries and target musl/libgcc/libubox. No physical
factory reset or flash write. See OpenWrt
scripts/wave7/persistent-installation-state.md.

## Same-slot upgrade configuration and installation state (2026-12-09)

The existing Wave7 stage2 ignored UPGRADE_BACKUP and retained the entire
UBI1 upper/work even for sysupgrade -n. This could shadow a new native
image's immutable modules, APK database and separate-wiphy defaults.
The independent OpenWrt correction in
[#54](https://github.com/codeandsolder/openwrt-acer-wave-7/pull/54)
implements ordinary OpenWrt backup semantics without reformatting UBI1.
Before UBI0 writes, stage2 checks the actual named detached UBI1 root,
mounts it once, validates and stages the requested backup (or removes
the old backup for -n), synchronizes it, commits the existing fstools
pending state, synchronizes, removes old upper/work, synchronizes and
unmounts. No change to persistent/ or UBI layout. Pending recovery
retains the backup and installation state, and fopivot moves only the
backup to the new upperdir. Invalid backup, wrong/ambiguous/read-only
mount, failed I/O or unmount prevents proceeding to UBI0 writes.
The commit point is the durable pending marker: interrupted image
writes may still result in configuration reset/restore, but installation
history is retained. The currently deployed older updater must first
be replaced by a corrected stock release or an explicitly qualified
transition must prepare its old overlay; a new target image alone
does not change the running stage2. Do not retain grouped wireless
config when transitioning to separate wiphys.

The actual physical read-only stock lease found UBI1 4472 KiB filesystem,
4164 KiB available, .fs_state=2, nine upper/etc files, no upper lib,
usr, sbin or bin files. No device writes or private config contents
recorded. The actual retained stock image's ARM64 BusyBox 1.38.0 ash
and applets under QEMU passed all 14 upgrade-preparation cases (also
passed host bash). Tests use actual mountinfo parser, backup tar,
file operations and synchronization; only mount/unmount and injected
failure boundaries are substituted.

The real fstools r4 pending-recovery test reproduced execution of
stale upper/sbin/block extroot before cleanup. The corrected r5
explicit named local volume policy prevents both ROM and overlay
extroot from superseding the selected volume. Default unnamed extroot
still executes its original program. Actual ARM64 factoryreset,
mount_root, libfstools.so targets linked using managed cache; all 22
expanded runtime cases passed. Actual mount_root pending recovery
and fopivot restore handoff checked both keep and discard modes:
old upper/work absent, new upper/work created, exact backup only
when requested and journal/raw-volume sentinel unchanged.
No physical flash or pivot was attempted. #377 notified of orderly
drain and conservative crash recovery requirements.

The 19 previously unresolved native datapath ABI imports have since
been separated from legacy diagnostic code by #395, published at
32e8231d37f1f70fd417f8b9cebf264ff205729b. The #355 owner must include
probe_helper.o in the production Kbuild and finish its concrete entry.

OpenWrt #54 merged at `cb26f62361622e2d719d6f1c801fcb5398b604ce`
with all required checks passing. Production branch reconciled to
`bf3259942403d1848256b352aac08ddbb70ccdce`.
Actual signed ARM64 `fstools-2026.11.28~b5f65a44-r5.apk`
SHA-256 under temporary key
`925f86a5b0f5d13d3ea888843bd87d40b874a2a72290d8a99fe82eb6f059ad24`.
Signature verified and all 22 actual runtime cases passed again after
extraction with the target musl/libgcc/libubox closure. Managed cache
used for all compilation.

## Recovery and package stack gate (2026-12-10)

Recovered the complete #272 verifier, focused contract tests and evidence
from archived ef26e298cdb54eb839daa736e98bfbca10b20cc0 onto published
fa26e1c5694284dcb64aeeb1b62603b5d89e0bf1. OpenWrt production branch
38a6581cc4e054cab035fc93b4b647e626e5b2e9 now checks the actual
CONFIG_FRAME_WARN=2048 configuration and calls the existing compiler
stack-metadata verifier for all five Rust objects on every production
package build. The artifact verifier independently checks the target
configuration. No new cache or alternate compiler was used.

Combined integration candidate 47cb0712aa7c8a13daa22af0823e691b802b33fe
was extracted without modifications and its five Rust objects rebuilt
on Asus with the retained ARM64 Kbuild wrapper. Actual emitted stack
metadata (function count / maximum bytes):

- module: 540 / 1968
- wireless_ieee80211: 73 / 544
- wireless_mac80211: 448 / 1744
- wireless_cfg80211: 253 / 1456
- wireless_ath12k: 818 / 1952

All 2132 functions pass 2048 bytes. The same real module.o was rejected
at 1967 bytes and the real dma_helper.o without stack metadata was
rejected. The full composite attempt stopped at regdb_helper.c:
the retained diagnostic kernel lacks ASYMMETRIC_KEY_TYPE and hence
the verify_pkcs7_signature declaration. This is not a failure of the
production configuration, which must select the native-only signed
regdb feature and its dependencies. The release source pin remains
78c26792cda21d457e99de43376c86d727066c6f until #355 is published.
#354 and #355 have separate active owners; do not duplicate them.
No production module, APK, image or physical boot is claimed from
this candidate preflight.

Replay against actual OpenWrt metadata on Asus (38a6581c; package
selection unchanged by 5e99ede9): all ten profile cases pass, including
5/6 GHz selection, legacy/native exclusions and native-only regdb
kernel configuration selection. The full contract suite passes all 120
checks with current resolved production profile (SHA-256
1df07986a4129f642687f77d411f60a1efa0ae4a6e2443f14e227342642d9209),
retained diagnostic APK metadata, real diagnostic kernel configuration
(e508800c0fd506418659981abd854298d9eb1303e49350adb94d89819644388b)
and provider modules/autoload lists extracted on Asus from the actual
20261130-6g160-pmu-seeded stock Wave7 image (SquashFS SHA-256
329af5ebff93a8d5e7d597b2c8c876d9e3205a1e79de83e8367dd30421834799).
The 4 additional cases accept the actual fatal 2048-byte C frame
configuration and reject an excessive limit, missing limit and
nonfatal warnings. OpenWrt 5e99ede94e7a831cbc0a3f865a118f69b2dd8ebc
requires CONFIG_WERROR=y as well as CONFIG_FRAME_WARN=2048; C frame
warnings must fail the build, not only be logged. ShellCheck and
whitespace checks pass.

## Updated intermediate composite qualification (2026-12-10)

Recovered 63abf80cb5ce5ac0f80f57cb6f3838c9dd9277d1 onto published
4cebac2b; scheduler worker wr-package-20261210-0642. Independently
extracted the exact committed #355 candidate
63cb91ecb30cf5e5b25ea559bd00fc057b4dc8de, including 917ba583's
production datapath helper Kbuild integration. Did not modify the
other worker's worktree or the shared target kernel.

On Asus, copied the retained Wave7 ARM64 6.18.64 diagnostic source
into private scratch, applied actual OpenWrt production branch
5e99ede94e7a831cbc0a3f865a118f69b2dd8ebc's patch 0509 and resolved
olddefconfig with WIRELESS_REDOX_REGDB_VERIFY, FILE_LOCKING, WERROR
and FRAME_WARN=2048. All twelve signature-provider Kconfig symbols
resolved built-in; cfg80211/mac80211 remained disabled. Configuration
SHA-256:
097231d618745178f19a62c482b393e9494374e340d25c0e7e61013afb0ecf36.
Used the existing managed compiler wrappers, target GCC and pinned
Rust 1.99.1 kernel metadata. The first 60-second configure attempt
timed out while Kconfig probed compiler features; retry completed
without bypassing the cache. Stopped the redundant full kernel build
after preparation because this is a diagnostic-derived configuration,
not the final OpenWrt-generated production ABI. Built the real
intermediate target with M=.../kernel/production/ath12k
wireless_ath12k_native.o (no replacement helpers or stub entry).

All thirteen actual C helper objects compiled with -Werror and
-Wframe-larger-than=2048, including probe_helper.o and regdb_helper.o.
The five real Rust objects passed emitted stack metadata:

- module: 553 / 1968 bytes
- wireless_ieee80211: 71 / 544 bytes
- wireless_mac80211: 446 / 1744 bytes
- wireless_cfg80211: 250 / 1456 bytes
- wireless_ath12k: 781 / 1952 bytes

2101 functions total. Linked AArch64 composite SHA-256:
df5f7c34ad20e98b724f52194c4ddf06d0ba2c3691f4539f2a6530d66dc67afa.
No unresolved wireless_redox_* symbols (all 19 previous internal
ABI imports resolved). Comparing its 281 undefined symbols against
the retained diagnostic Module.symvers leaves only __this_module
and verify_pkcs7_signature. Independently compiled the real
certs/system_keyring.o with the new configuration: T symbol
verify_pkcs7_signature and __export_symbol_verify_pkcs7_signature
both present; object SHA-256
4c167ca614457a462cca938a3d407cb839037c4be39ebe65c87bbf7d3101f10b.
The retained diagnostic exports are only a cross-check, not the
production Module.symvers. This is a relocatable intermediate, not
modpost or a loadable module. Candidate still lacks concrete module
entry/metadata; #355 and #354 remain active dependencies. Actual
production kernel ABI, APK and NAND/RAM boot still require the final
published implementation. No release source pin changed.

Evidence:
`/home/jan/build/wireless-redox/quality/coordinator-20261205/admissions/wave7-composite-20261210-63cb91ec`.
Preserved configuration, commands, symbol inventory, stack results,
C compiler flags, logs and artifact hashes; removed private build
source, candidate extraction and kernel/object outputs.

### 2026-12-10: actual native OpenWrt Kconfig regression

Worker `wr-package-20261210-0713` recovered the archived intermediate
qualification at `a42ae1b0` into `d0726ea3` on main `4cebac2b`.
The preceding #360 checkpoint was independently recovered by the new
#360 owner. No competing driver edits or hardware lease were taken.

Built a private OpenWrt tree from production branch `5e99ede94e7a`
with the actual `acer-wave7.config` and `native-wireless-production.config`,
managed external sccache, existing ARM64 musl GCC 14.4.0 SDK and pinned
Rust 1.99.1. OpenWrt target preparation applied the real patches,
including 0508 native netlink and 0509 signature verification. The
actual target `make -C target/linux/qualcommbe TOPDIR=... TARGET_BUILD=1
-j16 V=s compile` failed noninteractively during syncconfig on the newly
visible `PKCS8_PRIVATE_KEY_PARSER` question. Diagnostic olddefconfig
identified five missing default-off settings (FIPS_SIGNATURE_SELFTEST,
PKCS7_TEST_KEY, PKCS8_PRIVATE_KEY_PARSER, SECONDARY_TRUSTED_KEYRING,
SYSTEM_EXTRA_CERTIFICATE). Fixed generic Linux 6.18 defaults on
OpenWrt production branch `e8fd32fc638d4aa666201e291f279dbdd92f9e75`;
independent main PR https://github.com/codeandsolder/openwrt-acer-wave-7/pull/55
contains identical changes and has automatic merge enabled.

A copied staging tree lacked the private LLVM directory. The kernel
rustavailable target diagnosed missing libclang; changed the private
OpenWrt build configuration to supported host LLVM selection
(BPF_TOOLCHAIN_HOST, /usr, LLVM 23.1.4) rather than modifying kernel
sources. Regenerated the target kernel configuration from the fixed
OpenWrt source and resolved target profile, not the diagnostic config.
Noninteractive syncconfig passes; RUST_IS_AVAILABLE and RUST are both y.
All twelve signature prerequisites are built in; legacy CFG80211 and
MAC80211 remain disabled. Actual profile, crypto and frame gates pass
(WERROR=y, FRAME_WARN=2048). OpenWrt .vermagic is
`99023198c9b18a01a96efe13a5b7d7e7`; resolved kernel config SHA-256
`fb1e740057f8b0e2bba66b4f37312c7f387d3866c9c14d67459fae177a57942c`.
The actual production Kbuild entered Rust binding and kernel compilation.

Evidence: `/home/jan/build/wireless-redox/quality/coordinator-20261205/admissions/wave7-native-kconfig-20261210-e8fd32fc`.
Contains resolved configurations, failure log, diagnostic diff, fix,
config gate receipt and hashes. The .vermagic is not yet a full symbol
closure receipt; final kernel link, production module, APK, and images
are still separately gated. Release source pin remains unchanged until
#355 and its prerequisites are published.

### 2026-12-10: external SDK freestanding boundary and production composite

The first real production-config intermediate link failed with
BITS_PER_LONG/do_div preprocessing errors. The generated external SDK
userspace gcc wrapper prepended SDK libc include and library paths even
when Kbuild requested -nostdinc. OpenWrt commit
`cb3b8c0a7203d2c94e7061fc585a2fb0a483ef74` selects the original SDK
compiler/binutils in the common kernel rules, preserving managed sccache
(or configured ccache), explicit overrides, native and integrated
compiler cases. Independent main PR
https://github.com/codeandsolder/openwrt-acer-wave-7/pull/56 carries the
same fix. The optional Kconfig defaults PR #55 merged on main at
`7dd8f797a14914721d8f555824538ca5c39ba534`.

Discarded the initial potentially contaminated kernel outputs using
OpenWrt target clean, regenerated the actual native production target,
then linked exact committed #355 candidate
`339a9bdf3197974bb60ad0b199d8fe22a09645db` using OpenWrt's actual
KERNEL_MAKE from include/kernel.mk. All 14 original C helpers compiled
with -Werror and -Wframe-larger-than=2048; dependency receipts exclude
SDK userspace headers and resolve bitsperlong.h in the actual kernel.
All five Rust objects pass the 2048-byte stack gate:
module 562/1968, ieee80211 71/544, mac80211 446/1744,
cfg80211 250/1456, ath12k 781/1952 (functions/maximum bytes).
2110 functions total. Configuration and kernel Rust metadata hashes
were unchanged across the composite build.

AArch64 relocatable composite SHA-256
`e42ecfcc33bdb7164d1b2427d3eae4601da86ce5de61475f54b47c2080da5e85`;
297 undefined symbols, zero unresolved wireless_redox_* internal ABI
imports. Actual production kernel certs/system_keyring.o provides both
T verify_pkcs7_signature and the export record, SHA-256
`63103936785fce53e3956e431fc265bd48fa95744323c6693d0d2217b6636ded`.
This is actual OpenWrt production-config intermediate linkage, not a
loadable production module or full-kernel Module.symvers closure.
The candidate still lacks concrete module entry; final publication
remains gated on #354/#355. No release source pin changed.

Evidence: `/home/jan/build/wireless-redox/quality/coordinator-20261205/admissions/wave7-native-composite-20261210-339a9bdf`.

### 2026-12-10: real production kernel ABI and latest integrated candidate

Recovered archived package checkpoint 1b927815 into the new #272
claim wr-package-20261210-0856. The retained OpenWrt native build
in wr-package-20261210-0713 finished actual kernel compilation and
linked vmlinux, Image and all selected in-tree modules at 07:55 CET.
OpenWrt source cb3b8c0, kernel 6.18.64, Rust 1.99.1, original managed
external GCC 14.4.0 SDK. OpenWrt .vermagic:
99023198c9b18a01a96efe13a5b7d7e7.
Actual kernel module vermagic: 6.18.64 SMP mod_unload aarch64.
Kernel config includes WIRELESS_REDOX_REGDB_VERIFY, FILE_LOCKING,
MTD, RUST, WERROR and FRAME_WARN=2048; legacy CFG80211/MAC80211
remain absent. The native-regdb kernel gate passes against real
Module.symvers, including built-in verify_pkcs7_signature.

Exact combined candidate c51e91218eeef485b33f329eb37f8de69aaaf001
was extracted from Git and compiled by the original OpenWrt KERNEL_MAKE
with WIRELESS_REDOX_COMPOSITION_CHECK=1. All 14 real C helpers
used managed sccache, -nostdinc, -Werror and -Wframe-larger-than=2048.
All five Rust objects pass: module 1105/2032, IEEE 73/544, MAC
448/1744, cfg 253/1456 and ath12k 822/1952 (functions/max bytes);
2701 frames total. Relocatable composite SHA-256:
88836af8f709a164c3666ee6ea72d19a8d8d82244a4e91e4983351a9d1ba9aed.
315 distinct undefined symbols uniquely match the exact built-in
kernel export inventory, no namespace imports or unresolved private
wireless_redox symbols. Only __this_module remains unresolved,
as expected before module metadata generation. Actual config,
Module.symvers and libkernel.rmeta unchanged across the build.
No module metadata or physical fence was fabricated.

Kernel SHA-256:
755cd8180fac94b79219ff416719e455fb9bd8ff67e1dea2a94b91cbae7a0b9b
(vmlinux); 8321ed7a21f3242da4b34a7f09bb3e1faa8a52918e706f24fcc99c5b36239d32
(Image); 6909ebab39f1b1164cc11d5678fa1a17640285d237115b1c2d9068e23b2884f5
(Module.symvers). The actual in-tree QRTR, QRTR-SMD, QRTR-MHI,
MHI bus and CMAC modules pass the existing full ELF closure auditor,
including 10635 built-in exports, exact vermagic, namespace policy,
declared dependencies and loader order. All actual dynamic aliases
match the production gate. This is the selected provider subset,
not an extracted production image inventory.

Three real isolated diagnostic modules (Core, signed-regdb and DFS
transport) from the same exact combined source passed actual target
modpost and linked .ko files with GPL metadata and exact kernel
vermagic. They import 110, 54 and 81 symbols respectively; no
module dependencies. Compiler emits expected nonallocatable
.stack_sizes modpost warnings. No diagnostic module was installed
or loaded on Wave7.

The previous diagnostic kernel signature-config gap is resolved.
Remaining physical module linkage gate is #354 and the original
real platform entry. #355 final static acceptance now requires
the production verifier, file locking, fatal frame warnings at
2048 bytes and hashes target Rust metadata (f591c171).

Evidence: original worker build wr-package-20261210-0856
(composite.log, stack.log, import-providers.tsv, inputs.sha256,
artifacts.sha256, c-frame-flags.tsv, provider-closure.json,
probes.log, probes.modinfo). Retain the fully linked original
OpenWrt build for the forthcoming actual physical module.

The actual final native-module acceptance command subsequently reached
target modpost and was rejected for missing MODULE_LICENSE and
MODULE_DESCRIPTION, as expected while the concrete #354 platform entry
is absent. The production gate did not emit a qualified module.
See final-module-gate.log; the hardened gate is f591c171.

The initial top-level package/kernel/linux/compile reached unrelated
host/userspace dependencies and exceeded the 600-second job limit.
With the exact target kernel already built, the normal OpenWrt
package/kernel/linux subdirectory compile recipe (TOPDIR set to the
same tree) completed successfully. It produced the kernel ABI package
and all selected in-tree kmod APKs. Seven actual APKs (kernel, QRTR,
QRTR-MHI, QRTR-SMD, MHI bus, CMAC and crypto-hash) passed signature
verification against the actual build public key and extraction.
Each of the six kmod packages has architecture aarch64_cortex-a53 and
the exact dependency kernel=6.18.64~99023198c9b18a01a96efe13a5b7d7e7-r1.
The extracted five provider modules independently pass the full ELF
closure auditor against the same production Module.symvers, exact
vermagic, dynamic aliases and transport autoload. crypto-hash is a
built-in provider dependency package, not an additional module.
Receipts: provider-apk.log, provider-apk-closure.json, *.adb,
provider-direct-package.log. These are provider packages, not the
unavailable wireless-redox production APK or a complete firmware image.

### Production userspace and DTB qualification (2026-12-10)

Same clean OpenWrt revision cb3b8c0a7203d2c94e7061fc585a2fb0a483ef74,
production kernel and build key as above. Actual package subdirectory
recipes produced wireless-regdb 2026.09.03-r2, wireless-dfs-store
20261208~78c2679-r1, wpad-basic-mbedtls and hostapd-common
2026.08.07~831364bf-r10, and iw 6.17-r1. The published DFS source pin
remains 78c26792cda21d457e99de43376c86d727066c6f; repin only together
with the actual published driver.

Both regdb and DFS APKs pass signature verification, isolated actual
installation and two independent clean byte-identical rebuilds each.
The regdb CMS verifies against the actual kernel anchors (sforshee/wens);
the ARM64 DFS daemon runs under QEMU with its actual musl interpreter,
preserving two journals across package removal and reinstallation and
resetting only the requested journal. APK SHA-256:
- regdb: 2958858364eb1a257368035ec67fe422ade8f8af98faf678446c8d568d798e3a
- DFS: 9aedd59ca03a3c7e28dedfb7f3bde8f580bb7f0bfba526b8334c4fd37066ed89
- wpad: 2ee53d413a3482cd81d4ffa49b997e9c287aab567fe97cdb062a5566a70acc0b
- common: 7059f9acc1f387194bea32906d2f8af3b6fce776bf40bcc7b73e2e1c2beb3d51
- iw: 7be07452b91daf80c74c44aebc675481fb85fa9ddf7c1bc36e3cc4bba4a00d76

The standalone gate can be run before the actual driver becomes available:

    scripts/target-kbuild-qualification.sh wave7-userspace OPENWRT KERNEL WPAD_APK COMMON_APK SCRATCH

It uses the production profile/crypto/frame/signed-regdb predicates,
authenticates the build key and all 19 installed solver-selected packages
from the actual offline repository, resolves the target dynamic loader,
runs hostapd and wpa_supplicant 2.12 and verifies 11ac/11ax/11be/SAE in both
applets, then executes iw 6.17. The positive run passed; corrupted wpad
and swapped valid signed APK inputs were rejected. ShellCheck and shell
syntax passed. The final image gate additionally compares authenticated
wpad applet scripts, init script, iw and resolved library bytes with the
extracted image; that final path requires the actual native image.

Actual OpenWrt image Makefile compiled all four 5/6 GHz NAND/RAM device
trees, and the native RF and boot-mode validators accepted each pair.
5 GHz remains the retained resolved build profile; the 6 GHz variant
used the explicit image recipe override, not a second complete image.
Hashes (NAND then RAM):
- 5 GHz: ea9466820067177c2442e4924874b25996a8fa490705e5abfad26214fc526c32
  0711cee046a85d46c060bfcc2f257fcefe4d99aac007cda309e155823fa99243
- 6 GHz: 8c61958ee56c064deec60f377bcf29d44818befa5d24cc92a82ac6afbc36226c
  43bbbc7ee81a0dc26365a368a18bdb3338b01da3385cdc95b235db76f9995526

The original config, kernel config, Module.symvers and libkernel metadata
hashes remain unchanged. The initial combined userspace build timed out
at 600 seconds; resuming the ordinary package recipe completed it using
managed sccache. Receipts under wr-package-20261210-0856:
regdb-verify.log, regdb-rebuild.log, dfs-apk-lifecycle.log,
dfs-rebuild.log, userspace-preflight.log, userspace-{corrupt,swapped}-apk.log,
dtb-qualification.log, and the real build logs. These are prerequisite
qualifications, not a final driver/image or physical test. #354 remains
the concrete platform-fence dependency. The coordinator rejected a
premature claim on blocked smoke task #362; do not bypass the scheduler.

### Full non-driver kernel APK closure and pinned firmware (2026-12-10)

Worker `wr-package-20261210-0954` recovered intervening checkpoint
`aadbed37` as `eafeee2f`, preserving the real production kernel,
provider, DFS, regdb, userspace and DTB receipts. Previous OpenWrt
production build at `cb3b8c0` completed all target kernel modules,
modpost, vmlinux and ARM64 Image. Module.symvers has 11052 exports
(10635 built-in); SHA-256
`6909ebab39f1b1164cc11d5678fa1a17640285d237115b1c2d9068e23b2884f5`.
All 296 ordinary imports in archived 339a9bdf intermediate resolve
against this symbol table; only generated __this_module is excluded.

Authenticated all 48 currently produced kmod APKs against the actual
OpenWrt build key, extracted them into a temporary root and ran the
full standalone ELF module closure audit. All 60 modules, 2936
imports and 417 module exports pass the exact target vermagic, GPL
and namespace policies and declared module dependency closure.
No legacy wireless module or native production module included.
The original pinned firmware source was recovered from Acer into
private scratch and the actual OpenWrt staging script verified all
46 files of the selected 5 GHz profile, including diagnostics.
The generated files overlay passes the same immutable manifest
check used by the real image recipe.

Evidence: `/home/jan/build/wireless-redox/quality/coordinator-20261205/admissions/wave7-kmods-20261210-0954`.
This preflight covers real built and signed non-driver modules and
firmware, not a released image. Remaining ordinary base-system
package builds are independent of concrete #355/#354.

### Complete image package selection and util-linux cross-link (2026-12-10)

Worker `wr-package-20261210-1028` recovered `8452de47` into
`52194103`. The real production profile selects 128 concrete packages
plus the implicit kernel ABI package (seven CONFIG_PACKAGE_* options
are package-specific options rather than installable package records).
OpenWrt root assembly consumes existing package install receipts;
a missing receipt can silently omit an otherwise unreferenced
selected package. The final image verifier now independently derives
the concrete APK names from the resolved configuration and package
inventory, with ABI-version suffixes, and compares them against the
actual installed APK database. It rejects every missing selected
package, not just the wireless-specific subset.

Checkpoint `0a0e2e58` includes the executable behavioral test
`scripts/tests/wave7-package-inventory.sh OPENWRT SCRATCH`. It
authenticated six real target APKs, installed them offline, verified
the corresponding subset (including ABI-suffixed libraries and a
non-package configuration option), rejected the incomplete full
profile, removed iw and rejected the resulting subset, reinstalled
iw and accepted it again. ShellCheck and diff whitespace passed.
Evidence: `/home/jan/build/wireless-redox/quality/coordinator-20261205/admissions/wave7-package-inventory-20261210-1028`.

The previous ordinary base-system queue built jansson, libmnl,
libnftnl, jsonfilter and ncurses, then failed on util-linux 2.42.2:
cross GNU ld could not resolve indirect libblkid.so.1 references
from in-tree libmount while linking fstrim. Its executable RUNPATH
does not suffice for the cross linker. OpenWrt production branch
`8b019a85d3dd03ecc317814e0d0d60f39ef1d8dd` supplies link-only
-rpath-link paths to the package's five in-tree Meson shared library
directories, without weakening symbol validation or changing runtime
search paths. The actual recipe generated the corrected cross-file
and entered the clean rebuild; result pending. Independent packages
ethtool, odhcp6c and dnsmasq also built; 92 of 129 concrete selected
APK names present at 10:33. Remaining ordinary builds in the retained
OpenWrt tree use managed sccache. Do not regenerate the kernel ABI
or repin the driver until #354/#355 are complete.

### Actual util-linux completion and installed APK identity (2026-12-10)

The clean util-linux 2.42.2 rebuild finished all 720 Meson jobs and
produced the four selected signed APKs (libblkid1, libuuid1,
libsmartcols1, losetup). The previously failing fstrim link now
succeeds; its build-time RPATH is relative to the source build.
All four APK signatures pass. Installed them with real runtime
dependencies into a private offline APK root, inspected target ELF
dynamic tags (no private absolute build-path RPATH/RUNPATH), and
executed losetup --version through the actual target musl loader
with an explicit target-only library search path under QEMU.
OpenWrt PR #57 merged at `1f3390ec3cdb1b045741f07a6b2dfe74ef2e72d0`;
production branch remains `8b019a85`. Removed temporary PR worktree
and local branch. The first QEMU -L-only invocation loaded a host
library from /lib (not an ARM64 package defect); the explicit loader
test is the valid receipt.

Checkpoint `649b3d98` additionally authenticates every installed
APK database identity (apk-tools 3.0.5 C:Q1 digest) against the actual
corresponding output archive info.hashes and build key in the image
gate. Real six-APK subset verification passes. A different genuine
digest from the uninstalled wireless-regdb APK is rejected with
names and versions unchanged; a missing archive is rejected; restoring
both restores acceptance. Duplicate digest records are rejected
before querying APK, since the initial duplicate-digest negative test
exposed an apk-tools crash on malformed databases. ShellCheck and
diff whitespace passed. The identity gate verifies installed package
provenance, not arbitrary mutable runtime files (separate payload,
module and image checks remain).

Netifd, wifi-scripts, nftables and firewall4 also finished. 100/129
selected concrete APK names were present at 10:53. Started the
unblocked storage package sequence and separate e2fsprogs build;
busybox and dropbear continue through managed compiler cache.
Evidence in the same wave7-package-inventory-20261210-1028 admission
directory. No production source pin changes or radio operations.

### Real indexed APK installation semantics and assembled partial root

The six-package direct-install identity test was insufficient for
the actual OpenWrt rootfs path. A signed indexed installation of
100 available selected APKs showed apk-tools stores a different
digest for repository installs: the index computes a 32-byte
package identity, and the installed DB C:Q1 holds its first 20
bytes. For dnsmasq the archive metadata was b21955a8... but the
actual index was aa205ef9... and the installed database held
aa205ef9... (20 bytes). The gate now regenerates the index from the
actual build archives and checks these exact indexed identities.
It does not accept a direct-install digest as a fallback. The
behavioral test now installs/reinstalls from a real signed index.
Checkpoint `349bcb28` passes that test, including altered identity
and missing archive rejections.

With the fixed gate, the actual signed index was used to install
all 101 available selected packages into an isolated temporary
root. All 101 installed identities and signatures pass. Actual
installed module closure: 60 ARM64 modules, 2936 imports, 417
module exports, 10635 built-in exports, exact production ABI.
iw and losetup version execution pass using the target musl loader.
nft --version opens a netlink socket and fails in QEMU user-mode
(AF_NETLINK unsupported); no runtime nftables qualification is
claimed from that invocation. Complete selection solver at 100/129
reported only 29 not-yet-built packages, no additional missing
dependency name or version conflict. Dropbear completed during the
subsequent 101-package root test. All temporary extracted roots
removed. Remaining base, storage, network and e2fs builds in the
retained private OpenWrt tree; no native driver APK/source pin or
actual emitted image claimed.

Evidence: indexed test, full solver output, actual root installed
list, signature/identity logs and module closure JSON in the same
wave7-package-inventory-20261210-1028 admission directory.

### Actual packaged persistent storage implementation

Selected signed BusyBox 1.38.0-r6 APK installed with actual musl/GCC
runtime dependencies. Target BusyBox stat -c '%u:%a' matched host
stat (1000:640) and stat -c '%d' matched the actual fixture device
identifier. No target execution substitutes or hidden Kconfig-only
assumptions.

Actual signed fstools 2026.11.28~b5f65a44-r5 APK and runtime closure
installed from signed index and verified with the corrected APK
identity gate. Ran OpenWrt's existing
scripts/wave7/host/tests/test-wave7-fstools-reset.sh against the
extracted ARM64 binaries and library, using managed sccache for
boundary fixtures and unprivileged user/mount namespace for the
private recovery paths. WAVE7_REAL_FSTOOLS_RESET_PASS: actual
factory reset and interrupted recovery preserved the journal and
raw-volume fixture, rejected wrong/ambiguous mounts and raw erase
requests, retained configuration backup as intended, and exercised
ordinary unnamed-overlay semantics. No physical NAND operation.
The temporary installed root was removed. Evidence logs and hashes
retained in wave7-package-inventory-20261210-1028.

Latest #355 combined candidate a2ca39bba8e7b51e4096239a531cb6ad98ad2510
still has the exact 0508 kernel patch digest
a4cbc5842eecdeba6f8ebdfc73a7bf2f6c1042dd07143a35fa9cc3fe66c804d7;
the existing production kernel ABI remains applicable to that patch.
Concrete physical fence registration still required; source pin unchanged.

### Ordinary production root filesystem complete (2026-12-10)

All remaining ordinary package builds finished, including e2fsprogs,
PPP, procd, U-Boot environment tools and base-files. Initial direct
base-files recipe invocation omitted top-level REVISION, producing an
invalid 1~ APK version. Unshallowed the retained OpenWrt checkout so
scripts/getver.sh derives the real upstream-relative revision and
commit count, then supplied the actual top-level metadata to the
package recipe (first r39518-8b019a85d3, final
r39519-e0be75a1fb; epoch 1796898111). The actual package version is
1730~e0be75a1fb. No fabricated version or source change to base-files
versioning. The normal OpenWrt make package/install recipe initially
installed 127 selected packages: ethtool existed but the direct
subdirectory invocation had generated default rather than tiny
variant install receipt. The inventory gate correctly rejected the
missing ethtool in addition to the intentionally absent driver.
Rebuilt ethtool with the selected tiny variant, not a forged receipt.

Actual offline root installation also revealed two firstboot service
warnings from absolute target library imports in the host rc.common
enable path. Production OpenWrt commit e0be75a1fb moves runtime
imports to start(), propagates missing runtime helpers and uses
STOP=01 so real disable removes the stop symlink. Actual rc.common
behavioral regression fails before and passes after, included in
the hardware-independent CI harness. Main PR #58 auto-merge enabled.
Rebuilt base-files and removed obsolete prior base-files APK;
repeated the normal rootfs installation recipe with no missing-file
errors. Actual S99/K01 watchdog links present, K1 absent.

Final ordinary root: 128/129 selected packages installed by real
OpenWrt make package/install, all 128 archive identities and
signatures pass, no additional package missing except
kmod-wireless-redox-ath12k. Production inventory gate and original
native image guard reject the incomplete root; no marker fabricated.
All 46 pinned firmware files pass and actual installed 60-module
closure passes (2936 imports, 417 module exports, 10635 built-in
exports). Checkpoint b13cd9fa adds actual target loader closure for
every dynamic executable, with real APK regression (remove and
restore libnl-tiny, reject missing library). All 155 Linux ELF
objects are ARM64; 56 dynamic executable interpreter/dependency
lists pass, no host library fallback. 21 firmware ELF fragments
are not Linux CPU executables and are separately manifest-verified.
This is loader dependency evidence, not execution of every service.

Evidence: /home/jan/build/wireless-redox/quality/coordinator-20261205/admissions/wave7-ordinary-root-20261210.
Retained actual build root/cache for final production installation.
No NAND or RAM FIT emitted with the missing driver; no physical
deployment. Wait for published concrete #354/#355 source before
repinning the release archive and building both wireless packages.

Final root receipt after PR #58 CI sparse-checkout correction:
OpenWrt production cd5719658a07291c3a50194f85a53af21e59d0a7,
r39520-cd5719658a, epoch 1796898543. Rebuilt base-files and normal
package/install again for exact source revision; all 128 identities,
60-module closure, 46 firmware files and 56 dynamic executables pass.
No root installation missing-file errors. All existing Wave7
hardware-independent harness fixtures pass locally; hosted #58
initially failed because its sparse checkout omitted rc.common.
Added all actual registration test dependencies to the sparse list,
pushed correction and enabled automatic merge. The actual final
userspace preflight passes hostapd/supplicant 2.12 11ac/ax/be/SAE
and iw 6.17. Source pin remains unchanged.

Verified original retained 20261128-band-6g160 image SHA256
8884870d299fd161d9b1967984b993c277e47f8afcfb7f5933d4e7dddbeec051.
Extracted precisely the two manifest-pinned QCN6432 board/calibration
files into active worker build firmware-6g-donor; complete alternate
46-file 6g firmware closure passes. Removed temporary donor squashfs
and test root; actual 5g staging remains unchanged. This provides the
actual donor needed for a later explicitly selected 6g lab image.

### Runtime build identity retention (2026-12-10)

OpenWrt [PR #59](https://github.com/codeandsolder/openwrt-acer-wave-7/pull/59)
preserves the IPQ53xx linked allocatable .notes section through the NAND
and RAM CopyImage recipes. The copy cache now records the actual strip
policy and checks all emitted outputs; changing policy regenerates even
an unchanged linked ELF. Failed conversion invalidates the policy receipt.
The wireless-redox package opts into preserving the existing Kbuild
module build ID, independently of the explicit linker override PKG_BUILD_ID.
The independent RAM verifier uses the same note-preserving flatten policy.

The patch is already integrated and pushed to the retained native
production branch at e8a7399098; the main PR has auto-merge enabled.
The source pin and actual kernel ABI inputs are unchanged.

Evidence: /home/jan/build/wireless-redox/quality/coordinator-20261205/admissions/wave7-runtime-build-id-20261210.
Actual retained 6.18.64 ARM64 vmlinux: 84-byte allocatable note at flat
offset 0xe6e934, SHA256
e66505c2140bdba23f6225bd89cd8e9c2670ef43fbc92fac6c08ef93170f4ce4.
The old policy yields 84 zero bytes at that offset; the corrected actual
CopyImage output matches the complete ELF note byte-for-byte. The
actual ARM64 cmac.ko note also survives the real RSTRIP path with the
package opt-in, retaining its original Kbuild build ID. The native
driver module is not substituted with cmac: final driver APK verification
still needs the concrete physical backend.

Linked ELF regression covers NAND and RAM copy, policy changes, output
regeneration, failure invalidation, original module note preservation
and independent RAM flatten verification. Full local hardware-independent
Wave7 harness passes. No physical deployment was attempted.
The smoke-harness worker received the evidence and exact note hash
in issue #400.

### Linked NAND/RAM closure and failure propagation (2026-12-10)

Actual retained OpenWrt image build exposed an ignored initramfs compression
failure (host XZ lzma versus staged LZMA SDK arguments): make exited zero,
copied the previous NAND ELF as RAM and touched the image stamp. Both ELF
and flat SHA256 pairs were identical. Invalid RAM products were removed.
OpenWrt PR #60 uses the explicit staged LZMA tool and propagates errors
through both locked initramfs paths. Its failure-propagation fix is already
on the production branch at 972ee11470. PR #59 merged as 1e42e0d001;
PR #60 has been reconciled with that merge and retains auto-merge.

The package gate now requires the exact selected installed package set
and validates actual linked ARM64 PREL32 export tables, names and namespace
strings against the flat bytes for both boot kernels. The normal kernel
must match Module.symvers; each distinct export map undergoes full installed
module closure validation. An unrelated extra RAM export is allowed.
Missing required exports, namespace changes, corrupted flat bytes, stale
normal metadata and malformed offsets are rejected. Real linked ARM64
ELF/module and signed APK installation fixtures pass.

Evidence directory:
 /home/jan/build/wireless-redox/quality/coordinator-20261205/admissions/wave7-linked-kernels-20261210
The corrected actual NAND kernel independently passed all 60 installed
module checks against 10,635 linked built-in exports, exactly matching
Module.symvers (retry-normal-closure.json).
NAND flat SHA256 987b4793f102f82c68ecf13e22fbf0ab56557622618d34d0d2e75ae870107690.
The corrected RAM stage was interrupted by the 900s tool timeout, then
resumed incrementally with the actual KERNEL_MAKE/Kernel/CopyImage macros
and managed sccache, without regenerating the completed normal image.
Resume job job_4389dde39c24; evidence build-resume.log and resume-ram.mk.
RAM completion, linked root verification and dual-kernel actual closure
remain pending. The active kernel build is RAM-configured; restore the
normal .modules target before building native driver APKs. No FIT image
or physical deployment has been qualified. The only missing selected APK
is kmod-wireless-redox-ath12k, dependent on concrete native driver work.

Completed follow-up (12:55 Warsaw): RAM resume job exited zero.
Actual dual-kernel closure passes: 10,635 built-in exports in each,
matching Module.symvers, all 60 installed modules verified in both.
Independent ELF flatten and linked initramfs extraction verified 1,005
shared entries and 10 RAM-specific entries against the staged NAND root.
RAM flat SHA256 b6607732e7165f762a2635490e54fb1fd4cd48b6b829659202956bdfda1ff978.
Compressed linked initramfs SHA256
1332d94240b1de7883c18ae41572ccd092b10cc17169857e48483f98630312b1.
Both distinct actual kernels retain all 84 bytes of their allocatable
notes at 0xe6e934, matching their respective linked ELFs.
The complete combined hardware-independent Wave7 harness passes.
Production branch pushed at 229c913dd9 with both build fixes and audit.
The native guard still refuses the incomplete staging root; no FIT was
emitted. The current build is RAM-configured, so use the normal .modules
target to restore the normal kernel ABI for native module packaging.
Evidence: linked-kernel.sha256, linked-module-closure.json, ram-verify.log,
linked-notes.log, native-guard.log and build-resume.log in the above directory.

### Separate cold-boot diagnostic path (2026-12-10, #355/#404)

PR #60 is merged as 70f33e957ad0c47a9528022c127c3d6bc7793a47;
obsolete PR worktree/branch removed. Restored the actual normal production
ABI with the ordinary OpenWrt .modules target (job job_e6277d3e8075,
restore-normal.log, success). The normal .config, vermagic, Module.symvers,
auto.conf, autoconf.h and vmlinux hashes survived private alternate config
generation; the two qualified boot artifacts remain retained.

The separate remote OpenWrt branch wave7-coldboot-image-20261210 at
c53ca08790106aae594563a56745a06108ffe28a implements the agreed #355/#404
diagnostic contract without repinning production. Profile
acer_wave7_native_coldboot selects only kmod-wireless-redox-ath12k-coldboot,
build switch WIRELESS_REDOX_COLD_BOOT=1 and module
wireless_ath12k_coldboot_native. The distinct DT and immutable marker,
RAM-only FIT recipe, explicit one-shot admission, absence of automatic
probe and warm-reboot recovery, mandatory non-unloadable kernel ABI and
embedded kernel config proof separate diagnosis from production. The
production acceptance predicate explicitly rejects diagnostic profiles and
packages. The driver owns permanent retention of exposed resources;
packaging is not evidence that the DMA fence is implemented.

Actual OpenWrt defconfig/profile tests, both RF DTB builds, RF transition
checks, diagnostic boot-policy tests and complete Wave7 host harness pass.
Actual merged diagnostic Linux configuration passes the config predicate;
Linux olddefconfig normalization is a separate check (initial 180s timeout,
retry job job_74f940548ee7). No diagnostic kernel, native APK or FIT built
yet: use exact #355 candidate when available, rebuild all kernel modules
for the diagnostic ABI, and attest the actual emitted root, FIT, embedded
RAM config and linked exports. Do not copy production kernel modules into
the non-unloadable diagnostic ABI. #404 owns the independently witnessed
full cold reset and physical admission; Linux watchdog absence is not a
hardware reset witness. No hardware exposed.

Evidence: /home/jan/build/wireless-redox/quality/coordinator-20261205/admissions/wave7-coldboot-image-20261210.
Contract documentation: scripts/wave7/native-wireless-coldboot.md on
the diagnostic OpenWrt branch. See #404 comment 7586027668 and #355
comment 7586028607 for the exact shared handoff.

### Diagnostic build recovery and exact installed kernel APK provenance

Recovered the complete remotely checkpointed #272 branch at 21609014
and the actual isolated OpenWrt diagnostic tree at ae5aaf09f2. The exact
coordinated source remains b422395bd852a0e9b4f8d5a0b23038598c2d281f;
#355 explicitly requests retaining this pin for the current image.
Prior job job_529017d7debf timed out after starting target Kbuild.
Resumed the original OpenWrt compile rule without removing its prepared
kernel tree or compiled objects:

    make -C target/linux/qualcommbe TOPDIR="$PWD" TARGET_BUILD=1 -j16 compile

SentinelX job job_c0ab5038f540, explicit 3600s timeout, log
diagnostic-kernel-resume-1455.log in the existing diagnostic admission
directory. The original managed sccache wrapper remains selected.
The .prepared hash remained 601f501bc67ec0be8f847ca36eade2da;
the real diagnostic kernel configuration gate passes. Ordinary ABI
99023198c9b18a01a96efe13a5b7d7e7 is distinct from diagnostic ABI
4b259bfa0f6cca236dfb2f9fce39e341. Do not copy production kmod APKs.
The previous diagnostic staging tree still contains ordinary APKs; after
Kbuild, regenerate all in-tree kmods and kernel provider via the actual
package/kernel/linux subdirectory recipe, plus the selected external
gpio-button-hotplug and wireless-redox packages. Reassemble with real
make package/install, then the native coldboot FIT image recipe.

Both final admission paths now check the exact installed kernel APK
against the linked kernel release/ABI and every installed kmod APK's
dependency against that exact installed kernel version (including an
empty built-in provider package). They also independently bind all
installed module-tree files and built-in tables to their signed APK
payload SHA-256s, rejecting any extra, missing, duplicated, linked, or
modified module payload. The actual retained ordinary root passes all
128 installed APK identities/signatures and 62 module-tree file digests
(60 modules and two built-in tables), and is correctly rejected against
the actual diagnostic ABI. Real signed-subset regression exercises the
built-in crypto-hash provider, CMAC module, mismatched kernel ABI,
missing/non-exact provider dependencies, same-length modified module,
extra module, symlink and missing built-in table; all pass. Diagnostic
admission also runs the exact pinned signed regulatory release/CMS
verification against the actual kernel anchors. Independent positive
regdb check on the retained pre-driver root against the diagnostic
kernel source anchors passes; the final diagnostic image must repeat it.

Evidence: full-abi-audit.log, full-payload-audit.log,
ordinary-kernel-payload.tsv, inventory-payload-regression.log and
regdb-diagnostic-anchors.log in the diagnostic admission directory.
This is package/provenance qualification, not an emitted diagnostic FIT
or physical radio result.

### Dedicated diagnostic ABI and package build (2026-12-10, 15:29 Warsaw)

The agreed #355 source is the immutable diagnostic integration commit
b422395bd852a0e9b4f8d5a0b23038598c2d281f, not a production pin or a
moving integration branch. GitHub codeload archive and actual Git tree
(contents, modes, links) match; SHA256
c9c13c4c31b4fc5135bbcc54a7930b590be68a8273f51b6ca348e71d427b908d.
The standard DFS cargo vendor archive SHA256 is
cdd7542f13678173a04bb73581ffc5a798980e507741da57f0f3b2e61a912224.
An independent archive comparison verified 1164 original paths/modes,
exact offline Cargo configuration, and all 452 locked libc 0.2.191
dependency files. The actual signed DFS and base-files APKs passed
extraction and exact boot-policy source checks.

OpenWrt diagnostic branch ae5aaf09f25d8caf7c4d3061e84be45a2e916dff
matches the actual driver admission (chosen diagnostic boolean,
DEBUG_FS/KEXEC_CORE disabled, immutable kernel config, read-only
sysfs mounts/superblocks, no debugfs/tracefs). Both DTBs passed,
including rejection of missing or nonboolean identity. Fixed both
package metadata records to depend on shared source.mk; actual
pin-touch invalidation passed. The first private build resolved the
wrong SDK tuple and OpenWrt KERNEL_DEBUG_FS overrode the target
fragment; stopped that attempt and removed its private wrong-tuple
outputs. Corrected real defconfig and normalized Linux config pass.

The resumed dedicated kernel build (original one-hour managed-cache
job timed out, resumed 14:55 with -j16) completed at 15:22. Exact
OpenWrt ABI 4b259bfa0f6cca236dfb2f9fce39e341, distinct from normal
production 99023198c9b18a01a96efe13a5b7d7e7. Actual dedicated native
Kbuild prelink completed (job_17acb6572145, 666.38 s) with all
original C helpers and 2845 Rust stack frames, maximum 2032 bytes
against 2048. Composite ELF AArch64 REL SHA256
9815ca9ffc03e10050b3d8961eafa725d5dcac5839b2f81cf2afa327792fe4ce.
327 undefined imports before modpost; all except Kbuild-generated
__this_module occur in the final 10600 unique kernel export names.
No unresolved internal wireless_redox_* imports. Config, auto.conf,
autoconf.h and kernel.rmeta SHA256s unchanged throughout prelink.

Both acceptance paths now verify every installed signed kmod's exact
kernel APK dependency (including built-in providers with no module
ELF) and all actual module/metadata payload bytes against signed
package records, not only the APK database and ELF imports. Real
seven-APK fixture and all 128 existing normal root identities,
dependencies and 62 module/metadata files passed. Reusable actual
linked-module build-ID/selection regression ba071899 passed against
the original external Kbuild module, including stale note, changed
note, extra/wrong/missing composite and relative/absolute paths.

Evidence in admissions/wave7-coldboot-image-20261210. Original
kernel and prelink jobs completed; post-kernel packaging
job_9797a387e08c now rebuilds every kernel-dependent package, compiles
actual native APK and installs/signature/ABI/payload checks the
complete root under post-kernel.lock. Dependent job_277267a81bb4
runs finish-image.sh only after exact root receipt, invokes actual
OpenWrt RAM FIT recipe and final gate, verifies #404 FIT memory
layout and produces physical-handoff. Both scripts are retained in
the evidence directory. No final APK, root or FIT success inferred
from the prelink; no hardware exposed. Normal production six ABI
hashes still pass. No compiler cache bypass, production source
repin, warm reset, or unqualified DMA fence.

### Complete real diagnostic root (15:35 Warsaw)

Post-kernel job_9797a387e08c succeeded. The real normal diagnostic
kernel and all kernel-dependent APKs were rebuilt, including external
gpio-button-hotplug and actual native Kbuild module. The exact
129/129 selected packages were installed by OpenWrt package/install.
All 129 signed APK identities, every exact kernel ABI dependency and
all 63 installed kernel module/table files match authenticated
package payloads. Complete diagnostic root native/firmware and
crypto, dynamic QRTR/MHI/CMAC, regdb checks pass; 156 Linux ELF,
21 firmware ELF fragments, 56 dynamic executables, no loader failures.

Actual native APK SHA256
184d3df12c15eeb7148e0240b75193b0c2163f8ea7bbca79f67c50abb876f0c3.
Installed module SHA256
c5796b175a84b9e506b62ec60f262acf1bf315136d709dadbf51249b04291e0f,
build ID e15fe73e441d16c03f895db128f8098ef0c30bc7, exact note SHA256
a0606a37e11d4e8d7c78bb40ef27636369025277ff119cff6971f2aceaa74918.
Original linked module SHA256
8f20716850bb3222b09927abb5e249ac50026d94945eb0d3b37cb4107adc02dd.
Installed module retains the original note; vermagic
6.18.64 SMP aarch64 lacks mod_unload. Actual dedicated native
Kbuild identity test passes. Diagnostic modinfo has no OF aliases;
#355 notified about production gate requirements, diagnostic explicit
load is unaffected. Actual native module 326 resolved imports,
159 GPL-only imports, no namespace violations.

The real linked diagnostic normal ELF and flat image pass full
symbol/namespace/license closure: 10189 built-in exports match
Module.symvers; all 61 installed ARM64 modules, 3081 imports and
411 module exports verified. ELF SHA256
d8853a59d41a4245217c48a8e89e954f063f8f7c25ea2fcc7ecf7d3999537f6c;
flat SHA256 4d069cabfd031fb3aac53f4a3a3b80d3522f05bc1a808f26f4ba7991a09745b1.
This normal flat kernel is not a bootable diagnostic FIT receipt.
The actual RAM-only image build is in the initramfs phase under
job_277267a81bb4; full linked RAM closure, exact root/config and FIT
layout remain required before #404 handoff. No physical exposure.
#355 comment 7589353940 and #404 comment 7589354760 record actual
module/root receipts. Evidence: actual-native-module.sha256,
actual-native-module.note, diagnostic-normal-closure.json,
diagnostic-normal-linked.sha256, diagnostic-userspace-closure.json,
installed-identities, kernel-payload.expected, and package logs in
the same admission directory.

### Dedicated diagnostic RAM FIT — 2026-12-10 15:50 Warsaw

The exact diagnostic source `b422395bd852a0e9b4f8d5a0b23038598c2d281f`
and OpenWrt `ae5aaf09f25d8caf7c4d3061e84be45a2e916dff` passed the
actual OpenWrt RAM-only image recipe and final independent qualification.
The initial direct image submake lacked the normal staged host-tool
PATH and failed at mkimage. Removed only its incomplete temporary
image and repeated the image recipe with the staged host-tool prefix;
no kernel or package rebuild was necessary.

* FIT: 17,367,040 bytes, SHA256
  `292f92dfc58cb78456608a2a9eadc69ad0050e52e20c2f90f8c17b98da7cd267`.
* RAM linked ELF: `6bdc5c1e34b84fc97263e4be95bfd547365acc090ca72d7f695863a2cbd28e3b`.
* Flat image: 27,893,768 bytes,
  `a4494ca8e0b54ea44437906cf435f71f81c8df1c72ee92d09832a83468825f97`.
* Built RAM config: `2b4aa4d14b97b234beac259382fc94a47e5a59ba3274ab49c828f5fbd410ba36`.
* RAM linked closure: 61 modules; exact IKCONFIG; 1,011 shared
  initramfs entries and 10 RAM-specific entries.
* FIT default configuration `config@mi04.1-c2`; load and entry
  `0x41000000`; expanded image 28,246,016 bytes, end `0x42af0000`.
  No NAND/sysupgrade diagnostic output.

Evidence on Asus:
`/home/jan/build/wireless-redox/quality/coordinator-20261205/admissions/wave7-coldboot-image-20261210/`
(`final-qualification/`, `final-fit.sha256`, `fit-layout.log`,
`physical-handoff`, `diagnostic-fit-resume.log`).
The physical handoff contains ordered prepare arguments for #404;
the exact live build workspace must remain available until handoff
is complete. #404 notified in issue comment 7589949685. This is
host-side artifact admission only: the independent TFTP negative
trial restored stock exactly but observed no TFTP traffic. Do not
expose this native image until the boot transport/rollback gate passes.
Ordinary production qualification and its original ABI are unchanged.

### Independent root and exact native module reproduction (16:20 Warsaw)

The existing qualified diagnostic FIT and its four retained artifact
hashes remain unchanged. Both production and coldboot admission now
independently authenticate the complete signed installed package set,
exact kernel ABI and kernel payloads, and bind explicitly supplied
APKs to the actual installed repository bytes. The standalone
production gate additionally checks all three clean-build receipt
signatures and the actual signed regdb. All authenticated archive
hashes are rechecked before admission completes.

The linked Kbuild original is copied into private scratch and the
actual selected OpenWrt package's RSTRIP recipe is replayed with
the real cross toolchain and Kconfig. Exact packaged module bytes,
not only the build-ID note, must match. The real diagnostic
module SHA256 c5796b175a84b9e506b62ec60f262acf1bf315136d709dadbf51249b04291e0f
is reproduced byte-for-byte; the actual ELF test retains the original
note while changing one text byte, correctly rejects the modified
module after RSTRIP. Previous relative/absolute selection and note
regressions also pass.

Independent root replay uses the real signed APK index, selected
APK_INSTALL_ARGS and OpenWrt prepare_rootfs recipe, with a fresh
private root, actual postinstall/alternative/service processing and
board firmware overlay. The comparator checks every regular file
digest, size, mode, symlink target, directory and internal hardlink
group. It deliberately does not compare host UID/GID or timestamps:
staged and extracted roots are not equivalent host ownership
namespaces. Exact diagnostic result: 1011/1011 entries, no differences,
canonical inventory SHA256
2ecc993c947c33597e6f0afc43558e943a32c298e5cb90554426461154e737e6.
This includes the generated account databases and all service links;
not a selective allowlist. Negative tests against private copies
reject modified accounts, executable, symlink, mode, missing file
and injected service. All scratch trees removed.

APK read-only queries previously created tmp/cache/apk despite
network disabled. All wireless acceptance queries now use --no-cache;
root replay reproduces the actual optional APK query only in private
scratch if those directories are present in the image. Real 1009-entry
root without cache directories and original 1011-entry root both
replay exactly; no query mutation. OpenWrt PR #61 fixes the same
regdb query side effect and uses the staged mkimage explicitly in
Build/fit-image; actual target tool and signed regdb regressions pass.
Production branch reconciled with current main and contains the
metadata source-pin invalidation fix and both PR changes at e3b65533bc;
normal six ABI hashes remain unchanged. Production source pin remains
published original, not the diagnostic integration. The live
diagnostic checkout stays at ae5aaf09f2 for #404. No physical changes.

Evidence in the same admission directory: qualification-exact-strip/,
qualification-root-replay-v2/, root-replay-original-v3.json,
read-only-root-replay.json, kbuild-exact-strip-regression.log,
root-replay-regression.log, production-staged-fit-tool.log,
regdb-readonly-test.log, production-harness-reconciled.log.
The initial private root replay exposed the verifier umask's 0700 tmp
directory; corrected to the normal image build umask 022 in private
scratch. Complete diagnostic acceptance passed after the correction.
Git checkpoints a58daae6, 1e48eedd, 7fa19af7.

### Future production recovery IRQ and sealed artifact admission (17:20 Warsaw)

The exact archived stock live DTB at
/home/jan/firmware/wave7/captures/20261106-stock-qcn-runtime/stock-live-20261106.dtb
(SHA256 718e7c8be4c392c6b76aec5ef423191fa3bf1997a10f6ea0437a5d5f071ee2b7)
declares IPQ5332 SPI419 and QCN6432 SPI410, both rising edge and
named umac_reset. The native common DTS previously omitted the QCN
line. OpenWrt PR #62 retains the named umac-reset resource with
an explicit GIC phandle, separate from the existing MSI parent.
It does not select or enable a firmware recovery route.
The standalone native RF/DTB verifier now also verifies the exact
direct candidates, rejects conflicting names and aliases to either
recovery SPI among the wireless routes, and checks the distinct
original GICv2m MSI parent. Twelve compiled FDT negative controls and
the complete local OpenWrt harness passed.

Future production OpenWrt branch checkpoint 3131da8333 includes the
DTS/qualification change 03e0997809 and PR #62 host runner fix
05e6045a4c. PR #61 is merged as 96743e13a1. The initial #62 remote
harness failed before running fixtures: Ubuntu latest resolved to
26.04, with apt unable to locate ripgrep (only Microsoft package
sources were available). The harness now explicitly selects Ubuntu
24.04; auto-merge is enabled, pending required remote checks.
Superseded #62 validation run was cancelled. No gate was bypassed.

Using the original production kernel's cross CPP, kernel DTC and
Image/BuildDTB flags, independently compiled all four future DTBs in
private scratch. Both bands pass RF and boot-mode checks; the complete
binary property comparison against the retained old DTBs differs
only by interrupts-extended and interrupt-names on /soc@0/wifi.
The QCN tuple is (1, 0, 410, 1) and MSI parent is 37 in these exact
binaries. The previous DTBs correctly fail the future recovery gate.
SHA256:
- 5G NAND: 02fa8c3e662c6bb825b121ea97cd85c8314b6111a53cb9cb97a3c6808222a70b
- 5G RAM: 040da1326172934d123035102aed82fa14917dd90082301fce78e0218fd0f4ae
- 6G NAND: 5c2000c225adf024b9dbc524d1328b80eea5d82f106d3948b043a985fcf9db60
- 6G RAM: 62d785f094762db4dd7d3b06cfd4f3f8155b025abe5a10f525355f406551ff97

Both package admission paths now seal original installed APK/database
hashes before index/signature verification, retain the original trust
anchor hashes, and revalidate the complete image inventory against
the independent replay receipt at final admission. The diagnostic
FIT, kernel, configuration, source, APK and index hashes are captured
before validation, not after. Standalone production qualification
also binds and verifies both selected native DTBs; the outer wrapper
continues to verify the exact FIT/DTB binding without duplicating
the native RF verifier. Real signed subset regression modifies a
private actual iw archive immediately after successful signature
verification and is rejected by the original input receipt. A change
to the actual private image copy after independent replay is rejected
against the earlier root receipt. Both regression suites pass.

The complete original diagnostic gate passed again, with all 129
installed signed APKs, 20 original input hashes, all linked closures,
and 1,011/1,011 root entries. Final root digest remains
2ecc993c947c33597e6f0afc43558e943a32c298e5cb90554426461154e737e6.
All four original #404 FIT/config/kernel hashes passed unchanged.
OpenWrt diagnostic checkout remains ae5aaf09f2; source b422395b.
No hardware exposure or source-pin change. Evidence:
 /home/jan/build/wireless-redox/quality/coordinator-20261205/admissions/wave7-recovery-irqs-20261210/
(dtb-replay.log, replay-dtbs.sh, host-harness.log,
package-input-seal-test.log, root-input-seal-test.log,
coldboot-input-seal.log, coldboot-input-seal/).
Private DTB, APK and root scratch trees removed. Actual production
driver build and final images remain #355-dependent.

### Exact selected DTB and prepared source reproduction (17:39 Warsaw)

The package gates now independently invoke the actual OpenWrt
Device/Build/dtb target in a private KDIR, with the selected
TARGET_PATH, normal image flags and exact LINUX_DIR. No reconstructed
compiler command, staged DTB substitution, config change or image
rebuild. The result must equal the supplied FIT-bound DTB byte-for-byte.
Both future 5G production NAND/RAM DTBs reproduced the previous
02fa8c3e / 040da132 hashes from the actual selected image rules.
The retained pre-recovery-IRQ DTB, a private changed model property
and a foreign kernel build path are rejected. The pinned coldboot
diagnostic DTB reproduces e407bb7046c1da564537e1fac08d3c19ea4c8f619f77c29b5b2b51962f1323ff
exactly using its own selected rule.

The downloaded archive is independently compared against the pinned
Git archive as before. Both gates additionally compare every original
path in the actual prepared package tree (before validation and again
at final admission): regular file content and Git executable bit,
directory type and symlink target. New files are rejected outside
the actual generated Kbuild output locations, recognized OpenWrt
stamps and package staging roots. Only the selected module's generated
modpost C file is allowed; injected Rust sources and unrelated modpost
sources are rejected. Real diagnostic prepared tree: 1164 original
paths including 1032 files. Private copy tests reject changed content,
changed executable bit, missing source, substituted symlink, extra
Rust source and extra modpost source. This checks prepared source
integrity, not a new independent full module compile.

Full original diagnostic qualification PASS with both checks, 129
authenticated APKs, 1011 root entries, unchanged root inventory digest
2ecc993c947c33597e6f0afc43558e943a32c298e5cb90554426461154e737e6,
and all four original coldboot FIT/kernel/config hashes unchanged.
ShellCheck error gate and focused real DTB/source tests pass. No
hardware access, no changes to the diagnostic source pin or artifacts.
All private scratch outputs removed. Evidence in
admissions/wave7-recovery-irqs-20261210/:
diagnostic-exact-dtb-test.log, production-selected-dtb-build.log,
prepared-source-test.log, coldboot-exact-source.log,
coldboot-exact-source/. Final production module remains #355-gated.
The coldboot kernel build directory itself now contains the RAM link
configuration (expected after initramfs build); did not attempt a
clean module rebuild against that changed normal build state.

### Production branch synchronization (18:02 Warsaw)

OpenWrt PR #63 merged as ceeca092fa (EDMA provider). The future
production branch is synchronized at 9df8b00833, incorporating the
new kernel patch 0510 and the #62 DTB changes. PR #62's previous
head passed the build-profile, duplicate, workflow-policy and host
harness checks, but became behind on #63 before its final gate.
The PR was updated to 9feeda5979; auto-merge remains enabled and
new-head checks are required. No gate was bypassed.

The real retained normal kernel is still pre-0510: CONFIG_QCOM_PPE=m,
none of the five new provider exports in Module.symvers. Patch
dry-run against its exact source succeeded for all five files
(edma.h, edma_ds.h, edma_ds.c, ppe.c, include/linux/soc/qcom/ppe_ds.h).
Actual #243 owner already qualified the ARM64 qcom-ppe.o link;
do not duplicate that compile. The #355 combined-arm64 job was
using the retained kernel source/metadata at 17:59 Warsaw.
OpenWrt's ordinary changed-patch prepare rule removes KERNEL_BUILD_DIR,
so defer that refresh until #355 relinquishes the current build
tree and the next required provider change (#64) is resolved.
Handoff: #355 issue comment 7593874816. The current #404 diagnostic
checkout, artifacts and source pin remain independent and untouched.
No physical lease or premature #272 publication.

## 2026-12-10 — independent direct-firmware diagnostic refresh

Recovered the full #272 package gate history through 27393a2a onto
main e16236cf. The newly qualified #355 minimal diagnostic source is
`a7ec8b6f61dbee0da8c16b689d65226b1e496a07` on remote
`refs/heads/integration/wave7-coldboot-direct-20261210`, based on the
historically booted b422395b. It replaces fallback firmware lookup with
direct lookup and adds early probe diagnostics; previous actual ARM64
coldboot qualification passed 2847 stack frames, maximum 2032 bytes.
Do not treat that standalone .ko as the actual new package input.

New separate OpenWrt branch `wave7-coldboot-direct-20261210`, commit
`f3b470d063`, includes the offline/wired-ready late sysfs seal and
panic=0 diagnostic policy from 9ea47de654. The source and independently
regenerated DFS vendor archive hashes are respectively
`4d0324a79de6474a7d089b8fc94595e6b455cbd3980069457d6564632575d44d` and
`d6aa151c513471b0c1d00488951c961330537393fa7fbf546ec726579c61816e`.
The immutable OpenWrt pin names the precise integration ref; the gate
observes its remote head, fetches that commit without updating shared
FETCH_HEAD, requires ancestry and records the head/ref in the receipt.
No alternate or local-only history is accepted. Real temporary Git
remote tests cover valid exact/ancestor candidates, unrelated remote
branch, local-only commit, duplicate/absent/wildcard/production/missing
ref. Actual historical prepared-source inventory and negative mutations
pass again (1164 paths). ShellCheck passes with sourced files linted
independently. The old diagnostic retains its original gate and pin.

Separate build root: /home/jan/projects/wave7-coldboot-direct-20261210.
Original build state copied, absolute links to old root redirected and
verified absent, copied old FIT and obsolete native/DFS APKs removed
from the new root only. Original four historical FIT hashes reverified.
OpenWrt defconfig unchanged (unrelated preexisting feed Kconfig
recursive-dependency diagnostics). New normal kernel compile invoked
through the actual OpenWrt target rule, managed sccache, job
job_565d19ad55a2; the ordinary prepare rule chose a fresh kernel tree.
The actual aarch64 DFS APK and corrected base-files APK compiled.
Base-files direct-rule retry uses exact getver.sh revision
r0+39531-f3b470d063 and source date epoch 1796929699 rather than an empty
revision. Evidence directory:
/home/jan/build/wireless-redox/quality/coordinator-20261205/admissions/wave7-coldboot-direct-20261210.

Complete new kernel, kernel package refresh, actual native Kbuild/APK,
root installation, linked RAM FIT and full admission remain required
before handing the new image to #404. No physical deployment and no
changes to the historical image or production build tree.

### Corrected runtime-policy source and target userspace admission

The new diagnostic gate now reads all six original tracked lifecycle
entries from the exact OpenWrt commit (init/rc.d and lib/functions/preinit)
and compares installed regular-file bytes, executable modes and the
service symlink target independently of signed package/root replay.
The current actual signed base-files APK passes; the original signed
base-files APK is rejected against f3b470d063. The same test rejects
modified bytes, wrong mode, replaced regular file by symlink, redirected
service and disabled service. Both original archive signatures pass.

The new native package's actual Prepare rule extracted a7ec8b6f;
independent Git/archive/prepared source inventory and real mutation
regressions pass again for all 1164 paths. Target ARM64 BusyBox 1.38.0
under qemu-user executes the new late-seal policy from the actual
signed base-files APK in a temporary copy of the historical root.
All external identity parser utilities use installed target BusyBox;
only IP-address and mount effects are mocked, with actual ip option
syntax separately executed read-only. Missing wired readiness/address,
running UserPD, active watchdog, failed and ineffective remount and
consumed attempt are rejected. Successful seal clears panic to zero,
verifies read-only mount and does not reserve the attempt; one-shot
admission and actual iw/hostapd/supplicant feature tests also pass.
Initial test harness variable shadowing under ash was corrected by
using a distinct emulator image-root variable; no production change.
Temporary copies removed. Logs: boot-policy-source-test.log,
new-source-inventory-test.log, target-busybox-seal-test-retry.log.
Repeat on the complete new installed root before full FIT admission.

### Independent diagnostic host-verifier pin

The corrected coldboot FIT built from OpenWrt f3b470d063 uses
the exact same linked root and source identity throughout admission.
Host-only verification is separately versioned: the OpenWrt
regulatory verifier must be extracted from an explicit full commit
in published OpenWrt main history. The diagnostic gate records
that commit, observed remote main head, and exact script hash with
its immutable input receipt, then checks the linked root immediately
after the regulatory verifier and again at the end of admission.

OpenWrt #61 (96743e13a10f605c44cd55fd268c939a763976a0) makes the
regulatory database query read-only via APK --no-cache. The old
image-source verifier created two empty cache directories after
independent root replay, correctly rejected by the final inventory
check. Do not ignore cache paths or change the image source pin
to fix host-only verification. For an already-linked artifact,
restore only demonstrably verifier-created empty directories whose
removal reproduces the original whole-root inventory, then perform
the complete admission anew with the fixed published host verifier.

The diagnostic command now requires the additional explicit
OPENWRT_HOST_VERIFIER_REV argument immediately before EVIDENCE_DIR;
the input receipt includes the exact host verifier bytes and
provenance. No change to the compiled image or its source pin is
implied by a host-verifier revision.

### Production ABI refresh and installed-source admission (2026-12-10)

Recovered the diagnostic package qualification checkpoint 1814cf25.
The production OpenWrt branch now includes merged recovery IRQ #62
and EDMA provider #63–#68 at
3920fd303246b0c4c89b65b12650a391ce7cc62c. Its build identity is
r39548-3920fd3032, source epoch 1796942615. The intermediate
26632d3496 build was stopped before kernel completion when #68 merged.
The old 0713 kernel tree remains intact for concurrent native-driver
workers. The isolated production build is under
/home/jan/build/wireless-redox/quality/production-wave7-20261210/openwrt;
normal OpenWrt target compilation uses the managed sccache wrapper.
At checkpoint the compile has not yet linked the new kernel.
Do not use it as an ABI provider until normal-abi.sha256 and
the linked-provider-symbols receipt exist and verify.

Both image gates now independently compare the six committed boot-policy
entries to installed files, modes and symlink targets (ba655c5d).
Production and diagnostic source pins are checked against observed
remote history rather than local tracking refs (f62eb088).
The installed base-files version and unique DISTRIB_REVISION must
agree and resolve to the actual pinned OpenWrt object ID
(d8fa5b3e, 4da3747a). An immutable commit suffix is required, not a
recomputed upstream-relative numerical count.

Actual signed production and diagnostic base-files APK regressions pass
with wrong revision, duplicate revision, stale policy, wrong mode,
changed bytes and symlink controls rejected. The remote-provenance
subset passes 12 cases; actual prepared-source inventory passes all
1164 original paths and mutation controls. Full corrected diagnostic
RAM FIT admission passes with 129 authenticated APKs and all original
artifact hashes unchanged, including the installed-source gate.
Diagnostic FIT SHA256:
70b9ca4b9873991ebf7fa6f0692e9de7a69e58d427a02044acded27bc6964424.
Evidence: coordinator-20261205/admissions/wave7-production-abi-20261210,
including diagnostic-revalidation-revision, production-policy-revision-regression.log,
diagnostic-policy-revision-regression.log, production-remote-regression.log
and source-inventory-regression.log.

The production source pin still requires the published complete #354/#355
driver. Actual production APK, clean rebuild comparison and linked
NAND/RAM image admission remain mandatory before #272 publication.
No physical router action was taken for this checkpoint.

### Third diagnostic and production provider refresh (2026-12-11)

The third cold-boot-only diagnostic FIT, not a production image,
passed the complete actual signed package/root/FIT gate at OpenWrt
45d60d4cca354a781f4c04d7852121358d1ee74d and wireless
d51cc1e632dbdbd959db7b70e1e461ca3a94d11b (QRTR RCU and CE IRQ fixes).
FIT SHA256 c92e5d8ae68261ce8e7e6b472facc423d62e19440ea74d3b7242121c037c3817.
Independent recheck: all 23 original input and 132 archive/key hashes
pass, 129 authenticated APKs, 61 installed modules against 10189 linked
built-in exports, exact 1010-entry root replay
209f288d1b62a9a5766df1d62d2fb329340b22262dfc76a3e9d309a9dda612b4.
Actual target userspace and signed-root mutation regressions pass.
The package-inventory fixture now derives the missing native driver
from the actual resolved native/coldboot profile (34949159), excludes
the unselected alternative, and passes the complete signed APK identity,
kernel payload and ELF closure regression on both real profiles.
The diagnostic tree and linked artifacts are unchanged.
Handoff to #404: coordinator-20261205/admissions/
wave7-coldboot-next-20261211/physical-handoff, issue comment 7605754553.

The previously interrupted normal production build had not linked.
OpenWrt production branch ed38d9180d427200b0d5f5252c2f7912fb18409b
now includes published #69/#70 (VP queue profiles/reversible mapping
and backpressure queue ownership). Prepared-source EDMA provider
regression passes actual 662 read/319 write fault injections, all
four VP profiles, partial rollback, stale tokens, ring wrap,
simultaneous nodes, group retention and teardown.

Normal production build restarted in the existing isolated tree
/home/jan/build/wireless-redox/quality/production-wave7-20261210/openwrt,
managed sccache, pinned gate f7954884 and worker-run bf394b91,
worker wr-package-recover-20261211-0138. No duplicate compiler server.
Job job_1247616a0fbc is in normal kernel compilation, not qualified.
Evidence and sealed host scripts:
 /home/jan/build/wireless-redox/quality/coordinator-20261205/admissions/wave7-production-abi-20261211
The post-link verification decodes actual ARM64 PREL32 kernel and PPE
module export records; require exact equality to Module.symvers and
the 21 expected direct-switch GPL exports. Only admit the new provider
when build-stage=verified and normal-abi.sha256 verifies. Existing
diagnostic and prior production receipts remain separate. The native
production driver source pin and complete clean reproducible APK and
NAND/RAM admission still require #354/#355. No physical deployment.

### Wired management provider admission (2026-12-11)

The shared dynamic provider gate must independently qualify the PPE
Ethernet controller; the wireless ELF import graph alone cannot prove
management connectivity. Both image admissions require the real
QCOM_PPE provider and its normal autoload when modular. The production
profile requires kmod-qcom-ppe selected and installed; the coldboot
profile requires it selected, with the full authenticated root replay
proving installation. Built-in providers retain the normal shared
dynamic-provider rule. No presumed direct-switch imports are added to
the driver's APK dependency policy before the actual driver composition.

24 dynamic-provider checks passed against the third diagnostic's real
kernel config, modules and autoload lists, including missing PPE
selection/module, symlink, wrong module identity and omitted autoload.
Actual production config passes, deletion of kmod-qcom-ppe selection
fails. The entire signed third diagnostic FIT re-admission at 24ba377d
passed with the new gate, all original input hashes unchanged before
and after, identical root replay and module closure reports.
No image change or hardware operation. See
coordinator-20261205/admissions/wave7-production-abi-20261211/
wired-diagnostic-revalidation and wired-provider-regression.log.

OpenWrt PR #71 (4bc45b76) supplies reusable exact linked provider
verification, with the real Kbuild common-object vermagic and full
GPL/namespace policy. ARM64 fixture, entire local Wave7 harness and
actual diagnostic QRTR provider pass. The original protected normal
production build remains pinned to ed38d918 and its sealed initial gate;
apply the new independent checks after linking, not by changing the
source or gate of the active command.

### Durable production and root receipts (2026-12-11)

The complete production entry point is
`scripts/target-kbuild-qualification.sh wave7-production-package`.
Its existing real emitted NAND extraction and independently linked RAM
FIT verification remain mandatory. The final argument is now a new
evidence directory rather than an existing scratch directory. The
inner package/root gate emits `package/status=verified-production-package-root`;
only the outer gate may emit `status=verified-production-nand-ram`,
after all subsequent userspace checks, the final exact NAND root
inventory recheck, external APK/source/input hash verification and
receipt sealing. A failed gate leaves incomplete status. Do not interpret
a package-root receipt as NAND/RAM acceptance.

Retained records include linked module closure, authenticated installed
identities, stable original APK/public-key hashes, root inventory and
replay, selected packages and kernel payload, source and verifier
revision/hash receipts, actual image metadata and inode list, userspace
ELF closure, wpad/supplicant/iw versions and runtime library inventory.
Verifier hashes are relative to the pinned wireless scripts directory.
The final receipt manifest is relative to the evidence directory.
Extracted images, copied APK payloads and private replay trees are cleaned
by the original temporary directory owners. The shared root receipt
retains external hashes without depending on the temporary image database
and key paths (those are bound by the exact root inventory).

Integration e2080766 / 72e66016: the complete third diagnostic FIT
re-admission passed with the shared receipt path. The stable manifest
contains 129 authenticated APKs and the public key (130 hashes).
Original input hashes unchanged; root and module closure JSON identical.
Actual signed-root regression
`scripts/tests/wave7-root-replay.sh OPENWRT KERNEL VERIFIED_IMAGE_ROOT SCRATCH`
passed, including a late account-file mutation rejected before durable
receipt output and successful verification after private root deletion.
ShellCheck passes. Evidence under
coordinator-20261205/admissions/wave7-production-abi-20261211/
durable-diagnostic-receipt, durable-diagnostic-revalidation.log and
durable-root-regression.log. These are diagnostic/shared-path results,
not final production image acceptance.

Original production kernel continues in its protected user systemd
unit with ed38d918 source/config unchanged. Keep this integration branch
separate until the active build releases the worker lock. Do not repin
or rebuild the admitted diagnostic image.

### Fourth isolated monitor diagnostic admitted (2026-12-11 04:05 CET)

The protected normal production ABI build finished successfully:
10636 built-in exports match Module.symvers and all 21 required GPL
direct-switch exports were independently verified. Original ABI hashes
were rechecked. This is not a production image acceptance.

Fourth coldboot-only diagnostic verified at exact wireless
8078400feeae969295bc37fc37aa4bec77617738 and OpenWrt
49b23401473f526691e7d652d7ecda741c2753ba. Only the monitor first-fault
and HTT low-watermark word-unit changes distinguish the wireless
source from the third trial. The actual signed packages, linked
provider closure, target userspace, exact RAM root and DTB replay,
kernel policy and FIT layout passed. Root replay: 1010 entries, zero
differences, inventory SHA256
fe4989a575b79ce7c345ca39aad390ed1fddfaa31a7beb4a9adc6f54d9baff02.
FIT: 17367040 bytes, SHA256
097507437b3636c5705ace81ab00cd4ba1904edd1b1727af4db301704a7919fe.
Installed module SHA256
d900e79916ddd18ba7bde91c8ee01769b88c790681995b880bf5fdaac5717529.
Durable evidence and exact physical-handoff:
coordinator-20261205/admissions/wave7-coldboot-fourth-20261211.
Final status verified-diagnostic-ram. Third original artifacts and
complete root separately archived, with 151 exact input files and
original hash manifest verified before and after the fourth build.
No production runtime recovery, radio, or traffic result implied.

### Rapid retained-FIT development module builds (2026-12-11)

The fourth FIT's physical parser failure was isolated to the terminal
status marker and MRV length contract. The first corrected RAM module
(e36b0750) subsequently registered both native PHYs and continued RX
monitor processing; #404 retains the actual physical session. For
further development, do not repin/rebuild the entire FIT merely to
change Rust driver code. Use the same admitted kernel ABI and original
immutable image module as witnesses:

```sh
scripts/wave7-development-module.sh PROFILE OPENWRT KERNEL \
    ADMISSION_DIR ORIGINAL_MODULE SOURCE_REV NEW_EVIDENCE_DIR
```

PROFILE is one of coldboot, powered-reo or powered-idle. This selects the
exact committed source using Git archive, invokes the original OpenWrt
KERNEL_MAKE with the corresponding cold-only mode and a private MO directory, applies the real 2048-byte stack gate, and emits the
uncompressed debug-stripped module, original linked build-ID note,
source/kernel receipts and hashes. The four ABI inputs must exactly match the single completed admission
receipt before and after the build. No package pin,
FIT, staging partition, or hardware state is changed. The development
receipt is deliberately distinct from a signed image admission. The
#404 coldboot-dev-start command owns actual deployment.

Actual e36b0750 reproduction against the fourth admitted RAM kernel:
all 2870 measured ARM64 frames <=2048 B (module 1216/max2032,
ath12k 880/max1952, mac448/max1744, cfg253/max1456, ieee73/max544).
Original four ABI hashes and installed image module hash unchanged.
The contract test accepts the linked result, rejects changed/missing ABI
inputs and mutable source names before compilation. ShellCheck passes.
New binary hash a2b3443702f8857989954cf58dab9007b57fcb18d8f73a96c6f64b99a1cbc946;
linked note hash 5b66655bd367d13095850090fd3aa13079249330a0e75a13bfd29f40301bbca6.
This is a new development build, not a byte-identical reproduction of
the module actually running on the router. Its disposable binary was
removed after qualification. Logs and receipts in
coordinator-20261205/admissions/wave7-development-helper-20261211-0501.

The sealed normal-production OpenWrt ed38d918 provider already contains
the actual 0511 no-bounce DMA patch, header, implementation and linked
GPL export dma_map_page_no_bounce (Module.symvers line 863). The existing
normal-abi.sha256 receipt was reverified without rebuild. #354 received
the exact normal kernel path (issue comment 7609246958); do not use the
older retained 0713 diagnostic provider for the powered/PPE composite.
The production module entry remains gated by #354/#355; no premature
release source pin change.

### Retained development profiles and linked image closure (07:13 CET)

The current helper additionally requires the original completed
diagnostic admission directory. It binds the admitted OpenWrt revision,
original linked RAM ELF and flat image, original installed module,
resolved configuration and four Kbuild ABI witnesses. The actual
Kbuild Rust command must select exactly the requested cold-only
profile. The complete original installed module inventory is copied to
disposable scratch with precisely one replacement; the original
linked-ELF dependency auditor verifies all imports, GPL/namespace
policies and provider identities. Every other module record and the
linked kernel receipt must equal the original admission, even when
the diagnostic has a different module name. No duplicate radio owner.

- eb2b2d77, actual e36b0750 coldboot link: 2870 frames max2032/2048,
  61 modules, 10189 linked built-in exports, 327 original driver imports.
  All contract cases pass; module SHA256
  8671d6f6ec9edb3b79fe53d8cd679108c77ac7a83f2b081d33882af737e0b7c5,
  note f7f0b2b7ebaffed81233d475249b5d9f5bded25f98a146ee964292f056280d9e.
  Evidence coordinator-20261205/admissions/wave7-development-closure-20261211-0619.
- cbdc4b3d, actual 7976e7bce72356da77f5de19d9e5b20889c98bd3 powered-idle
  link: cold_boot=1, powered_diagnostic=1, powered_idle_trial=1 verified
  from the actual compiler invocation. 3340 frames max2032/2048
  (module1597, ath12k969, mac448, cfg253, ieee73), 61 modules,
  10189 linked built-in exports, 335 driver imports (165 GPL-only).
  All other original provider records identical; no autoload alias,
  dependencies or unload support. Contract and ShellCheck pass.
  Module SHA256 66d5be340a4923620366b6f3a85eb3fa3134a7070acf9dac53ad5ff85133db24,
  note b78f209fb0ee2d41cd9a70cb63f0c70adf9885bb6e3e96f4ccb84ab18d68e2da.
  Exact stripped artifact and receipts:
  coordinator-20261205/admissions/wave7-development-powered-idle-20261211-0710.

The powered-idle module is qualified for a separately supervised
development attempt, not a physical idle/fence result. #404 owns the
retained hardware epoch and must use its appropriate one-shot loader.
No new FIT, NAND operation, source pin or physical action was performed.

### Exact MLO startup successor and complete development-profile qualification

The initial powered-idle physical attempt on 7976e7bc reached both native
radio runtime states, then failed RXDMA/REO Topology(Unpaired), before any
REO cache restoration or idle request. See #354 physical handoff comment
7613136499. Do not reuse the previous artifact as a corrected candidate.

All three original retained-kernel build profiles now pass their actual
Kbuild, closure and contract gates (coldboot e36b0750: 2870 frames,
327 imports; powered-reo 5b5d23ac: 3252 frames, 335 imports;
powered-idle 7976e7bc: 3340 frames, 335 imports). All retain 61 module
records and 10189 linked exports, maximum frame 2032 bytes. Duplicate
coldboot and REO binaries removed; receipts remain in admissions/
wave7-development-{coldboot,powered-reo}-20261211-0729.

Admission re-run at 8663a808 persisted the original four Kbuild ABI
witnesses under admissions/wave7-coldboot-abi-receipt-20261211-0724.
Module and userspace closure, original package archives and installed
files, and root replay reports are byte-identical to the fourth FIT's
original admission. Only the host verifier receipt location and newer
remote-main witness differ in its input manifest.

The exact corrective MLO startup candidate a0d8484920590ba78fa6ec7a0be4035e9f4087a1
successfully links in powered-idle mode against the retained fourth RAM
kernel. All 3380 emitted frames <=2048 B (1617 module/max2032,
989 ath12k/max1952, 448 mac80211/max1744, 253 cfg80211/max1456,
73 ieee80211/max544). All 335 driver imports resolved, 165 GPL-only;
original 61-module closure and 10189 kernel exports qualified, all
other original module records unchanged. All development contract tests
pass. Original source, ABI, installed module and admission hashes pass.

- Module SHA256 b294c59b14b0cdf3a8c56e912e826158057051bf6294c91636177f924e2fd246
- Linked note SHA256 4581a8787b020dc9b338f6698d62b29005adda8e4b727a80a8701678c82e9d54
- Evidence and artifact: coordinator-20261205/admissions/wave7-development-mlo-startup-20261211-0912.

This is independent linked-artifact qualification of a0d84849, not a
substitute for the #354 owner's focused MLO behavior tests or the #404
physical one-shot admission. If the owner changes the source revision,
rebuild from that exact revision. Current Wave7 epoch untouched.

Reconciled package/tooling on main 32d64f12, all Wave7 scripts and test
scripts pass ShellCheck after moving shared function initialization
before fixture assignments (217f59ea). Re-ran actual provider contract
24/24, independently rebuilt selected DTB, signed 1010-entry root replay
(including mutated-root negatives), and ARM64 BusyBox/iw userspace test.
All pass; logs admissions/wave7-packaging-regression-20261211-0914.
No additional full FIT rebuild. Production release pin remains gated
by the concrete native entry and physical DMA-fence owners.

### Single admission and full source/package regression (09:40 CET)

The development helper now reads the exact four ABI witnesses directly
from one completed diagnostic admission (ded8ebc4); it rejects an absent,
changed, missing or additional witness before any build. The prior
separate ABI argument is removed. Actual 8bdbc0c9 powered-idle build
against the re-admitted fourth kernel passed all 3380 stack frames,
61 original module closure entries, 10189 linked exports, 335 imports
and the expanded contract. Module SHA256
93e4d4bd407cae1733692c0418a0fbfc437635a063359c782e95f56ab1051090,
note 653a61f37a1bee5b8b777f6a6ab469196261e545deaa66e653b0876f39022c9a.
Evidence admissions/wave7-development-mlo-receipts-20261211-0922.
The prior a0d84849 artifact was superseded and removed, retaining its
original qualification receipt. The later cda9f06a owner correction
prevents raw hardware MLO commands bypassing typed admission; use the
final exact qualified successor, not either earlier build.

Re-ran exact prepared source inventory (1166 original paths, generated
outputs separately qualified), real Kbuild build-ID and byte-for-byte
package stripping contracts, and actual signed APK inventory, identity,
kernel payload and ELF dependency closure against the original fourth
OpenWrt build. All pass, including the negative cases. Evidence:
admissions/wave7-package-source-regression-20261211-0937. The normal
production provider ed38d918 already includes 10636 linked built-in
exports and the complete 21-export PPE direct-switch surface, in
addition to the no-bounce DMA API; existing sealed provider receipt
remains the appropriate normal ABI for the current production owner.

### Final typed MLO command ownership successor (09:42 CET)

Exact cda9f06a3aaf322327158372976925e7164ea1e1 retained fourth ABI
powered-idle build passes the same complete single-admission gate:
3380/3380 frames <=2048 B, module max2032/driver max1952, 61 original
module records, 10189 linked exports, 335 driver imports (165 GPL-only),
all original ABI and admission hashes unchanged. All development
contract cases pass. #354's exact-source focused log confirms 193/193
hosted tests, with only two test-function length lint findings.

- Module SHA256 57f792424d539a50b37b3f626669cd809e6af75bb6907016f05ce82494f14f5a
- Linked note SHA256 ca1310e85e0b6c61b63d1df83d06f5ad0930441de225f3fc90b0ab2afd041222
- Artifact and receipts: admissions/wave7-development-mlo-ownership-20261211-0936.

Handoff #354 comment 7614992592, #404 comment 7614993440. Earlier
8bdbc0c9 binary removed; receipt retained. If the remaining Clippy fix
is test-only, do not rebuild this qualified exact native source solely
for a new test commit. Original retained FIT and parked hardware epoch
untouched. Actual powered REO/idle outcome remains physical work.
