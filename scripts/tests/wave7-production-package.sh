#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Exercise the acceptance boundary using real OpenWrt build metadata and
# the actual Wave7 boot parser. These are negative/contract tests, never a
# substitute for a concrete built production APK or physical acceptance.
set -euo pipefail
if [[ ${1:-} == --module-package-dependencies && $# == 4 ]]; then
    # Use a completed real image admission and its real signed APK set.
    # Only the disposable index is changed for metadata fault injection;
    # neither the original signed archives nor linked ELF are modified.
    dep_tree=$(realpath -e "$2")
    dep_admission=$(realpath -e "$3")
    dep_scratch=$(realpath -e "$4")
    test "$(cat "$dep_admission/status")" = verified-diagnostic-ram
    # shellcheck source=scripts/wave7-production-package.sh
    source "$(dirname "$(realpath "$0")")/../wave7-production-package.sh"
    work=$(mktemp -d "$dep_scratch/module-package-contract.XXXXXXXX")
    trap 'rm -rf -- "$work"' EXIT
    apk="$dep_tree/staging_dir/host/bin/apk"
    repo="$dep_tree/staging_dir/packages/qualcommbe"
    arch=$(sed -n 's/^CONFIG_TARGET_ARCH_PACKAGES="\(.*\)"$/\1/p' "$dep_tree/.config")
    mkdir "$work/keys"
    cp "$dep_tree/public-key.pem" "$work/keys/"
    cp "$dep_admission/"{installed-identities,installed-archives.sha256,kernel-payload.expected} "$work/"
    check_module_package_dependencies "$apk" "$repo" "$work/keys" "$work" "$arch" \
        "$dep_admission/module-closure.json" "$work/report.json"
    # The linked nf_flow_table_inet module requires nft_core through
    # kmod-nf-flow; a direct-dependency-only implementation rejects it.
    jq -e 'any(.solutions[]; .consumer=="kmod-nft-offload" and
        (.required_providers|index("kmod-nft-core")!=null) and
        any(.selected[]; .name=="kmod-nft-core"))' "$work/report.json" >/dev/null
    index="$work/module-package-solve/packages.adb"
    graph="$work/module-package-solve/graph.json"
    "$apk" adbdump "$index" > "$work/index.txt"
    # A complete image still has MHI, and the original linked closure is
    # unchanged. Remove the genuine package dependency, leaving the
    # provider available in the private index. The individual solve must
    # now reject the otherwise perfectly loadable image module.
    awk '
        /^  - name:/ { selected=($3=="kmod-qrtr-mhi") }
        selected && /^      - kmod-mhi-bus$/ { removed++; next }
        { print }
        END { exit removed!=1 }
    ' "$work/index.txt" > "$work/missing.txt"
    "$apk" adbgen "$work/missing.txt" > "$work/missing.adb"
    mkdir "$work/missing"
    if solve_package_dependencies "$apk" "$work/missing.adb" "$work/keys" \
        "$work/installed-identities" "$arch" "$work/missing" "$graph" "$work/rejected.json" \
        > "$work/rejected.log" 2>&1; then
        echo 'A missing cross-package module dependency was accepted' >&2
        exit 1
    fi
    rg -Fq 'package dependency missing: kmod-qrtr-mhi -> kmod-mhi-bus' "$work/rejected.log"
    # Exercise the original solver's versioned virtual provider selection;
    # do not require a literal dependency on the concrete package name.
    mhi_version=$(awk -F '\t' '$1=="kmod-mhi-bus" {print $2}' "$work/installed-identities")
    awk -v version="$mhi_version" '
        /^  - name:/ { owner=$3 }
        owner=="kmod-mhi-bus" && /^      - kmod-mhi-bus-any$/ {
            print "      - wave7-mhi-virtual=" version; changed++; next
        }
        owner=="kmod-qrtr-mhi" && /^      - kmod-mhi-bus$/ {
            print "      - wave7-mhi-virtual=" version; changed++; next
        }
        { print }
        END { exit changed!=2 }
    ' "$work/index.txt" > "$work/virtual.txt"
    "$apk" adbgen "$work/virtual.txt" > "$work/virtual.adb"
    mkdir "$work/virtual"
    solve_package_dependencies "$apk" "$work/virtual.adb" "$work/keys" \
        "$work/installed-identities" "$arch" "$work/virtual" "$graph" "$work/virtual.json"
    cmp "$work/report.json" "$work/virtual.json"
    # The linked digest must be the exact payload digest, not only the
    # name of an installed module. Alter the receipt, never the ELF.
    sed -E '/qrtr-mhi\.ko/s/\t[0-9a-f]{64}\t/\t0000000000000000000000000000000000000000000000000000000000000000\t/' \
        "$work/kernel-payload.expected" > "$work/wrong-payload"
    if module_package_graph "$dep_admission/module-closure.json" "$work/wrong-payload" > "$work/rejected.log" 2>&1; then
        echo 'A different linked module digest was accepted' >&2
        exit 1
    fi
    rg -Fq 'linked module lacks exact signed package owner' "$work/rejected.log"
    # The index generation uses only the exact admitted installed
    # archives. Reproduce the original complete package dependency graph.
    echo WAVE7_REAL_MODULE_PACKAGE_DEPENDENCY_CLOSURE_PASS
    exit 0
fi
if [[ ${1:-} == --userspace-package-dependencies && $# == 7 ]]; then
    # The complete real package set has the module available even if its
    # owning script package fails to declare it. Use the actual target
    # compiler and APK solver, then change only a disposable index.
    test_apk=$(realpath -e "$2")
    test_root=$(realpath -e "$3")
    test_repo=$(realpath -e "$4")
    test_keys=$(realpath -e "$5")
    test_arch=$6
    test_scratch=$(realpath -e "$7")
    test_scripts=$(dirname "$(realpath "$0")")/..
    # shellcheck source=scripts/wave7-production-package.sh
    source "$test_scripts/wave7-production-package.sh"
    work=$(mktemp -d "$test_scratch/userspace-package-contract.XXXXXXXX")
    trap 'rm -rf -- "$work"' EXIT
    check_installed_package_identities "$test_apk" "$test_root" "$test_repo" "$test_keys" "$work"
    cut -f1 "$work/installed-identities" > "$work/selected"
    uv run --offline --no-project python -B "$test_scripts/wave7-userspace-closure.py" \
        "$test_root" "$work/selected" "$work/closure.json"
    check_userspace_package_dependencies "$test_apk" "$test_root" "$test_repo" "$test_keys" \
        "$work" "$test_arch" "$work/closure.json" "$work/qualified.json"
    jq -e 'any(.edges[]; .consumer=="hostapd-common" and
        .provider=="ucode-mod-rtnl" and .kind=="ucode-import" and
        .file=="usr/share/hostap/common.uc" and .dependency=="usr/lib/ucode/rtnl.so")' \
        "$work/qualified.json" >/dev/null
    jq -e 'any(.edges[]; .consumer=="wpad-basic-mbedtls" and
        .provider=="ucode-mod-ubus" and .kind=="ucode-require" and
        .file=="usr/share/hostap/hostapd.uc" and .dependency=="usr/lib/ucode/ubus.so")' \
        "$work/qualified.json" >/dev/null
    jq -e 'any(.edges[]; .consumer=="wpad-basic-mbedtls" and
        .provider=="wpad-basic-mbedtls" and .kind=="embedded-ucode-script" and
        .file=="usr/sbin/hostapd" and .dependency=="usr/share/hostap/hostapd.uc")' \
        "$work/qualified.json" >/dev/null
    "$test_apk" adbdump "$work/userspace-package-solve/packages.adb" > "$work/index.txt"
    # Remove one declared dependency from each real package independently.
    # Both providers remain installed in the original root and repository.
    for pair in hostapd-common:ucode-mod-rtnl wpad-basic-mbedtls:ucode-mod-ubus; do
        consumer=${pair%:*}
        provider=${pair#*:}
        awk -v consumer="$consumer" -v provider="$provider" '
            /^  - name:/ { selected=($3==consumer) }
            selected && $0=="      - " provider { removed++; next }
            { print }
            END { exit removed!=1 }
        ' "$work/index.txt" > "$work/missing.txt"
        "$test_apk" adbgen "$work/missing.txt" > "$work/missing.adb"
        mkdir "$work/$consumer"
        if solve_package_dependencies "$test_apk" "$work/missing.adb" "$test_keys" \
            "$work/installed-identities" "$test_arch" "$work/$consumer" \
            "$work/userspace-package-solve/graph.json" "$work/rejected.json" \
            > "$work/rejected.log" 2>&1; then
            echo "A missing dependency $consumer -> $provider was accepted" >&2
            exit 1
        fi
        rg -Fq "package dependency missing: $consumer -> $provider" "$work/rejected.log"
        cat "$work/rejected.log"
    done
    # The root never changed. Its compiler/loader audit still passes;
    # the failures must come from the independent dependency solves.
    echo WAVE7_REAL_UCODE_PACKAGE_DEPENDENCY_CLOSURE_PASS
    exit 0
fi
providers_only=0
if [[ ${1:-} == --providers-only && $# == 4 ]]; then
    providers_only=1
    kernel_config=$(realpath -e "$2")
    provider_root=$(realpath -e "$3")
    test_scratch=$(realpath -e "$4")
elif (( $# == 7 )); then
    test_config=$(realpath -e "$1")
    native_config=$(realpath -e "$2")
    boot_script=$(realpath -e "$3")
    fixture_metadata=$(realpath -e "$4")
    kernel_config=$(realpath -e "$5")
    provider_root=$(realpath -e "$6")
    test_scratch=$(realpath -e "$7")
else
    echo "usage: $0 RESOLVED_DIAGNOSTIC_CONFIG RESOLVED_NATIVE_CONFIG BOOT_SCRIPT REAL_DIAGNOSTIC_APK_ADBDUMP KERNEL_CONFIG REAL_PROVIDER_IMAGE_ROOT SCRATCH" >&2
    echo "       $0 --providers-only KERNEL_CONFIG REAL_PROVIDER_IMAGE_ROOT SCRATCH" >&2
    echo "       $0 --module-package-dependencies OPENWRT VERIFIED_COLD_BOOT_ADMISSION SCRATCH" >&2
    echo "       $0 --userspace-package-dependencies APK ROOT REPOSITORY KEYS ARCH SCRATCH" >&2
    exit 2
fi
# shellcheck source=scripts/wave7-production-package.sh
source "$(dirname "$(realpath "$0")")/../wave7-production-package.sh"
work=$(mktemp -d "$test_scratch/native-wave7-contract.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM
count=0
pass() {
    ( "$@" )
    count=$((count+1))
}
reject() {
    local reason=$1
    shift
    local status
    set +e
    ( set -e; "$@" ) > "$work/rejected" 2>&1
    status=$?
    set -e
    if (( status == 0 )); then
        printf 'unexpected acceptance: %s\n' "$reason" >&2
        exit 1
    fi
    count=$((count+1))
}
test_dynamic_providers() {
    # Actual target modules and actual stock autoload lists exercise dynamic
    # provider availability. No fake ELF or mocked modinfo.
    providers="$work/providers"
    mkdir -p "$providers/etc" "$providers/lib"
    cp -a "$provider_root/lib/modules" "$providers/lib/"
    cp -a "$provider_root/etc/modules.d" "$provider_root/etc/modules-boot.d" "$providers/etc/"
    mapfile -t releases < <(find "$providers/lib/modules" -mindepth 1 -maxdepth 1 -type d)
    test "${#releases[@]}" -eq 1
    release=${releases[0]##*/}
    moddir="$providers/lib/modules/$release"
    pass check_dynamic_providers "$kernel_config" "$providers" "$release"
    for feature in QRTR QRTR_SMD QRTR_MHI MHI_BUS CRYPTO_CMAC QCOM_PPE; do
        sed "/^CONFIG_$feature=[ym]$/d" "$kernel_config" > "$work/bad.kernel"
        reject "missing $feature" check_dynamic_providers "$work/bad.kernel" "$providers" "$release"
    done
    for name in qrtr qrtr-smd qrtr-mhi mhi cmac qcom-ppe; do
        mv "$moddir/$name.ko" "$work/saved.ko"
        reject "missing $name module" check_dynamic_providers "$kernel_config" "$providers" "$release"
        ln -s "$work/saved.ko" "$moddir/$name.ko"
        reject "symlink $name module" check_dynamic_providers "$kernel_config" "$providers" "$release"
        rm "$moddir/$name.ko"
        mv "$work/saved.ko" "$moddir/$name.ko"
    done
    mv "$moddir/qrtr-mhi.ko" "$work/saved.ko"
    cp "$moddir/qrtr-smd.ko" "$moddir/qrtr-mhi.ko"
    reject wrong-provider check_dynamic_providers "$kernel_config" "$providers" "$release"
    rm "$moddir/qrtr-mhi.ko"
    mv "$work/saved.ko" "$moddir/qrtr-mhi.ko"
    mv "$providers/etc/modules.d/qrtr-mhi" "$work/saved.autoload"
    reject absent-transport-autoload check_dynamic_providers "$kernel_config" "$providers" "$release"
    # A built-in transport needs no module or autoload path.
    sed 's/^CONFIG_QRTR_MHI=m$/CONFIG_QRTR_MHI=y/' "$kernel_config" > "$work/builtin.kernel"
    mv "$moddir/qrtr-mhi.ko" "$work/saved.ko"
    pass check_dynamic_providers "$work/builtin.kernel" "$providers" "$release"
    mv "$work/saved.ko" "$moddir/qrtr-mhi.ko"
    mv "$work/saved.autoload" "$providers/etc/modules.d/qrtr-mhi"
    # PPE has no wireless protocol alias, but the normal Ethernet
    # module autoload must survive the package/image selection.
    mv "$providers/etc/modules.d/qcom-ppe" "$work/saved.autoload"
    reject absent-wired-autoload check_dynamic_providers "$kernel_config" "$providers" "$release"
    mv "$work/saved.autoload" "$providers/etc/modules.d/qcom-ppe"
    mv "$moddir/qcom-ppe.ko" "$work/saved.ko"
    cp "$moddir/qrtr.ko" "$moddir/qcom-ppe.ko"
    reject wrong-wired-provider check_dynamic_providers "$kernel_config" "$providers" "$release"
    rm "$moddir/qcom-ppe.ko"
    mv "$work/saved.ko" "$moddir/qcom-ppe.ko"
}
if (( providers_only )); then
    test_dynamic_providers
    printf 'Wave7 dynamic provider acceptance contract: %d checks passed\n' "$count"
    exit 0
fi
pkg=kmod-wireless-redox-ath12k
module=wireless_ath12k_native

# Both inputs come from real OpenWrt Kconfig resolution.
rg -Fxq 'CONFIG_PACKAGE_kmod-wireless-redox-qualification=m' "$test_config"
cp "$native_config" "$work/native.config"
pass selected_profile "$work/native.config" "$pkg"
reject diagnostic-only selected_profile "$test_config" "$pkg"
sed '/^CONFIG_TARGET_qualcommbe_ipq53xx_DEVICE_acer_wave7_native=y$/d' "$work/native.config" > "$work/bad.config"
reject missing-native-profile selected_profile "$work/bad.config" "$pkg"
for symbol in CONFIG_TARGET_MULTI_PROFILE CONFIG_TARGET_PER_DEVICE_ROOTFS CONFIG_TARGET_ROOTFS_INITRAMFS_SEPARATE CONFIG_TARGET_qualcommbe_ipq53xx_DEVICE_acer_wave7 CONFIG_TARGET_qualcommbe_ipq53xx_DEVICE_acer_wave7_native_coldboot; do
    cp "$work/native.config" "$work/bad.config"
    printf '%s=y\n' "$symbol" >> "$work/bad.config"
    reject "$symbol" selected_profile "$work/bad.config" "$pkg"
done
for required in TARGET_ROOTFS_SQUASHFS TARGET_ROOTFS_INITRAMFS TARGET_INITRAMFS_COMPRESSION_LZMA SIGNED_PACKAGES SIGNATURE_CHECK SIGN_EACH_PACKAGE; do
    sed "/^CONFIG_$required=y$/d" "$work/native.config" > "$work/bad.config"
    reject "missing $required" selected_profile "$work/bad.config" "$pkg"
done
sed 's|^CONFIG_EXTERNAL_CPIO=.*|CONFIG_EXTERNAL_CPIO="/tmp/unrelated.cpio"|' "$work/native.config" > "$work/bad.config"
reject external-initramfs selected_profile "$work/bad.config" "$pkg"
for required in "$pkg" iw wifi-scripts wireless-regdb wireless-dfs-store wpad-basic-mbedtls hostapd-common \
    ucode-mod-nl80211 ucode-mod-rtnl ucode-mod-ubus kmod-qrtr kmod-qrtr-smd kmod-qrtr-mhi kmod-mhi-bus kmod-crypto-cmac kmod-qcom-ppe; do
    sed "/^CONFIG_PACKAGE_$required=y$/d" "$work/native.config" > "$work/bad.config"
    reject "missing $required" selected_profile "$work/bad.config" "$pkg"
done
for forbidden in kmod-ath12k kmod-ath kmod-cfg80211 kmod-mac80211 \
    kmod-qcom-qmi-helpers kmod-wireless-redox-qualification kmod-wireless-redox-ath12k-coldboot; do
    for selection in y m; do
        cp "$work/native.config" "$work/bad.config"
        printf 'CONFIG_PACKAGE_%s=%s\n' "$forbidden" "$selection" >> "$work/bad.config"
        reject "$forbidden=$selection" selected_profile "$work/bad.config" "$pkg"
    done
done
sed 's|^CONFIG_EXTERNAL_SCCACHE_COMMAND=.*|CONFIG_EXTERNAL_SCCACHE_COMMAND="/usr/bin/sccache"|' \
    "$work/native.config" > "$work/bad.config"
reject unmanaged-compiler selected_profile "$work/bad.config" "$pkg"

# A target configured to allow oversized C boundary frames must not pass.
pass check_kernel_frame_gate "$kernel_config"
sed 's/^CONFIG_FRAME_WARN=2048$/CONFIG_FRAME_WARN=4096/' "$kernel_config" > "$work/bad.kernel"
reject excessive-frame-threshold check_kernel_frame_gate "$work/bad.kernel"
sed '/^CONFIG_FRAME_WARN=/d' "$kernel_config" > "$work/bad.kernel"
reject missing-frame-threshold check_kernel_frame_gate "$work/bad.kernel"
sed 's/^CONFIG_WERROR=y$/# CONFIG_WERROR is not set/' "$kernel_config" > "$work/bad.kernel"
reject nonfatal-frame-warning check_kernel_frame_gate "$work/bad.kernel"

# Verify provider selection against the actual prepared kernel, including
# modular CMAC which does not appear as a static module symbol import.
pass check_kernel_crypto "$kernel_config"
for symbol in CRYPTO_AEAD CRYPTO_HASH CRYPTO_MANAGER CRYPTO_AES CRYPTO_CTR CRYPTO_CCM \
    CRYPTO_GCM CRYPTO_GHASH CRYPTO_LIB_AES CRYPTO_LIB_ARC4 CRYPTO_LIB_GF128MUL CRC32; do
    sed "s/^CONFIG_$symbol=y$/CONFIG_$symbol=m/" "$kernel_config" > "$work/bad.kernel"
    reject "non-built-in $symbol" check_kernel_crypto "$work/bad.kernel"
done
sed '/^CONFIG_CRYPTO_CMAC=[ym]$/d' "$kernel_config" > "$work/bad.kernel"
reject missing-cmac check_kernel_crypto "$work/bad.kernel"

test_dynamic_providers

# The board parser is authoritative; exercise malformed marker ownership
# and conflicting module autoload against that real script.
root="$work/root"
mkdir -p "$root/etc/wave7" "$root/etc/modules.d" "$root/etc/modules-boot.d"
marker="$root/etc/wave7/native-radio-policy"
printf '%s separate\n' "$module" > "$marker"
pass check_policy "$boot_script" "$root" "$module" separate
reject wrong-layout check_policy "$boot_script" "$root" "$module" group
printf '%s separate\nextra' "$module" > "$marker"
reject extra-line check_policy "$boot_script" "$root" "$module" separate
printf '%s separate' "$module" > "$marker"
reject missing-newline check_policy "$boot_script" "$root" "$module" separate
printf '%s separate\n' "$module" > "$marker"
mv "$marker" "$work/real-marker"
ln -s "$work/real-marker" "$marker"
reject symlink-marker check_policy "$boot_script" "$root" "$module" separate
rm "$marker"
mv "$work/real-marker" "$marker"
for dir in modules.d modules-boot.d; do
    for conflicting in "$module" wireless-ath12k-native ath12k ath12k_wifi7 cfg80211 mac80211 wireless_production_test wireless_redox_probe wireless_mt7925_probe wireless-future-native; do
        printf '%s debug=1\n' "$conflicting" > "$root/etc/$dir/90-bad"
        reject "$dir/$conflicting" check_policy "$boot_script" "$root" "$module" separate
    done
    rm "$root/etc/$dir/90-bad"
done
printf 'qrtr\n' > "$root/etc/modules.d/40-transport"
pass check_policy "$boot_script" "$root" "$module" separate
rm "$marker"
reject absent-marker check_policy "$boot_script" "$root" "$module" separate

# Parse a genuine APK dump. Payload names and install-script text must
# never be treated as package metadata. Duplicate info fields are errors.
test "$(apk_field name "$fixture_metadata")" = kmod-wireless-redox-qualification
test "$(apk_field license "$fixture_metadata")" = GPL-2.0-only
apk_list depends "$fixture_metadata" > "$work/deps"
rg -Fxq '!kmod-cfg80211' "$work/deps"
rg -Fxq '!kmod-mac80211' "$work/deps"
test "$(wc -l < "$work/deps")" -eq 3
count=$((count+1))
sed '/^info:$/a\  name: kmod-wireless-redox-ath12k' "$fixture_metadata" > "$work/bad.metadata"
reject duplicate-name apk_field name "$work/bad.metadata"
sed '/^  name: kmod-wireless-redox-qualification$/d' "$fixture_metadata" > "$work/bad.metadata"
reject no-info-name apk_field name "$work/bad.metadata"
printf 'paths:\n  name: kmod-wireless-redox-ath12k\n  depends:\n    - kmod-cfg80211\n' >> "$work/bad.metadata"
reject nested-name apk_field name "$work/bad.metadata"
apk_list depends "$work/bad.metadata" > "$work/bad.deps"
cmp "$work/deps" "$work/bad.deps"
count=$((count+1))

# A real Git history exercises the release boundary. A locally available
# checkpoint is not a published source, and ignored outputs are not edits.
source_repo="$work/source"
git init -q -b main "$source_repo"
printf 'build/\n' > "$source_repo/.gitignore"
printf 'published\n' > "$source_repo/driver.rs"
git -C "$source_repo" add .gitignore driver.rs
git -C "$source_repo" -c user.name=fixture -c user.email=fixture@example.invalid commit -qm published
published=$(git -C "$source_repo" rev-parse HEAD)
git init -q --bare -b main "$work/remote.git"
git -C "$source_repo" remote add origin "$work/remote.git"
git -C "$source_repo" push -q origin main
pass check_published_source "$source_repo" "$published"
pass check_clean_tree "$source_repo"
mkdir "$source_repo/build"
touch "$source_repo/build/output.ko"
pass check_clean_tree "$source_repo"
printf 'uncommitted source\n' > "$source_repo/new.patch"
reject untracked-source check_clean_tree "$source_repo"
rm "$source_repo/new.patch"
printf 'changed\n' >> "$source_repo/driver.rs"
reject modified-source check_clean_tree "$source_repo"
git -C "$source_repo" add driver.rs
git -C "$source_repo" -c user.name=fixture -c user.email=fixture@example.invalid commit -qm unpublished
unpublished=$(git -C "$source_repo" rev-parse HEAD)
reject unpublished-source check_published_source "$source_repo" "$unpublished"
pass check_clean_tree "$source_repo"
git -C "$source_repo" update-ref refs/remotes/origin/main "$unpublished"
reject locally-forged-tracking-ref check_published_source "$source_repo" "$unpublished"
git -C "$source_repo" push -q origin main
pass check_published_source "$source_repo" "$unpublished"
pass check_published_source "$source_repo" "$published"
git --git-dir="$work/remote.git" update-ref refs/heads/main "$published"
reject stale-tracking-ref-after-remote-rewind check_published_source "$source_repo" "$unpublished"
pass check_published_source "$source_repo" "$published"

printf 'Wave7 production package acceptance contract: %d checks passed\n' "$count"
