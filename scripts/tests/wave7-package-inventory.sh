#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Exercise installed-package admission against real signed target APKs.
set -euo pipefail
if [[ ${1:-} == --hostap-common && $# == 8 ]]; then
    # Exercise the actual independent package gate against a signed
    # candidate repository, including test-key signed packaging replays.
    source "$(dirname "$(realpath "$0")")/../wave7-production-package.sh"
    test_apk=$(realpath -e "$2")
    test_repo=$(realpath -e "$3")
    test_keys=$(realpath -e "$4")
    test_arch=$5
    test_scratch=$(realpath -e "$8")
    work=$(mktemp -d "$test_scratch/hostap-common-contract.XXXXXXXX")
    trap 'rm -rf -- "$work"' EXIT
    check_hostap_common_packages "$test_apk" "$test_repo" "$test_keys" "$test_arch" \
        "$work/standalone" "$6" "$7" "$work/report.json"
    jq -e '(.wpad.audit.wireless_scripts|length)>=3 and
        (.wifi_scripts.audit.wireless_scripts|length)>=3' "$work/report.json" >/dev/null
    cat "$work/report.json"
    exit 0
fi
if (( $# != 2 )); then
    echo "usage: $0 OPENWRT SCRATCH" >&2
    echo "       $0 --hostap-common APK REPOSITORY KEYS ARCH WPAD_VERSION WIFI_SCRIPTS_VERSION SCRATCH" >&2
    exit 2
fi
test_tree=$(realpath -e "$1")
test_scratch=$(realpath -e "$2")
# shellcheck source=scripts/wave7-production-package.sh
source "$(dirname "$(realpath "$0")")/../wave7-production-package.sh"
work=$(mktemp -d "$test_scratch/inventory-test.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
apk="$test_tree/staging_dir/host/bin/apk"
inventory="$test_tree/tmp/.packageinfo"
config="$test_tree/.config"
arch=$(sed -n 's/^CONFIG_TARGET_ARCH_PACKAGES="\(.*\)"$/\1/p' "$config")
test -n "$arch"
# Exercise the exact selected native profile, including the independent
# diagnostic-only driver. Never require the production package in the
# diagnostic image, or accept a profile selecting both.
case "$(sed -n 's/^CONFIG_TARGET_PROFILE="\(.*\)"$/\1/p' "$config")" in
    DEVICE_acer_wave7_native)
        driver=kmod-wireless-redox-ath12k
        other=kmod-wireless-redox-ath12k-coldboot
        ;;
    DEVICE_acer_wave7_native_coldboot)
        driver=kmod-wireless-redox-ath12k-coldboot
        other=kmod-wireless-redox-ath12k
        ;;
    *) echo 'Expected a resolved native or coldboot Wave7 profile' >&2; exit 1;;
esac
rg -Fxq "CONFIG_PACKAGE_$driver=y" "$config"
reject_match "^CONFIG_PACKAGE_$other=[ym]$" "$config"
mkdir "$work/keys" "$work/root"
cp "$test_tree/public-key.pem" "$work/keys/"
# Real independent package subset, with ABI-suffixed libraries, and an
# enabled package configuration option that is not itself a package.
selected=(iw libc libgcc libnl-tiny libjson-c TAR_GZIP kmod-crypto-hash kmod-crypto-cmac
          ucode ucode-mod-nl80211 ucode-mod-rtnl ucode-mod-ubus libucode libubox libubus libblobmsg-json)
pattern=$(IFS='|'; printf '%s' "${selected[*]}")
rg "^CONFIG_PACKAGE_($pattern)=y$" "$config" > "$work/subset.config"
for name in "${selected[@]}"; do
    rg -Fxq "CONFIG_PACKAGE_$name=y" "$work/subset.config"
done
# Resolve ABI suffixes using the same actual generated package inventory as
# the image, rather than baking library ABI numbers into the test.
selected_names=$(selected_package_names "$work/subset.config" "$inventory")
mapfile -t installed <<< "$selected_names"
packages=()
for name in "${installed[@]}"; do
    mapfile -t matches < <(find "$test_tree/bin" -type f -name "$name-[0-9]*.apk")
    test "${#matches[@]}" -eq 1
    packages+=("${matches[0]}")
done
# Extra signed archive: available to the solver, but not selected.
mapfile -t extras < <(find "$test_tree/bin" -type f -name 'wireless-regdb-[0-9]*.apk')
test "${#extras[@]}" -eq 1
mkdir "$work/repo"
for package in "${packages[@]}" "${extras[@]}"; do
    ln -s "$package" "$work/repo/${package##*/}"
done
"$apk" --keys-dir "$work/keys" --network=no --logfile=no verify "${packages[@]}"
"$apk" --keys-dir "$work/keys" --network=no --logfile=no mkndx \
    --sign "$test_tree/private-key.pem" --output "$work/repo/packages.adb" "$work"/repo/*.apk
apk_root() {
    "$apk" --root "$work/root" --arch "$arch" --keys-dir "$work/keys" --network=no \
        --logfile=no --repositories-file /dev/null --repository "file://$work/repo/packages.adb" "$@"
}
apk_root add --initdb --usermode --no-scripts "${installed[@]}"
check_selected_packages "$work/subset.config" "$inventory" "$apk" "$work/root" "$work"
if check_selected_packages "$config" "$inventory" "$apk" "$work/root" "$work" > "$work/rejected" 2>&1; then
    echo 'Incomplete resolved image package set was accepted' >&2
    exit 1
fi
rg -Fxq "$driver" "$work/missing-packages"
if rg -Fxq "$other" "$work/missing-packages"; then
    echo 'Unselected alternate native driver counted as missing' >&2
    exit 1
fi
rg -Fxq 'base-files' "$work/missing-packages"
apk_root del --no-scripts iw
if check_selected_packages "$work/subset.config" "$inventory" "$apk" "$work/root" "$work" > "$work/rejected" 2>&1; then
    echo 'Removed selected package was accepted' >&2
    exit 1
fi
printf 'iw\n' | cmp -s - "$work/missing-packages"
# Reinstall the actual package and prove acceptance is restored.
apk_root add --no-scripts iw
check_selected_packages "$work/subset.config" "$inventory" "$apk" "$work/root" "$work"
# A genuine, authenticated but unselected package is not part of this
# resolved image. This is a real solver install, not a forged database.
apk_root add --no-scripts wireless-regdb
if check_selected_packages "$work/subset.config" "$inventory" "$apk" "$work/root" "$work" > "$work/rejected" 2>&1; then
    echo 'Extra unselected package was accepted' >&2
    exit 1
fi
rg -Fxq 'wireless-regdb' "$work/unselected-packages"
rg -q 'image includes unselected packages' "$work/rejected"
apk_root del --no-scripts wireless-regdb
check_selected_packages "$work/subset.config" "$inventory" "$apk" "$work/root" "$work"
# Authenticate identities in the installed database against the same
# actual build archives. A correct name/version alone is insufficient.
check_installed_package_identities "$apk" "$work/root" "$work/repo" "$work/keys" "$work"
database="$work/root/lib/apk/db/installed"
cp "$database" "$work/original-installed"
# Substitute a genuine digest from a package not installed in this root.
# This changes neither the installed names nor their versions/payloads.
hash=$("$apk" adbdump --format json "${extras[0]}" | jq -er '.info.hashes')
other="Q1$(printf '%s' "$hash" | xxd -r -p | base64 -w0)"
awk -v identity="$other" '
    /^C:/ && !changed { print "C:" identity; changed=1; next }
    { print }
    END { if (!changed) exit 1 }
' "$work/original-installed" > "$database"
check_selected_packages "$work/subset.config" "$inventory" "$apk" "$work/root" "$work"
if check_installed_package_identities "$apk" "$work/root" "$work/repo" "$work/keys" "$work" > "$work/rejected" 2>&1; then
    echo 'Stale package identity accepted' >&2
    exit 1
fi
rg -q 'installed APK identity differs' "$work/rejected"
cp "$work/original-installed" "$database"
iw_archive=$(printf '%s\n' "${packages[@]}" | rg '/iw-[0-9]')
archive="$work/repo/${iw_archive##*/}"
rm "$archive"
if check_installed_package_identities "$apk" "$work/root" "$work/repo" "$work/keys" "$work" > "$work/rejected" 2>&1; then
    echo 'Installed package with no matching archive accepted' >&2
    exit 1
fi
rg -q 'installed package has no build archive' "$work/rejected"
ln -s "$iw_archive" "$archive"
check_installed_package_identities "$apk" "$work/root" "$work/repo" "$work/keys" "$work"
# Preserve the real signed APK in private scratch, and modify only that
# copy immediately after the real signature check. A later receipt cannot
# silently bless the different bytes.
actual_apk=$apk
cp -L --reflink=auto "$archive" "$work/private-iw.apk"
rm "$archive"
mv "$work/private-iw.apk" "$archive"
changed_archive=$archive
apk_mutation() {
    "$actual_apk" "$@" || return 1
    for argument in "$@"; do
        if [[ "$argument" == verify ]]; then
            printf '\001' >> "$changed_archive"
            break
        fi
    done
}
if check_installed_package_identities apk_mutation "$work/root" "$work/repo" "$work/keys" "$work" > "$work/rejected" 2>&1; then
    echo 'APK modified after successful signature check was accepted' >&2
    exit 1
fi
rg -q 'installed APK inputs changed during verification' "$work/rejected"
rm "$archive"
ln -s "$iw_archive" "$archive"
check_installed_package_identities "$apk" "$work/root" "$work/repo" "$work/keys" "$work"
# The built-in crypto-hash provider has no module ELF to audit, but its
# actual signed APK still carries an exact kernel ABI dependency.
kernel_archive=$(printf '%s\n' "${packages[@]}" | rg '/kernel-[0-9]')
kernel_pkg=$("$apk" adbdump --format json "$kernel_archive" | jq -er '.info.version')
release=${kernel_pkg%%~*}
abi=${kernel_pkg#*~}
abi=${abi%-r*}
check_installed_kernel_abi "$work/installed-identities" "$work/installed-identities-index.json" "$release" "$abi"
other_abi=$(printf '%032d' 0)
[[ "$abi" != "$other_abi" ]] || other_abi=$(printf '%032d' 1)
if check_installed_kernel_abi "$work/installed-identities" "$work/installed-identities-index.json" "$release" "$other_abi" > "$work/rejected" 2>&1; then
    echo 'Original signed kernel package accepted against a different linked ABI' >&2
    exit 1
fi
rg -q 'differs from linked kernel' "$work/rejected"
# Negative metadata controls exercise the dependency validator itself.
# The unmodified index above was produced from real authenticated archives.
for deps in '[]' '["kernel"]' '["kernel>=0"]' '["kernel=wrong"]' '["kernel=wrong","kernel=wrong2"]'; do
    jq --argjson deps "$deps" '
        .packages |= map(if .name=="kmod-crypto-hash" then .depends=$deps else . end)
    ' "$work/installed-identities-index.json" > "$work/wrong-index.json"
    if check_installed_kernel_abi "$work/installed-identities" "$work/wrong-index.json" "$release" "$abi" > "$work/rejected" 2>&1; then
        echo 'Wrong built-in provider dependency accepted' >&2
        exit 1
    fi
    rg -q 'wrong installed kmod kernel dependency: kmod-crypto-hash' "$work/rejected"
done
# Independently verify the installed module and built-in tables against
# the signed original payload hashes. Mutations touch only this test root.
check_installed_kernel_payload "$apk" "$work/root" "$work/repo" "$work" "$release"
moddir="$work/root/lib/modules/$release"
cmac="$moddir/cmac.ko"
cp "$cmac" "$work/original-cmac"
printf '\0' | dd of="$cmac" bs=1 count=1 conv=notrunc status=none
# Installed database identities still agree with the signed APKs.
check_installed_package_identities "$apk" "$work/root" "$work/repo" "$work/keys" "$work"
if check_installed_kernel_payload "$apk" "$work/root" "$work/repo" "$work" "$release" > "$work/rejected" 2>&1; then
    echo 'Modified same-size module accepted' >&2
    exit 1
fi
rg -q 'module payload digest mismatch: .*cmac.ko' "$work/rejected"
cp "$work/original-cmac" "$cmac"
cp "$cmac" "$moddir/unowned.ko"
if check_installed_kernel_payload "$apk" "$work/root" "$work/repo" "$work" "$release" > "$work/rejected" 2>&1; then
    echo 'Unowned module accepted' >&2
    exit 1
fi
rg -q 'installed module payload paths differ' "$work/rejected"
rm "$moddir/unowned.ko"
mv "$cmac" "$work/saved-cmac"
ln -s "$work/saved-cmac" "$cmac"
if check_installed_kernel_payload "$apk" "$work/root" "$work/repo" "$work" "$release" > "$work/rejected" 2>&1; then
    echo 'Linked module accepted' >&2
    exit 1
fi
rg -q 'non-regular module tree object' "$work/rejected"
rm "$cmac"
mv "$work/saved-cmac" "$cmac"
mv "$moddir/modules.builtin" "$work/saved-builtin"
if check_installed_kernel_payload "$apk" "$work/root" "$work/repo" "$work" "$release" > "$work/rejected" 2>&1; then
    echo 'Missing built-in module table accepted' >&2
    exit 1
fi
rg -q 'installed module payload paths differ' "$work/rejected"
mv "$work/saved-builtin" "$moddir/modules.builtin"
check_installed_kernel_payload "$apk" "$work/root" "$work/repo" "$work" "$release"
# The actual target loader must resolve every dynamic executable using
# only the installed target runtime, not a same-name host library.
closure="$(dirname "$(realpath "$0")")/../wave7-userspace-closure.py"
uv run --offline --no-project python -B "$closure" "$work/root" "$work/selected-packages" "$work/elf-closure.json"
jq -e '.wireless_scripts | length == 0' "$work/elf-closure.json" >/dev/null
# This genuine subset intentionally has no AP script provider. Claiming
# the wifi-scripts package in its expected selection must instead fail.
cat "$work/selected-packages" > "$work/expected-with-wifi-scripts"
printf '%s\n' wifi-scripts >> "$work/expected-with-wifi-scripts"
if uv run --offline --no-project python -B "$closure" "$work/root" "$work/expected-with-wifi-scripts" "$work/missing-wireless-scripts.json" > "$work/rejected" 2>&1; then
    echo 'Selected wireless script provider with no scripts accepted' >&2
    exit 1
fi
jq -e '.failures | any(.file == "lib/netifd/wireless/mac80211.sh" and .reason == "missing or escaping wireless script")' "$work/missing-wireless-scripts.json" >/dev/null
library="$work/root/usr/lib/libnl-tiny.so.1"
test -f "$library" && test ! -L "$library"
mv "$library" "$work/saved-library"
if uv run --offline --no-project python -B "$closure" "$work/root" "$work/selected-packages" "$work/elf-missing.json" > "$work/rejected" 2>&1; then
    echo 'Missing actual target library accepted' >&2
    exit 1
fi
jq -e '.failures | any(.file == "usr/sbin/iw")' "$work/elf-missing.json" >/dev/null
mv "$work/saved-library" "$library"
uv run --offline --no-project python -B "$closure" "$work/root" "$work/selected-packages" "$work/elf-closure.json"
echo 'WAVE7 REAL APK PACKAGE INVENTORY, IDENTITY, KERNEL PAYLOAD AND ELF CLOSURE PASS'
