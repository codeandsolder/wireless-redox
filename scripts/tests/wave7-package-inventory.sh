#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Exercise installed-package admission against real signed target APKs.
set -euo pipefail
if (( $# != 2 )); then
    echo "usage: $0 OPENWRT SCRATCH" >&2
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
mkdir "$work/keys" "$work/root"
cp "$test_tree/public-key.pem" "$work/keys/"
# Real independent package subset, with ABI-suffixed libraries, and an
# enabled package configuration option that is not itself a package.
rg '^CONFIG_PACKAGE_(iw|libc|libgcc|libnl-tiny|libjson-c|TAR_GZIP)=y$' "$config" > "$work/subset.config"
for name in iw libc libgcc libnl-tiny libjson-c TAR_GZIP; do
    rg -Fxq "CONFIG_PACKAGE_$name=y" "$work/subset.config"
done
packages=()
for name in kernel libc libgcc1 iw libnl-tiny1 libjson-c5; do
    mapfile -t matches < <(find "$test_tree/bin" -type f -name "$name-[0-9]*.apk")
    test "${#matches[@]}" -eq 1
    packages+=("${matches[0]}")
done
"$apk" --keys-dir "$work/keys" --network=no --logfile=no verify "${packages[@]}"
apk_root() {
    "$apk" --root "$work/root" --arch "$arch" --keys-dir "$work/keys" --network=no \
        --logfile=no --repositories-file /dev/null "$@"
}
apk_root add --initdb --usermode --no-scripts "${packages[@]}"
check_selected_packages "$work/subset.config" "$inventory" "$apk" "$work/root" "$work"
if check_selected_packages "$config" "$inventory" "$apk" "$work/root" "$work" > "$work/rejected" 2>&1; then
    echo 'Incomplete real production package set was accepted' >&2
    exit 1
fi
rg -Fxq 'kmod-wireless-redox-ath12k' "$work/missing-packages"
rg -Fxq 'base-files' "$work/missing-packages"
apk_root del --no-scripts iw
if check_selected_packages "$work/subset.config" "$inventory" "$apk" "$work/root" "$work" > "$work/rejected" 2>&1; then
    echo 'Removed selected package was accepted' >&2
    exit 1
fi
printf 'iw\n' | cmp -s - "$work/missing-packages"
# Reinstall the actual package and prove acceptance is restored.
apk_root add --no-scripts "${packages[3]}"
check_selected_packages "$work/subset.config" "$inventory" "$apk" "$work/root" "$work"
echo 'WAVE7 REAL APK PACKAGE INVENTORY PASS'
