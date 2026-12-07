#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Exact deployed OpenWrt reference inputs, not a second package build.
set -euo pipefail
here=$(dirname "$(realpath "$0")")
pin=e33645d47e1779e4d746a7a4a229d4058c4cb840
verify() {
    (cd "$1"; sha256sum --check --status "$here/openwrt-nl80211-inputs.sha256")
}
if (( $# == 2 )) && [[ "$1" == --verify ]]; then
    verify "$2"
    exit
fi
if (( $# != 4 )) || [[ "$1" != --prepare ]]; then
    echo "usage: $0 --prepare BACKPORTS_ARCHIVE EMPTY_OUTPUT_DIR OPENWRT_CHECKOUT|--download" >&2
    echo "       $0 --verify REFERENCE_DIR" >&2
    exit 2
fi
archive=$(realpath "$2")
out=$(realpath "$3")
test -z "$(ls -A "$out")"
printf '%s  %s\n' 6ec76a4cb0988b5382b2fc5053610a56ada90b8ef6a5a4f2807cd433badb9454 "$archive" | sha256sum --check --status
if [[ "$4" == --download ]]; then
    patch_root=$(mktemp -d "$out/.patches.XXXXXXXX")
    trap 'rm -rf -- "$patch_root"' EXIT
    requests=()
    while read -r hash file; do
        mkdir -p "$patch_root/$(dirname "$file")"
        requests+=(--output "$patch_root/$file" "https://raw.githubusercontent.com/codeandsolder/openwrt-acer-wave-7/$pin/$file")
    done < "$here/openwrt-nl80211-patches.sha256"
    curl --parallel --parallel-max 8 --fail --fail-early --location --retry 3 --silent --show-error "${requests[@]}"
else
    patch_root=$(realpath "$4")
fi
(cd "$patch_root"; sha256sum --check --status "$here/openwrt-nl80211-patches.sha256")
files=()
includes=()
while read -r hash file; do
    files+=("backports-7.2/${file#./}")
    includes+=("--include=${file#./}")
done < "$here/openwrt-nl80211-inputs.sha256"
tar --zstd -xf "$archive" -C "$out" --strip-components=1 "${files[@]}"
(
    cd "$out"
    while read -r hash file; do
        git apply --whitespace=nowarn "${includes[@]}" "$patch_root/$file"
    done < "$here/openwrt-nl80211-patches.sha256"
)
verify "$out"
printf 'Verified exact OpenWrt %s nl80211 reference inputs.\n' "$pin"
