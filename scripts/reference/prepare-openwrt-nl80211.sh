#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Exact deployed OpenWrt reference inputs, not a second package build.
set -euo pipefail
here=$(dirname "$(realpath "$0")")
pin=e33645d47e1779e4d746a7a4a229d4058c4cb840
archive_sha=6ec76a4cb0988b5382b2fc5053610a56ada90b8ef6a5a4f2807cd433badb9454
verify() {
    (cd "$1"; sha256sum --check --status "$here/openwrt-nl80211-inputs.sha256")
}
verify_archive() {
    printf '%s  %s\n' "$archive_sha" "$1" | sha256sum --check --status
}
verify_cached() {
    local dir=$1
    [[ -d "$dir" && ! -L "$dir" ]] &&
        [[ -z "$(find "$dir" ! -type d ! -type f -print -quit)" ]] &&
        diff -q <(find "$dir" -type f -printf './%P\n' | LC_ALL=C sort) \
            <(awk '{print $2}' "$here/openwrt-nl80211-inputs.sha256" | LC_ALL=C sort) >/dev/null &&
        verify "$dir"
}
cached() (
    local root=$1 key prepared archive staging lock
    mkdir -p -- "$root"
    root=$(realpath "$root")
    key=$(
        cd "$here"
        { printf '%s\n' "$pin" "$archive_sha"; sha256sum openwrt-nl80211-{inputs,patches}.sha256; } |
            sha256sum | cut -d ' ' -f1
    )
    prepared="$root/prepared-$key"
    archive="$root/backports-$archive_sha.tar.zst"
    exec {lock}>"$root/.lock"
    flock -x "$lock"
    if [[ $2 == --cached ]] && verify_cached "$prepared"; then
        printf 'Verified cached OpenWrt reference inputs.\n' >&2
        printf '%s\n' "$prepared"
        exit
    fi
    staging=$(mktemp -d "$root/.prepare.XXXXXXXX")
    trap 'rm -rf -- "$staging"' EXIT
    if [[ ! -f "$archive" || -L "$archive" ]] || ! verify_archive "$archive"; then
        curl --fail --location --retry 3 --silent --show-error \
            --output "$staging/archive" https://sources.openwrt.org/backports-7.2.tar.zst
        verify_archive "$staging/archive"
        mv -Tf -- "$staging/archive" "$archive"
    fi
    if [[ $2 == --archive ]]; then
        printf '%s\n' "$archive"
        exit
    fi
    mkdir "$staging/tree"
    "$here/prepare-openwrt-nl80211.sh" --prepare "$archive" "$staging/tree" --download >&2
    verify_cached "$staging/tree"
    # Under the exclusive lock, replace only this digest's invalid entry.
    rm -rf -- "$prepared"
    mv -T -- "$staging/tree" "$prepared"
    printf '%s\n' "$prepared"
)
if (( $# == 2 )) && [[ "$1" == --cached || "$1" == --archive ]]; then
    cached "$2" "$1"
    exit
fi
if (( $# == 2 )) && [[ "$1" == --verify ]]; then
    verify "$2"
    exit
fi
if (( $# != 4 )) || [[ "$1" != --prepare ]]; then
    echo "usage: $0 --prepare BACKPORTS_ARCHIVE EMPTY_OUTPUT_DIR OPENWRT_CHECKOUT|--download" >&2
    echo "       $0 --verify REFERENCE_DIR" >&2
    echo "       $0 --cached|--archive CACHE_ROOT" >&2
    exit 2
fi
archive=$(realpath "$2")
out=$(realpath "$3")
test -z "$(ls -A "$out")"
verify_archive "$archive"
if [[ "$4" == --download ]]; then
    patch_root=$(mktemp -d "$out/.patches.XXXXXXXX")
    trap 'rm -rf -- "$patch_root"' EXIT
    requests=()
    while read -r _hash file; do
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
while read -r _hash file; do
    files+=("backports-7.2/${file#./}")
    includes+=("--include=${file#./}")
done < "$here/openwrt-nl80211-inputs.sha256"
tar --zstd -xf "$archive" -C "$out" --strip-components=1 "${files[@]}"
(
    cd "$out"
    while read -r _hash file; do
        git apply --whitespace=nowarn "${includes[@]}" "$patch_root/$file"
    done < "$here/openwrt-nl80211-patches.sha256"
)
verify "$out"
printf 'Verified exact OpenWrt %s nl80211 reference inputs.\n' "$pin"
