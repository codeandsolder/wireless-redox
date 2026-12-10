#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Exercise the exact actual prepared package and original Git archive.
set -euo pipefail
[[ $# == 6 ]] || { echo "usage: $0 OPENWRT PREPARED SOURCE_ARCHIVE SOURCE_REV MODULE SCRATCH" >&2; exit 2; }
tree=$(realpath -e "$1")
prepared=$(realpath -e "$2")
archive=$(realpath -e "$3")
revision=$4
module=$5
scratch=$(realpath -e "$6")
here=$(dirname "$(realpath "$0")")
repo=$(git -C "$here" rev-parse --show-toplevel)
source "$here/../wave7-production-package.sh"
work=$(mktemp -d "$scratch/source-inventory-test.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
check_source_archive "$repo" "$tree" "$archive" "$revision" "$work" "$prepared" "$module"
pinned="$work/pinned/wireless-redox-$revision"
candidate="$work/prepared"
cp -a --reflink=auto "$prepared" "$candidate"
check() {
    check_prepared_source "$tree" "$pinned" "$candidate" "$module"
}
reject() {
    if (check) > "$work/rejected" 2>&1; then
        echo "accepted altered prepared source: $1" >&2
        exit 1
    fi
    rg -Fq "$2" "$work/rejected"
}
check
path=crates/ath12k/src/lib.rs
printf '\n// changed after source verification\n' >> "$candidate/$path"
reject changed-bytes "prepared source bytes differ: $path"
cp -a "$prepared/$path" "$candidate/$path"
chmod u+x "$candidate/$path"
reject changed-mode "prepared source executable bit differs: $path"
chmod --reference="$prepared/$path" "$candidate/$path"
rm "$candidate/$path"
reject missing-source "missing prepared source: $path"
ln -s "$prepared/$path" "$candidate/$path"
reject substituted-symlink "prepared source inode kind differs: $path"
rm "$candidate/$path"
cp -a "$prepared/$path" "$candidate/$path"
: > "$candidate/crates/ath12k/src/unpinned.rs"
reject injected-rust 'unexpected prepared source entry: crates/ath12k/src/unpinned.rs'
rm "$candidate/crates/ath12k/src/unpinned.rs"
: > "$candidate/kernel/production/ath12k/extra.mod.c"
reject injected-modpost 'unexpected prepared source entry: kernel/production/ath12k/extra.mod.c'
rm "$candidate/kernel/production/ath12k/extra.mod.c"
check
echo WAVE7_REAL_PREPARED_SOURCE_INVENTORY_PASS
