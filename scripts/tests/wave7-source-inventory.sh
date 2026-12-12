#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Exercise the exact actual prepared package and original Git archive.
set -euo pipefail
# shellcheck source=../wave7-production-package.sh
source "$(dirname "$(realpath "$0")")/../wave7-production-package.sh"
[[ $# == 6 ]] || { echo "usage: $0 OPENWRT PREPARED SOURCE_ARCHIVE SOURCE_REV MODULE SCRATCH" >&2; exit 2; }
tree=$(realpath -e "$1")
prepared=$(realpath -e "$2")
archive=$(realpath -e "$3")
revision=$4
module=$5
scratch=$(realpath -e "$6")
here=$(dirname "$(realpath "$0")")
repo=$(git -C "$here" rev-parse --show-toplevel)
work=$(mktemp -d "$scratch/source-inventory-test.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT

# Real remote history: a reachable candidate is admissible only under the
# one explicitly pinned integration ref. Other remote/local history is not.
git init -q -b integration/wave7-source-test "$work/remote"
commit_test() {
    git -C "$1" -c user.name=fixture -c user.email=fixture@example.invalid \
        commit -q --allow-empty -m "$2"
}
commit_test "$work/remote" base
base=$(git -C "$work/remote" rev-parse HEAD)
commit_test "$work/remote" approved
head=$(git -C "$work/remote" rev-parse HEAD)
git -C "$work/remote" switch -q -c integration/wave7-unrelated "$base"
commit_test "$work/remote" unrelated
unrelated=$(git -C "$work/remote" rev-parse HEAD)
git -C "$work/remote" switch -q integration/wave7-source-test
git clone -q --no-local "$work/remote" "$work/client"
pin="$work/diagnostic-source.mk"
ref=refs/heads/integration/wave7-source-test
printf 'WIRELESS_REDOX_SOURCE_REF:=%s\n' "$ref" > "$pin"
test "$(check_diagnostic_source "$work/client" "$base" "$pin")" = "$head"$'\t'"$ref"
test "$(check_diagnostic_source "$work/client" "$head" "$pin")" = "$head"$'\t'"$ref"
commit_test "$work/client" local-only
local_only=$(git -C "$work/client" rev-parse HEAD)
reject_source() {
    if (check_diagnostic_source "$work/client" "$1" "$pin") > "$work/rejected-source" 2>&1; then
        echo "accepted unqualified diagnostic source: $2" >&2
        exit 1
    fi
}
reject_source "$local_only" local-only
reject_source "$unrelated" other-remote-branch
printf 'WIRELESS_REDOX_SOURCE_REF:=%s\n' "$ref" >> "$pin"
reject_source "$head" duplicate-ref
: > "$pin"
reject_source "$head" absent-ref
printf 'WIRELESS_REDOX_SOURCE_REF:=refs/heads/integration/wave7-*\n' > "$pin"
reject_source "$head" wildcard-ref
printf 'WIRELESS_REDOX_SOURCE_REF:=refs/heads/main\n' > "$pin"
reject_source "$head" production-ref
printf 'WIRELESS_REDOX_SOURCE_REF:=refs/heads/integration/wave7-missing\n' > "$pin"
reject_source "$head" missing-remote-ref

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
