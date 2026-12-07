#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Exercise the real pinned cache and verify network-free hits and fail-closed repair.
set -euo pipefail
here=$(dirname "$(realpath "$0")")
prepare="$here/prepare-openwrt-nl80211.sh"
source_cache=${1:?verified source cache required}
scratch=$(mktemp -d "${2:?scratch directory required}/reference-cache-test.XXXXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
source_tree=$("$prepare" --cached "$source_cache")
tree_name=$(basename "$source_tree")
mkdir "$scratch/cache" "$scratch/bin"
cp -a "$source_tree" "$scratch/cache/"
# An offline hit must not invoke curl, even if the original archive is absent.
cat >"$scratch/bin/curl" <<'STUB'
#!/usr/bin/env bash
printf 'unexpected network request\n' >&2
exit 91
STUB
chmod +x "$scratch/bin/curl"
export PATH="$scratch/bin:$PATH"
tree=$("$prepare" --cached "$scratch/cache")
[[ "$tree" == "$scratch/cache/$tree_name" ]]
"$prepare" --verify "$tree"
# Independent callers must return the same complete verified tree.
"$prepare" --cached "$scratch/cache" >"$scratch/a" &
a=$!
"$prepare" --cached "$scratch/cache" >"$scratch/b" &
b=$!
wait "$a"
wait "$b"
[[ $(<"$scratch/a") == "$tree" && $(<"$scratch/b") == "$tree" ]]
# Unexpected extra header must be rejected (schema generator uses a glob).
touch "$tree/include/linux/ieee80211-unexpected.h"
if "$prepare" --cached "$scratch/cache"; then
    echo 'accepted an extra input file' >&2
    exit 1
fi
rm "$tree/include/linux/ieee80211-unexpected.h"
[[ $("$prepare" --cached "$scratch/cache") == "$tree" ]]
# Changed bytes cannot be served as valid cached data when repair is offline.
printf '\ncorrupted\n' >>"$tree/include/uapi/linux/nl80211.h"
if "$prepare" --cached "$scratch/cache"; then
    echo 'accepted corrupted input bytes' >&2
    exit 1
fi
# A failed update must not expose a staging directory as a completed entry.
[[ -z $(find "$scratch/cache" -maxdepth 1 -name '.prepare.*' -print -quit) ]]
printf 'Verified offline cache hits, concurrent readers and rejection of corrupted inputs.\n'
