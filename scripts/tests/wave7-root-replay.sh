#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Exercise real signed root reproduction and reject mutations of its actual
# installed/generated files. All mutations stay in a private copy.
set -euo pipefail
[[ $# == 4 ]] || { echo "usage: $0 OPENWRT KERNEL VERIFIED_IMAGE_ROOT SCRATCH" >&2; exit 2; }
fixture_tree=$(realpath -e "$1")
fixture_kernel=$(realpath -e "$2")
image=$(realpath -e "$3")
test_scratch=$(realpath -e "$4")
# shellcheck source=scripts/wave7-production-package.sh
source "$(dirname "$(realpath "$0")")/../wave7-production-package.sh"
checker="$(dirname "$(realpath "$0")")/../wave7-root-inventory.py"
test_dir=$(mktemp -d "$test_scratch/root-replay-test.XXXXXXXX")
trap 'rm -rf -- "$test_dir"' EXIT
check_image_root_replay "$fixture_tree" "$image" "$test_dir" "$test_dir/positive.json"
# Copy a real image, never edit the qualified staged root.
cp -a --reflink=auto "$image" "$test_dir/image"
candidate="$test_dir/image"
compare() {
    uv run --offline --no-project python -B "$checker" "$image" "$candidate" "$test_dir/$1.json"
}
reject() {
    local label=$1 path=$2
    if compare "$label" > "$test_dir/rejection.log" 2>&1; then
        echo "accepted altered image: $label" >&2
        exit 1
    fi
    jq -e --arg path "$path" '.differences | any(.path==$path)' "$test_dir/$label.json" > /dev/null
}
compare original-copy
# Authenticate the actual installed archives against the private root.
# Exercise the durable receipt after this extracted copy is discarded.
release=$(cat "$fixture_kernel/include/config/kernel.release")
abi=$(cat "$fixture_kernel/.vermagic")
check_image_package_authenticity "$fixture_tree" "$candidate" "$test_dir" "$release" "$abi"
check_boot_policy_source "$fixture_tree" "$(git -C "$fixture_tree" rev-parse HEAD)" "$candidate" "$test_dir"
mkdir "$test_dir/evidence"
persist_package_root_receipt "$candidate" "$test_dir" "$test_dir/evidence" "$test_dir/positive.json"
sha256sum -c --quiet "$test_dir/evidence/installed-package-files.sha256"
verify_report() {
    uv run --offline --no-project python -B "$checker" --verify-report "$candidate" "$test_dir/positive.json"
}
verify_report
# A post-install generated account file, not just signed APK payloads.
printf 'unexpected:x:12345:12345::/tmp:/bin/false\n' >> "$candidate/etc/passwd"
reject altered-account etc/passwd
if verify_report > "$test_dir/late-mutation.log" 2>&1; then
    echo 'Root changed after independent replay was accepted' >&2
    exit 1
fi
rg -q 'image root no longer matches the original replay receipt' "$test_dir/late-mutation.log"
mkdir "$test_dir/rejected-evidence"
if persist_package_root_receipt "$candidate" "$test_dir" "$test_dir/rejected-evidence" "$test_dir/positive.json" > "$test_dir/late-evidence.log" 2>&1; then
    echo 'Changed root received durable package evidence' >&2
    exit 1
fi
rg -q 'image root no longer matches the original replay receipt' "$test_dir/late-evidence.log"
test -z "$(find "$test_dir/rejected-evidence" -mindepth 1 -print -quit)"
# Full independent package replay, not a comparison of two fixture files.
if (check_image_root_replay "$fixture_tree" "$candidate" "$test_dir" "$test_dir/account-replay.json") > "$test_dir/replay-rejected.log" 2>&1; then
    echo 'independent signed installation accepted changed account database' >&2
    exit 1
fi
jq -e '.differences|any(.path=="etc/passwd")' "$test_dir/account-replay.json" > /dev/null
cp -a "$image/etc/passwd" "$candidate/etc/passwd"
printf '\001' >> "$candidate/usr/sbin/wpad"
reject altered-executable usr/sbin/wpad
cp -a "$image/usr/sbin/wpad" "$candidate/usr/sbin/wpad"
rm "$candidate/usr/sbin/hostapd"
ln -s /bin/busybox "$candidate/usr/sbin/hostapd"
reject altered-symlink usr/sbin/hostapd
rm "$candidate/usr/sbin/hostapd"
cp -a "$image/usr/sbin/hostapd" "$candidate/usr/sbin/hostapd"
chmod a-x "$candidate/usr/sbin/wpad"
reject changed-mode usr/sbin/wpad
chmod --reference="$image/usr/sbin/wpad" "$candidate/usr/sbin/wpad"
: > "$candidate/etc/rc.d/S01unexpected"
reject unexpected-service etc/rc.d/S01unexpected
rm "$candidate/etc/rc.d/S01unexpected"
rm "$candidate/etc/banner"
reject missing-file etc/banner
cp -a "$image/etc/banner" "$candidate/etc/banner"
compare restored-copy
verify_report
# The final manifest must remain useful without the extracted root.
rm -rf -- "$candidate"
sha256sum -c --quiet "$test_dir/evidence/installed-package-files.sha256"
echo WAVE7_REAL_SIGNED_ROOT_REPLAY_PASS
