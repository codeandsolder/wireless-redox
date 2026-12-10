#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Qualify the actual signed base-files APK against its pinned OpenWrt
# source. An intact but earlier signed policy must not qualify.
set -euo pipefail
[[ $# == 5 ]] || { echo "usage: $0 OPENWRT SOURCE_REV CURRENT_BASE_APK OLD_BASE_APK SCRATCH" >&2; exit 2; }
tree=$(realpath -e "$1")
revision=$2
current=$(realpath -e "$3")
old=$(realpath -e "$4")
test_scratch=$(realpath -e "$5")
here=$(dirname "$(realpath "$0")")
# shellcheck source=../wave7-production-package.sh
source "$here/../wave7-production-package.sh"
work=$(mktemp -d "$test_scratch/boot-policy-source-test.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
apk="$tree/staging_dir/host/bin/apk"
mkdir "$work/keys" "$work/current" "$work/old"
cp "$tree/public-key.pem" "$work/keys/"
for package in "$current" "$old"; do
    "$apk" --keys-dir "$work/keys" verify "$package"
done
"$apk" --allow-untrusted extract --destination "$work/current" --no-chown "$current"
"$apk" --allow-untrusted extract --destination "$work/old" --no-chown "$old"
check() {
    check_boot_policy_source "$tree" "$revision" "$1" "$work"
}
reject() {
    if (check "$1") > "$work/rejected" 2>&1; then
        echo "accepted incorrect installed boot policy: $2" >&2
        exit 1
    fi
    rg -Fq "$3" "$work/rejected"
}
check "$work/current"
check_image_source_revision "$tree" "$revision" "$work/current"
if (check_image_source_revision "$tree" "$revision" "$work/old") > "$work/rejected" 2>&1; then
    echo 'accepted old signed base-files source identity' >&2
    exit 1
fi
reject "$work/old" old-signed-base-files 'installed boot policy bytes differ'
candidate="$work/candidate"
cp -a "$work/current" "$candidate"
path=lib/functions/wave7-native-radio.sh
printf '\n# changed policy\n' >> "$candidate/$path"
reject "$candidate" modified-policy "installed boot policy bytes differ: $path"
cp -a "$work/current/$path" "$candidate/$path"
chmod u+x "$candidate/$path"
reject "$candidate" wrong-mode "installed boot policy mode differs: $path"
chmod --reference="$work/current/$path" "$candidate/$path"
rm "$candidate/$path"
ln -s "$work/current/$path" "$candidate/$path"
reject "$candidate" substituted-symlink "missing regular installed boot policy: $path"
rm "$candidate/$path"
cp -a "$work/current/$path" "$candidate/$path"
path=etc/rc.d/S99wave7-firstboot-failsafe
ln -sfn ../init.d/incorrect "$candidate/$path"
reject "$candidate" redirected-service "installed boot-policy link differs: $path"
rm "$candidate/$path"
reject "$candidate" disabled-service "missing installed boot-policy link: $path"
cp -a "$work/current/$path" "$candidate/$path"
check "$candidate"
check_image_source_revision "$tree" "$revision" "$candidate"
printf '\nDISTRIB_REVISION=wrong\n' >> "$candidate/etc/openwrt_release"
if (check_image_source_revision "$tree" "$revision" "$candidate") > "$work/rejected" 2>&1; then
    echo 'accepted duplicate installed release revision' >&2
    exit 1
fi
cp "$work/current/etc/openwrt_release" "$candidate/etc/openwrt_release"
printf 'r1-0000000\n' > "$candidate/etc/openwrt_version"
if (check_image_source_revision "$tree" "$revision" "$candidate") > "$work/rejected" 2>&1; then
    echo 'accepted substituted installed source revision' >&2
    exit 1
fi
cp "$work/current/etc/openwrt_version" "$candidate/etc/openwrt_version"
check_image_source_revision "$tree" "$revision" "$candidate"
echo WAVE7_ACTUAL_SIGNED_BOOT_POLICY_SOURCE_PASS
