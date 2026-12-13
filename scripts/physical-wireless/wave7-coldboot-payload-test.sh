#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Replay the live static userspace identity on an already verified RAM root.
# No board access. Mutations are confined to a disposable independent copy.
set -euo pipefail
umask 077
here=$(cd -- "$(dirname -- "$0")" && pwd)
# shellcheck source=./lib.sh
source "$here/lib.sh"

[[ $# == 2 ]] || die 'usage: wave7-coldboot-payload-test.sh VERIFIED_RAM_ROOT NEW_RECEIPT'
root=$(realpath -e "$1")
[[ -d $root && $root != / ]] || die 'verified RAM root required'
mkdir -- "$2"
out=$(realpath -e "$2")
[[ $out != "$root" && $out != "$root/"* ]] || die 'receipt must be outside input root'
printf 'incomplete
' >"$out/status"
tmp=$(mktemp -d "$out/fixture.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
remote="$here/wave7-smoke-remote.sh"
manifest() { bash "$remote" coldboot-userspace-manifest "$1"; }
manifest "$root" >"$out/host.manifest"
# Use the exact target loader, ash and all external manifest applets.
# The wrappers only adapt user-mode ARM64 execution on the x86 host.
qemu=$(command -v qemu-aarch64)
target=("$qemu" "$root/lib/ld-musl-aarch64.so.1" --library-path "$root/lib:$root/usr/lib" "$root/bin/busybox")
mkdir "$tmp/applets"
for applet in find sort xargs stat readlink sha256sum sh; do
    command=$applet
    [[ $applet != sh ]] || command=ash
    {
        printf '#!/bin/bash
exec '
        printf '%q ' "${target[@]}" "$command"
        printf '%s
' '"$@"'
    } >"$tmp/applets/$applet"
    chmod 700 "$tmp/applets/$applet"
done
timeout --kill-after=3s 120s bwrap --unshare-all --die-with-parent --new-session     --ro-bind / / --proc /proc --dev /dev     --setenv PATH "$tmp/applets:$PATH"     -- "${target[@]}" ash "$remote" coldboot-userspace-manifest "$root"     >"$out/target.manifest"
cmp -s "$out/host.manifest" "$out/target.manifest" ||
    die 'actual ARM64 and host userspace identity differ'
printf 'PASS exact ARM64 ash and applet identity
' | tee "$out/mutations.log"

# Reproduce the same identity at a different extraction location.
copy="$tmp/root"
cp -a --reflink=auto "$root" "$copy"
manifest "$copy" | cmp -s - "$out/host.manifest" ||
    die 'userspace identity depends on extraction location'
changed() {
    local label=$1
    manifest "$copy" >"$tmp/changed"
    if cmp -s "$tmp/changed" "$out/host.manifest"; then die "missed $label"; fi
    printf 'PASS detected %s
' "$label" >>"$out/mutations.log"
}
rejected() {
    local label=$1
    if manifest "$copy" >"$tmp/rejected" 2>&1; then die "admitted $label"; fi
    printf 'PASS rejected %s
' "$label" >>"$out/mutations.log"
}
original() {
    manifest "$copy" | cmp -s - "$out/host.manifest" ||
        die 'restored fixture differs from original'
}
restore_file() {
    rm -f -- "$copy/$1"
    cp -a -- "$root/$1" "$copy/$1"
}
for path in usr/sbin/wpad sbin/netifd usr/lib/ucode/uci.so lib/netifd/wireless.uc     usr/share/schema/wireless.wifi-iface.json usr/share/hostap/hostapd.uc \
    usr/share/wifi_devices.json; do
    printf 'changed fixture
' >>"$copy/$path"
    changed "$path bytes"
    restore_file "$path"
done
# Same resolved executable bytes do not authorize a different link.
rm -- "$copy/usr/sbin/hostapd"
ln -s ./wpad "$copy/usr/sbin/hostapd"
changed 'hostapd link with unchanged resolved bytes'
restore_file usr/sbin/hostapd
# A raw trailing newline in a link must not alias the original target.
rm -- "$copy/usr/sbin/hostapd"
ln -s $'wpad
' "$copy/usr/sbin/hostapd"
rejected 'newline link target'
restore_file usr/sbin/hostapd
chmod a-x "$copy/usr/sbin/wpad"
rejected 'non-executable wpad'
restore_file usr/sbin/wpad
chmod 600 "$copy/usr/lib/ucode/uci.so"
changed 'library file mode'
restore_file usr/lib/ucode/uci.so
rm -- "$copy/usr/lib/ucode/uci.so"
changed 'missing extension'
restore_file usr/lib/ucode/uci.so
printf 'foreign fixture
' >"$copy/usr/lib/ucode/foreign.so"
changed 'additional extension'
rm -- "$copy/usr/lib/ucode/foreign.so"
mkfifo "$copy/usr/lib/ucode/foreign.so"
rejected 'nonregular extension'
rm -- "$copy/usr/lib/ucode/foreign.so"
touch "$copy/usr/lib/ucode/"$'foreign
.so'
rejected 'newline filename'
rm -- "$copy/usr/lib/ucode/"$'foreign
.so'
mv "$copy/lib/netifd" "$tmp/netifd"
ln -s "$tmp/netifd" "$copy/lib/netifd"
rejected 'symlinked static search root'
rm -- "$copy/lib/netifd"
mv "$tmp/netifd" "$copy/lib/netifd"
original
# The separate AP transaction owns mutable UCI/credential state. These
# files cannot change the image identity or enter the static manifest.
mkdir -p "$copy/etc/config" "$copy/tmp"
printf 'private fixture wireless config
' >"$copy/etc/config/wireless"
printf 'private fixture runtime
' >"$copy/tmp/wave7-coldboot-ap-attempt"
original
printf 'PASS runtime configuration excluded from static identity
' >>"$out/mutations.log"
manifest "$root" | cmp -s - "$out/host.manifest" || die 'input root changed'
printf '%s
' "$root" >"$out/root.txt"
sha256sum "$remote" "$0" >"$out/harness.sha256"
(cd "$out"; sha256sum root.txt harness.sha256 host.manifest target.manifest mutations.log) >"$out/evidence.sha256"
printf 'userspace-payload-fixture-verified
' >"$out/status"
cat "$out/mutations.log"
printf 'WAVE7 STATIC USERSPACE PAYLOAD SELF-TEST PASS (not image or live AP acceptance)
'
