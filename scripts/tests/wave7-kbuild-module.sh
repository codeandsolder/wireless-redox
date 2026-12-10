#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Exercise the real linked Kbuild module identity against packaging transformations.
set -euo pipefail
[[ $# == 5 ]] || { echo "usage: $0 OPENWRT ACTUAL_KBUILD_DIRECTORY MODULE PACKAGED_MODULE SCRATCH" >&2; exit 2; }
fixture_tree=$(realpath -e "$1")
fixture_dir=$(realpath -e "$2")
fixture_module=$3
packaged_module=$(realpath -e "$4")
test_scratch=$(realpath -e "$5")
[[ $fixture_module =~ ^[a-zA-Z0-9_]+$ ]] || exit 2
# shellcheck source=scripts/wave7-production-package.sh
source "$(dirname "$(realpath "$0")")/../wave7-production-package.sh"
work=$(mktemp -d "$test_scratch/kbuild-identity-test.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
reject() {
    if (check_kbuild_module "$@" "$work") > "$work/rejected" 2>&1; then
        echo "Unexpected acceptance: $*" >&2
        exit 1
    fi
}
# The original module and selection must be genuine, not an ELF fixture.
llvm-objcopy --strip-debug "$fixture_dir/$fixture_module.ko" "$work/packaged.ko"
check_kbuild_module "$fixture_dir" "$fixture_module" "$work/packaged.ko" "$work"
# Reuse evidence paths intentionally. A failed extraction must not be able
# to compare a previous successful build-id note.
llvm-objcopy --remove-section=.note.gnu.build-id "$work/packaged.ko" "$work/missing.ko"
reject "$fixture_dir" "$fixture_module" "$work/missing.ko"
llvm-objcopy --dump-section ".note.gnu.build-id=$work/note" "$work/packaged.ko" /dev/null
# Keep the ELF and note section extent valid but change one build-ID byte.
size=$(stat -c %s "$work/note")
[[ $size -gt 16 ]]
last=$(od -An -tu1 -j "$((size-1))" -N1 "$work/note" | tr -d ' ')
printf '%b' "\\$(printf '%03o' "$((last ^ 1))")" | dd of="$work/note" bs=1 seek="$((size-1))" conv=notrunc status=none
llvm-objcopy --update-section ".note.gnu.build-id=$work/note" "$work/packaged.ko" "$work/changed.ko"
reject "$fixture_dir" "$fixture_module" "$work/changed.ko"
mkdir "$work/selection"
cp "$fixture_dir/$fixture_module.o" "$fixture_dir/$fixture_module.ko" "$work/selection/"
# Kbuild can emit absolute or relative paths depending on the invocation.
for entry in "$fixture_module.o" "$work/selection/$fixture_module.o"; do
    printf '%s\n' "$entry" > "$work/selection/modules.order"
    check_kbuild_module "$work/selection" "$fixture_module" "$work/packaged.ko" "$work"
done
printf '%s\n' "$fixture_module.o" other.o > "$work/selection/modules.order"
reject "$work/selection" "$fixture_module" "$work/packaged.ko"
printf '%s\n' other.o > "$work/selection/modules.order"
reject "$work/selection" "$fixture_module" "$work/packaged.ko"
printf '%s\n' "$fixture_module.o" > "$work/selection/modules.order"
rm "$work/selection/$fixture_module.o"
reject "$work/selection" "$fixture_module" "$work/packaged.ko"
# The real OpenWrt package transform must match byte-for-byte, not
# merely keep the original note. Change actual text in a private copy
# while retaining that note and the original module identity.
check_kbuild_module "$fixture_dir" "$fixture_module" "$packaged_module" "$work"
check_kbuild_packaging "$fixture_tree" "$fixture_dir/$fixture_module.ko" "$packaged_module" "$work"
read -r text_offset text_size < <(llvm-readelf -SW "$packaged_module" |
    sed -nE 's/^ *\[[ 0-9]+\] +\.text +PROGBITS +[0-9a-f]+ +([0-9a-f]+) +([0-9a-f]+) .*/\1 \2/p')
[[ $text_offset =~ ^[0-9a-f]+$ && $text_size =~ ^[0-9a-f]+$ ]]
offset=$((16#$text_offset))
(( offset > 0 && 16#$text_size > 0 ))
cp "$packaged_module" "$work/changed-text.ko"
first=$(od -An -tu1 -j "$offset" -N1 "$work/changed-text.ko" | tr -d ' ')
printf '%b' "\\$(printf '%03o' "$((first ^ 1))")" |
    dd of="$work/changed-text.ko" bs=1 seek="$offset" conv=notrunc status=none
check_kbuild_module "$fixture_dir" "$fixture_module" "$work/changed-text.ko" "$work"
if (check_kbuild_packaging "$fixture_tree" "$fixture_dir/$fixture_module.ko" "$work/changed-text.ko" "$work") > "$work/rejected" 2>&1; then
    echo 'modified text with unchanged original build ID accepted' >&2
    exit 1
fi
rg -q 'packaged module differs from actual stripped Kbuild module' "$work/rejected"
echo WAVE7_REAL_KBUILD_IDENTITY_PASS
