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
# The final unstripped ELF must retain compiler metadata, and the five
# Rust units must independently contribute it. Exercise the real linked
# artifact, not synthetic stack-size records.
check_kbuild_stack "$fixture_dir" "$fixture_module"
check_packaged_stack "$fixture_dir/$fixture_module.ko" "$packaged_module"
check_packaged_stack "$fixture_dir/$fixture_module.ko" "$work/packaged.ko"
llvm-objcopy --remove-section=.stack_sizes --remove-section=.rela.stack_sizes \
    "$packaged_module" "$work/no-packaged-stack.ko"
if (check_packaged_stack "$fixture_dir/$fixture_module.ko" "$work/no-packaged-stack.ko") > "$work/rejected" 2>&1; then
    echo 'packaged module without compiler frame metadata accepted' >&2
    exit 1
fi
rg -q 'missing compiler stack-size metadata' "$work/rejected"
# Alter one ULEB128-encoded frame size without changing the table extent,
# leaving a valid under-limit ELF with the same build ID. Compare the
# complete inventory rather than merely the frame count and maximum.
llvm-objcopy --dump-section ".stack_sizes=$work/frames" "$packaged_module" /dev/null
uv run --offline --no-project python -B - "$work/frames" <<'PY'
from pathlib import Path
import sys
p = Path(sys.argv[1])
data = bytearray(p.read_bytes())
# AArch64: first 8 bytes are relocated function address; next is ULEB128.
# Change its low bit, leaving the encoded width and other entries intact.
assert len(data) > 8
data[8] ^= 1
p.write_bytes(data)
PY
llvm-objcopy --update-section ".stack_sizes=$work/frames" "$packaged_module" "$work/changed-frame.ko"
check_kbuild_module "$fixture_dir" "$fixture_module" "$work/changed-frame.ko" "$work"
if (check_packaged_stack "$fixture_dir/$fixture_module.ko" "$work/changed-frame.ko") > "$work/rejected" 2>&1; then
    echo 'different packaged frame inventory accepted' >&2
    exit 1
fi
rg -Fq 'packaged module frame inventory differs' "$work/rejected"
mkdir "$work/stack"
for object in module wireless_ieee80211 wireless_mac80211 wireless_cfg80211 wireless_ath12k; do
    ln -s "$fixture_dir/$object.o" "$work/stack/$object.o"
done
llvm-objcopy --remove-section=.stack_sizes --remove-section=.rela.stack_sizes \
    "$fixture_dir/$fixture_module.ko" "$work/stack/$fixture_module.ko"
if (check_kbuild_stack "$work/stack" "$fixture_module") > "$work/rejected" 2>&1; then
    echo 'linked module without compiler stack metadata accepted' >&2
    exit 1
fi
rg -q 'missing compiler stack-size metadata' "$work/rejected"
rm "$work/stack/$fixture_module.ko" "$work/stack/wireless_ath12k.o"
ln -s "$fixture_dir/$fixture_module.ko" "$work/stack/$fixture_module.ko"
llvm-objcopy --remove-section=.stack_sizes --remove-section=.rela.stack_sizes \
    "$fixture_dir/wireless_ath12k.o" "$work/stack/wireless_ath12k.o"
if (check_kbuild_stack "$work/stack" "$fixture_module") > "$work/rejected" 2>&1; then
    echo 'Rust constituent without compiler stack metadata accepted' >&2
    exit 1
fi
rg -q 'missing compiler stack-size metadata' "$work/rejected"
echo WAVE7_REAL_KBUILD_IDENTITY_PASS
