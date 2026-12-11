#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Exercise the real development artifact and reject changed input receipts
# without rebuilding or mutating the admitted kernel.
set -euo pipefail
[[ $# == 7 ]] || { echo "usage: $0 OPENWRT KERNEL ABI_SHA256 ORIGINAL_MODULE SOURCE_REV BUILT_RECEIPT SCRATCH" >&2; exit 2; }
tree=$(realpath -e "$1")
kernel=$(realpath -e "$2")
abi=$(realpath -e "$3")
original=$(realpath -e "$4")
revision=$5
receipt=$(realpath -e "$6")
scratch=$(realpath -e "$7")
builder="$(dirname "$(realpath "$0")")/../wave7-development-module.sh"
work=$(mktemp -d "$scratch/development-module-test.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
test "$(cat "$receipt/status")" = development-module
test "$(cat "$receipt/module-source.txt")" = "$revision"
(cd "$receipt"; sha256sum -c module.sha256)
sha256sum -c "$receipt/abi-inputs.sha256"
sha256sum -c "$receipt/original-module.sha256"
module="$receipt/wireless_ath12k_coldboot_native.ko"
test "$(modinfo -F vermagic "$module")" = "$(modinfo -F vermagic "$original")"
test "$(modinfo -F name "$module")" = wireless_ath12k_coldboot_native
test -z "$(modinfo -F alias "$module")"
llvm-objcopy --dump-section ".note.gnu.build-id=$work/note" "$module" /dev/null
cmp "$work/note" "$receipt/module.note"
# Failed input checks must not leave new output or begin a module build.
reject() {
    local reason=$1
    shift
    if "$builder" "$@" "$work/rejected" > "$work/log" 2>&1; then
        printf 'unexpected acceptance: %s\n' "$reason" >&2
        exit 1
    fi
    rg -Fq "$reason" "$work/log"
    test ! -e "$work/rejected"
}
sed '1s/^[0-9a-f]\{64\}/0000000000000000000000000000000000000000000000000000000000000000/' "$abi" > "$work/changed.sha256"
reject 'admitted kernel ABI input differs' "$tree" "$kernel" "$work/changed.sha256" "$original" "$revision"
sed '1d' "$abi" > "$work/missing.sha256"
reject 'admitted kernel ABI input differs' "$tree" "$kernel" "$work/missing.sha256" "$original" "$revision"
reject 'exact committed wireless source required' "$tree" "$kernel" "$abi" "$original" main
echo WAVE7_DEVELOPMENT_MODULE_CONTRACT_PASS
