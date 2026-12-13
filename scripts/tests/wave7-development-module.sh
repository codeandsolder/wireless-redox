#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Exercise the real development artifact and reject changed input receipts
# without rebuilding or mutating the admitted kernel.
set -euo pipefail
[[ $# == 8 ]] || { echo "usage: $0 PROFILE OPENWRT KERNEL ADMISSION_DIR ORIGINAL_MODULE SOURCE_REV BUILT_RECEIPT SCRATCH" >&2; exit 2; }
profile=$1
shift
case "$profile" in
    coldboot) name=wireless_ath12k_coldboot_native ;;
    powered-reo|powered-idle) name=wireless_ath12k_powered_diagnostic ;;
    *) exit 2 ;;
esac
tree=$(realpath -e "$1")
kernel=$(realpath -e "$2")
admission=$(realpath -e "$3")
original=$(realpath -e "$4")
revision=$5
receipt=$(realpath -e "$6")
scratch=$(realpath -e "$7")
builder="$(dirname "$(realpath "$0")")/../wave7-development-module.sh"
work=$(mktemp -d "$scratch/development-module-test.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
test "$(cat "$receipt/status")" = development-module
test "$(cat "$receipt/module-source.txt")" = "$revision"
test "$(cat "$receipt/module-profile.txt")" = "$profile"
(cd "$receipt"; sha256sum -c module.sha256)
sha256sum -c "$receipt/abi-inputs.sha256"
sha256sum -c "$receipt/admitted-inputs.sha256"
sha256sum -c "$receipt/admission-receipt.sha256"
jq -e --arg new "$name" --slurpfile original "$admission/module-closure.json" '(.modules | has($new)) and (del(.modules[$new]) == ($original[0] | del(.modules.wireless_ath12k_coldboot_native)))' "$receipt/module-closure.json" >/dev/null
sha256sum -c "$receipt/original-module.sha256"
module="$receipt/$name.ko"
test "$(modinfo -F vermagic "$module")" = "$(modinfo -F vermagic "$original")"
test "$(modinfo -F name "$module")" = "$name"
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
reject 'unknown development module profile' invalid "$tree" "$kernel" "$admission" "$original" "$revision"
reject 'exact committed wireless source required' "$profile" "$tree" "$kernel" "$admission" "$original" main
mkdir "$work/admission"
cp "$admission/"{status,openwrt-revision,kernel-release,inputs.sha256,abi-inputs.sha256,module-closure.json,kernel-payload.expected} "$work/admission/"
printf '%s\n' incomplete > "$work/admission/status"
reject 'verified diagnostic RAM admission required' "$profile" "$tree" "$kernel" "$work/admission" "$original" "$revision"
cp "$admission/status" "$work/admission/status"
printf '%040d\n' 0 > "$work/admission/openwrt-revision"
reject 'admitted OpenWrt revision differs' "$profile" "$tree" "$kernel" "$work/admission" "$original" "$revision"
cp "$admission/openwrt-revision" "$work/admission/openwrt-revision"
rm "$work/admission/abi-inputs.sha256"
reject 'admitted kernel ABI receipt missing' "$profile" "$tree" "$kernel" "$work/admission" "$original" "$revision"
sed '1s/^[0-9a-f]\{64\}/0000000000000000000000000000000000000000000000000000000000000000/' "$admission/abi-inputs.sha256" > "$work/admission/abi-inputs.sha256"
reject 'admitted kernel ABI input differs' "$profile" "$tree" "$kernel" "$work/admission" "$original" "$revision"
sed '1d' "$admission/abi-inputs.sha256" > "$work/admission/abi-inputs.sha256"
reject 'admitted kernel ABI input differs' "$profile" "$tree" "$kernel" "$work/admission" "$original" "$revision"
cp "$admission/abi-inputs.sha256" "$work/admission/abi-inputs.sha256"
printf '%s\n' 'unrelated additional witness' >> "$work/admission/abi-inputs.sha256"
reject 'admitted kernel ABI input differs' "$profile" "$tree" "$kernel" "$work/admission" "$original" "$revision"
# An unadmitted copy of the otherwise genuine module is not the original
# installed artifact in the admitted image's inventory.
cp "$original" "$work/original.ko"
reject 'admitted RAM image input differs' "$profile" "$tree" "$kernel" "$admission" "$work/original.ko" "$revision"
# The original ELF and ABI witnesses remain unchanged while the retained
# payload receipt loses a built-in table or changes its digest.
cp "$admission/abi-inputs.sha256" "$work/admission/abi-inputs.sha256"
rm "$work/admission/kernel-payload.expected"
reject 'missing authenticated module payload receipt' "$profile" "$tree" "$kernel" "$work/admission" "$original" "$revision"
sed '/\/modules.builtin\t/d' "$admission/kernel-payload.expected" > "$work/admission/kernel-payload.expected"
reject 'installed module payload paths differ' "$profile" "$tree" "$kernel" "$work/admission" "$original" "$revision"
sed '/\/modules.builtin\t/s/\t[0-9a-f]\{64\}\t/\t0000000000000000000000000000000000000000000000000000000000000000\t/' "$admission/kernel-payload.expected" > "$work/admission/kernel-payload.expected"
reject 'module payload digest mismatch' "$profile" "$tree" "$kernel" "$work/admission" "$original" "$revision"
# Copy the actual provider payload to private scratch and rebase only the
# original module path in the test receipt. Other image inputs are still
# original. Exercise drift in actual bytes, not just receipt metadata.
cp "$admission/kernel-payload.expected" "$work/admission/kernel-payload.expected"
mkdir "$work/modules"
cp -a --reflink=auto "$(dirname "$original")/." "$work/modules/$(basename "$(dirname "$original")")"
cloned_original="$work/modules/$(basename "$(dirname "$original")")/${original##*/}"
uv run --offline --no-project python -B - "$work/admission/inputs.sha256" "$original" "$cloned_original" <<'PY'
from pathlib import Path
import sys
receipt, old, new = map(Path, sys.argv[1:])
lines = receipt.read_text().splitlines()
assert sum(line.endswith(f"  {old}") for line in lines) == 1
receipt.write_text("\n".join(line.removesuffix(str(old)) + str(new) if line.endswith(f"  {old}") else line for line in lines) + "\n")
PY
builtin="$(dirname "$cloned_original")/modules.builtin"
cp "$builtin" "$work/builtin"
# Same-size corruption of a non-ELF built-in table used by the loader.
printf '\0' | dd of="$builtin" bs=1 count=1 conv=notrunc status=none
reject 'module payload digest mismatch' "$profile" "$tree" "$kernel" "$work/admission" "$cloned_original" "$revision"
cp "$work/builtin" "$builtin"
rm "$builtin"
reject 'installed module payload paths differ' "$profile" "$tree" "$kernel" "$work/admission" "$cloned_original" "$revision"
cp "$work/builtin" "$builtin"
ln -s "$builtin" "$(dirname "$builtin")/extra"
reject 'non-regular module tree object' "$profile" "$tree" "$kernel" "$work/admission" "$cloned_original" "$revision"
echo WAVE7_DEVELOPMENT_MODULE_CONTRACT_PASS
