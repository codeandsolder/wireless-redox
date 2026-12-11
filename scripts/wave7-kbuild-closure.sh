#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Qualify one external native module and its actual selected in-tree
# dependencies against the linked normal kernel, without assembling an image.
set -euo pipefail
[[ $# == 4 ]] || { echo "usage: $0 OPENWRT KERNEL_OUTPUT MODULE SCRATCH" >&2; exit 2; }
tree=$(realpath -e "$1")
kernel=$(realpath -e "$2")
root=$(realpath -e "$3")
scratch=$(realpath -e "$4")
audit="$tree/scripts/wave7/host/wmi-transport-lifetime/audit-kernel-module-closure.py"
fail() { printf 'Wave7 Kbuild closure: %s\n' "$*" >&2; exit 1; }
test -f "$audit"
test -s "$kernel/modules.order"
test -s "$kernel/Module.symvers"
test -s "$kernel/vmlinux"
test -s "$kernel/arch/arm64/boot/Image"
release=$(cat "$kernel/include/config/kernel.release")
vermagic=$(modinfo -F vermagic "$root")
[[ ${vermagic%% *} == "$release" ]] || fail 'wrong module release'
name=$(modinfo -F name "$root")
name=${name//-/_}
[[ $name =~ ^[[:alnum:]_]+$ ]] || fail 'invalid module name'
filename=${root##*/}
[[ $filename == *.ko ]] || fail 'expected uncompressed Kbuild module'
normalized=${filename%.ko}
[[ ${normalized//-/_} == "$name" ]] || fail 'module name differs from file'
work=$(mktemp -d "$scratch/native-kbuild-closure.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM
mkdir "$work/modules"
declare -A paths=() seen=()
# Kbuild's actual selected module inventory, not a filesystem name search
# that could select stale or unrelated build products.
while IFS= read -r entry; do
    [[ $entry == *.o && $entry != /* && "/$entry/" != */../* ]] ||
        fail 'invalid modules.order entry'
    provider=${entry##*/}
    provider=${provider%.o}
    provider=${provider//-/_}
    [[ $provider =~ ^[[:alnum:]_]+$ ]] || fail 'invalid provider name'
    if [[ -v 'paths[$provider]' ]]; then
        paths[$provider]='' # ambiguous if actually required
    else
        paths[$provider]="$kernel/${entry%.o}.ko"
    fi
done < "$kernel/modules.order"
sha256sum "$kernel/modules.order" "$kernel/Module.symvers" "$kernel/vmlinux" \
    "$kernel/arch/arm64/boot/Image" "$audit" > "$work/inputs.sha256"
retain() {
    local original=$1 expected=$2 actual target
    [[ -f $original && ! -L $original ]] || fail "missing selected module: $expected"
    actual=$(modinfo -F name "$original")
    [[ ${actual//-/_} == "$expected" ]] || fail "wrong selected module: $expected"
    target="$work/modules/${original##*/}"
    sha256sum "$original" >> "$work/inputs.sha256"
    cp --reflink=auto -- "$original" "$target"
    seen[$expected]=1
    pending+=("$target")
}
pending=()
retain "$root" "$name"
for ((index=0; index<${#pending[@]}; index++)); do
    depends=$(modinfo -F depends "${pending[index]}")
    IFS=, read -ra required <<< "$depends"
    for dependency in "${required[@]}"; do
        dependency=${dependency//-/_}
        [[ $dependency =~ ^[[:alnum:]_]+$ ]] || fail 'invalid declared dependency'
        [[ ! -v 'seen[$dependency]' ]] || continue
        provider_path=${paths[$dependency]-}
        [[ -n $provider_path ]] || fail "missing or ambiguous selected dependency: $dependency"
        retain "$provider_path" "$dependency"
    done
done
uv run --offline --no-project python -B "$audit" \
    --candidate "$work/modules" --kernel-symvers "$kernel/Module.symvers" \
    --linked-image "$kernel/vmlinux" "$kernel/arch/arm64/boot/Image" \
    --nm llvm-nm --kernel "$release" --vermagic "$vermagic" \
    --require-module "$filename" > "$work/closure.json"
sha256sum -c --status "$work/inputs.sha256"
cat "$work/closure.json"
