#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Exercise the real development artifact and reject changed input receipts
# without rebuilding or mutating the admitted kernel.
set -euo pipefail
[[ $# == 8 ]] || { echo "usage: $0 PROFILE OPENWRT KERNEL ADMISSION_DIR ORIGINAL_MODULE SOURCE_REV BUILT_RECEIPT SCRATCH" >&2; exit 2; }
development_profile=$1
shift
status_error='verified diagnostic RAM admission required'
case "$development_profile" in
    coldboot) name=wireless_ath12k_coldboot_native ;;
    coldboot-ap)
        name=wireless_ath12k_coldboot_native
        status_error='verified AP RAM admission required'
        ;;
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
test "$(cat "$receipt/module-profile.txt")" = "$development_profile"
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
if [[ $development_profile == coldboot-ap ]]; then
    cmp "$receipt/ap-package.sha256" "$admission/ap-package.sha256"
    cmp "$receipt/ap-inputs.sha256" "$admission/inputs.sha256"
    modinfo -F wave7_rf_sha256 "$module" | cmp - "$admission/wave7-rf.sha256"
    llvm-objcopy --dump-section ".note.gnu.build-id=$work/original.note" "$original" /dev/null
    ! cmp -s "$work/note" "$work/original.note" || exit 1
fi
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
reject 'exact committed wireless source required' "$development_profile" "$tree" "$kernel" "$admission" "$original" main
for jobs in 0 -j4 '4 -j'; do
    WAVE7_DEVELOPMENT_JOBS=$jobs reject 'WAVE7_DEVELOPMENT_JOBS must be a positive integer' \
        "$development_profile" "$tree" "$kernel" "$admission" "$original" "$revision"
done
mkdir "$work/admission"
cp "$admission/"{status,openwrt-revision,kernel-release,inputs.sha256,abi-inputs.sha256,module-closure.json,kernel-payload.expected} "$work/admission/"
if [[ $development_profile == coldboot-ap ]]; then
    # shellcheck source=../wave7-coldboot-ap-receipt.sh
    source "${builder%/*}/wave7-coldboot-ap-receipt.sh"
    cp "$admission/"{wireless-revision,wireless-integration-head,wave7-rf.sha256,installed-archives.sha256,installed-package-files.sha256,root-replay.json,module-package-dependencies.json,stack.log,packaged-stack.log,ap-package.sha256} "$work/admission/"
    reject 'verified diagnostic RAM admission required' coldboot "$tree" "$kernel" "$admission" "$original" "$revision"
    WIRELESS_REDOX_LIVE_UMAC_TEST=1 reject 'live UMAC test requires the coldboot profile' \
        "$development_profile" "$tree" "$kernel" "$admission" "$original" "$revision"
    printf 'changed seal\n' > "$work/admission/ap-package.sha256"
    reject 'AP package seal differs' "$development_profile" "$tree" "$kernel" "$work/admission" "$original" "$revision"
    printf '%064d\n' 0 > "$work/admission/wave7-rf.sha256"
    wave7_ap_receipt_manifest "$work/admission" > "$work/admission/ap-package.sha256"
    reject 'original AP module and RF profile differ' "$development_profile" "$tree" "$kernel" "$work/admission" "$original" "$revision"
    cp "$admission/wave7-rf.sha256" "$work/admission/"
    sed '5s/^[0-9a-f]\{64\}/0000000000000000000000000000000000000000000000000000000000000000/' \
        "$admission/inputs.sha256" > "$work/admission/inputs.sha256"
    wave7_ap_receipt_manifest "$work/admission" > "$work/admission/ap-package.sha256"
    reject 'admitted embedded RAM kernel configuration differs' "$development_profile" "$tree" "$kernel" "$work/admission" "$original" "$revision"
    cp "$admission/"{inputs.sha256,ap-package.sha256} "$work/admission/"
fi
printf '%s\n' incomplete > "$work/admission/status"
reject "$status_error" "$development_profile" "$tree" "$kernel" "$work/admission" "$original" "$revision"
cp "$admission/status" "$work/admission/status"
printf '%040d\n' 0 > "$work/admission/openwrt-revision"
reject 'admitted OpenWrt revision differs' "$development_profile" "$tree" "$kernel" "$work/admission" "$original" "$revision"
cp "$admission/openwrt-revision" "$work/admission/openwrt-revision"
rm "$work/admission/abi-inputs.sha256"
reject 'admitted kernel ABI receipt missing' "$development_profile" "$tree" "$kernel" "$work/admission" "$original" "$revision"
sed '1s/^[0-9a-f]\{64\}/0000000000000000000000000000000000000000000000000000000000000000/' "$admission/abi-inputs.sha256" > "$work/admission/abi-inputs.sha256"
reject 'admitted kernel ABI input differs' "$development_profile" "$tree" "$kernel" "$work/admission" "$original" "$revision"
sed '1d' "$admission/abi-inputs.sha256" > "$work/admission/abi-inputs.sha256"
reject 'admitted kernel ABI input differs' "$development_profile" "$tree" "$kernel" "$work/admission" "$original" "$revision"
cp "$admission/abi-inputs.sha256" "$work/admission/abi-inputs.sha256"
printf '%s\n' 'unrelated additional witness' >> "$work/admission/abi-inputs.sha256"
reject 'admitted kernel ABI input differs' "$development_profile" "$tree" "$kernel" "$work/admission" "$original" "$revision"
# An unadmitted copy of the otherwise genuine module is not the original
# installed artifact in the admitted image's inventory.
cp "$original" "$work/original.ko"
if [[ $development_profile == coldboot-ap ]]; then
    reject 'original AP module must be in the admitted RAM root' "$development_profile" "$tree" "$kernel" "$admission" "$work/original.ko" "$revision"
else
    reject 'admitted RAM image input differs' "$development_profile" "$tree" "$kernel" "$admission" "$work/original.ko" "$revision"
fi
# The original ELF and ABI witnesses remain unchanged while the retained
# payload receipt loses a built-in table or changes its digest.
cp "$admission/abi-inputs.sha256" "$work/admission/abi-inputs.sha256"
rm "$work/admission/kernel-payload.expected"
reject 'missing authenticated module payload receipt' "$development_profile" "$tree" "$kernel" "$work/admission" "$original" "$revision"
sed '/\/modules.builtin\t/d' "$admission/kernel-payload.expected" > "$work/admission/kernel-payload.expected"
reject 'installed module payload paths differ' "$development_profile" "$tree" "$kernel" "$work/admission" "$original" "$revision"
sed '/\/modules.builtin\t/s/\t[0-9a-f]\{64\}\t/\t0000000000000000000000000000000000000000000000000000000000000000\t/' "$admission/kernel-payload.expected" > "$work/admission/kernel-payload.expected"
reject 'module payload digest mismatch' "$development_profile" "$tree" "$kernel" "$work/admission" "$original" "$revision"
# Copy the actual provider payload to private scratch and rebase only the
# original module path in the test receipt. Other image inputs are still
# original. Exercise drift in actual bytes, not just receipt metadata.
cp "$admission/kernel-payload.expected" "$work/admission/kernel-payload.expected"
cloned_modules="$work/root/lib/modules"
mkdir -p "$cloned_modules"
cp -a --reflink=auto "$(dirname "$original")/." "$cloned_modules/$(basename "$(dirname "$original")")"
cloned_original="$cloned_modules/$(basename "$(dirname "$original")")/${original##*/}"
if [[ $development_profile == coldboot-ap ]]; then
    profile_path=lib/firmware/ath12k/IPQ5332/hw1.0/wave7-rf-v1.bin
    original_rf="${original%/lib/modules/*}/$profile_path"
    cloned_rf="$work/root/$profile_path"
    mkdir -p "${cloned_rf%/*}"
    cp -- "$original_rf" "$cloned_rf"
fi
rebased=0
while IFS= read -r line; do
    if [[ "$line" == *"  $original" ]]; then
        printf '%s  %s\n' "${line%"  $original"}" "$cloned_original"
        rebased=$((rebased + 1))
    elif [[ $development_profile == coldboot-ap && "$line" == *"  $original_rf" ]]; then
        printf '%s  %s\n' "${line%"  $original_rf"}" "$cloned_rf"
    else
        printf '%s\n' "$line"
    fi
done < "$work/admission/inputs.sha256" > "$work/rebased-inputs.sha256"
test "$rebased" -eq 1
mv "$work/rebased-inputs.sha256" "$work/admission/inputs.sha256"
if [[ $development_profile == coldboot-ap ]]; then
    wave7_ap_receipt_manifest "$work/admission" > "$work/admission/ap-package.sha256"
fi
builtin="$(dirname "$cloned_original")/modules.builtin"
cp "$builtin" "$work/builtin"
# Same-size corruption of a non-ELF built-in table used by the loader.
printf '\0' | dd of="$builtin" bs=1 count=1 conv=notrunc status=none
reject 'module payload digest mismatch' "$development_profile" "$tree" "$kernel" "$work/admission" "$cloned_original" "$revision"
cp "$work/builtin" "$builtin"
rm "$builtin"
reject 'installed module payload paths differ' "$development_profile" "$tree" "$kernel" "$work/admission" "$cloned_original" "$revision"
cp "$work/builtin" "$builtin"
ln -s "$builtin" "$(dirname "$builtin")/extra"
reject 'non-regular module tree object' "$development_profile" "$tree" "$kernel" "$work/admission" "$cloned_original" "$revision"

# Exercise the builder's generated recipe with GNU make and a stand-in
# for OpenWrt and Kbuild. Neither make process enters the admitted tree.
mkdir "$work/bin" "$work/jobs"
cat > "$work/bin/make" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
[[ $1 == -C && $2 == */package/kernel/wireless-redox ]]
shift 2
exec "$WAVE7_TEST_MAKE" -C "$WAVE7_JOB_FIXTURE" "$@"
SH
chmod +x "$work/bin/make"
cat > "$work/jobs/Makefile" <<'MAKE'
override MAKEFLAGS=
LINUX_DIR = $(DEV_KERNEL)
KERNEL_MAKE = $(MAKE) -f kbuild.mk
MAKE
cat > "$work/jobs/kbuild.mk" <<'MAKE'
.PHONY: modules
modules:
	@printf 'fixture Kbuild jobs %s\n' '$(filter -j%,$(MAKEFLAGS))'
	@false
MAKE
real_make=$(command -v make)
for jobs in '' 1; do
    job_test="$work/jobs-${jobs:-default}"
    if PATH="$work/bin:$PATH" WAVE7_TEST_MAKE="$real_make" WAVE7_JOB_FIXTURE="$work/jobs" \
        WAVE7_DEVELOPMENT_JOBS=$jobs "$builder" "$development_profile" "$tree" "$kernel" \
        "$admission" "$original" "$revision" "$job_test"; then
        printf 'fixture unexpectedly completed the module build\n' >&2
        exit 1
    fi
    rg -Fxq "fixture Kbuild jobs -j${jobs:-8}" "$job_test/build.log"
    test "$(cat "$job_test/status")" = incomplete
done
echo WAVE7_DEVELOPMENT_MODULE_CONTRACT_PASS
