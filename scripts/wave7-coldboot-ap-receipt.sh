#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Source from the package verifier and pin extractor. Do not follow
# arbitrary paths found inside an acceptance receipt on the host.
wave7_ap_record_kind() {
    local scripts
    scripts=$(dirname "$(realpath "${BASH_SOURCE[0]}")") || return 1
    bash "$scripts/physical-wireless/wave7-smoke-remote.sh" coldboot-ap-record-kind "$1"
}

wave7_ap_receipt_manifest() (
    cd -- "$1" || return 1
    local file
    local -a files=(
        openwrt-revision wireless-revision wireless-integration-head kernel-release
        wave7-rf.sha256 inputs.sha256 abi-inputs.sha256 installed-archives.sha256
        installed-package-files.sha256 root-replay.json module-closure.json
        module-package-dependencies.json stack.log packaged-stack.log
    )
    for file in "${files[@]}"; do
        [[ -s $file && -f $file && ! -L $file ]] || return 1
    done
    sha256sum -- "${files[@]}"
)

# Require the original package result, the same regular image inputs and
# the complete independently replayed RAM root. The archived observation
# only needs the fixed-name manifest, never the private review or paths.
wave7_ap_receipt_check() (
    local evidence=$1 root=$2 release=$3 owrt=$4 wireless=$5 out=$6 scratch=$7
    shift 7
    local scripts profile line file
    scripts=$(dirname "$(realpath "${BASH_SOURCE[0]}")") || return 1
    profile="$root/lib/firmware/ath12k/IPQ5332/hw1.0/wave7-rf-v1.bin"
    [[ $# == 5 && -d $evidence && ! -L $evidence && -f $evidence/status &&
        ! -L $evidence/status && -f $evidence/ap-package.sha256 && ! -L $evidence/ap-package.sha256 ]] ||
        return 1
    printf 'verified-coldboot-ap-ram\n' | cmp -s - "$evidence/status" || return 1
    wave7_ap_receipt_manifest "$evidence" >"$out" || return 1
    cmp -s "$out" "$evidence/ap-package.sha256" || return 1
    printf '%s\n' "$owrt" | cmp -s - "$evidence/openwrt-revision" || return 1
    printf '%s\n' "$wireless" | cmp -s - "$evidence/wireless-revision" || return 1
    printf '%s\n' "$release" | cmp -s - "$evidence/kernel-release" || return 1
    # The package verifier records FIT, flat Image, ELF, DTB and the
    # configuration extracted from that Image first. The same receipt
    # also contains the module-build .config and OpenWrt's top-level
    # .config. Only the embedded one will match /proc/config.gz.
    local ram_config
    ram_config=$(sed -n '5p' "$evidence/inputs.sha256") || return 1
    wave7_ap_record_kind "$profile" >/dev/null || return 1
    for file in "$@" "$profile"; do
        [[ -f $file && ! -L $file ]] || return 1
        line=$(sha256sum -- "$file") || return 1
        if [[ $file == "$4" && $line != "$ram_config" ]]; then
            echo 'AP observation requires the embedded RAM kernel configuration' >&2
            return 1
        fi
        [[ $(grep -Fxc -- "$line" "$evidence/inputs.sha256") == 1 ]] || return 1
    done
    printf '%s\n' "${line%% *}" | cmp -s - "$evidence/wave7-rf.sha256" || return 1
    "$scripts/wave7-package-tool.sh" "$scratch" wave7-root-inventory \
        --verify-report "$root" "$evidence/root-replay.json" >/dev/null || return 1
    wave7_ap_receipt_manifest "$evidence" | cmp -s - "$out" || return 1
    cmp -s "$out" "$evidence/ap-package.sha256" || return 1
    printf 'verified-coldboot-ap-ram\n' | cmp -s - "$evidence/status"
)
